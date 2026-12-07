"""One-line wiring of module-owned authorisation into the existing dependencies (0.8.0).

A module that already uses `TenantAuth` / `require_permission` / `check_permission` on hundreds of routes registers its
`LocalAuthorizer` once:

    blumax_auth.configure_module_authorizer(authorizer, source=lambda: settings.OPD_AUTHZ_SOURCE)

and then, without touching a route:

  * a BluMax Auth token (identity only) is resolved against the module's own tables inside `require_auth`: no active
    membership -> 403, the module's facility scope (and provider link) is attached, the module's database unreachable -> 503;
  * `require_permission(code)` and `check_permission(ctx, token, code)` are answered from the module's own tables for an
    Auth token ALWAYS, and for a Core token according to `source()`:
        "core"     Core's answer, as before (default; the hook changes nothing for Core tokens)
        "compare"  Core's answer stands; the module's is computed and every difference is counted and logged
        "local"    the module's answer stands; Core is not asked

Fail-closed: a person the module does not know has nothing; a module database error is a 503, never an allow. A service
token and a platform administrator are left to the existing paths (the module checks service scopes itself).
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass

from blumax_auth.context import AuthContext
from blumax_auth.errors import Forbidden
from blumax_auth.metrics import local_authz_event

__all__ = ["configure_module_authorizer", "module_authorizer", "reset_module_authorizer"]

_log = logging.getLogger("blumax_auth.module_hook")
SOURCES = frozenset({"core", "compare", "local"})


@dataclass(frozen=True)
class _Hook:
    authorizer: object  # LocalAuthorizer; typed loosely to avoid an import cycle
    source: Callable[[], str]


_hook: _Hook | None = None


def configure_module_authorizer(authorizer: object, *, source: str | Callable[[], str] = "core") -> None:
    """Register this process's module authorizer. `source` may be a callable so a setting is read at request time."""
    global _hook
    fn = source if callable(source) else (lambda s=source: s)
    if not callable(source) and source not in SOURCES:
        raise ValueError(f"source must be one of {sorted(SOURCES)}")
    _hook = _Hook(authorizer, fn)


def reset_module_authorizer() -> None:
    global _hook
    _hook = None


def module_authorizer() -> object | None:
    return _hook.authorizer if _hook else None


def _source(hook: _Hook) -> str:
    value = (hook.source() or "core").strip().lower()
    return value if value in SOURCES else "core"  # a typo can never switch the module's own decision off or on silently


def _applies(ctx: AuthContext) -> bool:
    return not ctx.is_service and not ctx.is_platform_admin and ctx.tenant_id is not None


async def resolve_context(ctx: AuthContext) -> AuthContext:
    """Called by `require_auth` for every verified token. Only a BluMax Auth human token is changed."""
    hook = _hook
    if hook is None or not ctx.is_auth_issued or not _applies(ctx):
        return ctx
    resolved = await hook.authorizer.resolve(ctx)  # type: ignore[attr-defined]  # 503 (PermissionCheckUnavailable) if the DB is down
    if resolved.module_access is None:
        local_authz_event("no_access")
        raise Forbidden("This account has no access to this product")
    return resolved


async def _local_allows(hook: _Hook, ctx: AuthContext, code: str) -> bool:
    access = await hook.authorizer.access_for(ctx.tenant_id, ctx.user_id)  # type: ignore[attr-defined]
    return access is not None and code in access.permissions


async def decide(ctx: AuthContext, code: str, core_answer: Callable[[], object]) -> tuple[bool | None, bool | None]:
    """(local, core) answers for `code`. Used by permissions._decide.

    Returns (decision, None) when the module decides alone, (None, None) when the hook does not apply and the caller must
    use Core exactly as before; compare mode returns (None, local) so the caller keeps Core's answer and reports the
    difference itself."""
    hook = _hook
    if hook is None or not _applies(ctx):
        return None, None
    if ctx.is_auth_issued or _source(hook) == "local":
        allowed = await _local_allows(hook, ctx, code)
        local_authz_event("allow" if allowed else "deny")
        return allowed, None
    if _source(hook) == "compare":
        try:
            return None, await _local_allows(hook, ctx, code)
        except Exception:  # noqa: BLE001 - compare must never change the request
            local_authz_event("compare_local_unavailable")
            return None, None
    return None, None


def note_compare(ctx: AuthContext, code: str, core_allowed: bool, local_allowed: bool) -> None:
    if core_allowed == local_allowed:
        local_authz_event("compare_match")
        return
    local_authz_event("compare_mismatch_local_allows" if local_allowed else "compare_mismatch_local_denies")
    _log.warning(
        "module_authz_mismatch", extra={"code": code, "core": core_allowed, "local": local_allowed, "tenant_id": str(ctx.tenant_id)},
    )
