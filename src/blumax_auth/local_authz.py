"""Module-owned authorisation (0.7.0): the module decides what a person may do, from ITS OWN tables.

BluMax Auth proves who the person is and which organisation they belong to (see `TokenVerifier(profile="auth")`). It
does not say what they may do. Each module (Billing, OPD, ...) keeps its own roles, permissions and facility grants,
keyed by (tenant_id, user id = the token's `sub`), and implements ONE small thing: an `AccessLoader`. This file does
the rest -- a short in-process cache, deny by default, and a rollout switch against the module's old decision.

    class BillingAccess:                       # the module's own code, reads the module's own database
        async def load(self, tenant_id, user_id) -> ModuleAccess | None: ...

    authorizer = LocalAuthorizer(BillingAccess(), ttl_seconds=30)

    @router.post("/invoices")
    async def create(ctx = Depends(require_local_permission("billing.invoice.create", authorizer=authorizer))): ...

Rules, all fail-closed:
  * The tenant is the signed token's `tid`, never a header or a body field. No tenant -> refused.
  * A person the module has never heard of (`load` returns None) has NO access. A role name in a token is never read.
  * If the module's own database cannot answer, the request is refused with 503 (PermissionCheckUnavailable), never
    allowed. A cached answer younger than `stale_ttl_seconds` (default 0 = off) may bridge a short outage.
  * A platform administrator has no automatic access to a module's tenant data; the route must opt in with
    `allow_platform_admin=True`.
  * A service token is checked against its token `scope`, not against a person's roles: `service_scope=` names the
    scope that grants the action; a route without one refuses service tokens.

Rollout modes for a module moving off its old (Core-backed) decision, per route group:
  "legacy"   the old decision stands; the local one is not consulted (default; behaviour as before this package)
  "compare"  the old decision stands; the local one is computed and every disagreement is counted and logged
  "enforce"  the local decision stands; the old one is not consulted
"""
from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Annotated, Protocol, runtime_checkable

from fastapi import Depends

from blumax_auth.context import AuthContext, ModuleAccess
from blumax_auth.errors import Forbidden, TenantContextMissing
from blumax_auth.fastapi import require_tenant
from blumax_auth.metrics import local_authz_event
from blumax_auth.permissions import PermissionCheckUnavailable

__all__ = [
    "AccessLoader", "LocalAuthorizer", "LegacyDecision", "ModuleAccess", "decide_local", "require_local_permission",
]

_log = logging.getLogger("blumax_auth.local_authz")

MODES = frozenset({"legacy", "compare", "enforce"})

#: Async callable returning the module's OLD decision for this context (True = allowed). Used by "legacy"/"compare".
LegacyDecision = Callable[[AuthContext], Awaitable[bool]]


@runtime_checkable
class AccessLoader(Protocol):
    """What a module implements: read ONE person's access from the module's own database.

    Return None for a person with no membership in the module for that tenant (-> no access). Raise on a database
    error (-> 503, never an allow). Must filter by `tenant_id` itself: the module's rows are tenant-scoped.
    """

    async def load(self, tenant_id: uuid.UUID, user_id: uuid.UUID) -> ModuleAccess | None: ...


class LocalAuthorizer:
    """Resolves and caches a person's `ModuleAccess` for one module. One instance per module process."""

    def __init__(
        self,
        loader: AccessLoader,
        *,
        ttl_seconds: float = 30.0,
        negative_ttl_seconds: float = 5.0,
        stale_ttl_seconds: float = 0.0,
        max_entries: int = 20000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds < 0 or negative_ttl_seconds < 0 or stale_ttl_seconds < 0 or max_entries < 1:
            raise ValueError("cache settings must be non-negative and max_entries at least 1")
        self._loader = loader
        self._ttl = ttl_seconds
        self._neg_ttl = negative_ttl_seconds
        self._stale_ttl = stale_ttl_seconds
        self._max = max_entries
        self._clock = clock
        # (tenant_id, user_id) -> (stored_at, access or None)
        self._cache: dict[tuple[uuid.UUID, uuid.UUID], tuple[float, ModuleAccess | None]] = {}
        self._locks: dict[tuple[uuid.UUID, uuid.UUID], asyncio.Lock] = {}

    async def access_for(self, tenant_id: uuid.UUID, user_id: uuid.UUID) -> ModuleAccess | None:
        """The person's access (None = none). Raises PermissionCheckUnavailable when the module's database cannot answer
        and no cached answer is young enough to bridge it."""
        key = (tenant_id, user_id)
        hit = self._fresh(key)
        if hit is not None:
            return hit[1]
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            hit = self._fresh(key)  # another request may have loaded it while this one waited
            if hit is not None:
                return hit[1]
            try:
                access = await self._loader.load(tenant_id, user_id)
            except Exception as exc:  # noqa: BLE001 - any loader failure is "cannot answer", never an allow
                stale = self._cache.get(key)
                if stale is not None and self._stale_ttl > 0 and self._clock() - stale[0] <= self._ttl + self._stale_ttl:
                    _log.warning("local_authz_stale_used", extra={"tenant_id": str(tenant_id)})
                    return stale[1]
                _log.error("local_authz_load_failed", extra={"tenant_id": str(tenant_id)}, exc_info=exc)
                raise PermissionCheckUnavailable() from exc
            self._store(key, access)
            return access

    async def resolve(self, ctx: AuthContext, *, active_facility_id: uuid.UUID | None = None) -> AuthContext:
        """The context with the module's own decision attached (facility scope = the module's). A person with no access
        keeps the empty, fail-closed scope. Requires a tenant."""
        if ctx.tenant_id is None:
            raise TenantContextMissing()
        access = await self.access_for(ctx.tenant_id, ctx.user_id)
        if access is None:
            return ctx
        try:
            return ctx.with_module_access(access, active_facility_id=active_facility_id)
        except ValueError as exc:
            raise Forbidden("Facility is outside your access") from exc

    def invalidate(self, tenant_id: uuid.UUID, user_id: uuid.UUID) -> None:
        """Forget one person (call after the module changes their roles; other processes catch up within `ttl_seconds`)."""
        self._cache.pop((tenant_id, user_id), None)

    def invalidate_tenant(self, tenant_id: uuid.UUID) -> None:
        for key in [k for k in self._cache if k[0] == tenant_id]:
            self._cache.pop(key, None)

    def invalidate_all(self) -> None:
        self._cache.clear()

    # -- internals --
    def _fresh(self, key: tuple[uuid.UUID, uuid.UUID]) -> tuple[float, ModuleAccess | None] | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        ttl = self._ttl if entry[1] is not None else self._neg_ttl
        if self._clock() - entry[0] <= ttl:
            return entry
        return None

    def _store(self, key: tuple[uuid.UUID, uuid.UUID], access: ModuleAccess | None) -> None:
        if len(self._cache) >= self._max:
            # drop the oldest tenth: simple, bounded, and a miss only costs one module query
            for k, _ in sorted(self._cache.items(), key=lambda kv: kv[1][0])[: max(1, self._max // 10)]:
                self._cache.pop(k, None)
        self._cache[key] = (self._clock(), access)
        if len(self._locks) > 2 * self._max:
            for k in [k for k, lk in self._locks.items() if not lk.locked()]:
                self._locks.pop(k, None)


async def decide_local(
    ctx: AuthContext,
    code: str,
    authorizer: LocalAuthorizer,
    *,
    allow_platform_admin: bool = False,
    service_scope: str | None = None,
) -> bool:
    """The module's own yes/no for one permission code. Deny by default. May raise PermissionCheckUnavailable."""
    if ctx.is_service:
        # A service acts on the scope Auth checked against its grant, for ONE tenant; it has no person record.
        return service_scope is not None and ctx.tenant_id is not None and service_scope in ctx.service_actions
    if ctx.is_platform_admin:
        return allow_platform_admin
    if ctx.tenant_id is None:
        return False
    access = await authorizer.access_for(ctx.tenant_id, ctx.user_id)
    return access is not None and code in access.permissions


def require_local_permission(
    code: str,
    *,
    authorizer: LocalAuthorizer | Callable[[], LocalAuthorizer],
    mode: str | Callable[[], str] = "enforce",
    legacy: LegacyDecision | None = None,
    allow_platform_admin: bool = False,
    service_scope: str | None = None,
) -> Callable[..., object]:
    """A FastAPI dependency: the caller must hold permission `code` in THIS module's own tables.

    Returns the AuthContext with the module's access attached (`ctx.module_access`; facility scope = the module's).
    `authorizer` and `mode` may be callables so a module can read its settings at request time. "legacy" and "compare"
    need `legacy`, the module's old decision; without it those modes raise at first use (a rollout switch must never
    silently become "allow").
    """

    async def _check(ctx: Annotated[AuthContext, Depends(require_tenant)]) -> AuthContext:
        az = authorizer() if callable(authorizer) and not isinstance(authorizer, LocalAuthorizer) else authorizer
        m = mode() if callable(mode) else mode
        if m not in MODES:
            raise RuntimeError(f"unknown authorisation mode {m!r}; expected one of {sorted(MODES)}")
        if m in ("legacy", "compare") and legacy is None:
            raise RuntimeError(f"authorisation mode {m!r} needs the module's legacy decision")

        if m == "legacy":
            if not await legacy(ctx):  # type: ignore[misc]
                raise Forbidden("Permission denied")
            return ctx

        if m == "compare":
            old = await legacy(ctx)  # type: ignore[misc]
            try:
                new = await decide_local(ctx, code, az, allow_platform_admin=allow_platform_admin, service_scope=service_scope)
            except PermissionCheckUnavailable:
                local_authz_event("compare_local_unavailable")
            else:
                if new == old:
                    local_authz_event("compare_match")
                else:
                    local_authz_event("compare_mismatch_local_allows" if new else "compare_mismatch_local_denies")
                    _log.warning(
                        "local_authz_mismatch",
                        extra={"code": code, "legacy": old, "local": new, "tenant_id": str(ctx.tenant_id)},
                    )
            if not old:
                raise Forbidden("Permission denied")
            return ctx

        # enforce
        try:
            allowed = await decide_local(ctx, code, az, allow_platform_admin=allow_platform_admin, service_scope=service_scope)
        except PermissionCheckUnavailable:
            local_authz_event("unavailable")
            raise
        if not allowed:
            local_authz_event("deny")
            raise Forbidden("Permission denied")
        local_authz_event("allow")
        if ctx.is_service or ctx.is_platform_admin:
            return ctx
        return await az.resolve(ctx)

    return _check
