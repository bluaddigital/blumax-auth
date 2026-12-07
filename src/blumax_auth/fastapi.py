"""FastAPI wiring — the three dependencies a service actually puts on its routes.

Typical setup in a service's app factory:

    from blumax_auth import configure, install_error_handler

    configure(
        jwks_url=f"{settings.CORE_API_URL}/.well-known/jwks.json",
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
    )
    install_error_handler(app)             # renders the shared error envelope

and then on routes:

    async def get_worklist(ctx: TenantAuth) -> ...:
        ...ctx.tenant_id...
"""
from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Header, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from blumax_auth.context import AuthContext
from blumax_auth.errors import (
    ActiveFacilityRequired,
    AuthError,
    Forbidden,
    MissingCredentials,
    TenantContextMissing,
    TenantMismatch,
)
from blumax_auth.jwks import JwksCache
from blumax_auth.verify import MultiIssuerTokenVerifier, TokenVerifier

_bearer = HTTPBearer(auto_error=False)

_verifier: TokenVerifier | MultiIssuerTokenVerifier | None = None
_jwks: JwksCache | None = None
_caches: list[JwksCache] = []          # every key cache configure() built (primary and any also_trust), for warm_jwks()
_warm_tasks: set = set()


@dataclass(frozen=True)
class TrustAnchor:
    """One additional issuer to accept alongside `configure()`'s primary
    one -- see `also_trust` below and MultiIssuerTokenVerifier's own
    docstring for why a staged issuer migration needs this rather than
    just swapping the primary jwks_url/issuer/audience in place."""

    jwks_url: str
    issuer: str
    audience: str
    ttl_seconds: float = 3600.0
    leeway_seconds: int = 30
    #: 0.7.0: "auth" for the BluMax Auth issuer (identity-only tokens; needs `product_audience`, enforced), "core" (default).
    profile: str = "core"
    product_audience: str | None = None


def configure(
    *,
    jwks_url: str,
    issuer: str,
    audience: str,
    ttl_seconds: float = 3600.0,
    leeway_seconds: int = 30,
    also_trust: list[TrustAnchor] | None = None,
    service_audience: str | None = None,
    profile: str = "core",
    product_audience: str | None = None,
) -> None:
    """Point this service at Core's key set. Call once, at app startup.

    `also_trust` (2026-10-25): additional issuers to accept alongside the
    primary one, for a service mid-migration between two token issuers
    (e.g. Core -> Blumax Auth) that must keep honouring both during the
    transition window -- found needed live when a naive single-issuer
    swap turned out to be a hard cutover, not a staged rollout (see
    MultiIssuerTokenVerifier's own docstring). Omitted (the default):
    zero behavior change from before this parameter existed -- every
    existing caller of configure() is unaffected.

    `service_audience` (0.6.0, observe only): this service's own access-token-v2 audience, e.g. "blumax-opd" (Core's
    SERVICE_AUDIENCES). A v2 token lacking it is still ACCEPTED (`audience` stays the enforced one) but counted and
    logged as `token_service_audience_missing`; refusing it is G6. None (default) = no check, exactly as before.

    `profile` / `product_audience` (0.7.0): profile="auth" makes the PRIMARY issuer BluMax Auth (identity-only tokens,
    this service's `product_audience` required and enforced); see TokenVerifier. Default "core": unchanged. To accept
    both during a migration, keep the primary as is and add the other issuer through `also_trust=[TrustAnchor(...,
    profile="auth", product_audience="blumax-<service>")]`."""
    global _verifier, _jwks
    _jwks = JwksCache(jwks_url, ttl_seconds=ttl_seconds)
    _caches[:] = [_jwks]
    primary = TokenVerifier(
        _jwks, issuer=issuer, audience=audience, leeway_seconds=leeway_seconds,
        service_audience=service_audience, profile=profile, product_audience=product_audience,
    )
    if not also_trust:
        _verifier = primary
        return

    verifiers = [primary]
    for anchor in also_trust:
        cache = JwksCache(anchor.jwks_url, ttl_seconds=anchor.ttl_seconds)
        _caches.append(cache)
        verifiers.append(TokenVerifier(
            cache, issuer=anchor.issuer, audience=anchor.audience,
            leeway_seconds=anchor.leeway_seconds, profile=anchor.profile, product_audience=anchor.product_audience,
        ))
    _verifier = MultiIssuerTokenVerifier(verifiers)


def jwks_cache() -> JwksCache:
    """The live cache — tests seed it to avoid a real Core."""
    if _jwks is None:
        raise RuntimeError("blumax_auth.configure() has not been called")
    return _jwks


def verifier() -> TokenVerifier | MultiIssuerTokenVerifier:
    """The live, fully-configured verifier -- single-issuer or
    dual-issuer, whichever `configure()` set up. For a service whose own
    code independently re-verifies a token outside this package's own
    `require_auth`/`TenantAuth` dependencies (found live 2026-10-25: Labs'
    own decode_core_token built a brand-new single-issuer TokenVerifier on
    every call, from settings.JWT_ISSUER/jwks_cache() alone, silently
    bypassing whatever `also_trust` configure() had actually set up) --
    call this instead of constructing a new TokenVerifier by hand, so a
    dual-trust window applies there too."""
    if _verifier is None:
        raise RuntimeError("blumax_auth.configure() has not been called")
    return _verifier


async def warm_jwks(*, retry_in_background: bool = True, max_backoff_seconds: float = 30.0) -> bool:
    """Make this process hold signing keys BEFORE it serves, so it can verify tokens while Core is unreachable.

    Call once from the service's startup (its lifespan), after `configure()`. Each configured key cache loads its persisted copy (if
    BLUMAX_AUTH_JWKS_CACHE_DIR is set) or fetches from the network. Returns True when every cache holds keys. When some do not (Core down at
    boot) and `retry_in_background` is set, a background task keeps trying with back-off (1 s doubling to `max_backoff_seconds`) until they do,
    so the service starts and recovers by itself. Never raises, never blocks start beyond one fetch timeout per cache. A service that does
    not call this behaves exactly as before (keys are fetched lazily on first use)."""
    import asyncio  # noqa: PLC0415

    caches = list(_caches)
    results = await asyncio.gather(*(c.warm() for c in caches), return_exceptions=True)
    pending = [c for c, ok in zip(caches, results, strict=True) if ok is not True]
    if pending and retry_in_background:
        async def _retry() -> None:
            delay = 1.0
            while pending:
                await asyncio.sleep(delay)
                for cache in list(pending):
                    try:
                        if await cache.warm():
                            pending.remove(cache)
                    except Exception:  # noqa: BLE001
                        pass
                delay = min(delay * 2, max_backoff_seconds)

        task = asyncio.ensure_future(_retry())
        _warm_tasks.add(task)
        task.add_done_callback(_warm_tasks.discard)
    return not pending


def reset() -> None:
    """Drop configuration. Tests only."""
    global _verifier, _jwks
    _verifier = None
    _jwks = None
    _caches.clear()
    for task in list(_warm_tasks):
        task.cancel()
    _warm_tasks.clear()


# ─── Dependencies ─────────────────────────────────────────────────────────────

async def require_auth(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)] = None,
) -> AuthContext:
    """Any authenticated caller. Does not require a tenant binding."""
    if _verifier is None:
        raise RuntimeError("blumax_auth.configure() has not been called")
    if credentials is None:
        raise MissingCredentials()

    ctx = await _verifier.verify(credentials.credentials)
    # 0.8.0: a module that registered its own authorizer resolves a BluMax Auth token against its own tables here.
    from blumax_auth import module_hook  # noqa: PLC0415 - avoids an import cycle

    ctx = await module_hook.resolve_context(ctx)
    # Stash so handlers and logging can reach it without re-verifying.
    request.state.auth = ctx
    return ctx


async def require_tenant(
    ctx: Annotated[AuthContext, Depends(require_auth)],
    x_tenant_id: Annotated[uuid.UUID | None, Header(alias="X-Tenant-ID")] = None,
) -> AuthContext:
    """An authenticated caller bound to a tenant.

    The tenant comes from the signed `tid` claim. X-Tenant-ID is still read,
    but only to be checked: if it disagrees with the claim the request is
    refused. It can never select the tenant, which is the difference between a
    provable isolation boundary and a header anyone can retype.

    Accepting a matching header rather than ignoring it keeps existing callers
    working through the migration, while the disagreement case is already
    closed.
    """
    if ctx.tenant_id is None:
        raise TenantContextMissing()
    if x_tenant_id is not None and x_tenant_id != ctx.tenant_id:
        raise TenantMismatch()
    return ctx


async def require_active_facility(
    ctx: Annotated[AuthContext, Depends(require_tenant)],
) -> uuid.UUID:
    """The facility a NEW record must be stamped with: the session's active facility (token claim "afc").

    Use it on create endpoints. A body `facility_id` can then only be checked against this value, never chosen
    freely. Raises ActiveFacilityRequired for a token that names no facility (admin portal, service tokens): those
    callers must state the facility explicitly and have it checked against `may_access_facility`.
    """
    if ctx.active_facility_id is None:
        raise ActiveFacilityRequired()
    return ctx.active_facility_id


def enforce_active_facility(ctx: AuthContext) -> AuthContext:
    """The REQUIRE_ACTIVE_FACILITY rule, for a service to call from its own dependency when its setting is on.

    A human token that is not bound to a facility is refused when it could otherwise reach more than one facility's
    data (a grant of several, or none-means-all) and it is not a tenant admin. Allowed unbound: service tokens,
    platform admins, TENANT_ADMIN (the admin portal works org-wide by design) and a user whose whole grant is a
    single facility.
    """
    if ctx.active_facility_id is not None or ctx.is_service or ctx.is_platform_admin:
        return ctx
    if ctx.archetype == "TENANT_ADMIN":
        return ctx
    grant = ctx.assigned_facility_ids
    if grant is not None and len(grant) <= 1:
        return ctx
    raise ActiveFacilityRequired()


def require_role(*roles: str) -> Callable[..., object]:
    """Restrict a route to specific roles or archetypes.

    Matches EITHER the role name or the archetype, and that is the point.
    Every existing call site names a system role — require_role("CLINICIAN") —
    and those roles carry the identically-named archetype, so nothing about
    their behaviour changes. What changes is what happens when a hospital
    creates "Senior Registrar" with the CLINICIAN archetype: the holder now
    passes, where a name-only check would have refused them a module their
    hospital pays for, in a service that has no way to learn the new name.

    Prefer require_archetype() in new code, which says that outright.

    Platform admins pass regardless — their authority is cross-tenant by
    definition, and making every route list PLATFORM_ADMIN would guarantee that
    somebody eventually forgets.
    """
    allowed = frozenset(roles)

    async def _check(
        ctx: Annotated[AuthContext, Depends(require_tenant)],
    ) -> AuthContext:
        if ctx.is_platform_admin:
            return ctx
        if ctx.role not in allowed and ctx.archetype not in allowed:
            raise Forbidden(f"Requires one of: {', '.join(sorted(allowed))}")
        return ctx

    return _check


async def require_platform_admin(
    ctx: Annotated[AuthContext, Depends(require_auth)],
) -> AuthContext:
    """Restrict a route to platform admins — no tenant binding required.

    require_role()/require_archetype() both depend on require_tenant, which
    is correct for a route that acts on ONE tenant's own data: even a platform
    admin calling it needs a tenant in scope to say which tenant. It is wrong
    for a route that manages a platform-wide resource instead — e.g. OPD's
    specialty_master, the single global department/specialty list every
    organization reads (see blumax-superadmin's Departments screen). A
    superadmin's own token often carries no tenant at all (`tid` is null —
    Core's login does not bind a platform admin to one hospital), so
    require_tenant would refuse them with TenantContextMissing before this
    check ever ran. Use this dependency instead for that shape of route.
    """
    if not ctx.is_platform_admin:
        raise Forbidden("Platform administrator access required")
    return ctx


def require_archetype(*archetypes: str) -> Callable[..., object]:
    """Restrict a route to callers holding one of these archetypes.

    The check downstream services should be making. There are only ever three
    values (TENANT_ADMIN, CLINICIAN, VIEWER), they are Core's stable contract,
    and no amount of role-naming inside a hospital can invent a fourth.
    """
    allowed = frozenset(archetypes)

    async def _check(
        ctx: Annotated[AuthContext, Depends(require_tenant)],
    ) -> AuthContext:
        if ctx.is_platform_admin:
            return ctx
        if ctx.archetype not in allowed:
            raise Forbidden(f"Requires one of: {', '.join(sorted(allowed))}")
        return ctx

    return _check


# ─── Error handling ───────────────────────────────────────────────────────────

def install_error_handler(app: object, renderer: Callable[[AuthError], object] | None = None) -> None:
    """Render AuthError in the platform's standard error envelope.

    Core, OPD, IPD and Appointments all return
    ``{"error": {"code", "message", "details"}}``. Emitting that here means an
    auth failure looks like every other failure, instead of FastAPI's
    ``{"detail": ...}`` — which the services' own contract tests assert against.

    A handler must RETURN a response; re-raising as the service's own error type
    does not work, because Starlette does not re-dispatch exceptions raised
    inside a handler. Pass `renderer` if a service ever diverges from the
    shared envelope.
    """
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    async def _handler(request: Request, exc: Exception):  # noqa: ANN202, ARG001
        assert isinstance(exc, AuthError)
        if renderer is not None:
            return renderer(exc)
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.error_code,
                    "message": exc.message,
                    "details": {},
                }
            },
            headers=getattr(exc, "headers", None),
        )

    app.add_exception_handler(AuthError, _handler)  # type: ignore[attr-defined]


# ─── Route-signature aliases ──────────────────────────────────────────────────

Auth = Annotated[AuthContext, Depends(require_auth)]
TenantAuth = Annotated[AuthContext, Depends(require_tenant)]
PlatformAdminAuth = Annotated[AuthContext, Depends(require_platform_admin)]
