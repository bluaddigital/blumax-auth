"""Login / refresh / logout. Mirrors Core's own AuthService shape
(refresh-token reuse detection revokes the whole family; logout revokes
server-side state, not just client-side discard) because that mechanism
was already sound in the prior audit -- only the fail-open session-
revocation gap was flagged for change (see session_revocation.py), and
the timing-safe password check (see security.py).
"""
from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    InvalidToken,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password_async,
    needs_rehash,
    verify_password_constant_time_async,
)
from app.core.session_revocation import is_session_revoked, revoke_session, revoke_user_sessions
from app.models.oauth_client import OAuthClient
from app.models.refresh_token import RefreshToken
from app.models.session import AuthSession
from app.models.tenant_membership import TenantMembership
from app.models.tenant_namespace import TenantNamespace, normalize_slug
from app.models.user import User, normalize_identifier
from app.services import mfa_service, records, refresh_replay, session_service

logger = structlog.get_logger(__name__)

# Mirrors Core's own blumax-backend/app/modules/identity/application/
# services.py::_REUSE_GRACE_WINDOW exactly -- same value, same reasoning,
# no stated need to diverge. See refresh()'s own comment at the one place
# this is used.
_REUSE_GRACE_WINDOW = timedelta(seconds=10)


class AuthenticationError(Exception):
    pass


class AccountLoginThrottledError(AuthenticationError):
    """Too many failed logins for one identifier in one tenant."""


class SecondFactorRequired(Exception):
    """The password was right; the sign-in is finished with `challenge` and a code."""

    def __init__(self, challenge: str) -> None:
        self.challenge = challenge
        super().__init__("A second factor is required")


class SecondFactorEnrolmentRequired(AuthenticationError):
    """The account must use a second factor and has not set one up. The password was right; it is finished on the
    sign-in page that enrols one (OpenID sign-in). Never turned into a sign-in without one."""


class SecondFactorUnreachable(Exception):
    """Redis cannot hold the half-finished sign-in. Never treated as 'no second factor needed'."""


class TenantSelectionRequiredError(Exception):
    """Mirrors Core's own exception of the same name -- the account holds
    more than one active tenant_memberships row and the caller did not say
    which one. `tenant_ids` lets the caller present a picker, same as
    Core's own login flow does today."""

    def __init__(self, tenant_ids: list[uuid.UUID]) -> None:
        self.tenant_ids = tenant_ids
        super().__init__("Multiple tenant memberships; tenant_id is required")


async def _resolve_membership_claims(
    db: AsyncSession, *, user_id: uuid.UUID, requested_tenant_id: uuid.UUID | None,
) -> dict | None:
    """Returns the kwargs create_access_token needs for tenant/role/
    facility claims, or None for a thin (no-tenant) token -- see
    TenantMembership's own module docstring for everything this
    deliberately does not replicate from Core's fuller _resolve_claims
    (multi-role stacking, platform-admin-binds-to-unlisted-tenant,
    tenant_admin_unscoped_by_default)."""
    rows = (
        await db.execute(
            select(TenantMembership).where(
                TenantMembership.user_id == user_id, TenantMembership.is_active.is_(True),
            )
        )
    ).scalars().all()

    if requested_tenant_id is not None:
        membership = next((m for m in rows if m.tenant_id == requested_tenant_id), None)
        if membership is None:
            raise AuthenticationError("No active membership for the requested tenant")
    elif len(rows) == 1:
        membership = rows[0]
    elif not rows:
        return None
    else:
        raise TenantSelectionRequiredError([m.tenant_id for m in rows])

    return {
        "tenant_id": membership.tenant_id, "tenant_slug": membership.tenant_slug,
        "role": membership.role_name, "archetype": membership.role_archetype,
        "facility_ids": membership.facility_ids,
    }


async def resolve_tenant_ref(db: AsyncSession, tenant: str) -> uuid.UUID | None:
    """A login's tenant reference -- the platform tenant UUID, or the
    hospital code / tenant slug registered in tenant_namespaces. None when
    the slug is unknown (callers answer exactly as for a wrong password,
    so an unknown hospital code is not distinguishable)."""
    raw = tenant.strip()
    try:
        return uuid.UUID(raw)
    except ValueError:
        pass
    return (
        await db.execute(
            select(TenantNamespace.tenant_id).where(TenantNamespace.slug == normalize_slug(raw))
        )
    ).scalar_one_or_none()


async def _tenant_slug(db: AsyncSession, tenant_id: uuid.UUID) -> str | None:
    return (
        await db.execute(select(TenantNamespace.slug).where(TenantNamespace.tenant_id == tenant_id))
    ).scalar_one_or_none()


async def _tenant_scoped_claims(
    db: AsyncSession, *, user: User, requested_tenant_id: uuid.UUID | None,
) -> dict:
    """Claims for a tenant-scoped account: the token carries exactly ONE
    tenant -- the account's own -- and `sub` is that tenant's account id.
    A request naming any other tenant is refused (no cross-tenant
    switching, owner decision 2026-11-28). Role/facility claims come only
    from an active membership row for that same tenant; membership rows for
    any other tenant are never consulted. Without one, the token is bound
    to the tenant with the most restrictive claims (VIEWER, no facility)."""
    if requested_tenant_id is not None and requested_tenant_id != user.tenant_id:
        raise AuthenticationError("No active membership for the requested tenant")
    membership = (
        await db.execute(
            select(TenantMembership).where(
                TenantMembership.user_id == user.id,
                TenantMembership.tenant_id == user.tenant_id,
                TenantMembership.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    slug = await _tenant_slug(db, user.tenant_id)
    if membership is None:
        return {
            "tenant_id": user.tenant_id, "tenant_slug": slug,
            "role": None, "archetype": "VIEWER", "facility_ids": [],
        }
    return {
        "tenant_id": user.tenant_id, "tenant_slug": slug or membership.tenant_slug,
        "role": membership.role_name, "archetype": membership.role_archetype,
        "facility_ids": membership.facility_ids,
    }


async def _claims_for_user(
    db: AsyncSession, *, user: User, requested_tenant_id: uuid.UUID | None,
) -> dict | None:
    if user.is_platform_admin:
        # A platform-level scope: no organisation, no membership, and no way to ask for one.
        if requested_tenant_id is not None:
            raise AuthenticationError("No active membership for the requested tenant")
        return {"platform_admin": True}
    if user.tenant_id is not None:
        claims = await _tenant_scoped_claims(db, user=user, requested_tenant_id=requested_tenant_id)
    else:
        claims = await _resolve_membership_claims(db, user_id=user.id, requested_tenant_id=requested_tenant_id)
    if claims is not None and not user.is_platform_admin:
        await require_open_tenant(db, claims["tenant_id"])
    return claims


async def require_open_tenant(db: AsyncSession, tenant_id: uuid.UUID) -> None:
    """Refuses a suspended or closed tenant. A tenant the directory does not list is not restricted: Superadmin
    does not provision every existing tenant yet."""
    status = (
        await db.execute(select(TenantNamespace.status).where(TenantNamespace.tenant_id == tenant_id))
    ).scalar_one_or_none()
    if status is not None and status != "active":
        raise AuthenticationError("The organisation is not active")


def login_user_stmt(identifier: str):
    """The one account a typed login name belongs to, ignoring case and outer spaces. The login name is the USERNAME
    (platform-wide unique) of any account; a legacy global account may still be reached by its identifier too. The
    identifier (e-mail) of an account with an organisation is never a login name, and the organisation is never taken
    from the request: the account carries it. One row at most: where a username equals a global account's
    identifier (older data only; new ones are refused) the identifier wins."""
    name = func.lower(identifier.strip())
    by_identifier = and_(User.tenant_id.is_(None), func.lower(User.identifier) == name)
    stmt = (
        select(User)
        .where(or_(User.username_normalized == func.lower(func.btrim(identifier)), by_identifier))
        .order_by(by_identifier.desc())
        .limit(1)
    )
    if not settings.tenant_scoped_identity_enabled:
        stmt = stmt.where(User.tenant_id.is_(None))
    return stmt


async def _upgrade_hash(user: User, password: str) -> None:
    """Re-hash a password that just verified, for accounts Auth owns. Saved with the sign-in that follows. Accounts
    copied from Core keep Core's hash: a different one would look like a password change at the next copy."""
    if user.tenant_id is not None and needs_rehash(user.hashed_password):
        user.hashed_password = await hash_password_async(password)


def _challenge_key(challenge: str) -> str:
    return f"mfa_challenge:{hashlib.sha256(challenge.encode()).hexdigest()}"


async def _stop_for_second_factor(
    db: AsyncSession, redis: Redis | None, *, user: User, requested_tenant_id: uuid.UUID | None,
    bound_tenant_id: uuid.UUID | None = None,
) -> None:
    """Raises SecondFactorRequired for an account that has one; returns for one that has none."""
    if not await mfa_service.has_second_factor(db, user.id):
        if await mfa_service.second_factor_required(db, user):
            await db.commit()  # keeps a re-hashed password
            raise SecondFactorEnrolmentRequired("A second factor must be set up for this account")
        return
    if redis is None:
        raise SecondFactorUnreachable()
    challenge = secrets.token_urlsafe(32)
    state = {
        "user": str(user.id),
        "tenant": str(requested_tenant_id) if requested_tenant_id else None,
        "bound": str(bound_tenant_id) if bound_tenant_id else None,
    }
    try:
        await redis.set(_challenge_key(challenge), json.dumps(state), ex=settings.MFA_CHALLENGE_TTL_SECONDS)
    except RedisError as exc:
        raise SecondFactorUnreachable() from exc
    await db.commit()  # keeps a re-hashed password
    raise SecondFactorRequired(challenge)


async def verify_second_factor(
    db: AsyncSession, redis: Redis, *, challenge: str, code: str | None = None, recovery_code: str | None = None,
) -> tuple[User, dict | None, list[str], uuid.UUID | None]:
    """Checks an authenticator code or a recovery code against a half-finished sign-in and returns (account, claims,
    amr, bound tenant) without issuing anything. A challenge allows a few tries and succeeds once; wrong codes also
    count against the account, whatever the challenge."""
    key = _challenge_key(challenge)
    try:
        raw = await redis.get(key)
        if raw is None:
            raise AuthenticationError("Sign-in has expired; start again")
        tries = await redis.incr(f"{key}:tries")
        await redis.expire(f"{key}:tries", settings.MFA_CHALLENGE_TTL_SECONDS)
    except RedisError as exc:
        raise SecondFactorUnreachable() from exc
    if tries > settings.MFA_CHALLENGE_MAX_ATTEMPTS:
        await redis.delete(key)
        raise AccountLoginThrottledError("Too many wrong codes; sign in again")
    state = json.loads(raw)
    user = await db.get(User, uuid.UUID(state["user"]))
    if user is None or not user.is_active:
        raise AuthenticationError("Account is deactivated")
    failure_key = f"rate_limit:login-factor:{user.id}"
    if await _account_failures(redis, failure_key) >= settings.LOGIN_ACCOUNT_FAILURE_LIMIT:
        raise AccountLoginThrottledError("Too many failed login attempts; try again later")

    requested = uuid.UUID(state["tenant"]) if state["tenant"] else None
    bound = uuid.UUID(state["bound"]) if state["bound"] else None
    if recovery_code:
        method, passed = "rc", await mfa_service.use_recovery_code(db, user.id, recovery_code)
    else:
        method, passed = "otp", await mfa_service.check_totp(db, user.id, code or "")
    if not passed:
        await _record_account_failure(redis, failure_key)
        await _refuse_sign_in(db, identifier=user.identifier, user=user, reason="wrong_second_factor", tenant_id=bound)
        raise AuthenticationError("Invalid code")
    if await redis.delete(key) != 1:
        raise AuthenticationError("Sign-in has expired; start again")

    claims = await _claims_or_refusal(db, user=user, identifier=user.identifier, requested_tenant_id=requested)
    await _clear_account_failures(redis, failure_key)
    await _clear_account_failures(redis, _account_failure_key(bound, user.identifier, user))
    return user, claims, ["pwd", method], bound


async def complete_second_factor(
    db: AsyncSession, redis: Redis, *, challenge: str, code: str | None = None, recovery_code: str | None = None,
    user_agent: str | None = None, ip_address: str | None = None,
) -> tuple[str, str]:
    """Finishes a sign-in with an authenticator code or a recovery code."""
    user, claims, amr, bound = await verify_second_factor(
        db, redis, challenge=challenge, code=code, recovery_code=recovery_code,
    )
    return await issue_session(
        db, user=user, claims=claims, amr=amr, user_agent=user_agent, ip_address=ip_address, bound_tenant_id=bound,
    )


async def _claims_or_refusal(
    db: AsyncSession, *, user: User, identifier: str, requested_tenant_id: uuid.UUID | None,
) -> dict | None:
    try:
        return await _claims_for_user(db, user=user, requested_tenant_id=requested_tenant_id)
    except AuthenticationError:
        await _refuse_sign_in(
            db, identifier=identifier, user=user, reason="tenant_not_available", tenant_id=requested_tenant_id,
        )
        raise


@dataclass(frozen=True)
class Verified:
    """An account whose password was right and which may sign in: the claims for its token and the throttle key to
    clear once the whole sign-in has succeeded."""

    user: User
    claims: dict | None
    failure_key: str


def client_accepts(client: OAuthClient, user: User) -> bool:
    """A platform client takes platform administrators only; a tenant client takes everyone else."""
    return (client.kind == "platform") == bool(user.is_platform_admin)


async def claims_for_sign_in(db: AsyncSession, *, user: User) -> dict | None:
    """The claims for a sign-in of this account, re-checked against the live account and organisation."""
    return await _claims_for_user(db, user=user, requested_tenant_id=None)


async def stop_for_second_factor(
    db: AsyncSession, redis: Redis | None, *, user: User, requested_tenant_id: uuid.UUID | None,
) -> None:
    await _stop_for_second_factor(db, redis, user=user, requested_tenant_id=requested_tenant_id)


async def clear_failures(redis: Redis | None, key: str) -> None:
    await _clear_account_failures(redis, key)


async def verify_password(
    db: AsyncSession, redis: Redis | None, *, identifier: str, password: str, tenant_id: uuid.UUID | None = None,
) -> Verified:
    """The password half of a sign-in by login name (see login_user_stmt). Counts failures and refuses a throttled,
    unknown, wrong-password, disabled or unavailable-organisation account with one exception family. A re-hashed
    password is saved by the commit that follows."""
    user = (await db.execute(login_user_stmt(identifier))).scalar_one_or_none()
    failure_key = _account_failure_key(None, identifier, user)
    if await _account_failures(redis, failure_key) >= settings.LOGIN_ACCOUNT_FAILURE_LIMIT:
        await _refuse_sign_in(db, identifier=identifier, user=user, reason="account_throttled", outcome="blocked")
        raise AccountLoginThrottledError("Too many failed login attempts; try again later")

    # Constant-work password check regardless of whether `user` exists --
    # closes the timing side-channel found in the prior Core audit.
    password_ok = await verify_password_constant_time_async(
        password, user.hashed_password if user is not None else None
    )

    if user is None or not password_ok:
        await _record_account_failure(redis, failure_key)
        await _refuse_sign_in(db, identifier=identifier, user=user, reason="invalid_credentials")
        raise AuthenticationError("Invalid credentials")

    if not user.is_active:
        await _refuse_sign_in(db, identifier=identifier, user=user, reason="inactive")
        raise AuthenticationError("Account is deactivated")

    membership_claims = await _claims_or_refusal(db, user=user, identifier=identifier, requested_tenant_id=tenant_id)
    await _upgrade_hash(user, password)
    return Verified(user=user, claims=membership_claims, failure_key=failure_key)


async def login(
    db: AsyncSession, *, identifier: str, password: str,
    tenant_id: uuid.UUID | None = None, tenant: str | None = None,
    user_agent: str | None = None, ip_address: str | None = None,
    redis: Redis | None = None,
) -> tuple[str, str]:
    """The account is found by its login name alone (see login_user_stmt). `tenant` (hospital code / tenant slug,
    or tenant UUID) never selects an account; it is only a check, honoured with TENANT_SCOPED_IDENTITY_MODE=on: an
    account of an organisation signs in only if the code names ITS organisation, and a legacy global account is
    bound to the named tenant through its active membership (so an older hospital page that sends its code does not
    lock out staff not yet moved). Without it the account's own tenant applies. Transitional: it goes with the
    legacy global accounts."""
    if tenant is not None and tenant.strip() and settings.tenant_scoped_identity_enabled:
        return await _login_in_tenant(
            db, identifier=identifier, password=password, tenant=tenant,
            requested_tenant_id=tenant_id, user_agent=user_agent, ip_address=ip_address,
            redis=redis,
        )
    verified = await verify_password(db, redis, identifier=identifier, password=password, tenant_id=tenant_id)
    user = verified.user
    await _stop_for_second_factor(db, redis, user=user, requested_tenant_id=tenant_id)
    await _clear_account_failures(redis, verified.failure_key)
    pair = await issue_session(
        db, user=user, claims=verified.claims, amr=["pwd"], user_agent=user_agent, ip_address=ip_address,
        tenant_id=tenant_id,
    )
    logger.info("login.success", user_id=str(user.id), tenant_id=str(tenant_id) if tenant_id else None)
    return pair


def _session_claims(session: AuthSession) -> dict:
    return {"session_id": session.id, "auth_time": session.auth_time, "amr": session.amr}


async def issue_session(
    db: AsyncSession, *, user: User, claims: dict | None, amr: list[str],
    user_agent: str | None = None, ip_address: str | None = None,
    bound_tenant_id: uuid.UUID | None = None, tenant_id: uuid.UUID | None = None,
    event_type: str = "sign_in", client: OAuthClient | None = None, auth_time: datetime | None = None,
    with_session: bool = False,
):
    """A new session with its first token pair and its security record, committed. The caller has already decided
    that this account may sign in. For a product (OpenID client) the session belongs to that client and the access
    token carries its audience and no roles. Returns (access, refresh), plus the session when asked."""
    session = await session_service.start(
        db, user_id=user.id, amr=amr, auth_time=auth_time, ip_address=ip_address, user_agent=user_agent,
        client_id=client.client_id if client is not None else None,
    )
    access_token, _ = create_access_token(
        user_id=user.id, **_session_claims(session), **(claims or {}),
        audience=client.audience if client is not None else None, thin=client is not None,
    )
    refresh_row = RefreshToken(
        user_id=user.id, session_id=session.id,
        expires_at=min(datetime.now(UTC) + _refresh_lifetime(), session.absolute_expires_at),
        user_agent=session.user_agent, ip_address=session.ip_address,
    )
    db.add(refresh_row)
    await db.flush()
    refresh_token = create_refresh_token(
        user_id=user.id, token_id=refresh_row.id, bound_tenant_id=bound_tenant_id,
    )
    records.record(
        db, event_type, user=user, tenant_id=(claims or {}).get("tenant_id") or bound_tenant_id or tenant_id,
        session_id=session.id, ip_address=session.ip_address, user_agent=session.user_agent,
    )
    await db.commit()
    if with_session:
        return access_token, refresh_token, session
    return access_token, refresh_token


async def _refuse_sign_in(
    db: AsyncSession, *, identifier: str, user: User | None, reason: str, tenant_id: uuid.UUID | None = None,
    outcome: str = "failure",
) -> None:
    """Keeps the record of a refused sign-in. Committed here: the request ends in an error."""
    logger.info("login.failed", identifier=identifier, reason=reason)
    records.record(
        db, "sign_in", outcome, user=user, tenant_id=tenant_id, reason=reason,
        name_digest=None if user is not None else records.name_digest(identifier),
    )
    await db.commit()


def _account_failure_key(tenant_id: uuid.UUID | None, identifier: str, user: User | None) -> str:
    """One counter per account, whichever of its login names was typed. A name
    that matches no account is counted by itself, so it is throttled the same
    way and the answer does not show whether the account exists."""
    if user is not None:
        return f"rate_limit:login-account:user:{user.id}"
    digest = hashlib.sha256(normalize_identifier(identifier).encode()).hexdigest()[:32]
    return f"rate_limit:login-account:{tenant_id or 'unknown'}:{digest}"


async def _account_failures(redis: Redis | None, key: str) -> int:
    if redis is None:
        return 0
    try:
        return int(await redis.get(key) or 0)
    except RedisError:  # Redis trouble never blocks a login; the IP limit still applies
        logger.warning("login.account_limit_unavailable")
        return 0


async def _record_account_failure(redis: Redis | None, key: str) -> None:
    if redis is None:
        return
    try:
        count = await redis.incr(key)
        if count == 1:
            await redis.expire(key, settings.LOGIN_ACCOUNT_FAILURE_WINDOW_SECONDS)
    except RedisError:
        logger.warning("login.account_limit_unavailable")


async def _clear_account_failures(redis: Redis | None, key: str) -> None:
    if redis is None:
        return
    try:
        await redis.delete(key)
    except RedisError:
        logger.warning("login.account_limit_unavailable")


async def _login_in_tenant(
    db: AsyncSession, *, identifier: str, password: str, tenant: str,
    requested_tenant_id: uuid.UUID | None,
    user_agent: str | None, ip_address: str | None,
    redis: Redis | None = None,
) -> tuple[str, str]:
    resolved = await resolve_tenant_ref(db, tenant)
    user: User | None = None
    if resolved is not None and (requested_tenant_id is None or requested_tenant_id == resolved):
        user = (await db.execute(login_user_stmt(identifier))).scalar_one_or_none()
        if user is not None and user.tenant_id is not None and user.tenant_id != resolved:
            user = None  # a code naming another organisation does not find this account
    # Unknown hospital codes share one counter per identifier, so the
    # answer for a wrong code and a wrong password stays the same.
    failure_key = _account_failure_key(resolved, identifier, user)
    if await _account_failures(redis, failure_key) >= settings.LOGIN_ACCOUNT_FAILURE_LIMIT:
        await _refuse_sign_in(
            db, identifier=identifier, user=user, reason="account_throttled", tenant_id=resolved, outcome="blocked",
        )
        raise AccountLoginThrottledError("Too many failed login attempts; try again later")

    # Same constant-work password check as the legacy path, whether or not
    # the tenant or the account exists.
    password_ok = await verify_password_constant_time_async(
        password, user.hashed_password if user is not None else None
    )
    if user is None or not password_ok:
        await _record_account_failure(redis, failure_key)
        await _refuse_sign_in(db, identifier=identifier, user=user, reason="invalid_credentials", tenant_id=resolved)
        raise AuthenticationError("Invalid credentials")
    if not user.is_active:
        await _refuse_sign_in(db, identifier=identifier, user=user, reason="inactive", tenant_id=resolved)
        raise AuthenticationError("Account is deactivated")

    # A tenant-scoped account is bound to its own tenant; a global legacy
    # account must hold an active membership in the named tenant
    # (_resolve_membership_claims raises otherwise) -- either way the token
    # carries exactly the tenant the login named.
    claims = await _claims_or_refusal(db, user=user, identifier=identifier, requested_tenant_id=resolved)
    await _upgrade_hash(user, password)
    await _stop_for_second_factor(db, redis, user=user, requested_tenant_id=resolved, bound_tenant_id=resolved)
    # The session is bound to the tenant the login named: its refresh
    # token carries it, so a later refresh cannot re-bind a global legacy
    # account to another of its tenants (no cross-tenant switching).
    access_token, refresh_token = await issue_session(
        db, user=user, claims=claims, amr=["pwd"], user_agent=user_agent, ip_address=ip_address,
        bound_tenant_id=resolved,
    )
    await _clear_account_failures(redis, failure_key)
    logger.info(
        "login.success", user_id=str(user.id), tenant_id=str(resolved),
        account_kind="tenant" if user.tenant_id is not None else "global",
    )
    return access_token, refresh_token


async def mint_for_verified_identity(
    db: AsyncSession, *, user_id: uuid.UUID, tenant_id: uuid.UUID | None = None,
    user_agent: str | None = None, ip_address: str | None = None,
) -> tuple[str, str]:
    """Core's own ISSUE_VIA_BLUMAX_AUTH migration flag (2026-10-25): mint a
    token pair for an identity CORE has already verified the CREDENTIAL
    for -- its own password check, temp-password expiry, platform-admin
    tenant resolution, every login business rule this service's own
    `login()` above does not yet replicate (see MIGRATION.md). Only the
    password check is skipped here; is_active is re-checked below, cheap
    defense-in-depth against this service's own sync lagging Core's by the
    few seconds between Core's check and this call -- an account
    deactivated in that window should not mint a token just because Core's
    read was a moment stale.

    Deliberately a parallel function, not login() with its password
    argument made optional: a shared function with an "already verified,
    trust me" flag is one typo away from skipping the credential check
    too. Duplicating the few-line tail once is cheaper than that risk.

    Raises AuthenticationError if user_id does not exist or is inactive
    (no token to mint for), or TenantSelectionRequiredError exactly as
    login() does -- neither can be Core's fault alone to resolve, since
    Core's own tenant_id resolution and this service's tenant_memberships
    sync could in principle have drifted; surfacing the same exception
    either way means the caller (Core) decides how to handle it, not this
    function.
    """
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise AuthenticationError("No such user")
    if not user.is_active:
        raise AuthenticationError("Account is deactivated")
    if await mfa_service.has_second_factor(db, user.id) or await mfa_service.second_factor_required(db, user):
        # Core checked a password only. Minting here would walk round the second factor.
        raise AuthenticationError("This account signs in with a second factor")

    membership_claims = await _claims_for_user(db, user=user, requested_tenant_id=tenant_id)
    pair = await issue_session(
        db, user=user, claims=membership_claims, amr=["pwd"], user_agent=user_agent, ip_address=ip_address,
        tenant_id=tenant_id, event_type="sign_in_verified_by_core",
    )
    logger.info(
        "mint_for_verified_identity.success",
        user_id=str(user.id), tenant_id=str(tenant_id) if tenant_id else None,
    )
    return pair


def _refresh_lifetime() -> timedelta:
    """Refresh-row lifetime: the configured REFRESH_TOKEN_EXPIRE_DAYS (default 14), the same value the refresh
    JWT's own `exp` uses, so the row and the token cannot disagree."""
    return timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)


async def refresh(
    db: AsyncSession, *, refresh_token: str, tenant_id: uuid.UUID | None = None, redis: Redis | None = None,
    client_id: str | None = None,
) -> tuple[str, str]:
    """`client_id` (the OpenID token endpoint): the token must belong to a session made for that client."""
    try:
        claims = decode_token(refresh_token, expected_type="refresh")
    except InvalidToken as exc:
        logger.info("refresh.failed", reason="invalid_token", detail=str(exc))
        raise AuthenticationError("Invalid refresh token") from exc

    token_id = uuid.UUID(claims["jti"])
    bound_tenant_id = uuid.UUID(claims["btid"]) if claims.get("btid") else None
    if bound_tenant_id is not None and tenant_id is not None and tenant_id != bound_tenant_id:
        # Checked before the row is touched: a refresh naming another tenant
        # is refused without rotating or revoking anything.
        logger.info("refresh.failed", reason="tenant_mismatch", jti=str(token_id))
        raise AuthenticationError("No active membership for the requested tenant")
    # Locked until this transaction ends: a second refresh of the same token waits here, then sees the first one's result.
    result = await db.execute(
        select(RefreshToken).where(RefreshToken.id == token_id).with_for_update().execution_options(populate_existing=True)
    )
    row = result.scalar_one_or_none()
    if row is None:
        logger.warning("refresh.failed", reason="unknown_row", jti=str(token_id))
        raise AuthenticationError("Invalid refresh token")

    if row.revoked and row.last_used_at is None:
        # Revoked without ever being rotated: a sign-out, a password change or a disabled account. Nothing newer
        # grew from it, so presenting it again is not reuse and costs no other session.
        logger.info("refresh.failed", reason="revoked", jti=str(token_id))
        raise AuthenticationError("Invalid refresh token")

    if row.revoked:
        replayed = await _replay_within_grace(db, row, refresh_token, redis)
        if replayed is not None:
            return replayed

        # A token presented moments after its OWN rotation is not always
        # theft -- it's also what any OTHER tab/app sharing this session
        # looks like when it loses a race to rotate the same refresh
        # token (each tab only single-flights its own refresh calls;
        # separate tabs/apps have separate JS module instances and don't
        # know about each other). Core's own AuthService.refresh() hit
        # this exact bug live and fixed it the same way this does:
        # distinguish "the losing side of an ordinary race" from real
        # reuse by checking whether the rotation happened moments ago
        # AND a legitimately newer session already exists for this user.
        # A real thief replaying a stolen token has no reason to also
        # have a newer, live session already active, so this narrows
        # the exemption to the one case with an innocent explanation --
        # it does not weaken detection of an actual stolen/replayed
        # token (see test_replay_with_no_newer_session_still_nukes_the_family).
        recently_revoked = row.last_used_at is not None and (
            datetime.now(UTC) - row.last_used_at < _REUSE_GRACE_WINDOW
        )
        if recently_revoked:
            same_session = (
                RefreshToken.session_id == row.session_id if row.session_id is not None
                else RefreshToken.user_id == row.user_id
            )
            newer_token = await db.execute(
                select(RefreshToken.id).where(
                    same_session,
                    RefreshToken.revoked.is_(False),
                    RefreshToken.expires_at > datetime.now(UTC),
                ).limit(1)
            )
            if newer_token.scalar_one_or_none() is not None:
                logger.info(
                    "refresh.late_reuse_after_rotation",
                    user_id=str(row.user_id), jti=str(token_id),
                )
                raise AuthenticationError("Invalid refresh token")

        # Reuse of an already-rotated-away token, with no such innocent
        # explanation: end the session it belongs to. A token from before
        # sessions existed cannot say which one, so all of the account's end.
        if row.session_id is not None:
            await session_service.end(db, row.session_id, "reuse_detected")
        else:
            await session_service.end_all(db, row.user_id, "reuse_detected")
        records.record(
            db, "refresh_token_reuse", "blocked", user_id=row.user_id, session_id=row.session_id,
            tenant_id=bound_tenant_id,
        )
        await db.commit()
        if redis is not None and row.session_id is not None:
            await revoke_session(redis, str(row.session_id))
        logger.error("refresh.reuse_detected", user_id=str(row.user_id), jti=str(token_id))
        raise AuthenticationError("Refresh token reuse detected -- the session has been ended")

    now = datetime.now(UTC)
    if row.expires_at <= now:
        logger.info("refresh.failed", reason="expired", jti=str(token_id))
        raise AuthenticationError("Refresh token expired")

    # An account that was deactivated (or removed) after this token was issued must not keep minting access
    # tokens (audit D-6). Its whole refresh family is ended, durably, in the same transaction.
    user = await db.get(User, row.user_id)
    if user is None or not user.is_active:
        await session_service.end_all(db, row.user_id, "account_disabled")
        await db.commit()
        logger.info("refresh.failed", reason="inactive_user", user_id=str(row.user_id), jti=str(token_id))
        raise AuthenticationError("Account is deactivated")

    # The shared Redis marker (written by Core's force_login/logout and by this service's own revocations) also
    # ends a refresh token whose row was created at or before it. Compared against the row's own full-precision
    # created_at, not the JWT's whole-second iat, so a login right after a revocation is not caught by rounding.
    # An unreachable/malformed marker follows SESSION_REVOCATION_FAIL_MODE exactly like the access-token check.
    if redis is not None and await is_session_revoked(
        redis, user_id=str(row.user_id), issued_at=row.created_at.timestamp(),
    ):
        logger.info("refresh.failed", reason="session_revoked", user_id=str(row.user_id), jti=str(token_id))
        raise AuthenticationError("Session has been revoked")

    if await mfa_service.second_factor_required(db, user):
        # A requirement set after this sign-in is honoured at the next refresh: a session that did not use a second
        # factor ends here, and the person signs in again (the sign-in page then makes them set one up).
        session_amr = set()
        if row.session_id is not None:
            held = await db.get(AuthSession, row.session_id)
            session_amr = set(held.amr) if held is not None else set()
        if not {"otp", "rc"} & session_amr:
            logger.info("refresh.failed", reason="second_factor_required", jti=str(token_id))
            raise AuthenticationError("A second factor is required: sign in again")

    session = None
    if row.session_id is not None:
        session = await db.get(AuthSession, row.session_id, populate_existing=True)
        if session is None or session.ended_at is not None:
            logger.info("refresh.failed", reason="session_ended", jti=str(token_id))
            raise AuthenticationError("Session has ended")
    else:
        # Issued before sessions existed: it gets one now.
        session = await session_service.start(
            db, user_id=row.user_id, amr=["pwd"], auth_time=row.created_at,
            ip_address=row.ip_address, user_agent=row.user_agent,
        )
        row.session_id = session.id
    client = None
    if session.client_id is not None:
        client = await db.get(OAuthClient, session.client_id)
        if client is None or client.status != "active":
            logger.info("refresh.failed", reason="client_disabled", jti=str(token_id))
            raise AuthenticationError("Invalid refresh token")
    if client is not None and not client_accepts(client, user):
        logger.warning("refresh.failed", reason="client_kind_mismatch", jti=str(token_id))
        raise AuthenticationError("Invalid refresh token")
    if client_id is not None and session.client_id != client_id:
        logger.warning("refresh.failed", reason="client_mismatch", jti=str(token_id))
        raise AuthenticationError("Invalid refresh token")
    if session.absolute_expires_at <= now:
        await session_service.end(db, session.id, "expired")
        await db.commit()
        if redis is not None:
            await revoke_session(redis, str(session.id))
        logger.info("refresh.failed", reason="session_expired", jti=str(token_id))
        raise AuthenticationError("Session has expired")

    # Rotate: revoke this row, issue a brand-new one.
    row.revoked = True
    row.last_used_at = now
    session.last_seen_at = now
    new_row = RefreshToken(
        user_id=row.user_id, session_id=session.id,
        expires_at=min(now + _refresh_lifetime(), session.absolute_expires_at),
        user_agent=row.user_agent, ip_address=row.ip_address,
    )
    db.add(new_row)
    await db.flush()

    # A tenant-scoped account's refresh stays bound to its own tenant: a
    # refresh naming another tenant is refused, never re-bound.
    membership_claims = await _claims_for_user(
        db, user=user, requested_tenant_id=bound_tenant_id or tenant_id,
    )
    new_access_token, _ = create_access_token(
        user_id=row.user_id, **_session_claims(session), **(membership_claims or {}),
        audience=client.audience if client is not None else None, thin=client is not None,
    )
    new_refresh_token = create_refresh_token(
        user_id=row.user_id, token_id=new_row.id, bound_tenant_id=bound_tenant_id,
    )
    grace = settings.REFRESH_REPLAY_GRACE_SECONDS
    if grace > 0:
        row.replaced_by_id = new_row.id
        row.replay_ciphertext = refresh_replay.seal(refresh_token, row.id, new_access_token, new_refresh_token)
        row.replay_expires_at = now + timedelta(seconds=grace)
    await db.commit()

    logger.info("refresh.success", user_id=str(row.user_id))
    return new_access_token, new_refresh_token


async def _replay_within_grace(
    db: AsyncSession, row: RefreshToken, presented_token: str, redis: Redis | None,
) -> tuple[str, str] | None:
    """The pair this row's rotation issued, when the same token comes back within the grace window and that pair is still live.
    None = no replay: the caller applies the reuse rules. An expired copy is cleared. The row is already locked by the caller."""
    if row.replay_ciphertext is None:
        return None
    now = datetime.now(UTC)
    if row.replay_expires_at is None or row.replay_expires_at <= now:
        row.replay_ciphertext = None
        await db.flush()
        return None
    successor = await db.get(RefreshToken, row.replaced_by_id) if row.replaced_by_id else None
    if successor is None or successor.revoked or successor.expires_at <= now:
        return None
    user = await db.get(User, row.user_id)
    if user is None or not user.is_active:
        return None
    if redis is not None and await is_session_revoked(
        redis, user_id=str(row.user_id), issued_at=successor.created_at.timestamp(),
    ):
        return None
    pair = refresh_replay.open_sealed(presented_token, row.id, row.replay_ciphertext)
    if pair is None:
        return None
    await db.commit()  # ends the read transaction and releases the row lock; nothing was changed
    logger.info("refresh.replayed_within_grace", user_id=str(row.user_id))
    return pair


async def logout(
    db: AsyncSession, redis: Redis, *, refresh_token: str, all_devices: bool = False,
) -> None:
    try:
        claims = decode_token(refresh_token, expected_type="refresh")
    except InvalidToken:
        # Already-invalid token: nothing to revoke, logout is a no-op success.
        logger.info("logout.noop", reason="invalid_token")
        return

    token_id = uuid.UUID(claims["jti"])
    result = await db.execute(select(RefreshToken).where(RefreshToken.id == token_id))
    row = result.scalar_one_or_none()
    if row is None:
        return

    if all_devices:
        await session_service.end_all(db, row.user_id, "logout")
    else:
        row.revoked = True
        if row.session_id is not None:
            await session_service.end(db, row.session_id, "logout")
    records.record(
        db, "sign_out", user_id=row.user_id, session_id=row.session_id, all_devices=all_devices or None,
    )
    await db.commit()

    # Only an explicit "log out everywhere" ends the access tokens of other
    # sessions. Concurrent logins across devices/tabs are intended platform
    # behavior (confirmed 2026-09-23); an ordinary logout ends the access
    # tokens of its own session only.
    if all_devices:
        await revoke_user_sessions(redis, str(row.user_id))
    elif row.session_id is not None:
        await revoke_session(redis, str(row.session_id))
    logger.info("logout.success", user_id=str(row.user_id), all_devices=all_devices)


async def verify_access_token(redis: Redis, token: str) -> dict:
    """Decode + check the per-user Redis revocation marker (logout).
    Raises InvalidToken if the signature/claims are invalid OR the
    session was revoked after this token was issued.
    """
    claims = decode_token(token, expected_type="access")
    revoked = await is_session_revoked(
        redis, user_id=claims["sub"], issued_at=claims["iat"].timestamp()
        if hasattr(claims["iat"], "timestamp") else float(claims["iat"]),
        session_id=claims.get("sid"),
    )
    if revoked:
        raise InvalidToken("session revoked")
    return claims


async def get_identifier(db: AsyncSession, *, user_id: str) -> str | None:
    """The identifier this user originally logged in with -- added for
    GET /auth/me (Phase 4I-1), purely for a caller to display something
    human-readable. Never used for verification or authorization, which
    read only the token's own `sub`. None only if `sub` resolves to no
    User row at all, which a verified token already makes effectively
    impossible (there is nothing else `sub` could have come from)."""
    user = await db.get(User, uuid.UUID(user_id))
    return user.identifier if user is not None else None
