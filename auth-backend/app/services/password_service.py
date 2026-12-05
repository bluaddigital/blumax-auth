"""Self-service password lifecycle: change (authenticated) and forgot/
reset (unauthenticated, code-based).

Design choice, stated explicitly: neither change_password nor
reset_password mints a replacement token in the same call. Both simply
revoke every existing session (forcing a fresh login everywhere) and
return 204. "Every existing session" means BOTH halves (audit D-7): the
user's refresh rows are revoked in the database in the SAME transaction as
the new password (a refresh token cannot outlive the old password), and the
Redis marker is then written so access tokens already issued stop being
accepted by every consumer. This sidesteps the classic "I changed my password and
immediately got logged out by my own request" race entirely, rather than
solving it with a jti-exemption mechanism (which the shared blumax_auth
library's session-revocation format does support, see app/core/
session_revocation.py, but which this service's own flows don't need
since they never mint-then-revoke in the same request).
"""
from __future__ import annotations

import uuid

import structlog
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.password_reset import consume_reset_code, mint_reset_code, peek_reset_code
from app.core.password_rules import PasswordRejected
from app.core.security import hash_password_async, verify_password_constant_time_async
from app.core.session_revocation import revoke_user_sessions
from app.models.user import User
from app.services import mfa_service, records, session_service
from app.services.auth_service import (
    find_tenant_user,
    resolve_tenant_ref,
)

logger = structlog.get_logger(__name__)


class PasswordError(Exception):
    pass


async def _require_acceptable(db: AsyncSession, user: User, password: str) -> None:
    try:
        await mfa_service.require_acceptable_password(db, user, password)
    except PasswordRejected as exc:
        raise PasswordError(str(exc)) from exc


async def change_password(
    db: AsyncSession, redis: Redis, *, user_id: str, current_password: str, new_password: str,
) -> None:
    user = await db.get(User, uuid.UUID(user_id))
    if user is None:
        raise PasswordError("Invalid credentials")

    if not await verify_password_constant_time_async(current_password, user.hashed_password):
        logger.info("password.change.failed", user_id=user_id, reason="wrong_current_password")
        records.record(db, "password_change", "failure", user=user, reason="wrong_current_password")
        await db.commit()
        raise PasswordError("Invalid credentials")

    await _require_acceptable(db, user, new_password)

    user.hashed_password = await hash_password_async(new_password)
    await session_service.end_all(db, user.id, "password_changed")
    records.record(db, "password_changed", user=user)
    await db.commit()
    await revoke_user_sessions(redis, user_id)
    logger.info("password.change.success", user_id=user_id)


def _global_by_identifier(identifier: str):
    """The global account with this identifier, ignoring case and outer spaces (as login does)."""
    return select(User).where(
        User.tenant_id.is_(None), func.lower(User.identifier) == func.lower(identifier.strip()),
    )


async def request_password_reset(
    db: AsyncSession, redis: Redis, *, identifier: str, tenant: str | None = None,
) -> str | None:
    """Always safe to call regardless of whether `identifier` exists --
    the route layer returns the same response either way (see routes),
    closing the account-enumeration gap a differing response would open.
    Returns the reset code ONLY so a non-production caller (see routes)
    can surface it without a real email/SMS transport existing yet; a
    production deployment must not expose this return value to the
    client -- see docs/PHASE5_BLUMAX_AUTH_CAPABILITY_COMPLETION.md's
    password-management section for why the transport step is explicitly
    out of scope for this phase."""
    user: User | None
    if tenant is not None and tenant.strip() and settings.tenant_scoped_identity_enabled:
        # Tenant-bound (2026-11-28): resolved inside the named tenant only --
        # a reset for Apollo's ravi can never select Yashoda's ravi. Falls
        # back to a GLOBAL legacy account with that exact identifier, the
        # same fallback login applies; a tenant-scoped account is never
        # reachable through another tenant or through no tenant.
        resolved = await resolve_tenant_ref(db, tenant)
        user = None
        if resolved is not None:
            user = await find_tenant_user(db, tenant_id=resolved, identifier=identifier)
            if user is None:
                user = (
                    await db.execute(_global_by_identifier(identifier))
                ).scalar_one_or_none()
    else:
        user = (await db.execute(_global_by_identifier(identifier))).scalar_one_or_none()
    # An account that never set a password gets in through its invitation, not through a reset.
    if user is None or not user.is_active or user.hashed_password is None:
        logger.info("password.reset_request.noop", identifier=identifier)
        return None

    code = await mint_reset_code(redis, user_id=str(user.id))
    records.record(db, "password_reset_requested", user=user, actor_type="anonymous")
    await db.commit()
    logger.info("password.reset_request.issued", user_id=str(user.id))
    return code


async def confirm_password_reset(
    db: AsyncSession, redis: Redis, *, reset_code: str, new_password: str,
) -> None:
    user_id = await peek_reset_code(redis, reset_code)
    user = await db.get(User, uuid.UUID(user_id)) if user_id is not None else None
    if user is None or not user.is_active:
        raise PasswordError("Invalid or expired reset code")
    await _require_acceptable(db, user, new_password)
    if await consume_reset_code(redis, reset_code) != user_id:  # used by another request meanwhile
        raise PasswordError("Invalid or expired reset code")

    user.hashed_password = await hash_password_async(new_password)
    await session_service.end_all(db, user.id, "password_changed")
    records.record(db, "password_reset_completed", user=user)
    await db.commit()
    await revoke_user_sessions(redis, user_id)
    logger.info("password.reset_confirm.success", user_id=user_id)
