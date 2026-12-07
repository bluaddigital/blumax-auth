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
from dataclasses import dataclass
from datetime import UTC, datetime

import structlog
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.mailer import Mail, get_mailer
from app.core.password_reset import (
    consume_reset_code, consume_verification_code, mint_reset_code, mint_verification_code, peek_reset_code,
)
from app.core.password_rules import PasswordRejected
from app.core.security import hash_password_async, verify_password_constant_time_async
from app.core.session_revocation import revoke_user_sessions
from app.models.user import User
from app.services import mfa_service, records, session_service
from app.services.auth_service import (
    login_user_stmt,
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


@dataclass(frozen=True)
class ResetOutcome:
    """What a recovery request produced. `mail` is delivered by the caller AFTER the response is sent, so how long the
    answer takes says nothing about whether the account exists or has a verified address. `dev_code` is set only for
    developer tooling outside production (the route decides whether it may be shown)."""

    mail: Mail | None = None
    dev_code: str | None = None


def _link(template: str, code: str) -> str:
    return template.replace("{code}", code) if template and "{code}" in template else ""


def _reset_message(address: str, code: str) -> Mail:
    minutes = max(1, settings.PASSWORD_RESET_TTL_SECONDS // 60)
    link = _link(settings.PASSWORD_RESET_URL_TEMPLATE, code)
    body = [
        "Someone asked to reset the password of your BluMax account.",
        "",
        f"Open this page: {link}" if link else f"Your reset code: {code}",
        "" if not link else f"(Or enter this code: {code})",
        f"It works once and expires in {minutes} minutes.",
        "",
        "If you did not ask for this, ignore this message: your password has not changed.",
    ]
    return Mail(to=address, subject="BluMax password reset", text="\n".join(line for line in body if line is not None))


def has_verified_address(user: User) -> bool:
    return bool(user.email_verified_at is not None and user.identifier and "@" in user.identifier)


async def request_password_reset(
    db: AsyncSession, redis: Redis, *, identifier: str, tenant: str | None = None, dev_reveal: bool = False,
) -> ResetOutcome:
    """Always safe to call regardless of whether `identifier` exists -- the route answers the same either way.

    Recovery starts from the username, like sign-in (the e-mail of an account with an organisation is not a login
    name), and the message goes only to THAT account's own verified address: two accounts may share an address, but
    a code names one account and resets only that one. An account whose address was never verified, or a server with
    no mail provider, gets no code at all (nothing is minted that nobody can receive).

    `dev_reveal` (non-production developer tooling only, decided by the route) also allows a code without a verified
    address or a provider, and returns it in `dev_code`."""
    user = (await db.execute(login_user_stmt(identifier))).scalar_one_or_none()
    if (
        user is not None and user.tenant_id is not None and tenant is not None and tenant.strip()
        and settings.tenant_scoped_identity_enabled and await resolve_tenant_ref(db, tenant) != user.tenant_id
    ):
        user = None
    if user is None or not user.is_active or user.hashed_password is None:
        logger.info("password.reset_request.noop", reason="no_such_account")
        return ResetOutcome()

    deliverable = has_verified_address(user) and get_mailer().configured()
    if not deliverable and not dev_reveal:
        reason = "address_not_verified" if not has_verified_address(user) else "no_mail_provider"
        records.record(db, "password_reset_unavailable", "failure", user=user, actor_type="anonymous", reason=reason)
        await db.commit()
        logger.info("password.reset_request.noop", reason=reason, user_id=str(user.id))
        return ResetOutcome()

    code = await mint_reset_code(redis, user_id=str(user.id))
    records.record(db, "password_reset_requested", user=user, actor_type="anonymous", delivered_by_mail=deliverable)
    await db.commit()
    logger.info("password.reset_request.issued", user_id=str(user.id))
    return ResetOutcome(
        mail=_reset_message(user.identifier, code) if deliverable else None,
        dev_code=code if dev_reveal else None,
    )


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


# ─── Proving control of the e-mail address ─────────────────────────────────────────────────────────────────

class VerificationError(Exception):
    pass


async def request_email_verification(db: AsyncSession, redis: Redis, *, user_id: str) -> Mail:
    """For the signed-in account: a one-time code to its own address. Raises VerificationError when there is nothing
    to verify (no address, already verified) or no way to send."""
    user = await db.get(User, uuid.UUID(user_id))
    if user is None or not user.is_active:
        raise VerificationError("Invalid account")
    if not user.identifier or "@" not in user.identifier:
        raise VerificationError("This account has no e-mail address")
    if user.email_verified_at is not None:
        raise VerificationError("The e-mail address is already verified")
    if not get_mailer().configured():
        raise VerificationError("E-mail cannot be sent from this server")
    code = await mint_verification_code(redis, user_id=str(user.id))
    link = _link(settings.EMAIL_VERIFICATION_URL_TEMPLATE, code)
    hours = max(1, settings.EMAIL_VERIFICATION_TTL_SECONDS // 3600)
    text = "\n".join([
        "Confirm that this is your e-mail address for your BluMax account.",
        "",
        f"Open this page: {link}" if link else f"Your confirmation code: {code}",
        f"It works once and expires in {hours} hours.",
        "",
        "If you did not ask for this, ignore this message.",
    ])
    records.record(db, "email_verification_requested", user=user)
    await db.commit()
    return Mail(to=user.identifier, subject="Confirm your BluMax e-mail address", text=text)


async def confirm_email_verification(db: AsyncSession, redis: Redis, *, code: str) -> None:
    user_id = await consume_verification_code(redis, code)
    user = await db.get(User, uuid.UUID(user_id), with_for_update=True) if user_id is not None else None
    if user is None or not user.is_active or not user.identifier or "@" not in user.identifier:
        raise VerificationError("Invalid or expired code")
    if user.email_verified_at is None:
        user.email_verified_at = datetime.now(UTC)
        records.record(db, "email_verified", user=user, via="code")
    await db.commit()
