"""The second factor: an authenticator app (RFC 6238, by pyotp) and one-time recovery codes. Passkeys are not built;
they need sign-in pages and a fixed web address.

Nothing here logs a secret or a code.
"""
from __future__ import annotations

import asyncio
import hmac
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import NoReturn

import pyotp
from redis.asyncio import Redis
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import mfa_keys
from app.core.config import settings
from app.core.password_rules import check_new_password
from app.core.security import hash_password_async, verify_password_constant_time_async
from app.core.session_revocation import revoke_user_sessions
from app.models.mfa import MfaFactor, RecoveryCode
from app.models.tenant_namespace import TenantNamespace
from app.models.user import User
from app.services import records, session_service

_STEP_SECONDS = 30
_RECOVERY_ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ"  # no look-alikes
_RECOVERY_COUNT = 10


class SecondFactorError(Exception):
    pass


class SecondFactorConflict(SecondFactorError):
    pass


class WrongPassword(SecondFactorError):
    pass


class WrongCode(SecondFactorError):
    pass


@dataclass(frozen=True)
class Enrolment:
    factor_id: uuid.UUID
    secret: str
    otpauth_uri: str


def _active(user_id: uuid.UUID):
    return select(MfaFactor).where(
        MfaFactor.user_id == user_id, MfaFactor.confirmed_at.is_not(None), MfaFactor.revoked_at.is_(None),
    )


async def has_second_factor(db: AsyncSession, user_id: uuid.UUID) -> bool:
    return (await db.execute(_active(user_id).with_only_columns(MfaFactor.id).limit(1))).first() is not None


async def list_factors(db: AsyncSession, user_id: uuid.UUID) -> list[MfaFactor]:
    return list((await db.execute(_active(user_id).order_by(MfaFactor.created_at).limit(20))).scalars())


async def _require_password(db: AsyncSession, user: User, password: str) -> None:
    if not await verify_password_constant_time_async(password, user.hashed_password):
        records.record(db, "second_factor_change", "failure", user=user, reason="wrong_password")
        await db.commit()
        raise WrongPassword("Invalid credentials")


async def _refuse_code(db: AsyncSession, user: User) -> NoReturn:
    records.record(db, "second_factor_change", "failure", user=user, reason="wrong_code")
    await db.commit()
    raise WrongCode("Invalid code")


def _matching_step(secret: str, code: str, now: float) -> int | None:
    """The time step the code belongs to, allowing one step of clock difference either way."""
    totp = pyotp.TOTP(secret, interval=_STEP_SECONDS)
    current = int(now // _STEP_SECONDS)
    for step in (current - 1, current, current + 1):
        if hmac.compare_digest(totp.generate_otp(step).encode(), code.encode()):
            return step
    return None


async def check_totp(db: AsyncSession, user_id: uuid.UUID, code: str) -> bool:
    """Accepts a current code once. The factor row is locked, so the same code cannot pass twice at the same moment."""
    code = code.replace(" ", "")
    factor = (
        await db.execute(_active(user_id).where(MfaFactor.kind == "totp").with_for_update()
                         .execution_options(populate_existing=True))
    ).scalar_one_or_none()
    if factor is None or not (code.isascii() and code.isdigit()):
        return False
    step = _matching_step(mfa_keys.decrypt(factor.secret_encrypted, factor.key_id), code, time.time())
    if step is None or (factor.last_step is not None and step <= factor.last_step):
        return False
    factor.last_step, factor.last_used_at = step, datetime.now(UTC)
    return True


def _normalise_recovery(code: str) -> str:
    return "".join(c for c in code.upper() if c.isalnum())


async def use_recovery_code(db: AsyncSession, user_id: uuid.UUID, code: str) -> bool:
    value = _normalise_recovery(code)
    row = (
        await db.execute(
            select(RecoveryCode)
            .where(RecoveryCode.user_id == user_id, RecoveryCode.lookup == value[:4], RecoveryCode.used_at.is_(None))
            .with_for_update()
        )
    ).scalar_one_or_none()
    # The same hashing work whether or not such a code exists.
    if not await verify_password_constant_time_async(value, row.code_hash if row is not None else None):
        return False
    row.used_at = datetime.now(UTC)
    return True


async def _new_recovery_codes(db: AsyncSession, user_id: uuid.UUID) -> list[str]:
    """Replaces every earlier code. The codes are returned once and only their hashes kept."""
    await db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
    codes: dict[str, str] = {}
    while len(codes) < _RECOVERY_COUNT:
        value = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(16))
        codes.setdefault(value[:4], value)
    hashes = await asyncio.gather(*(hash_password_async(v) for v in codes.values()))
    for (lookup, _), hashed in zip(codes.items(), hashes, strict=True):
        db.add(RecoveryCode(user_id=user_id, lookup=lookup, code_hash=hashed))
    return ["-".join(v[i:i + 4] for i in range(0, 16, 4)) for v in codes.values()]


async def _changed(db: AsyncSession, user: User, event: str, **record) -> None:
    records.record(db, event, user=user, **record)
    await db.flush()
    await records.account_event(db, "account.second_factor_changed", user.id)


async def second_factor_required(db: AsyncSession, user: User) -> bool:
    """Must this account use a second factor? A platform administrator always; otherwise when the account is flagged
    (first administrators are) or its organisation requires it of everyone."""
    if user.is_platform_admin or user.second_factor_required:
        return True
    if user.tenant_id is None:
        return False
    required = (
        await db.execute(
            select(TenantNamespace.require_second_factor).where(TenantNamespace.tenant_id == user.tenant_id)
        )
    ).scalar_one_or_none()
    return bool(required)


async def begin_totp(db: AsyncSession, user: User, *, current_password: str, label: str) -> Enrolment:
    mfa_keys.keys()  # refuse before doing anything if no key is configured
    await _require_password(db, user, current_password)
    return await _begin_totp(db, user, label)


async def begin_totp_signed_in(db: AsyncSession, user: User, *, label: str = "") -> Enrolment:
    """Starts the set-up for an account whose password was verified a moment ago by the sign-in itself (the sign-in
    page that must enrol a required second factor). Not for any other caller."""
    mfa_keys.keys()
    return await _begin_totp(db, user, label)


async def pending_enrolment(db: AsyncSession, user: User) -> Enrolment | None:
    """The set-up begun and not yet confirmed, shown again after a wrong code."""
    factor = (
        await db.execute(
            select(MfaFactor).where(
                MfaFactor.user_id == user.id, MfaFactor.confirmed_at.is_(None), MfaFactor.revoked_at.is_(None),
            ).order_by(MfaFactor.created_at.desc()).limit(1)
        )
    ).scalar_one_or_none()
    if factor is None:
        return None
    secret = mfa_keys.decrypt(factor.secret_encrypted, factor.key_id)
    uri = pyotp.TOTP(secret, interval=_STEP_SECONDS).provisioning_uri(
        name=user.identifier, issuer_name=settings.TOTP_ISSUER_NAME,
    )
    return Enrolment(factor_id=factor.id, secret=secret, otpauth_uri=uri)


async def _begin_totp(db: AsyncSession, user: User, label: str) -> Enrolment:
    if await has_second_factor(db, user.id):
        raise SecondFactorConflict("an authenticator app is already set up; remove it first")
    await db.execute(delete(MfaFactor).where(MfaFactor.user_id == user.id, MfaFactor.confirmed_at.is_(None)))
    secret = pyotp.random_base32()
    blob, key_id = mfa_keys.encrypt(secret)
    factor = MfaFactor(
        id=uuid.uuid4(), user_id=user.id, kind="totp", label=label.strip() or "Authenticator app",
        secret_encrypted=blob, key_id=key_id,
    )
    db.add(factor)
    await db.commit()
    uri = pyotp.TOTP(secret, interval=_STEP_SECONDS).provisioning_uri(
        name=user.identifier, issuer_name=settings.TOTP_ISSUER_NAME,
    )
    return Enrolment(factor_id=factor.id, secret=secret, otpauth_uri=uri)


async def confirm_totp(db: AsyncSession, user: User, *, factor_id: uuid.UUID, code: str) -> list[str]:
    """Turns the factor on once the app shows a right code, and hands out the recovery codes."""
    factor = await db.get(MfaFactor, factor_id, with_for_update=True, populate_existing=True)
    if factor is None or factor.user_id != user.id or factor.confirmed_at is not None or factor.revoked_at is not None:
        raise SecondFactorError("no authenticator app is waiting to be confirmed")
    code = code.replace(" ", "")
    secret = mfa_keys.decrypt(factor.secret_encrypted, factor.key_id)
    step = _matching_step(secret, code, time.time()) if code.isascii() and code.isdigit() else None
    if step is None:
        raise WrongCode("Invalid code")
    factor.confirmed_at, factor.last_step = datetime.now(UTC), step
    codes = await _new_recovery_codes(db, user.id)
    await _changed(db, user, "second_factor_added", kind="totp")
    await db.commit()
    return codes


async def regenerate_recovery_codes(db: AsyncSession, user: User, *, current_password: str, code: str) -> list[str]:
    await _require_password(db, user, current_password)
    if not await check_totp(db, user.id, code):
        await _refuse_code(db, user)
    codes = await _new_recovery_codes(db, user.id)
    await _changed(db, user, "recovery_codes_replaced")
    await db.commit()
    return codes


async def _revoke_all(db: AsyncSession, user_id: uuid.UUID) -> int:
    removed = (await db.execute(
        update(MfaFactor).where(MfaFactor.user_id == user_id, MfaFactor.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )).rowcount
    await db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
    return removed


async def remove(db: AsyncSession, user: User, *, current_password: str, code: str) -> None:
    """The person's own removal: password and a current code (or a recovery code). Refused where the account (or its
    organisation) requires a second factor: only an administrator's reset removes that one."""
    await _require_password(db, user, current_password)
    if await second_factor_required(db, user):
        raise SecondFactorConflict("a second factor is required for this account and cannot be removed")
    if not (await check_totp(db, user.id, code) or await use_recovery_code(db, user.id, code)):
        await _refuse_code(db, user)
    await _revoke_all(db, user.id)
    await _changed(db, user, "second_factor_removed")
    await db.commit()


async def reset_by_administrator(db: AsyncSession, redis: Redis, user: User, *, actor_id: uuid.UUID) -> None:
    """For a lost device: removes the factors and ends every session. The password is unchanged."""
    removed = await _revoke_all(db, user.id)
    if removed:
        await session_service.end_all(db, user.id, "admin")
        await _changed(db, user, "second_factor_reset", actor_type="service", actor_id=actor_id)
    await db.commit()
    if removed:
        await revoke_user_sessions(redis, str(user.id))


async def require_acceptable_password(db: AsyncSession, user: User, password: str) -> None:
    """The new-password rules for this account (app/core/password_rules.py)."""
    code = None
    if user.tenant_id is not None:
        code = (
            await db.execute(select(TenantNamespace.slug).where(TenantNamespace.tenant_id == user.tenant_id))
        ).scalar_one_or_none()
    check_new_password(
        password, strict=user.tenant_id is not None or settings.PASSWORD_STRICT_FOR_GLOBAL,
        has_second_factor=user.id is not None and await has_second_factor(db, user.id),
        context=(user.identifier, user.username, code),
    )
