"""Short-lived, single-use one-time codes -- for password reset and for proving control of an e-mail address.

The SAME primitive as an SSO code (see app/core/sso_code.py: secrets.token_urlsafe(32), Redis GETDEL for atomic
single-use consumption, fail-closed on a Redis error), under its own key prefix and TTL per purpose so the code spaces
can never collide or be confused.

Only a hash is stored: the Redis key is sha256(code), so a reader of Redis (or of a backup of it) holds nothing that
can be used at /auth/password-reset/confirm. The code itself exists only in the message sent to the person.
"""
from __future__ import annotations

import hashlib
import secrets

from redis.asyncio import Redis

from app.core.config import settings

_PREFIX = "password_reset_code"
_VERIFY_PREFIX = "email_verification_code"


class PasswordResetUnavailableError(Exception):
    """Redis could not be reached. Same reasoning as SsoCodeUnavailableError:
    a distinct exception so the API layer can return 503, not 401/400 --
    this is a transient-infrastructure failure, not "wrong/expired code"."""


def _key(code: str, prefix: str = _PREFIX) -> str:
    return f"{prefix}:{hashlib.sha256(code.encode('utf-8')).hexdigest()}"


async def _mint(redis: Redis, prefix: str, user_id: str, ttl: int) -> str:
    code = secrets.token_urlsafe(32)
    try:
        await redis.set(_key(code, prefix), user_id, ex=ttl)
    except Exception as exc:
        raise PasswordResetUnavailableError("Redis unavailable while minting a one-time code") from exc
    return code


async def _peek(redis: Redis, prefix: str, code: str) -> str | None:
    try:
        return await redis.get(_key(code, prefix))
    except Exception as exc:
        raise PasswordResetUnavailableError("Redis unavailable while reading a one-time code") from exc


async def _consume(redis: Redis, prefix: str, code: str) -> str | None:
    try:
        return await redis.getdel(_key(code, prefix))
    except Exception as exc:
        raise PasswordResetUnavailableError("Redis unavailable while consuming a one-time code") from exc


async def mint_reset_code(redis: Redis, *, user_id: str) -> str:
    return await _mint(redis, _PREFIX, user_id, settings.PASSWORD_RESET_TTL_SECONDS)


async def peek_reset_code(redis: Redis, code: str) -> str | None:
    """Whose code this is, without using it up -- so a refused new password does not cost the code."""
    return await _peek(redis, _PREFIX, code)


async def consume_reset_code(redis: Redis, code: str) -> str | None:
    """Returns the user_id the code was minted for, or None for an unknown/expired/already-used code -- single-use via
    atomic GETDEL: a replay (including a concurrent one) can succeed at most once."""
    return await _consume(redis, _PREFIX, code)


async def mint_verification_code(redis: Redis, *, user_id: str) -> str:
    return await _mint(redis, _VERIFY_PREFIX, user_id, settings.EMAIL_VERIFICATION_TTL_SECONDS)


async def consume_verification_code(redis: Redis, code: str) -> str | None:
    return await _consume(redis, _VERIFY_PREFIX, code)
