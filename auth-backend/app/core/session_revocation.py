"""Per-user access-token revocation (for logout), backed by Redis, since
access tokens are stateless RS256 JWTs with no per-request DB check.

DELIBERATE DEPARTURE FROM CORE: the prior audit of Core's own
session_revocation.py found it fails OPEN when Redis is unreachable --
a logged-out user's still-unexpired access token is silently honoured
again. This module makes that choice explicit and configurable
(settings.SESSION_REVOCATION_FAIL_MODE, default "closed" = safer), and
always logs loudly either way -- "Do not silently ignore this" (your own
instruction). This is new, intentional behavior for this service, not a
port of Core's.

KEY FORMAT (fixed in Phase 5): the marker key is `session_revoked_at:
{user_id}` -- byte-identical to what Core writes and what the shared
blumax_auth.session_revocation library's check_session_revocation()
reads. An earlier version of this module used a service-local prefix
(`auth_session_revoked_at:*`), which meant a downstream consumer that
called configure_session_revocation() against THIS service's Redis would
silently see every logout here as "not revoked" (the library would be
reading a key this service never wrote) -- a format mismatch, not a
design choice, found during a platform-wide SSO/service-auth audit and
corrected here. Reusing Core's exact wire format is deliberate: it lets
the SAME shared-library mechanism work against either issuer's Redis
without a consumer needing to know or care which one is currently
authoritative.

VALUE FORMAT (fixed, Phase 4I-5B): the marker VALUE was a raw
`str(time.time())` epoch float -- the KEY matched the shared library's
expectation but the VALUE did not (the library's own read side does
`datetime.fromisoformat(raw)`, which raises on a bare float string and
is caught as "marker_malformed", silently failing OPEN). Found live, not
assumed: a Superadmin-side consumer wiring in
blumax_auth.session_revocation.check_session_revocation() saw every
revoked session reported as still valid. Switched to
`datetime.now(UTC).isoformat()`, matching what Core writes and what the
shared library actually parses, so this module's own claim above (an
external consumer doesn't need to know or care which issuer is
authoritative) is now actually true rather than only true for the key.
"""
from __future__ import annotations

from datetime import UTC, datetime

import structlog
from redis.asyncio import Redis

from app.core.config import settings

logger = structlog.get_logger(__name__)

_PREFIX = "session_revoked_at"


def _key(user_id: str) -> str:
    return f"{_PREFIX}:{user_id}"


async def revoke_user_sessions(redis: Redis, user_id: str) -> bool:
    """Write the revoked-after marker. Callers run this AFTER the database commit that revoked the refresh rows,
    and the DATABASE is authoritative for refresh tokens: a Redis failure here is logged loudly and returned as
    False, never raised (it must not turn an already-committed password change / logout / sync into a 500).
    Access tokens already issued then live until their own expiry, which the log line makes alertable."""
    try:
        await redis.set(
            _key(user_id), datetime.now(UTC).isoformat(), ex=settings.SESSION_REVOCATION_TTL_SECONDS,
        )
    except Exception as exc:
        logger.error(
            "session_revocation.marker_write_failed",
            user_id=user_id, error=str(exc), db_rows_revoked=True,
        )
        return False
    logger.info("session_revocation.revoked", user_id=user_id)
    return True


def _sid_key(session_id: str) -> str:
    # The key blumax_auth reads for a token that carries `sid`.
    return f"session_revoked_sid:{session_id}"


async def revoke_session(redis: Redis, session_id: str) -> bool:
    """Ends the access tokens of ONE session. Same rules as revoke_user_sessions."""
    try:
        await redis.set(
            _sid_key(session_id), datetime.now(UTC).isoformat(), ex=settings.SESSION_REVOCATION_TTL_SECONDS,
        )
    except Exception as exc:
        logger.error(
            "session_revocation.marker_write_failed",
            session_id=session_id, error=str(exc), db_rows_revoked=True,
        )
        return False
    return True


async def is_session_revoked(redis: Redis, *, user_id: str, issued_at: float, session_id: str | None = None) -> bool:
    """True if `user_id`'s sessions, or the one named session, were revoked at or after `issued_at`."""
    keys = [_key(user_id)] + ([_sid_key(session_id)] if session_id else [])
    try:
        markers = await redis.mget(keys)
    except Exception as exc:
        fail_closed = settings.SESSION_REVOCATION_FAIL_MODE == "closed"
        logger.error(
            "session_revocation.redis_unreachable",
            user_id=user_id, fail_mode=settings.SESSION_REVOCATION_FAIL_MODE,
            treating_as_revoked=fail_closed, error=str(exc),
        )
        return fail_closed

    issued_at_dt = datetime.fromtimestamp(issued_at, tz=UTC)
    for marker in markers:
        if marker is None:
            continue
        try:
            revoked_at = datetime.fromisoformat(marker)
        except ValueError:
            # A marker in the old (pre-Phase-4I-5B) raw-epoch-float format, or
            # otherwise malformed. Same posture as an unreachable Redis: log
            # loudly, never silently ignore, and respect the configured fail
            # mode rather than letting an unhandled exception surface as a 500.
            fail_closed = settings.SESSION_REVOCATION_FAIL_MODE == "closed"
            logger.error(
                "session_revocation.marker_malformed",
                user_id=user_id, fail_mode=settings.SESSION_REVOCATION_FAIL_MODE,
                treating_as_revoked=fail_closed,
            )
            if fail_closed:
                return True
            continue
        if revoked_at >= issued_at_dt:
            return True
    return False
