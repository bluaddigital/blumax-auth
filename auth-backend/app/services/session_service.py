"""Sessions: one per sign-in. Every function works inside the caller's transaction and never commits.

Access tokens already issued are not touched here; the caller writes the Redis marker where they must stop at once.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.request_context import current_caller
from app.models.refresh_token import RefreshToken
from app.models.session import AuthSession
from app.models.user import User
from app.services import records


def absolute_end(auth_time: datetime) -> datetime:
    return auth_time + timedelta(days=settings.SESSION_ABSOLUTE_MAX_DAYS)


async def start(
    db: AsyncSession, *, user_id: uuid.UUID, amr: list[str], auth_time: datetime | None = None,
    ip_address: str | None = None, user_agent: str | None = None, client_id: str | None = None,
) -> AuthSession:
    auth_time = auth_time or datetime.now(UTC)
    caller = current_caller()
    session = AuthSession(
        id=uuid.uuid4(), user_id=user_id, auth_time=auth_time, amr=amr,
        ip_address=(ip_address or caller.ip_address or "")[:64] or None,
        user_agent=(user_agent or caller.user_agent or "")[:500] or None,
        absolute_expires_at=absolute_end(auth_time), client_id=client_id,
    )
    db.add(session)
    await db.flush()
    return session


async def _lock_account(db: AsyncSession, user_id: uuid.UUID) -> None:
    """Taken before touching an account's sessions and tokens, the order a password change already uses, so two
    such changes queue instead of deadlocking. (FOR NO KEY UPDATE: new tokens can still be inserted.)"""
    await db.execute(select(User.id).where(User.id == user_id).with_for_update(key_share=True))


async def end(db: AsyncSession, session_id: uuid.UUID, reason: str) -> bool:
    """Ends one session and revokes its refresh tokens. True if it was still open."""
    owner = (await db.execute(select(AuthSession.user_id).where(AuthSession.id == session_id))).scalar_one_or_none()
    if owner is None:
        return False
    await _lock_account(db, owner)
    ended = (await db.execute(
        update(AuthSession)
        .where(AuthSession.id == session_id, AuthSession.ended_at.is_(None))
        .values(ended_at=datetime.now(UTC), end_reason=reason)
        .returning(AuthSession.user_id)
    )).scalar_one_or_none()
    await db.execute(
        update(RefreshToken)
        .where(RefreshToken.session_id == session_id, RefreshToken.revoked.is_(False))
        .values(revoked=True)
    )
    if ended is None:
        return False
    await records.account_event(db, "session.ended", ended, session_id=str(session_id), reason=reason)
    return True


async def end_all(db: AsyncSession, user_id: uuid.UUID, reason: str) -> int:
    """Ends every session of one account and revokes every refresh token of it, including tokens issued before
    sessions existed. Returns the number of sessions ended."""
    await _lock_account(db, user_id)
    revoked = (await db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked.is_(False))
        .values(revoked=True)
    )).rowcount
    ended = (await db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == user_id, AuthSession.ended_at.is_(None))
        .values(ended_at=datetime.now(UTC), end_reason=reason)
    )).rowcount
    if ended or revoked:
        await records.account_event(db, "account.sessions_ended", user_id, reason=reason)
    return ended


async def list_open(db: AsyncSession, user_id: uuid.UUID, *, limit: int = 50) -> list[AuthSession]:
    now = datetime.now(UTC)
    live_token = (
        select(RefreshToken.id)
        .where(
            RefreshToken.session_id == AuthSession.id, RefreshToken.revoked.is_(False),
            RefreshToken.expires_at > now,
        )
        .exists()
    )
    return list((await db.execute(
        select(AuthSession)
        .where(
            AuthSession.user_id == user_id, AuthSession.ended_at.is_(None),
            AuthSession.absolute_expires_at > now, live_token,
        )
        .order_by(AuthSession.last_seen_at.desc())
        .limit(limit)
    )).scalars())
