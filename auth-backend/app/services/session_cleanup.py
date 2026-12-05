"""Removes what `refresh_tokens` no longer needs.

  - A row whose token expired more than REFRESH_ROW_RETENTION_DAYS ago is deleted. An expired token is refused on
    its own `exp` before any row is read, so the row protects nothing any more. Revoked rows that have NOT expired
    stay: reuse detection needs them.
  - An expired replay copy (the sealed next token pair kept for the grace window) is cleared.

Runs inside every web process; a Postgres advisory lock lets only one of them work at a time. It works in small
batches and skips rows a request is holding, so it never makes a refresh wait.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models.refresh_token import RefreshToken

logger = structlog.get_logger(__name__)

_LOCK_KEY = 4_021_776_001  # advisory lock number used by this job only
_FIRST_RUN_DELAY_SECONDS = 60


@dataclass(frozen=True)
class CleanupResult:
    deleted: int
    copies_cleared: int


async def _in_batches(db: AsyncSession, statement, batch_size: int) -> int:
    total = 0
    while True:
        locked = (await db.execute(select(func.pg_try_advisory_xact_lock(_LOCK_KEY)))).scalar_one()
        if not locked:  # another process is doing this right now
            await db.rollback()
            return total
        changed = (await db.execute(statement.execution_options(synchronize_session=False))).rowcount
        await db.commit()
        total += changed
        if changed < batch_size:
            return total


async def cleanup_sessions(db: AsyncSession, *, retention_days: int, batch_size: int = 1000) -> CleanupResult:
    now = datetime.now(UTC)

    def batch(*where):
        return select(RefreshToken.id).where(*where).limit(batch_size).with_for_update(skip_locked=True)

    deleted = await _in_batches(
        db,
        delete(RefreshToken).where(
            RefreshToken.id.in_(batch(RefreshToken.expires_at < now - timedelta(days=retention_days)))
        ),
        batch_size,
    )
    cleared = await _in_batches(
        db,
        update(RefreshToken)
        .where(RefreshToken.id.in_(batch(
            RefreshToken.replay_ciphertext.is_not(None),
            or_(RefreshToken.replay_expires_at.is_(None), RefreshToken.replay_expires_at <= now),
        )))
        .values(replay_ciphertext=None),
        batch_size,
    )
    return CleanupResult(deleted=deleted, copies_cleared=cleared)


async def run_periodically(
    sessions: async_sessionmaker, *, interval_seconds: float, retention_days: int,
    first_delay_seconds: float = _FIRST_RUN_DELAY_SECONDS,
) -> None:
    """Until cancelled. A failed run is logged and tried again at the next interval."""
    await asyncio.sleep(min(first_delay_seconds, interval_seconds))
    while True:
        try:
            async with sessions() as db:
                result = await cleanup_sessions(db, retention_days=retention_days)
            if result.deleted or result.copies_cleared:
                logger.info(
                    "sessions.cleanup", deleted=result.deleted, copies_cleared=result.copies_cleared,
                )
        except Exception:
            logger.exception("sessions.cleanup_failed")
        await asyncio.sleep(interval_seconds)
