"""Sends `outbox_events` to a Redis stream, oldest first. Off until EVENT_STREAM_NAME is set; rows wait until then.

Delivery is at least once: a crash between sending and marking sends the event again, so consumers drop an
`event_id` they have already handled. If the stream cannot be written, nothing later is sent first: the oldest event
is tried again, with a growing pause. Two changes to one account committed at nearly the same moment may still arrive
out of order across batches, so "this session ended" is to be acted on whatever version was seen before.

Runs inside every web process; a Postgres advisory lock lets only one of them send at a time.
"""
from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import structlog
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models.outbox import OutboxEvent

logger = structlog.get_logger(__name__)

_LOCK_KEY = 4_021_776_002  # advisory lock number used by this job only
_MAX_PAUSE_SECONDS = 300


def envelope(event: OutboxEvent) -> dict[str, str]:
    return {
        "event_id": str(event.event_id),
        "tenant_id": str(event.tenant_id) if event.tenant_id else "",
        "aggregate_type": event.aggregate_type,
        "aggregate_id": str(event.aggregate_id),
        "aggregate_version": str(event.aggregate_version),
        "event_type": event.event_type,
        "schema_version": str(event.schema_version),
        "occurred_at": event.occurred_at.astimezone(UTC).isoformat(),
        "idempotency_key": event.idempotency_key,
        "payload": json.dumps(event.payload, separators=(",", ":"), sort_keys=True),
    }


async def publish_pending(db: AsyncSession, redis: Redis, *, stream: str, maxlen: int, batch_size: int = 100) -> int:
    """Sends one batch and commits. Returns how many were sent."""
    if not (await db.execute(select(func.pg_try_advisory_xact_lock(_LOCK_KEY)))).scalar_one():
        await db.rollback()
        return 0
    rows = list((await db.execute(
        select(OutboxEvent)
        .where(OutboxEvent.published_at.is_(None))
        .order_by(OutboxEvent.occurred_at, OutboxEvent.aggregate_id, OutboxEvent.aggregate_version)
        .limit(batch_size)
        .with_for_update()
    )).scalars())
    if not rows or rows[0].next_attempt_at > datetime.now(UTC):
        await db.rollback()
        return 0
    # Within the batch, one aggregate's events go in version order.
    first_seen = {}
    for position, row in enumerate(rows):
        first_seen.setdefault(row.aggregate_id, position)
    rows.sort(key=lambda r: (first_seen[r.aggregate_id], r.aggregate_version))

    sent = 0
    for row in rows:
        try:
            await redis.xadd(stream, envelope(row), maxlen=maxlen, approximate=True)
        except Exception as exc:
            row.attempts += 1
            pause = min(2 ** min(row.attempts, 16), _MAX_PAUSE_SECONDS)
            row.next_attempt_at = datetime.now(UTC) + timedelta(seconds=pause)
            row.last_error = type(exc).__name__
            logger.error("events.publish_failed", event_id=str(row.event_id), attempts=row.attempts,
                         error=type(exc).__name__)
            break
        row.published_at = datetime.now(UTC)
        sent += 1
    await db.commit()
    return sent


async def run_periodically(
    sessions: async_sessionmaker, redis: Redis, *, stream: str, maxlen: int, interval_seconds: float,
) -> None:
    """Until cancelled. Keeps going without a pause while full batches are waiting."""
    while True:
        sent = 0
        try:
            async with sessions() as db:
                sent = await publish_pending(db, redis, stream=stream, maxlen=maxlen)
        except Exception:
            logger.exception("events.publisher_failed")
        if sent < 100:
            await asyncio.sleep(interval_seconds)
