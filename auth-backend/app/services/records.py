"""Writes the security record and the outgoing events. Both only ADD to the caller's transaction: the record of a
change commits with the change, or neither does.
"""
from __future__ import annotations

import hashlib
import uuid

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.request_context import current_caller
from app.models.outbox import OutboxEvent
from app.models.security_event import SecurityEvent
from app.models.user import User, normalize_identifier


def name_digest(typed_name: str) -> str:
    """For a sign-in name that matched no account: lets repeated attempts be recognised without keeping the name."""
    return hashlib.sha256(normalize_identifier(typed_name).encode()).hexdigest()[:32]


def record(
    db: AsyncSession, event_type: str, outcome: str = "success", *,
    user: User | None = None, user_id: uuid.UUID | None = None, tenant_id: uuid.UUID | None = None,
    actor_type: str | None = None, actor_id: uuid.UUID | None = None, session_id: uuid.UUID | None = None,
    ip_address: str | None = None, user_agent: str | None = None, **details,
) -> None:
    subject = user.id if user is not None else user_id
    if actor_type is None:
        actor_type = "user" if outcome == "success" and subject is not None else "anonymous"
    if actor_type == "user" and actor_id is None:
        actor_id = subject
    caller = current_caller()
    db.add(SecurityEvent(
        event_type=event_type, outcome=outcome, subject_user_id=subject,
        tenant_id=tenant_id if tenant_id is not None or user is None else user.tenant_id,
        actor_type=actor_type, actor_id=actor_id, session_id=session_id,
        ip_address=(ip_address or caller.ip_address or "")[:64] or None,
        user_agent=(user_agent or caller.user_agent or "")[:500] or None,
        details={k: v for k, v in details.items() if v is not None},
    ))


async def account_event(db: AsyncSession, event_type: str, user_id: uuid.UUID, **payload) -> None:
    """An outgoing event about one account: raises the account's version and queues the event under it. The payload
    carries ids and states only, never names, addresses or credentials."""
    row = (await db.execute(
        update(User).where(User.id == user_id).values(version=User.version + 1)
        .returning(User.version, User.tenant_id)
    )).one()
    event_id = uuid.uuid4()
    db.add(OutboxEvent(
        event_id=event_id, tenant_id=row.tenant_id, aggregate_type="user", aggregate_id=user_id,
        aggregate_version=row.version, event_type=event_type, schema_version=1,
        idempotency_key=f"user:{user_id}:{row.version}",
        payload={"user_id": str(user_id), **{k: v for k, v in payload.items() if v is not None}},
    ))
