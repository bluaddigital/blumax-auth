"""The durable record of sign-ins and account changes. Append only: a trigger refuses UPDATE, DELETE and TRUNCATE.
Removing rows after the retention period is an operator task run with the trigger disabled by the table's owner.

No foreign keys: a record outlives the account it is about. `details` never holds a password, code, token or secret.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    DDL,
    BigInteger,
    CheckConstraint,
    DateTime,
    Identity,
    Index,
    String,
    event,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

APPEND_ONLY_FUNCTION = """
CREATE OR REPLACE FUNCTION security_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'security_events is append only';
END
$$
"""
APPEND_ONLY_TRIGGERS = (
    ("CREATE TRIGGER security_events_no_change BEFORE UPDATE OR DELETE ON security_events "
     "FOR EACH ROW EXECUTE FUNCTION security_events_append_only()"),
    ("CREATE TRIGGER security_events_no_truncate BEFORE TRUNCATE ON security_events "
     "FOR EACH STATEMENT EXECUTE FUNCTION security_events_append_only()"),
)


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint("outcome IN ('success', 'failure', 'blocked')", name="ck_security_events_outcome"),
        CheckConstraint(
            "actor_type IN ('user', 'service', 'system', 'anonymous')", name="ck_security_events_actor_type",
        ),
        Index("ix_security_events_tenant_time", "tenant_id", text("occurred_at DESC")),
        Index("ix_security_events_subject_time", "subject_user_id", text("occurred_at DESC")),
        Index("ix_security_events_time", "occurred_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(10), nullable=False)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    subject_user_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    actor_type: Mapped[str] = mapped_column(String(10), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    session_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(500), nullable=True)
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))


# So that a schema built from the models (the tests) is protected exactly as a migrated one. DDL() treats % as a
# format character; neither statement contains one.
for _statement in (APPEND_ONLY_FUNCTION, *APPEND_ONLY_TRIGGERS):
    event.listen(SecurityEvent.__table__, "after_create", DDL(_statement))
