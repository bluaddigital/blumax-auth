"""One row per sign-in. Every refresh token of that sign-in belongs to it, so ending a session ends exactly that
sign-in on that device, and token reuse costs only the session it happened in.

The tenant is the account's own (users.tenant_id) and is not copied here.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, func, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

END_REASONS = ("logout", "admin", "password_changed", "account_disabled", "reuse_detected", "expired")


class AuthSession(Base):
    __tablename__ = "sessions"
    __table_args__ = (
        CheckConstraint(
            "end_reason IN (" + ", ".join(f"'{r}'" for r in END_REASONS) + ")", name="ck_sessions_end_reason",
        ),
        CheckConstraint("(ended_at IS NULL) = (end_reason IS NULL)", name="ck_sessions_ended_with_reason"),
        Index("ix_sessions_user_open", "user_id", postgresql_where=text("ended_at IS NULL")),
        Index("ix_sessions_absolute_expires_at", "absolute_expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False,
    )
    auth_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    amr: Mapped[list[str]] = mapped_column(ARRAY(String(16)), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    absolute_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # The OpenID client (product) this sign-in was made for; None for sign-ins by the older direct routes.
    client_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("oauth_clients.client_id"), nullable=True,
    )
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
