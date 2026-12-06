"""Same shape as Core's own refresh_tokens table: the row is a
revocation/expiry index, not a secret store -- the JWT's `jti` claim IS
this row's own primary key (see app/core/security.py's
create_refresh_token). No token value is stored in plain text: the
short-lived replay copy (replay_ciphertext) is encrypted with a key only
the old token's holder can derive.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, LargeBinary, String, func, text
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    __table_args__ = (
        # Both serve the clean-up job (app/services/session_cleanup.py).
        Index("ix_refresh_tokens_expires_at", "expires_at"),
        Index("ix_refresh_tokens_session_id", "session_id"),
        Index(
            "ix_refresh_tokens_replay_expiry", "replay_expires_at",
            postgresql_where=text("replay_ciphertext IS NOT NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The sign-in this token belongs to. NULL only on tokens issued before sessions existed; they get one when
    # they are next refreshed.
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=True,
    )
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    user_agent: Mapped[str | None] = mapped_column(String(500), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Set on a row when it is rotated (migration 006). The new pair is kept for REFRESH_REPLAY_GRACE_SECONDS, encrypted with a
    # key derived from THIS row's refresh token, so only a caller that holds that token can read it (app/services/refresh_replay.py).
    replaced_by_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    replay_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    replay_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
