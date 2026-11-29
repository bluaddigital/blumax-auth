"""Refresh rotation under concurrency: remember the pair a rotation issued, briefly.

refresh_tokens.replaced_by_id, replay_ciphertext, replay_expires_at: all nullable, no backfill. A second refresh of the same token
within REFRESH_REPLAY_GRACE_SECONDS gets the same new pair back instead of a second one. The copy is encrypted with a key derived
from the old refresh token (app/services/refresh_replay.py) and cleared when used after it expires.

Revision ID: 006_refresh_replay
Revises: 005_tenant_scoped_identity
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "006_refresh_replay"
down_revision = "005_tenant_scoped_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.add_column("refresh_tokens", sa.Column("replaced_by_id", postgresql.UUID(as_uuid=True), nullable=True))
    op.add_column("refresh_tokens", sa.Column("replay_ciphertext", sa.LargeBinary(), nullable=True))
    op.add_column("refresh_tokens", sa.Column("replay_expires_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("refresh_tokens", "replay_expires_at")
    op.drop_column("refresh_tokens", "replay_ciphertext")
    op.drop_column("refresh_tokens", "replaced_by_id")
