"""second factor, recovery codes, service-account secret rotation

Revision ID: 012_second_factor
Revises: 011_identity_foundations
Create Date: 2026-12-05

Adds only; older application code runs unchanged. NOTE: code older than this does not ask for a second factor, so
rolling the application back turns the second factor off for those who set it up.

Downgrade DELETES the factors, recovery codes and any overlapping old secret.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "012_second_factor"
down_revision = "011_identity_foundations"
branch_labels = None
depends_on = None


def _uuid(name: str, **kw) -> sa.Column:
    return sa.Column(name, postgresql.UUID(as_uuid=True), **kw)


def _time(name: str, *, now: bool = False, nullable: bool = True) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable and not now,
                     server_default=sa.func.now() if now else None)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.create_table(
        "mfa_factors",
        _uuid("id", primary_key=True),
        _uuid("user_id", nullable=False),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("label", sa.String(100), nullable=False),
        sa.Column("secret_encrypted", sa.LargeBinary, nullable=False),
        sa.Column("key_id", sa.String(16), nullable=False),
        sa.Column("last_step", sa.BigInteger, nullable=True),
        _time("confirmed_at"),
        _time("last_used_at"),
        _time("revoked_at"),
        _time("created_at", now=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.CheckConstraint("kind IN ('totp')", name="ck_mfa_factors_kind"),
    )
    op.create_index(
        "uq_mfa_factors_active_totp", "mfa_factors", ["user_id"], unique=True,
        postgresql_where=sa.text("kind = 'totp' AND confirmed_at IS NOT NULL AND revoked_at IS NULL"),
    )
    op.create_index("ix_mfa_factors_user_id", "mfa_factors", ["user_id"])
    op.create_table(
        "recovery_codes",
        _uuid("id", primary_key=True),
        _uuid("user_id", nullable=False),
        sa.Column("lookup", sa.String(4), nullable=False),
        sa.Column("code_hash", sa.String(255), nullable=False),
        _time("used_at"),
        _time("created_at", now=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
    )
    op.create_index("uq_recovery_codes_user_lookup", "recovery_codes", ["user_id", "lookup"], unique=True)
    op.add_column("service_accounts", _time("secret_expires_at"))
    op.add_column("service_accounts", sa.Column("previous_secret_hash", sa.String(255), nullable=True))
    op.add_column("service_accounts", _time("previous_secret_expires_at"))


def downgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    for column in ("previous_secret_expires_at", "previous_secret_hash", "secret_expires_at"):
        op.drop_column("service_accounts", column)
    op.drop_table("recovery_codes")
    op.drop_table("mfa_factors")
