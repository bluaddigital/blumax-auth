"""verified e-mail address on the account (password recovery is sent only to a verified address)

Revision ID: 015_email_verification
Revises: 014_platform_scope_policy
Create Date: 2026-12-07

Adds one nullable column. Nobody is verified until they prove control of the address (the verification code, or
accepting an invitation sent to it), so after this migration password recovery by e-mail reaches nobody until accounts
verify. Older application code ignores the column. Downgrade drops it: **every account becomes unverified**.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "015_email_verification"
down_revision = "014_platform_scope_policy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.add_column("users", sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.drop_column("users", "email_verified_at")
