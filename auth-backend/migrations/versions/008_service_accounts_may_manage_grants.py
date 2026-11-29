"""service_accounts.may_manage_grants (note 44, step S3): the capability the Superadmin job uses to push grants.

One nullable-free boolean with a false default: every existing account keeps exactly the capabilities it had.

Revision ID: 008_may_manage_grants
Revises: 007_service_account_grants
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "008_may_manage_grants"
down_revision = "007_service_account_grants"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.add_column("service_accounts", sa.Column("may_manage_grants", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("service_accounts", "may_manage_grants")
