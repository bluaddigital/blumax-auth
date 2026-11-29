"""Organization-scoped service tokens: service_account_grants (note 44, step S2).

New table only; no existing table or row changes. Nothing uses it until a grant row is written and a service calls
POST /auth/service-token/scoped, so the migration changes no behaviour on its own.

Revision ID: 007_service_account_grants
Revises: 006_refresh_replay
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "007_service_account_grants"
down_revision = "006_refresh_replay"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.create_table(
        "service_account_grants",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "service_account_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("service_accounts.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("audience", sa.String(100), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actions", postgresql.ARRAY(sa.String(100)), nullable=False),
        sa.Column("granted_by", sa.String(100), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("service_account_id", "audience", "tenant_id", name="uq_service_account_grants_account_audience_tenant"),
        sa.CheckConstraint("cardinality(actions) > 0", name="ck_service_account_grants_actions_not_empty"),
    )
    op.create_index("ix_service_account_grants_service_account_id", "service_account_grants", ["service_account_id"])
    op.create_index("ix_service_account_grants_tenant_id", "service_account_grants", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_service_account_grants_tenant_id", table_name="service_account_grants")
    op.drop_index("ix_service_account_grants_service_account_id", table_name="service_account_grants")
    op.drop_table("service_account_grants")
