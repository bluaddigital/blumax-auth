"""oauth_clients: the products that sign in through Auth by OpenID Connect, and the session's client

Revision ID: 013_oauth_clients
Revises: 012_second_factor
Create Date: 2026-12-06

Adds one table and one nullable column; older application code runs unchanged. Downgrade DELETES the clients and the sessions' client link (they are re-created with
scripts/provision_oauth_client.py).
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "013_oauth_clients"
down_revision = "012_second_factor"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.create_table(
        "oauth_clients",
        sa.Column("client_id", sa.String(64), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("audience", sa.String(64), nullable=False),
        sa.Column("redirect_uris", postgresql.ARRAY(sa.Text), nullable=False),
        sa.Column("post_logout_redirect_uris", postgresql.ARRAY(sa.Text), nullable=False,
                  server_default=sa.text("'{}'::text[]")),
        sa.Column("status", sa.String(10), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("status IN ('active', 'disabled')", name="ck_oauth_clients_status"),
    )
    op.add_column("sessions", sa.Column("client_id", sa.String(64), sa.ForeignKey("oauth_clients.client_id"),
                                        nullable=True))


def downgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.drop_column("sessions", "client_id")
    op.drop_table("oauth_clients")
