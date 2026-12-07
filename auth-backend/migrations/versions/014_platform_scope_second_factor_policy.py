"""platform administrator scope, second-factor policy, confidential clients

Revision ID: 014_platform_scope_policy
Revises: 013_oauth_clients
Create Date: 2026-12-06

Adds columns with defaults (nobody is a platform administrator or required to use a second factor until set); older
application code runs unchanged. Downgrade drops them: **platform administrators become ordinary global accounts and
the requirements disappear**.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "014_platform_scope_policy"
down_revision = "013_oauth_clients"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    false = sa.text("false")
    op.add_column("users", sa.Column("is_platform_admin", sa.Boolean, nullable=False, server_default=false))
    op.add_column("users", sa.Column("second_factor_required", sa.Boolean, nullable=False, server_default=false))
    op.create_check_constraint("ck_users_platform_admin_no_tenant", "users", "NOT is_platform_admin OR tenant_id IS NULL")
    op.add_column("tenant_namespaces", sa.Column("require_second_factor", sa.Boolean, nullable=False, server_default=false))
    op.add_column("oauth_clients", sa.Column("kind", sa.String(10), nullable=False, server_default="tenant"))
    op.add_column("oauth_clients", sa.Column("secret_hash", sa.String(255), nullable=True))
    op.create_check_constraint("ck_oauth_clients_kind", "oauth_clients", "kind IN ('tenant', 'platform')")


def downgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.drop_constraint("ck_oauth_clients_kind", "oauth_clients", type_="check")
    op.drop_column("oauth_clients", "secret_hash")
    op.drop_column("oauth_clients", "kind")
    op.drop_column("tenant_namespaces", "require_second_factor")
    op.drop_constraint("ck_users_platform_admin_no_tenant", "users", type_="check")
    op.drop_column("users", "second_factor_required")
    op.drop_column("users", "is_platform_admin")
