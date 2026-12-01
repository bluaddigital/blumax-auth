"""drop 2 indexes that another index of the same table already serves (database audit, table hygiene)

Revision ID: 009_drop_redundant_indexes
Revises: 008_may_manage_grants
Create Date: 2026-12-01

Each is a plain (non-unique) btree whose columns are the first columns of another, non-partial index on the same table, so
every query it could answer the other answers too; it was only an extra write on every insert and update.

An index is dropped only when its covering index is present and valid in this database -- otherwise it is kept and logged.
CONCURRENTLY in an autocommit block, so Auth keeps writing. Downgrade rebuilds them.
"""
from __future__ import annotations

import logging

from alembic import op
from sqlalchemy import text

revision = "009_drop_redundant_indexes"
down_revision = "008_may_manage_grants"
branch_labels = None
depends_on = None

_log = logging.getLogger("alembic.runtime.migration")

# (redundant index, table, its columns, the index that covers it)
REDUNDANT = (
    ("ix_service_account_grants_service_account_id", "service_account_grants",
     "service_account_id", "uq_service_account_grants_account_audience_tenant"),
    ("ix_tenant_memberships_user_id", "tenant_memberships",
     "user_id", "uq_tenant_memberships_user_tenant"),
)

_COVER_IS_USABLE = text(
    "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
    "WHERE c.relname = :cover AND i.indrelid = to_regclass(:table) AND i.indisvalid AND i.indpred IS NULL"
)


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("SET statement_timeout = 0")
        for name, table, _columns, cover in REDUNDANT:
            if op.get_bind().execute(_COVER_IS_USABLE, {"cover": cover, "table": table}).first() is None:
                _log.warning("keeping %s: covering index %s is missing or invalid on %s", name, cover, table)
                continue
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {name}")


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("SET statement_timeout = 0")
        for name, table, columns, _cover in REDUNDANT:
            op.execute(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON {table} ({columns})")
