"""login names unique ignoring case, timestamps required, indexes for the session clean-up

Revision ID: 010_signin_names_and_cleanup
Revises: 009_drop_redundant_indexes
Create Date: 2026-12-05

  * Global accounts: `identifier` and `username` become unique on lower(...) -- login ignores case, so two names
    differing only by case could not both sign in. The login query uses these indexes.
  * The 9 `created_at` / `updated_at` columns the models treat as required are made NOT NULL.
  * Two indexes on refresh_tokens for the clean-up job.

REFUSES to run, changing nothing, while global accounts share a login name ignoring case, or have an identifier
with outer spaces. It reports counts only; the accounts have to be sorted out by a person.

One transaction, plain CREATE INDEX: these tables are small (staff accounts and their sessions). lock_timeout makes
the migration give up instead of queueing logins behind it. Older application code runs unchanged on this schema.
"""
from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "010_signin_names_and_cleanup"
down_revision = "009_drop_redundant_indexes"
branch_labels = None
depends_on = None

TIMESTAMPS = {
    "users": ("created_at", "updated_at"),
    "refresh_tokens": ("created_at",),
    "service_accounts": ("created_at", "updated_at"),
    "tenant_memberships": ("created_at", "updated_at"),
    "tenant_namespaces": ("created_at", "updated_at"),
}

_SHARED_NAMES = (
    "SELECT count(*) FROM (SELECT 1 FROM users WHERE tenant_id IS NULL AND {column} IS NOT NULL "
    "GROUP BY lower({column}) HAVING count(*) > 1) shared"
)
_PADDED_IDENTIFIERS = "SELECT count(*) FROM users WHERE tenant_id IS NULL AND identifier <> btrim(identifier)"


def _check_existing_names() -> None:
    bind = op.get_bind()
    problems = []
    for column in ("identifier", "username"):
        count = bind.execute(text(_SHARED_NAMES.format(column=column))).scalar_one()
        if count:
            problems.append(f"{count} {column} value(s) used by more than one global account ignoring case")
    padded = bind.execute(text(_PADDED_IDENTIFIERS)).scalar_one()
    if padded:
        problems.append(f"{padded} global account(s) with spaces around the identifier")
    if problems:
        raise RuntimeError("REFUSED: " + "; ".join(problems) + ". Correct these accounts, then migrate again.")


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    _check_existing_names()

    # New guards first, then drop the case-sensitive ones.
    for column in ("identifier", "username"):
        op.create_index(
            f"uq_users_{column}_global_ci", "users", [text(f"lower({column})")], unique=True,
            postgresql_where=text("tenant_id IS NULL"),
        )
        op.drop_index(f"uq_users_{column}_global", table_name="users")

    for table, columns in TIMESTAMPS.items():
        for column in columns:
            fallback = "coalesce(created_at, now())" if column == "updated_at" else "now()"
            op.execute(f"UPDATE {table} SET {column} = {fallback} WHERE {column} IS NULL")
            op.alter_column(table, column, nullable=False)

    op.create_index("ix_refresh_tokens_expires_at", "refresh_tokens", ["expires_at"])
    op.create_index(
        "ix_refresh_tokens_replay_expiry", "refresh_tokens", ["replay_expires_at"],
        postgresql_where=text("replay_ciphertext IS NOT NULL"),
    )


def downgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.drop_index("ix_refresh_tokens_replay_expiry", table_name="refresh_tokens")
    op.drop_index("ix_refresh_tokens_expires_at", table_name="refresh_tokens")
    for table, columns in TIMESTAMPS.items():
        for column in columns:
            op.alter_column(table, column, nullable=True)
    for column in ("identifier", "username"):
        op.create_index(
            f"uq_users_{column}_global", "users", [column], unique=True,
            postgresql_where=text("tenant_id IS NULL"),
        )
        op.drop_index(f"uq_users_{column}_global_ci", table_name="users")
