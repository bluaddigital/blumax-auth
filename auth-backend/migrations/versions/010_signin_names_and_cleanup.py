"""platform-wide login names, timestamps required, indexes for the session clean-up

Revision ID: 010_signin_names_and_cleanup
Revises: 009_drop_redundant_indexes
Create Date: 2026-12-05 (reworked 2026-12-06)

  * `username` is unique across the whole platform, ignoring case and outer spaces, whatever the organisation:
    one unique index on `username_normalized` alone. A trigger keeps that column equal to
    nullif(lower(btrim(username)), ''), so no application version can leave it out of step. The per-organisation
    index on (tenant_id, username_normalized) is dropped. Display names are not stored here and are not unique.
  * `identifier` (the e-mail, or a legacy login name) stays unique, ignoring case, among global accounts only; for an
    account with an organisation it is unique inside that organisation (index from revision 005), so the same
    e-mail may belong to accounts in several organisations.
  * The 9 `created_at` / `updated_at` columns the models treat as required are made NOT NULL.
  * Two indexes on refresh_tokens for the clean-up job.

REFUSES to run, changing nothing, while two accounts share a username ignoring case, a username equals the
identifier of a global account (login would be ambiguous), or a global identifier is used twice or has outer spaces.
It reports counts only; the accounts have to be sorted out by a person.

One transaction, plain CREATE INDEX: these tables are small (staff accounts and their sessions). lock_timeout makes
the migration give up instead of queueing logins behind it. Older application code runs unchanged on this schema.
"""
from __future__ import annotations

from alembic import op
from sqlalchemy import text

from app.models.user import USERNAME_FUNCTION, USERNAME_TRIGGER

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

_CHECKS = (
    ("username value(s) used by more than one account ignoring case",
     "SELECT count(*) FROM (SELECT 1 FROM users WHERE nullif(lower(btrim(username)), '') IS NOT NULL "
     "GROUP BY nullif(lower(btrim(username)), '') HAVING count(*) > 1) shared"),
    ("global identifier value(s) used by more than one global account ignoring case",
     "SELECT count(*) FROM (SELECT 1 FROM users WHERE tenant_id IS NULL "
     "GROUP BY lower(identifier) HAVING count(*) > 1) shared"),
    ("global account(s) with spaces around the identifier",
     "SELECT count(*) FROM users WHERE tenant_id IS NULL AND identifier <> btrim(identifier)"),
    ("username(s) equal to the identifier of another global account",
     "SELECT count(*) FROM users a JOIN users b ON a.id <> b.id AND a.tenant_id IS NULL "
     "AND lower(a.identifier) = nullif(lower(btrim(b.username)), '')"),
)


def _check_existing_names() -> None:
    bind = op.get_bind()
    problems = []
    for label, sql in _CHECKS:
        count = bind.execute(text(sql)).scalar_one()
        if count:
            problems.append(f"{count} {label}")
    if problems:
        raise RuntimeError("REFUSED: " + "; ".join(problems) + ". Correct these accounts, then migrate again.")


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    _check_existing_names()

    # The trigger first, then bring every row in step with it, then the guards; drop the older ones last.
    op.execute(USERNAME_FUNCTION)
    op.execute(USERNAME_TRIGGER)
    op.execute("UPDATE users SET username_normalized = nullif(lower(btrim(username)), '') "
               "WHERE username_normalized IS DISTINCT FROM nullif(lower(btrim(username)), '')")
    op.create_index(
        "uq_users_username_normalized", "users", ["username_normalized"], unique=True,
        postgresql_where=text("username_normalized IS NOT NULL"),
    )
    op.create_index(
        "uq_users_identifier_global_ci", "users", [text("lower(identifier)")], unique=True,
        postgresql_where=text("tenant_id IS NULL"),
    )
    op.drop_index("uq_users_identifier_global", table_name="users")
    op.drop_index("uq_users_username_global", table_name="users")
    op.drop_index("uq_users_tenant_username", table_name="users")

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
    op.create_index(
        "uq_users_identifier_global", "users", ["identifier"], unique=True, postgresql_where=text("tenant_id IS NULL"),
    )
    op.create_index(
        "uq_users_username_global", "users", ["username"], unique=True, postgresql_where=text("tenant_id IS NULL"),
    )
    op.create_index(
        "uq_users_tenant_username", "users", ["tenant_id", "username_normalized"], unique=True,
        postgresql_where=text("tenant_id IS NOT NULL AND username_normalized IS NOT NULL"),
    )
    op.drop_index("uq_users_identifier_global_ci", table_name="users")
    op.drop_index("uq_users_username_normalized", table_name="users")
    op.execute("DROP TRIGGER IF EXISTS users_username_normalized ON users")
    op.execute("DROP FUNCTION IF EXISTS users_set_username_normalized()")
