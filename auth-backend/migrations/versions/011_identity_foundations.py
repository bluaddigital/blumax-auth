"""sessions, security record, invitations, outgoing events, tenant directory fields

Revision ID: 011_identity_foundations
Revises: 010_signin_names_and_cleanup
Create Date: 2026-12-05

Adds only: new tables, new columns with defaults, and `users.hashed_password` allows NULL (an invited account has no
password yet). Older application code runs unchanged on this schema.

`refresh_tokens.session_id` stays NULL for tokens issued before; each gets its session when next refreshed.

Downgrade refuses while an account without a password exists, and DELETES sessions, invitations, events and the
security record.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "011_identity_foundations"
down_revision = "010_signin_names_and_cleanup"
branch_labels = None
depends_on = None

END_REASONS = "'logout', 'admin', 'password_changed', 'account_disabled', 'reuse_detected', 'expired'"


def _uuid(name: str, **kw) -> sa.Column:
    return sa.Column(name, postgresql.UUID(as_uuid=True), **kw)


def _time(name: str, *, now: bool = False, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable, server_default=sa.func.now() if now else None)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")

    op.add_column("tenant_namespaces", sa.Column("name", sa.String(255), nullable=True))
    op.add_column("tenant_namespaces", sa.Column("status", sa.String(16), nullable=False, server_default="active"))
    op.add_column("tenant_namespaces", sa.Column("source_version", sa.BigInteger, nullable=False, server_default="0"))
    op.create_check_constraint(
        "ck_tenant_namespaces_status", "tenant_namespaces", "status IN ('active', 'suspended', 'closed')",
    )

    op.alter_column("users", "hashed_password", nullable=True)
    op.add_column("users", sa.Column("version", sa.BigInteger, nullable=False, server_default="1"))
    op.add_column(
        "service_accounts",
        sa.Column("may_provision_tenants", sa.Boolean, nullable=False, server_default=sa.false()),
    )

    op.create_table(
        "sessions",
        _uuid("id", primary_key=True),
        _uuid("user_id", nullable=False),
        _time("auth_time"),
        sa.Column("amr", postgresql.ARRAY(sa.String(16)), nullable=False),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(500), nullable=True),
        _time("created_at", now=True),
        _time("last_seen_at", now=True),
        _time("absolute_expires_at"),
        _time("ended_at", nullable=True),
        sa.Column("end_reason", sa.String(32), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.CheckConstraint(f"end_reason IN ({END_REASONS})", name="ck_sessions_end_reason"),
        sa.CheckConstraint("(ended_at IS NULL) = (end_reason IS NULL)", name="ck_sessions_ended_with_reason"),
    )
    op.create_index("ix_sessions_user_open", "sessions", ["user_id"], postgresql_where=sa.text("ended_at IS NULL"))
    op.create_index("ix_sessions_absolute_expires_at", "sessions", ["absolute_expires_at"])

    op.add_column("refresh_tokens", _uuid("session_id", nullable=True))
    op.create_foreign_key(
        "refresh_tokens_session_id_fkey", "refresh_tokens", "sessions", ["session_id"], ["id"], ondelete="CASCADE",
    )
    op.create_index("ix_refresh_tokens_session_id", "refresh_tokens", ["session_id"])

    op.create_table(
        "security_events",
        sa.Column("id", sa.BigInteger, sa.Identity(always=True), primary_key=True),
        _time("occurred_at", now=True),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("outcome", sa.String(10), nullable=False),
        _uuid("tenant_id", nullable=True),
        _uuid("subject_user_id", nullable=True),
        sa.Column("actor_type", sa.String(10), nullable=False),
        _uuid("actor_id", nullable=True),
        _uuid("session_id", nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(500), nullable=True),
        sa.Column("details", postgresql.JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.CheckConstraint("outcome IN ('success', 'failure', 'blocked')", name="ck_security_events_outcome"),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service', 'system', 'anonymous')", name="ck_security_events_actor_type",
        ),
    )
    op.create_index("ix_security_events_tenant_time", "security_events", ["tenant_id", sa.text("occurred_at DESC")])
    op.create_index(
        "ix_security_events_subject_time", "security_events", ["subject_user_id", sa.text("occurred_at DESC")],
    )
    op.create_index("ix_security_events_time", "security_events", ["occurred_at"])
    op.execute(
        """
        CREATE OR REPLACE FUNCTION security_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'security_events is append only';
        END
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER security_events_no_change BEFORE UPDATE OR DELETE ON security_events "
        "FOR EACH ROW EXECUTE FUNCTION security_events_append_only()"
    )
    op.execute(
        "CREATE TRIGGER security_events_no_truncate BEFORE TRUNCATE ON security_events "
        "FOR EACH STATEMENT EXECUTE FUNCTION security_events_append_only()"
    )

    op.create_table(
        "invitations",
        _uuid("id", primary_key=True),
        _uuid("tenant_id", nullable=False),
        _uuid("user_id", nullable=False),
        sa.Column("purpose", sa.String(16), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        _time("expires_at"),
        _time("accepted_at", nullable=True),
        _time("revoked_at", nullable=True),
        _uuid("created_by_user_id", nullable=True),
        _uuid("created_by_service_id", nullable=True),
        _time("created_at", now=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant_namespaces.tenant_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("token_hash", name="invitations_token_hash_key"),
        sa.CheckConstraint("purpose IN ('invite', 'reset')", name="ck_invitations_purpose"),
        sa.CheckConstraint(
            "(created_by_user_id IS NULL) <> (created_by_service_id IS NULL)", name="ck_invitations_one_creator",
        ),
    )
    op.create_index(
        "uq_invitations_open_per_user", "invitations", ["user_id"], unique=True,
        postgresql_where=sa.text("accepted_at IS NULL AND revoked_at IS NULL"),
    )
    op.create_index("ix_invitations_tenant", "invitations", ["tenant_id"])
    op.create_index("ix_invitations_expires_at", "invitations", ["expires_at"])

    op.create_table(
        "outbox_events",
        _uuid("event_id", primary_key=True),
        _uuid("tenant_id", nullable=True),
        sa.Column("aggregate_type", sa.String(32), nullable=False),
        _uuid("aggregate_id", nullable=False),
        sa.Column("aggregate_version", sa.BigInteger, nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("schema_version", sa.Integer, nullable=False),
        sa.Column("idempotency_key", sa.String(200), nullable=False),
        sa.Column("payload", postgresql.JSONB, nullable=False),
        _time("occurred_at", now=True),
        _time("published_at", nullable=True),
        sa.Column("attempts", sa.Integer, nullable=False, server_default=sa.text("0")),
        _time("next_attempt_at", now=True),
        sa.Column("last_error", sa.String(500), nullable=True),
        sa.UniqueConstraint("idempotency_key", name="outbox_events_idempotency_key_key"),
    )
    op.create_index(
        "ix_outbox_events_unpublished", "outbox_events", ["next_attempt_at"],
        postgresql_where=sa.text("published_at IS NULL"),
    )

    op.create_table(
        "processed_events",
        sa.Column("producer", sa.String(64), primary_key=True),
        _uuid("event_id", primary_key=True),
        _uuid("tenant_id", nullable=True),
        _uuid("aggregate_id", nullable=False),
        _time("processed_at", now=True),
    )
    op.create_index("ix_processed_events_processed_at", "processed_events", ["processed_at"])


def downgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    without = op.get_bind().execute(sa.text("SELECT count(*) FROM users WHERE hashed_password IS NULL")).scalar_one()
    if without:
        raise RuntimeError(f"REFUSED: {without} account(s) have no password yet; older code requires one.")
    op.drop_table("processed_events")
    op.drop_table("outbox_events")
    op.drop_table("invitations")
    op.drop_table("security_events")
    op.execute("DROP FUNCTION IF EXISTS security_events_append_only()")
    op.drop_index("ix_refresh_tokens_session_id", table_name="refresh_tokens")
    op.drop_constraint("refresh_tokens_session_id_fkey", "refresh_tokens", type_="foreignkey")
    op.drop_column("refresh_tokens", "session_id")
    op.drop_table("sessions")
    op.drop_column("service_accounts", "may_provision_tenants")
    op.drop_column("users", "version")
    op.alter_column("users", "hashed_password", nullable=False)
    op.drop_constraint("ck_tenant_namespaces_status", "tenant_namespaces", type_="check")
    for column in ("source_version", "status", "name"):
        op.drop_column("tenant_namespaces", column)
