"""The identity record. Deliberately minimal -- see ARCHITECTURE.md: this
table answers "who is this user" only. No role, no organization, no
facility -- those stay in each application's own database, keyed by this
row's `id` (the `sub` claim), exactly like Core's existing `core_user_id`
reference pattern already used by Pharmacy/Labs.

Accounts and names (owner decision 2026-12-06, replacing the 2026-12-05 per-organisation rule):

  - Every account belongs to exactly one organisation (`tenant_id`). Rows with tenant_id IS NULL are GLOBAL
    (legacy) accounts mirrored from Core or created through the identity API; they stay until their data is moved.
  - `username` is the login name and is unique across the WHOLE platform, ignoring case and outer spaces
    (`username_normalized`, kept by a trigger, carries the unique index). Two organisations cannot both have a "ravi".
  - `identifier` is the e-mail address (or, for a legacy account, its old login name). It is unique per tenant only:
    the same e-mail may belong to accounts in several organisations. For an account that has a tenant it is NOT a
    login name -- sign-in and password recovery start from the username. A legacy global account may still sign
    in by its identifier until it has a username.
  - Sign-in never takes the organisation from the request: the account carries it.

`tenant_id` is the platform tenant UUID (the cross-service contract field);
it is not a membership -- what the account may do in each product is owned
by that product, not by Auth.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    DDL,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    String,
    event,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def normalize_username(username: str | None) -> str | None:
    """Trim + lowercase -- the same policy login has always applied to
    `username` (case-insensitive match) and user_sync applies to
    `identifier`. None/blank -> None."""
    if username is None:
        return None
    value = username.strip().lower()
    return value or None


def normalize_identifier(identifier: str) -> str:
    return identifier.strip().lower()


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        # A platform administrator is a platform-level scope: it has no organisation, so it can never be an ordinary
        # tenant account (owner decision 2026-12-06).
        CheckConstraint("NOT is_platform_admin OR tenant_id IS NULL", name="ck_users_platform_admin_no_tenant"),
        # The login name: one per platform, whatever the organisation. Not (tenant_id, username).
        Index(
            "uq_users_username_normalized", "username_normalized", unique=True,
            postgresql_where=text("username_normalized IS NOT NULL"),
        ),
        # Legacy global accounts sign in by identifier too, so it is unique among them, ignoring case.
        Index(
            "uq_users_identifier_global_ci", text("lower(identifier)"), unique=True,
            postgresql_where=text("tenant_id IS NULL"),
        ),
        # The e-mail of an account with a tenant is unique inside that tenant only.
        Index(
            "uq_users_tenant_identifier", "tenant_id", "identifier", unique=True,
            postgresql_where=text("tenant_id IS NOT NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # NULL = global legacy account; set = account belongs to exactly this
    # tenant's staff identity namespace (see module docstring).
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True, index=True)
    identifier: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    # Second, optional login identifier (Core's own `username` column) --
    # see migrations/versions/003_username.py for why `identifier` alone
    # isn't enough. Nullable: not every identity has a known username.
    username: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    # lower(btrim(username)), set by the database (trigger users_username_normalized), so no code version can leave it
    # out of step -- the platform-wide uniqueness key.
    username_normalized: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # When the person proved they control `identifier` (by the code sent to it, or by accepting an invitation sent to
    # it). Password recovery is sent only to a verified address; NULL = never verified.
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # NULL only for an invited account that has not set a password yet.
    hashed_password: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Platform-level scope: signs in only through a platform client, token carries `adm` and no `tid`. Always needs a
    # second factor. Created by scripts/create_platform_admin.py, never through the tenant APIs.
    is_platform_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=text("false"))
    # This account must use a second factor (set for first administrators; the tenant's policy can require it of all).
    second_factor_required: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false"),
    )
    # Raised with every outgoing event about this account (outbox aggregate_version).
    version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1, server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    @property
    def is_tenant_scoped(self) -> bool:
        return self.tenant_id is not None


# One definition for the migration and for a schema built from the models (the tests).
USERNAME_FUNCTION = """
CREATE OR REPLACE FUNCTION users_set_username_normalized() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.username_normalized := nullif(lower(btrim(NEW.username)), '');
    RETURN NEW;
END
$$
"""
USERNAME_TRIGGER = (
    "CREATE TRIGGER users_username_normalized BEFORE INSERT OR UPDATE ON users "
    "FOR EACH ROW EXECUTE FUNCTION users_set_username_normalized()"
)
for _statement in (USERNAME_FUNCTION, USERNAME_TRIGGER):
    event.listen(User.__table__, "after_create", DDL(_statement))
