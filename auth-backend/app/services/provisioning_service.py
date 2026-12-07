"""Bringing an organisation and its people into Auth without Core: the tenant directory, invitations and
administrator resets. Called by the control plane (a service account with `may_provision_tenants`); the person
sets their own password through the invitation.

Auth holds entry to a tenant only. `first_administrator` is passed on in the outgoing event for the products to act
on; Auth gives no role.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import structlog
from redis.asyncio import Redis
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.password_rules import PasswordRejected
from app.core.security import hash_password_async
from app.core.session_revocation import revoke_user_sessions
from app.models.invitation import Invitation
from app.models.outbox import OutboxEvent, ProcessedEvent
from app.models.service_account import ServiceAccount
from app.models.tenant_namespace import TenantNamespace, normalize_slug
from app.models.user import User, normalize_identifier
from app.services import mfa_service, records, session_service
from app.services.identity_service import (
    DuplicateIdentifierError,
    IdentityError,
    TenantScopedIdentityDisabledError,
    username_in_use,
    valid_new_username,
)

logger = structlog.get_logger(__name__)

TENANT_CODE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


class ProvisioningError(Exception):
    """The request is wrong."""


class ProvisioningConflict(ProvisioningError):
    """The request clashes with what Auth already holds."""


class NotFound(ProvisioningError):
    pass


class InvalidInvitation(Exception):
    """One answer for unknown, used, withdrawn and expired tokens."""


class WeakPassword(Exception):
    pass


@dataclass(frozen=True)
class Issued:
    user_id: uuid.UUID
    token: str | None
    expires_at: datetime | None
    already_processed: bool = False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def get_tenant(db: AsyncSession, tenant_id: uuid.UUID) -> TenantNamespace:
    row = await db.get(TenantNamespace, tenant_id)
    if row is None:
        raise NotFound("tenant is not in the directory")
    return row


async def save_tenant(
    db: AsyncSession, *, tenant_id: uuid.UUID, code: str, name: str, status: str, version: int,
    caller: ServiceAccount, require_second_factor: bool | None = None,
) -> TenantNamespace:
    """Create or replace one directory entry. `version` is the writer's: an older one is refused, the same one with
    the same content changes nothing."""
    code, name = normalize_slug(code), name.strip()
    if not TENANT_CODE.match(code):
        raise ProvisioningError("code: lower-case letters, digits and hyphens, at most 63")
    if not name:
        raise ProvisioningError("name must not be blank")
    row = await db.get(TenantNamespace, tenant_id, with_for_update=True, populate_existing=True)
    if row is not None:
        if version < row.source_version:
            raise ProvisioningConflict("a newer version of this tenant is already stored")
        if version == row.source_version:
            if (row.slug, row.name, row.status) == (code, name, status) and (
                require_second_factor is None or require_second_factor == row.require_second_factor
            ):
                return row
            raise ProvisioningConflict("this version is already stored with different content")
    owner = (
        await db.execute(select(TenantNamespace.tenant_id).where(TenantNamespace.slug == code))
    ).scalar_one_or_none()
    if owner is not None and owner != tenant_id:
        raise ProvisioningConflict("the code belongs to another tenant")
    if row is None:
        row = TenantNamespace(tenant_id=tenant_id, slug=code)
        db.add(row)
    row.slug, row.name, row.status, row.source_version = code, name, status, version
    if require_second_factor is not None:
        row.require_second_factor = require_second_factor
    records.record(
        db, "tenant_saved", tenant_id=tenant_id, actor_type="service", actor_id=caller.id,
        status=status, version=version,
    )
    db.add(OutboxEvent(
        tenant_id=tenant_id, aggregate_type="tenant", aggregate_id=tenant_id, aggregate_version=version,
        event_type="tenant.saved", schema_version=1, idempotency_key=f"tenant:{tenant_id}:{version}",
        payload={"tenant_id": str(tenant_id), "status": status},
    ))
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise ProvisioningConflict("another request saved this tenant or code first") from exc
    await db.refresh(row)
    return row


async def _open_tenant(db: AsyncSession, tenant_id: uuid.UUID) -> TenantNamespace:
    row = await get_tenant(db, tenant_id)
    if row.status != "active":
        raise ProvisioningConflict("the tenant is not active")
    return row


def _new_invitation(db: AsyncSession, *, user: User, purpose: str, caller: ServiceAccount) -> tuple[str, datetime]:
    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(UTC) + timedelta(hours=settings.INVITATION_TTL_HOURS)
    db.add(Invitation(
        tenant_id=user.tenant_id, user_id=user.id, purpose=purpose, token_hash=_token_hash(token),
        expires_at=expires_at, created_by_service_id=caller.id,
    ))
    records.record(
        db, "invitation_created", user=user, actor_type="service", actor_id=caller.id, purpose=purpose,
    )
    return token, expires_at


async def invite(
    db: AsyncSession, *, tenant_id: uuid.UUID, request_id: uuid.UUID, email: str, username: str,
    first_administrator: bool, caller: ServiceAccount,
) -> Issued:
    """A new account in one tenant, without a password, and the invitation that lets its owner set one. Repeating a
    `request_id` creates nothing; the token is not repeated (only its hash is kept) -- ask for a new invitation."""
    if not settings.tenant_scoped_identity_enabled:
        raise TenantScopedIdentityDisabledError("tenant-scoped identities are disabled (TENANT_SCOPED_IDENTITY_MODE=off)")
    await _open_tenant(db, tenant_id)
    done = await db.get(ProcessedEvent, (caller.name, request_id))
    if done is not None:
        if done.tenant_id != tenant_id:
            raise ProvisioningConflict("request_id was used for another tenant")
        return Issued(user_id=done.aggregate_id, token=None, expires_at=None, already_processed=True)

    address = normalize_identifier(email)
    if address.count("@") != 1 or any(c.isspace() for c in address) or address.startswith("@") or address.endswith("@"):
        raise ProvisioningError("email is not an e-mail address")
    try:
        short = valid_new_username(username)
    except IdentityError as exc:
        raise ProvisioningError(str(exc)) from exc
    # The username is the login name and is unique across the platform; the e-mail only inside this organisation.
    if await username_in_use(db, short):
        raise ProvisioningConflict("username already exists")
    same_email = (
        await db.execute(select(User.id).where(User.tenant_id == tenant_id, User.identifier == address).limit(1))
    ).scalar_one_or_none()
    if same_email is not None:
        raise ProvisioningConflict("e-mail already exists in this organisation")

    user = User(
        id=uuid.uuid4(), tenant_id=tenant_id, identifier=address,
        username=username.strip(), username_normalized=short,
        hashed_password=None, is_active=True,
        # The first administrator of an organisation must use a second factor from the first sign-in.
        second_factor_required=bool(first_administrator),
    )
    db.add(user)
    try:
        await db.flush()
        token, expires_at = _new_invitation(db, user=user, purpose="invite", caller=caller)
        db.add(ProcessedEvent(producer=caller.name, event_id=request_id, tenant_id=tenant_id, aggregate_id=user.id))
        records.record(db, "account_created", user=user, actor_type="service", actor_id=caller.id)
        await records.account_event(db, "account.created", user.id, first_administrator=first_administrator or None)
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise ProvisioningConflict("another request created this account first") from exc
    return Issued(user_id=user.id, token=token, expires_at=expires_at)


async def reissue(db: AsyncSession, *, tenant_id: uuid.UUID, user_id: uuid.UUID, caller: ServiceAccount) -> Issued:
    """A new link for an account of THIS tenant: a fresh invitation if no password was ever set, otherwise a reset.
    Earlier open links stop working. An existing password keeps working until the link is used."""
    await _open_tenant(db, tenant_id)
    user = await db.get(User, user_id, with_for_update=True, populate_existing=True)
    if user is None or user.tenant_id != tenant_id:
        raise NotFound("no such account in this tenant")
    if not user.is_active:
        raise ProvisioningConflict("the account is disabled")
    await db.execute(
        update(Invitation)
        .where(Invitation.user_id == user_id, Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
    purpose = "invite" if user.hashed_password is None else "reset"
    token, expires_at = _new_invitation(db, user=user, purpose=purpose, caller=caller)
    await db.commit()
    return Issued(user_id=user_id, token=token, expires_at=expires_at)


async def set_second_factor_required(
    db: AsyncSession, *, tenant_id: uuid.UUID, user_id: uuid.UUID, required: bool, caller: ServiceAccount,
) -> User:
    """Requires (or stops requiring) a second factor of one account of THIS tenant, e.g. every administrator. Turning
    it on does not end sessions; the account sets one up at its next sign-in."""
    user = await db.get(User, user_id, with_for_update=True, populate_existing=True)
    if user is None or user.tenant_id != tenant_id:
        raise NotFound("no such account in this tenant")
    if user.second_factor_required != required:
        user.second_factor_required = required
        records.record(
            db, "second_factor_requirement_changed", user=user, actor_type="service", actor_id=caller.id,
            required=required,
        )
        await db.flush()
        await records.account_event(db, "account.second_factor_changed", user.id)
    await db.commit()
    return user


async def accept(db: AsyncSession, redis: Redis, *, token: str, password: str) -> None:
    now = datetime.now(UTC)
    row = (
        await db.execute(select(Invitation).where(Invitation.token_hash == _token_hash(token)).with_for_update())
    ).scalar_one_or_none()
    if row is None or row.accepted_at is not None or row.revoked_at is not None or row.expires_at <= now:
        raise InvalidInvitation("Invalid or expired invitation")
    user = await db.get(User, row.user_id, with_for_update=True, populate_existing=True)
    tenant = await db.get(TenantNamespace, row.tenant_id)
    if user is None or not user.is_active or user.tenant_id != row.tenant_id or tenant is None or tenant.status != "active":
        raise InvalidInvitation("Invalid or expired invitation")
    try:
        await mfa_service.require_acceptable_password(db, user, password)
    except PasswordRejected as exc:
        raise WeakPassword(str(exc)) from exc  # the invitation stays usable

    user.hashed_password = await hash_password_async(password)
    row.accepted_at = now
    if user.email_verified_at is None and user.identifier and "@" in user.identifier:
        # The invitation reached the person who now holds it; it is delivered to this address (control plane's duty).
        user.email_verified_at = now
    reset = row.purpose == "reset"
    if reset:
        await session_service.end_all(db, user.id, "password_changed")
    records.record(db, "invitation_accepted", user=user, purpose=row.purpose)
    await db.flush()
    await records.account_event(db, "account.password_changed" if reset else "account.activated", user.id)
    await db.commit()
    if reset:
        await revoke_user_sessions(redis, str(user.id))
    logger.info("invitation.accepted", user_id=str(user.id), purpose=row.purpose)


__all__ = [
    "DuplicateIdentifierError", "InvalidInvitation", "Issued", "NotFound", "ProvisioningConflict",
    "ProvisioningError", "TenantScopedIdentityDisabledError", "WeakPassword", "accept", "get_tenant", "invite",
    "reissue", "save_tenant", "set_second_factor_required",
]
