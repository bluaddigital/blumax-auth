"""Authenticated identity-management operations -- the production-ready
replacement for scripts/create_dev_user.py's dev-only bootstrap.

Deliberately thin, per ARCHITECTURE.md's own boundary: this module knows
"who exists and whether they're active," nothing about tenant/role/
facility/application-specific state. A caller that needs those creates its
own local record (e.g. Labs' LabUser) separately and links it to the id
this module returns.
"""
from __future__ import annotations

import secrets
import uuid

import structlog
from redis.asyncio import Redis
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.password_rules import PasswordRejected, check_new_password
from app.core.security import hash_password_async
from app.core.session_revocation import revoke_user_sessions
from app.models.tenant_namespace import TenantNamespace, normalize_slug
from app.models.user import User, normalize_identifier, normalize_username
from app.services import mfa_service, records, session_service

logger = structlog.get_logger(__name__)


class IdentityError(Exception):
    pass


class DuplicateIdentifierError(IdentityError):
    pass


class IdentityNotFoundError(IdentityError):
    pass


class TenantSlugConflictError(IdentityError):
    pass


class TenantScopedIdentityDisabledError(IdentityError):
    pass


def _generate_temp_password() -> str:
    # URL-safe, long enough to be a strong one-time credential; never
    # logged, returned exactly once in the create-identity response.
    return secrets.token_urlsafe(18)


async def _free_global_names(
    db: AsyncSession, identifier: str, username: str | None,
) -> tuple[str, str | None]:
    """The names a new global account will be stored under, or DuplicateIdentifierError. Login ignores case and
    accepts either name, so neither may match EITHER login name of another global account."""
    identifier = normalize_identifier(identifier)
    if not identifier:
        raise IdentityError("identifier must not be blank")
    username = (username or "").strip() or None
    for label, value in (("identifier", identifier), ("username", username)):
        if value is None:
            continue
        name = func.lower(value)
        taken = await db.execute(
            select(User.id).where(
                User.tenant_id.is_(None),
                or_(func.lower(User.identifier) == name, func.lower(User.username) == name),
            ).limit(1)
        )
        if taken.scalar_one_or_none() is not None:
            raise DuplicateIdentifierError(f"{label} already exists: {value!r}")
    return identifier, username


async def _commit_new_identity(
    db: AsyncSession, user: User, *, actor_id: uuid.UUID | None, event_type: str = "account_created",
) -> None:
    """Writes a new account with its security record and its outgoing event."""
    try:
        db.add(user)
        await db.flush()
        records.record(db, event_type, user=user, actor_type="service" if actor_id else "system", actor_id=actor_id)
        await records.account_event(db, "account.created", user.id)
        await db.commit()
    except IntegrityError as exc:  # a concurrent create won the race on a unique index
        await db.rollback()
        raise DuplicateIdentifierError("identifier, username, id or tenant code already exists") from exc


async def tenant_name_taken(db: AsyncSession, tenant_id: uuid.UUID, names: set[str]) -> bool:
    """Whether any of these (normalized) login names is either login name of an account in this tenant."""
    clash = await db.execute(
        select(User.id).where(
            User.tenant_id == tenant_id,
            or_(func.lower(User.identifier).in_(names), User.username_normalized.in_(names)),
        ).limit(1)
    )
    return clash.scalar_one_or_none() is not None


async def create_identity(
    db: AsyncSession, *, identifier: str, password: str | None,
    username: str | None = None, created_user_id: uuid.UUID | None = None,
    tenant_id: uuid.UUID | None = None, tenant_slug: str | None = None,
) -> tuple[User, str | None]:
    if tenant_id is not None:
        return await _create_tenant_identity(
            db, tenant_id=tenant_id, tenant_slug=tenant_slug, identifier=identifier,
            password=password, username=username, created_user_id=created_user_id,
        )
    if tenant_slug is not None:
        raise IdentityError("tenant_slug requires tenant_id")

    identifier, username = await _free_global_names(db, identifier, username)

    temp_password = None
    if password is None:
        temp_password = _generate_temp_password()
        raw_password = temp_password
    else:
        raw_password = password

    user = User(
        id=uuid.uuid4(), identifier=identifier, username=username,
        username_normalized=normalize_username(username),
        hashed_password=await hash_password_async(raw_password), is_active=True,
    )
    await _commit_new_identity(db, user, actor_id=created_user_id)
    await db.refresh(user)
    logger.info("identity.created", user_id=str(user.id), created_by=str(created_user_id) if created_user_id else None)
    return user, temp_password


async def _register_tenant_slug(db: AsyncSession, *, tenant_id: uuid.UUID, tenant_slug: str) -> None:
    """Records the tenant's login slug (hospital code). Idempotent for the
    same pair; refuses to re-point a slug to another tenant or to rename a
    tenant's existing slug implicitly."""
    slug = normalize_slug(tenant_slug)
    if not slug:
        raise IdentityError("tenant_slug must not be blank")
    by_tenant = await db.get(TenantNamespace, tenant_id)
    if by_tenant is not None:
        if by_tenant.slug != slug:
            raise TenantSlugConflictError(
                f"tenant already registered with a different slug: {by_tenant.slug!r}"
            )
        return
    by_slug = (
        await db.execute(select(TenantNamespace).where(TenantNamespace.slug == slug))
    ).scalar_one_or_none()
    if by_slug is not None:
        raise TenantSlugConflictError(f"tenant slug already belongs to another tenant: {slug!r}")
    db.add(TenantNamespace(tenant_id=tenant_id, slug=slug))


async def _create_tenant_identity(
    db: AsyncSession, *, tenant_id: uuid.UUID, tenant_slug: str | None, identifier: str,
    password: str | None, username: str | None, created_user_id: uuid.UUID | None,
) -> tuple[User, str | None]:
    """A tenant-scoped account (owner decision 2026-11-28): unique only
    within `tenant_id`. The same identifier/username in another tenant is a
    separate account and is never looked at, let alone linked. Within the
    tenant, a login name may not collide with EITHER login column of
    another account (identifier "ravi" vs another account's username
    "ravi" would make login ambiguous)."""
    if not settings.tenant_scoped_identity_enabled:
        raise TenantScopedIdentityDisabledError(
            "tenant-scoped identities are disabled (TENANT_SCOPED_IDENTITY_MODE=off)"
        )
    norm_identifier = normalize_identifier(identifier)
    if not norm_identifier:
        raise IdentityError("identifier must not be blank")
    norm_username = normalize_username(username)
    names = {norm_identifier} | ({norm_username} if norm_username else set())
    if await tenant_name_taken(db, tenant_id, names):
        raise DuplicateIdentifierError("identifier or username already exists in this tenant")

    if tenant_slug is not None:
        await _register_tenant_slug(db, tenant_id=tenant_id, tenant_slug=tenant_slug)

    temp_password = None
    if password is None:
        temp_password = _generate_temp_password()
        raw_password = temp_password
    else:
        raw_password = password
        try:
            check_new_password(password, strict=True, context=(norm_identifier, norm_username, tenant_slug))
        except PasswordRejected as exc:
            raise IdentityError(str(exc)) from exc

    user = User(
        id=uuid.uuid4(), tenant_id=tenant_id, identifier=norm_identifier,
        username=username.strip() if username and username.strip() else None,
        username_normalized=norm_username,
        hashed_password=await hash_password_async(raw_password), is_active=True,
    )
    await _commit_new_identity(db, user, actor_id=created_user_id)
    await db.refresh(user)
    logger.info(
        "identity.created", user_id=str(user.id), tenant_id=str(tenant_id),
        created_by=str(created_user_id) if created_user_id else None,
    )
    return user, temp_password


async def create_identity_with_id(
    db: AsyncSession, *, user_id: uuid.UUID, identifier: str, hashed_password: str, is_active: bool,
    username: str | None = None,
) -> User:
    """Preserves an EXPLICITLY SUPPLIED id -- the one operation
    create_identity() above deliberately does not support, since a normal
    admin-created identity should always get a fresh, Blumax-Auth-
    generated id. This exists only for the identity-migration path (see
    scripts/migrate_core_user.py), where preserving an existing Core
    `users.id` as the new `sub` is the entire point (see docs/
    PHASE5_BLUMAX_AUTH_CAPABILITY_COMPLETION.md's identity-migration
    section). `hashed_password` is accepted pre-hashed (a byte-copy of an
    existing bcrypt hash), never re-hashed here."""
    identifier, username = await _free_global_names(db, identifier, username)

    user = User(
        id=user_id, identifier=identifier, username=username,
        username_normalized=normalize_username(username),
        hashed_password=hashed_password, is_active=is_active,
    )
    await _commit_new_identity(db, user, actor_id=None, event_type="account_migrated")
    await db.refresh(user)
    logger.info("identity.migrated", user_id=str(user.id))
    return user


async def get_identity(db: AsyncSession, user_id: uuid.UUID) -> User:
    user = await db.get(User, user_id)
    if user is None:
        raise IdentityNotFoundError(str(user_id))
    return user


async def _end_sessions_for_admin_action(db: AsyncSession, user_id: uuid.UUID, reason: str) -> None:
    """End the user's sessions in the caller's transaction (ADMIN_ACTIONS_END_REFRESH_SESSIONS)."""
    if settings.ADMIN_ACTIONS_END_REFRESH_SESSIONS:
        await session_service.end_all(db, user_id, reason)


async def set_active(
    db: AsyncSession, redis: Redis, *, user_id: uuid.UUID, is_active: bool, actor_id: uuid.UUID | None = None,
) -> User:
    user = await get_identity(db, user_id)
    changed = user.is_active != is_active
    user.is_active = is_active
    if not is_active:
        await _end_sessions_for_admin_action(db, user_id, "account_disabled")
    if changed:
        name = "enabled" if is_active else "disabled"
        records.record(
            db, f"account_{name}", user=user, actor_type="service" if actor_id else "system", actor_id=actor_id,
        )
        await db.flush()
        await records.account_event(db, f"account.{name}", user_id)
    await db.commit()
    if not is_active:
        # A deactivated identity must not keep a still-unexpired access
        # token working until natural expiry -- same reasoning as a
        # password change revoking existing sessions.
        await revoke_user_sessions(redis, str(user_id))
    logger.info("identity.active_changed", user_id=str(user_id), is_active=is_active)
    return user


async def admin_set_password(
    db: AsyncSession, redis: Redis, *, user_id: uuid.UUID, new_password: str, actor_id: uuid.UUID | None = None,
) -> None:
    user = await get_identity(db, user_id)
    try:
        await mfa_service.require_acceptable_password(db, user, new_password)
    except PasswordRejected as exc:
        raise IdentityError(str(exc)) from exc
    user.hashed_password = await hash_password_async(new_password)
    await _end_sessions_for_admin_action(db, user_id, "password_changed")
    records.record(
        db, "password_set_by_admin", user=user, actor_type="service" if actor_id else "system", actor_id=actor_id,
    )
    await db.flush()
    await records.account_event(db, "account.password_changed", user_id)
    await db.commit()
    await revoke_user_sessions(redis, str(user_id))
    logger.info("identity.password_admin_set", user_id=str(user_id))
