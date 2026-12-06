"""Authenticated identity-management operations -- the production-ready
replacement for scripts/create_dev_user.py's dev-only bootstrap.

Deliberately thin, per ARCHITECTURE.md's own boundary: this module knows
"who exists and whether they're active," nothing about tenant/role/
facility/application-specific state. A caller that needs those creates its
own local record (e.g. Labs' LabUser) separately and links it to the id
this module returns.
"""
from __future__ import annotations

import re
import secrets
import uuid

import structlog
from redis.asyncio import Redis
from sqlalchemy import and_, func, or_, select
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


_NEW_USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")


def valid_new_username(username: str | None) -> str:
    """The normalized username of a NEW account of an organisation: required, 3 to 64 plain characters (so the
    database's lower() and Python's agree, and look-alike characters cannot be used to copy a name)."""
    value = normalize_username(username)
    if value is None:
        raise IdentityError("username is required")
    if not _NEW_USERNAME.match(value):
        raise IdentityError(
            "username: 3 to 64 letters, digits, dots, hyphens or underscores, starting with a letter or digit"
        )
    return value


async def username_in_use(db: AsyncSession, name: str) -> bool:
    """Whether this login name (already normalized) is taken: it is the username of ANY account, in any organisation,
    or the identifier of a global account (those sign in by it, so the name would be ambiguous)."""
    taken = await db.execute(
        select(User.id).where(
            or_(User.username_normalized == name, and_(User.tenant_id.is_(None), func.lower(User.identifier) == name))
        ).limit(1)
    )
    return taken.scalar_one_or_none() is not None


async def _free_global_names(
    db: AsyncSession, identifier: str, username: str | None,
) -> tuple[str, str | None]:
    """The names a new global account will be stored under, or DuplicateIdentifierError. Login ignores case and
    accepts either name: the username must be free platform-wide, and the identifier may not match a global
    account's identifier or anyone's username."""
    identifier = normalize_identifier(identifier)
    if not identifier:
        raise IdentityError("identifier must not be blank")
    username = (username or "").strip() or None
    if username is not None and await username_in_use(db, normalize_username(username)):
        raise DuplicateIdentifierError(f"username already exists: {username!r}")
    if await username_in_use(db, identifier):
        raise DuplicateIdentifierError(f"identifier already exists: {identifier!r}")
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
    """An account of exactly one organisation (owner decision 2026-12-06). The username -- required -- is unique across
    the whole platform; the e-mail (`identifier`) is unique only inside the organisation, so the same person may hold
    accounts in several organisations, each linked to nothing else (not by e-mail, username or phone)."""
    if not settings.tenant_scoped_identity_enabled:
        raise TenantScopedIdentityDisabledError(
            "tenant-scoped identities are disabled (TENANT_SCOPED_IDENTITY_MODE=off)"
        )
    norm_identifier = normalize_identifier(identifier)
    if not norm_identifier:
        raise IdentityError("identifier must not be blank")
    norm_username = valid_new_username(username)
    if await username_in_use(db, norm_username):
        raise DuplicateIdentifierError("username already exists")
    same_email = (
        await db.execute(
            select(User.id).where(User.tenant_id == tenant_id, User.identifier == norm_identifier).limit(1)
        )
    ).scalar_one_or_none()
    if same_email is not None:
        raise DuplicateIdentifierError("e-mail already exists in this organisation")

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
        username=username.strip(), username_normalized=norm_username,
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
    if user is None or user.is_platform_admin:
        # A platform administrator is managed by the operator only: this API (a service credential) can neither read
        # it nor set its password, state or second factor, which would be a way into the platform scope.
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
