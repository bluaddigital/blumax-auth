"""Keeps this service's own `users` table in sync with Core's, driven by
Core's blumax_auth_user_sync_relay.py (user.created / user.password_changed).
See app/schemas/internal.py's own docstring for the two event shapes this
single upsert handles.
"""
from __future__ import annotations

import uuid

import structlog
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.session_revocation import revoke_user_sessions
from app.models.user import User, normalize_username
from app.services import records, session_service

logger = structlog.get_logger(__name__)


class UserSyncConflictError(Exception):
    """The identifier belongs to a DIFFERENT existing user_id -- never
    auto-resolved, same posture as migrate_core_user.py's own ConflictRow
    handling. The relay's own _TERMINAL_STATUS_CODES treats this as
    terminal (409), not retried."""


def _normalize_identifier(identifier: str) -> str:
    """Same policy as scripts/migrate_core_user.py's normalize_identifier
    -- trim, lowercase, nothing more aggressive. Kept in sync deliberately;
    duplicated rather than imported from a script module."""
    return identifier.strip().lower()


async def sync_user_from_core(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    identifier: str | None,
    username: str | None,
    hashed_password: str,
    is_active: bool | None,
    redis: Redis | None = None,
) -> None:
    """Upsert by user_id -- Core's own id is preserved exactly (see
    migrate_core_user.py's module docstring for why this matters: every
    consumer link column that keys on core_user_id depends on it).

    A user.password_changed event sends only user_id + hashed_password
    (identifier/username/is_active are None) -- those fields are left
    untouched on an existing row, and a password-changed event for a
    user_id this table has never seen is a no-op (there is nothing to
    create from a bare password alone; the next user.created-shaped sync,
    if one ever arrives, creates it properly).

    Deactivation (`is_active=False`, audit D-6): the user's refresh rows are revoked in the same transaction as
    the flag, and the Redis marker is written afterwards so access tokens already issued stop working. This runs
    on EVERY event that carries is_active=False, not only on the True->False transition, so a relay retry after a
    failed marker write repairs the marker (both steps are idempotent). `redis` is optional only so older callers
    keep working; without it the refresh rows are still revoked and an error is logged for the missing marker."""
    try:
        await _apply_core_user(
            db, user_id=user_id, identifier=identifier, username=username,
            hashed_password=hashed_password, is_active=is_active, redis=redis,
        )
    except IntegrityError as exc:
        await db.rollback()
        # Only a clash of login names is the relay's terminal 409; anything else (e.g. two deliveries of the same
        # new user racing) stays an error the relay retries.
        if not any(name in str(exc.orig) for name in ("uq_users_identifier_global_ci", "uq_users_username_normalized")):
            raise
        raise UserSyncConflictError("identifier or username already belongs to a different user_id") from exc


async def _apply_core_user(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    identifier: str | None,
    username: str | None,
    hashed_password: str,
    is_active: bool | None,
    redis: Redis | None,
) -> None:
    existing = await db.get(User, user_id)

    if existing is not None and existing.is_platform_admin:
        # A platform administrator is owned by Auth alone (created by the operator script); a copy from Core must
        # never change its password, name or state.
        raise UserSyncConflictError("user_id belongs to a platform administrator; Core sync may not modify it")

    if existing is not None and existing.tenant_id is not None:
        # Core's push only ever mirrors GLOBAL (legacy) accounts. A
        # tenant-scoped account (2026-11-28) is owned by its tenant's
        # namespace in this service and is never rewritten by Core.
        raise UserSyncConflictError("user_id belongs to a tenant-scoped account; Core sync may not modify it")

    if existing is None:
        if identifier is None:
            return
        user = User(
            id=user_id, identifier=_normalize_identifier(identifier),
            username=username, username_normalized=normalize_username(username),
            hashed_password=hashed_password,
            is_active=is_active if is_active is not None else True,
        )
        db.add(user)
        await db.flush()
        records.record(db, "account_created", user=user, actor_type="system", source="core_sync")
        await records.account_event(db, "account.created", user_id)
        await db.commit()
        return

    if identifier is not None:
        normalized = _normalize_identifier(identifier)
        if normalized != existing.identifier:
            conflict = (
                await db.execute(select(User).where(
                    func.lower(User.identifier) == func.lower(normalized), User.tenant_id.is_(None),
                ))
            ).scalar_one_or_none()
            if conflict is not None and conflict.id != user_id:
                raise UserSyncConflictError(
                    f"identifier {normalized!r} already belongs to a different user_id"
                )
            existing.identifier = normalized
        existing.username = username
        existing.username_normalized = normalize_username(username)
    # user.password_changed: Core sends only user_id + hashed_password, so a bare event (no identifier/username/
    # is_active) IS a password change; a changed hash on any event is one too. Like deactivation it runs on every
    # such event (a relay retry after a failed marker write repairs it).
    new_hash = hashed_password != existing.hashed_password
    was_active = existing.is_active
    password_changed = new_hash or (
        identifier is None and username is None and is_active is None
    )
    existing.hashed_password = hashed_password
    if is_active is not None:
        existing.is_active = is_active
    deactivating = is_active is False
    ending_sessions = deactivating or password_changed
    if ending_sessions:
        await session_service.end_all(db, user_id, "account_disabled" if deactivating else "password_changed")
    changes = []
    if new_hash:
        changes.append("password_changed")
    if existing.is_active != was_active:
        changes.append("enabled" if existing.is_active else "disabled")
    for change in changes:
        records.record(db, f"account_{change}", user=existing, actor_type="system", source="core_sync")
        await db.flush()
        await records.account_event(db, f"account.{change}", user_id)
    await db.commit()
    if ending_sessions:
        reason = "deactivated" if deactivating else "password_changed"
        if redis is None:
            logger.error("user_sync.session_marker_not_written", user_id=str(user_id), reason="no_redis", cause=reason)
        else:
            await revoke_user_sessions(redis, str(user_id))
        logger.info(f"user_sync.{reason}", user_id=str(user_id))
