from __future__ import annotations

import uuid
from datetime import UTC, datetime

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    create_scoped_service_token,
    create_service_token,
    verify_password_constant_time_async,
)
from app.models.service_account import ServiceAccount
from app.models.service_account_grant import ServiceAccountGrant
from app.services import records

logger = structlog.get_logger(__name__)


class ServiceAuthenticationError(Exception):
    pass


class ServiceGrantError(Exception):
    """Authenticated, but not allowed this audience / tenant / action set. One generic message to the caller (no
    hint which part failed or whether a grant exists for another tenant); the precise reason is logged."""


async def _record_refusal(db: AsyncSession, account: ServiceAccount | None, reason: str, client_id: str) -> None:
    records.record(
        db, "service_sign_in", "failure", actor_type="service" if account is not None else "anonymous",
        actor_id=account.id if account is not None else None, reason=reason,
        name_digest=None if account is not None else records.name_digest(client_id),
    )
    await db.commit()


async def _authenticate(db: AsyncSession, *, client_id: str, client_secret: str) -> ServiceAccount:
    result = await db.execute(select(ServiceAccount).where(ServiceAccount.client_id == client_id))
    account = result.scalar_one_or_none()

    # Constant-work check regardless of whether `account` exists -- same
    # timing-side-channel closure as the human login path.
    secret_ok = await verify_password_constant_time_async(
        client_secret, account.client_secret_hash if account is not None else None
    )
    now = datetime.now(UTC)
    if secret_ok and account.secret_expires_at is not None and account.secret_expires_at <= now:
        secret_ok = False
    if (
        not secret_ok and account is not None and account.previous_secret_hash is not None
        and account.previous_secret_expires_at is not None and account.previous_secret_expires_at > now
    ):
        secret_ok = await verify_password_constant_time_async(client_secret, account.previous_secret_hash)

    if account is None or not secret_ok:
        logger.info("service_token.failed", client_id=client_id, reason="invalid_credentials")
        await _record_refusal(db, account, "invalid_credentials", client_id)
        raise ServiceAuthenticationError("Invalid credentials")

    if not account.is_active:
        logger.info("service_token.failed", client_id=client_id, reason="inactive")
        await _record_refusal(db, account, "inactive", client_id)
        raise ServiceAuthenticationError("Service account is deactivated")
    return account


async def issue_service_token(db: AsyncSession, *, client_id: str, client_secret: str) -> tuple[str, int]:
    account = await _authenticate(db, client_id=client_id, client_secret=client_secret)

    token, _ = create_service_token(service_account_id=account.id, name=account.name)
    account.last_authenticated_at = datetime.now(UTC)
    await db.commit()

    logger.info("service_token.success", service=account.name)
    return token, settings.SERVICE_TOKEN_EXPIRE_MINUTES * 60


async def issue_scoped_service_token(
    db: AsyncSession, *, client_id: str, client_secret: str, audience: str, tenant_id: uuid.UUID, actions: list[str],
) -> tuple[str, int]:
    """Note 44, S2: a 10-minute token for ONE audience, ONE tenant and the requested actions -- issued only when a
    ServiceAccountGrant for (this account, audience, tenant) covers EVERY requested action. Anything else is refused
    as a whole (never trimmed to what is granted, so a caller never silently gets less than it asked for)."""
    account = await _authenticate(db, client_id=client_id, client_secret=client_secret)
    requested = sorted({a.strip() for a in actions if a and a.strip()})

    def refuse(reason: str) -> None:
        logger.info("service_token.scoped_refused", service=account.name, audience=audience, tenant_id=str(tenant_id),
                    actions=requested, reason=reason)
        raise ServiceGrantError("Not permitted")

    if audience not in settings.SCOPED_TOKEN_AUDIENCES:
        refuse("audience_not_allowed")
    if not requested or any(" " in a for a in requested):
        refuse("invalid_actions")
    grant = (await db.execute(
        select(ServiceAccountGrant).where(
            ServiceAccountGrant.service_account_id == account.id,
            ServiceAccountGrant.audience == audience,
            ServiceAccountGrant.tenant_id == tenant_id,
        )
    )).scalar_one_or_none()
    if grant is None:
        refuse("no_grant")
    if not grant.allows(requested):
        refuse("action_not_granted")

    token, _ = create_scoped_service_token(
        service_account_id=account.id, name=account.name, audience=audience, tenant_id=tenant_id, actions=requested,
    )
    account.last_authenticated_at = datetime.now(UTC)
    await db.commit()
    logger.info("service_token.scoped_success", service=account.name, audience=audience, tenant_id=str(tenant_id),
                actions=requested)
    return token, settings.SERVICE_TOKEN_EXPIRE_MINUTES * 60
