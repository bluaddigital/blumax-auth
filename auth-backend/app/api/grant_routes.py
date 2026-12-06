"""Service-account grants pushed by the control plane (note 44, step S3).

The Superadmin job authenticates with its own service account (plain service token, `may_manage_grants`) and sends,
per tenant and audience, the COMPLETE set of grants that tenant should have. Auth makes the table match: rows in the
set are created or updated, rows for that (tenant, audience) not in the set are deleted. Re-sending the same set is a
no-op, so the job can retry or re-run at any time.

Refused as a whole (nothing written):
  * an audience outside SCOPED_TOKEN_AUDIENCES                                  -> 422
  * an unknown or inactive service name                                          -> 422
  * a target account that itself has may_manage_grants (no self-escalation)      -> 422
  * empty or space-containing actions, or the same service twice                 -> 422
"""
from __future__ import annotations

import uuid

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_service_account
from app.core.config import settings
from app.models.service_account import ServiceAccount
from app.models.service_account_grant import ServiceAccountGrant
from app.services import records

logger = structlog.get_logger(__name__)
grant_router = APIRouter(prefix="/admin/service-grants", tags=["service-grants-admin"])


class GrantItem(BaseModel):
    service: str = Field(min_length=1, max_length=100)
    actions: list[str] = Field(min_length=1, max_length=100)


class TenantGrantsRequest(BaseModel):
    audience: str = Field(min_length=1, max_length=100)
    grants: list[GrantItem] = Field(max_length=200)


class GrantOut(BaseModel):
    service: str
    audience: str
    tenant_id: uuid.UUID
    actions: list[str]
    granted_by: str | None


class TenantGrantsResult(BaseModel):
    tenant_id: uuid.UUID
    audience: str
    created: int
    updated: int
    deleted: int
    unchanged: int


def _require_grant_scope(caller: ServiceAccount = Depends(require_service_account)) -> ServiceAccount:
    if not caller.may_manage_grants:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not permitted to manage grants")
    return caller


def _clean(actions: list[str]) -> list[str]:
    out = sorted({a.strip() for a in actions if a and a.strip()})
    if not out or any(" " in a for a in out):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "actions: non-empty names without spaces")
    return out


@grant_router.put("/tenants/{tenant_id}", response_model=TenantGrantsResult)
async def set_tenant_grants_route(
    tenant_id: uuid.UUID, body: TenantGrantsRequest,
    caller: ServiceAccount = Depends(_require_grant_scope),
    db: AsyncSession = Depends(get_db),
) -> TenantGrantsResult:
    if body.audience not in settings.SCOPED_TOKEN_AUDIENCES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"audience {body.audience!r} is not allowed")
    names = [g.service for g in body.grants]
    if len(names) != len(set(names)):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "a service appears twice")
    wanted = {g.service: _clean(g.actions) for g in body.grants}

    accounts = {a.name: a for a in (await db.execute(
        select(ServiceAccount).where(ServiceAccount.name.in_(names)))).scalars()} if names else {}
    bad = sorted(n for n in names if n not in accounts or not accounts[n].is_active)
    if bad:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"unknown or inactive service(s): {bad}")
    managers = sorted(n for n in names if accounts[n].may_manage_grants)
    if managers:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"a grant manager cannot receive grants: {managers}")

    existing = {g.service_account_id: g for g in (await db.execute(select(ServiceAccountGrant).where(
        ServiceAccountGrant.tenant_id == tenant_id, ServiceAccountGrant.audience == body.audience))).scalars()}
    created = updated = unchanged = 0
    keep = set()
    for name, actions in wanted.items():
        acc = accounts[name]
        keep.add(acc.id)
        row = existing.get(acc.id)
        if row is None:
            db.add(ServiceAccountGrant(id=uuid.uuid4(), service_account_id=acc.id, audience=body.audience,
                                       tenant_id=tenant_id, actions=actions, granted_by=caller.name))
            created += 1
        elif sorted(row.actions) != actions:
            row.actions, row.granted_by = actions, caller.name
            updated += 1
        else:
            unchanged += 1
    stale = [sid for sid in existing if sid not in keep]
    if stale:
        await db.execute(delete(ServiceAccountGrant).where(ServiceAccountGrant.id.in_([existing[s].id for s in stale])))
    if created or updated or stale:
        records.record(
            db, "service_grants_changed", tenant_id=tenant_id, actor_type="service", actor_id=caller.id,
            audience=body.audience, created=created, updated=updated, deleted=len(stale),
        )
    await db.commit()
    result = TenantGrantsResult(tenant_id=tenant_id, audience=body.audience, created=created, updated=updated,
                                deleted=len(stale), unchanged=unchanged)
    logger.info("service_grants.set", by=caller.name, **result.model_dump(mode="json"))
    return result


@grant_router.get("", response_model=list[GrantOut])
async def list_grants_route(
    tenant_id: uuid.UUID | None = Query(default=None), service: str | None = Query(default=None),
    caller: ServiceAccount = Depends(_require_grant_scope),
    db: AsyncSession = Depends(get_db),
) -> list[GrantOut]:
    q = select(ServiceAccount.name, ServiceAccountGrant).join(
        ServiceAccount, ServiceAccount.id == ServiceAccountGrant.service_account_id)
    if tenant_id is not None:
        q = q.where(ServiceAccountGrant.tenant_id == tenant_id)
    if service is not None:
        q = q.where(ServiceAccount.name == service)
    rows = (await db.execute(q.order_by(ServiceAccountGrant.tenant_id, ServiceAccount.name).limit(5000))).all()
    return [GrantOut(service=n, audience=g.audience, tenant_id=g.tenant_id, actions=sorted(g.actions),
                     granted_by=g.granted_by) for n, g in rows]
