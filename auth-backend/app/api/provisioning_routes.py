"""The control plane's door into Auth (tenant directory, invitations), and the public page action that accepts an
invitation.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, get_redis, require_service_account
from app.core.rate_limit import RateLimitExceeded, check_rate_limit
from app.models.service_account import ServiceAccount
from app.models.user import User
from app.services import mfa_service
from app.services import provisioning_service as provisioning

provisioning_router = APIRouter(prefix="/admin/tenants", tags=["provisioning"])
invitation_router = APIRouter(prefix="/auth/invitations", tags=["invitations"])


class TenantIn(BaseModel):
    code: str = Field(max_length=63)
    name: str = Field(max_length=255)
    status: Literal["active", "suspended", "closed"]
    version: int = Field(ge=1)
    # None leaves the organisation's policy as it is.
    require_second_factor: bool | None = None


class RequirementIn(BaseModel):
    required: bool


class TenantOut(BaseModel):
    tenant_id: uuid.UUID
    code: str
    name: str | None
    status: str
    version: int
    require_second_factor: bool = False


class InviteIn(BaseModel):
    request_id: uuid.UUID
    email: str = Field(max_length=254)
    username: str = Field(max_length=64)
    first_administrator: bool = False


class InvitationOut(BaseModel):
    user_id: uuid.UUID
    # Shown once, to the caller, for delivery to the person. Absent when the request had already been carried out.
    invitation_token: str | None
    expires_at: datetime | None
    already_processed: bool = False


class AcceptIn(BaseModel):
    token: str = Field(max_length=200)
    password: str = Field(max_length=1024)


def _require_provisioning(caller: ServiceAccount = Depends(require_service_account)) -> ServiceAccount:
    if not caller.may_provision_tenants:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not permitted to provision tenants")
    return caller


def _refusal(exc: Exception) -> HTTPException:
    if isinstance(exc, provisioning.NotFound):
        return HTTPException(status.HTTP_404_NOT_FOUND, str(exc))
    if isinstance(exc, (provisioning.ProvisioningConflict, provisioning.DuplicateIdentifierError)):
        return HTTPException(status.HTTP_409_CONFLICT, str(exc))
    if isinstance(exc, provisioning.TenantScopedIdentityDisabledError):
        return HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))
    return HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))


def _tenant_out(row) -> TenantOut:
    return TenantOut(tenant_id=row.tenant_id, code=row.slug, name=row.name, status=row.status, version=row.source_version,
                     require_second_factor=row.require_second_factor)


def _invitation_out(issued: provisioning.Issued) -> InvitationOut:
    return InvitationOut(
        user_id=issued.user_id, invitation_token=issued.token, expires_at=issued.expires_at,
        already_processed=issued.already_processed,
    )


@provisioning_router.put("/{tenant_id}", response_model=TenantOut)
async def save_tenant_route(
    tenant_id: uuid.UUID, body: TenantIn,
    caller: ServiceAccount = Depends(_require_provisioning), db: AsyncSession = Depends(get_db),
) -> TenantOut:
    try:
        row = await provisioning.save_tenant(
            db, tenant_id=tenant_id, code=body.code, name=body.name, status=body.status, version=body.version,
            caller=caller, require_second_factor=body.require_second_factor,
        )
    except provisioning.ProvisioningError as exc:
        raise _refusal(exc) from exc
    return _tenant_out(row)


@provisioning_router.get("/{tenant_id}", response_model=TenantOut)
async def get_tenant_route(
    tenant_id: uuid.UUID,
    caller: ServiceAccount = Depends(_require_provisioning), db: AsyncSession = Depends(get_db),
) -> TenantOut:
    try:
        return _tenant_out(await provisioning.get_tenant(db, tenant_id))
    except provisioning.NotFound as exc:
        raise _refusal(exc) from exc


@provisioning_router.post(
    "/{tenant_id}/invitations", response_model=InvitationOut, status_code=status.HTTP_201_CREATED,
)
async def invite_route(
    tenant_id: uuid.UUID, body: InviteIn, response: Response,
    caller: ServiceAccount = Depends(_require_provisioning), db: AsyncSession = Depends(get_db),
) -> InvitationOut:
    try:
        issued = await provisioning.invite(
            db, tenant_id=tenant_id, request_id=body.request_id, email=body.email, username=body.username,
            first_administrator=body.first_administrator, caller=caller,
        )
    except (provisioning.ProvisioningError, provisioning.TenantScopedIdentityDisabledError) as exc:
        raise _refusal(exc) from exc
    if issued.already_processed:
        response.status_code = status.HTTP_200_OK
    return _invitation_out(issued)


@provisioning_router.post(
    "/{tenant_id}/users/{user_id}/invitation", response_model=InvitationOut, status_code=status.HTTP_201_CREATED,
)
async def reissue_route(
    tenant_id: uuid.UUID, user_id: uuid.UUID,
    caller: ServiceAccount = Depends(_require_provisioning), db: AsyncSession = Depends(get_db),
) -> InvitationOut:
    try:
        return _invitation_out(await provisioning.reissue(db, tenant_id=tenant_id, user_id=user_id, caller=caller))
    except provisioning.ProvisioningError as exc:
        raise _refusal(exc) from exc


@provisioning_router.delete("/{tenant_id}/users/{user_id}/second-factor", status_code=status.HTTP_204_NO_CONTENT)
async def reset_second_factor_route(
    tenant_id: uuid.UUID, user_id: uuid.UUID,
    caller: ServiceAccount = Depends(_require_provisioning),
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> None:
    user = await db.get(User, user_id)
    if user is None or user.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such account in this tenant")
    await mfa_service.reset_by_administrator(db, redis, user, actor_id=caller.id)


@provisioning_router.put("/{tenant_id}/users/{user_id}/second-factor-required", status_code=status.HTTP_204_NO_CONTENT)
async def second_factor_required_route(
    tenant_id: uuid.UUID, user_id: uuid.UUID, body: RequirementIn,
    caller: ServiceAccount = Depends(_require_provisioning), db: AsyncSession = Depends(get_db),
) -> None:
    try:
        await provisioning.set_second_factor_required(
            db, tenant_id=tenant_id, user_id=user_id, required=body.required, caller=caller,
        )
    except provisioning.ProvisioningError as exc:
        raise _refusal(exc) from exc


@invitation_router.post("/accept", status_code=status.HTTP_204_NO_CONTENT)
async def accept_route(
    body: AcceptIn, request: Request,
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> None:
    client_ip = request.client.host if request.client else "unknown"
    try:
        await check_rate_limit(redis, f"rate_limit:invitation:{client_ip}")
    except RateLimitExceeded as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests") from exc
    try:
        await provisioning.accept(db, redis, token=body.token, password=body.password)
    except (provisioning.InvalidInvitation, provisioning.WeakPassword) as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
