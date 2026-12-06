"""A signed-in person's second factor. Changing it needs the password again."""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, get_redis, require_human_user_id
from app.core.mfa_keys import SecondFactorUnavailable
from app.core.rate_limit import RateLimitExceeded, check_rate_limit
from app.models.user import User
from app.services import mfa_service

mfa_router = APIRouter(prefix="/auth/mfa", tags=["second-factor"])

_CHANGES_PER_HOUR = 20


class FactorOut(BaseModel):
    id: uuid.UUID
    kind: str
    label: str
    created_at: datetime
    last_used_at: datetime | None


class BeginTotpIn(BaseModel):
    current_password: str = Field(max_length=1024)
    label: str = Field(default="", max_length=100)


class EnrolmentOut(BaseModel):
    factor_id: uuid.UUID
    secret: str
    otpauth_uri: str


class ConfirmIn(BaseModel):
    factor_id: uuid.UUID
    code: str = Field(max_length=16)


class StepUpIn(BaseModel):
    current_password: str = Field(max_length=1024)
    code: str = Field(max_length=32)


class RecoveryCodesOut(BaseModel):
    recovery_codes: list[str]


async def _signed_in(
    user_id: str = Depends(require_human_user_id),
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> User:
    user = await db.get(User, uuid.UUID(user_id))
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Account is deactivated")
    try:
        await check_rate_limit(redis, f"rate_limit:mfa-change:{user.id}")
    except RateLimitExceeded as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests") from exc
    return user


async def _changing(user: User = Depends(_signed_in), redis: Redis = Depends(get_redis)) -> User:
    """Changes also have an hourly cap, so a stolen sign-in cannot be used to guess the password or a code."""
    try:
        await check_rate_limit(
            redis, f"rate_limit:mfa-change-hour:{user.id}", max_attempts=_CHANGES_PER_HOUR, window_seconds=3600,
        )
    except RateLimitExceeded as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests") from exc
    return user


def _refusal(exc: Exception) -> HTTPException:
    if isinstance(exc, SecondFactorUnavailable):
        return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Second factor is not available")
    if isinstance(exc, mfa_service.SecondFactorConflict):
        return HTTPException(status.HTTP_409_CONFLICT, str(exc))
    return HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))


_ERRORS = (mfa_service.SecondFactorError, SecondFactorUnavailable)


@mfa_router.get("", response_model=list[FactorOut])
async def list_factors_route(user: User = Depends(_signed_in), db: AsyncSession = Depends(get_db)) -> list[FactorOut]:
    return [
        FactorOut(id=f.id, kind=f.kind, label=f.label, created_at=f.created_at, last_used_at=f.last_used_at)
        for f in await mfa_service.list_factors(db, user.id)
    ]


@mfa_router.post("/totp", response_model=EnrolmentOut, status_code=status.HTTP_201_CREATED)
async def begin_totp_route(
    body: BeginTotpIn, user: User = Depends(_changing), db: AsyncSession = Depends(get_db),
) -> EnrolmentOut:
    try:
        made = await mfa_service.begin_totp(db, user, current_password=body.current_password, label=body.label)
    except _ERRORS as exc:
        raise _refusal(exc) from exc
    return EnrolmentOut(factor_id=made.factor_id, secret=made.secret, otpauth_uri=made.otpauth_uri)


@mfa_router.post("/totp/confirm", response_model=RecoveryCodesOut)
async def confirm_totp_route(
    body: ConfirmIn, user: User = Depends(_changing), db: AsyncSession = Depends(get_db),
) -> RecoveryCodesOut:
    try:
        codes = await mfa_service.confirm_totp(db, user, factor_id=body.factor_id, code=body.code)
    except _ERRORS as exc:
        raise _refusal(exc) from exc
    return RecoveryCodesOut(recovery_codes=codes)


@mfa_router.post("/recovery-codes", response_model=RecoveryCodesOut)
async def recovery_codes_route(
    body: StepUpIn, user: User = Depends(_changing), db: AsyncSession = Depends(get_db),
) -> RecoveryCodesOut:
    try:
        codes = await mfa_service.regenerate_recovery_codes(
            db, user, current_password=body.current_password, code=body.code,
        )
    except _ERRORS as exc:
        raise _refusal(exc) from exc
    return RecoveryCodesOut(recovery_codes=codes)


@mfa_router.post("/remove", status_code=status.HTTP_204_NO_CONTENT)
async def remove_route(
    body: StepUpIn, user: User = Depends(_changing), db: AsyncSession = Depends(get_db),
) -> None:
    try:
        await mfa_service.remove(db, user, current_password=body.current_password, code=body.code)
    except _ERRORS as exc:
        raise _refusal(exc) from exc
