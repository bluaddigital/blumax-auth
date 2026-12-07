from __future__ import annotations

import hmac

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request, status
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, get_redis, require_human_user_id
from app.core.config import settings
from app.core.mailer import deliver
from app.core.password_reset import PasswordResetUnavailableError
from app.core.rate_limit import RateLimitExceeded, check_rate_limit
from app.schemas.password import (
    ChangePasswordRequest, EmailVerificationConfirmRequest, PasswordResetConfirmRequest, PasswordResetRequest,
)
from app.services import password_service

password_router = APIRouter(prefix="/auth", tags=["password"])


def _reveal_key_presented(
    x_dev_tooling_reveal_key: str | None = Header(default=None),
) -> bool:
    """Whether the caller presented the dev-tooling reveal key -- see
    DEV_TOOLING_RESET_CODE_REVEAL_KEY's own docstring in config.py for why
    this exists. Not a hard auth gate (the request itself still succeeds
    either way, same response code, same rate limit) -- it only decides
    whether the reset code is echoed back, so an unauthorized caller
    cannot distinguish "wrong key" from "key not sent" from the response."""
    return bool(x_dev_tooling_reveal_key) and hmac.compare_digest(
        x_dev_tooling_reveal_key, settings.DEV_TOOLING_RESET_CODE_REVEAL_KEY,
    )


@password_router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password_route(
    body: ChangePasswordRequest,
    user_id: str = Depends(require_human_user_id),
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> None:
    try:
        await password_service.change_password(
            db, redis, user_id=user_id,
            current_password=body.current_password, new_password=body.new_password,
        )
    except password_service.PasswordError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc


@password_router.post("/password-reset/request", status_code=status.HTTP_202_ACCEPTED)
async def request_password_reset_route(
    body: PasswordResetRequest, request: Request, background: BackgroundTasks,
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
    reveal_key_presented: bool = Depends(_reveal_key_presented),
) -> dict:
    client_ip = request.client.host if request.client else "unknown"
    try:
        await check_rate_limit(redis, f"rate_limit:password-reset:{client_ip}")
    except RateLimitExceeded as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests") from exc

    dev_reveal = not settings.is_production and reveal_key_presented
    try:
        outcome = await password_service.request_password_reset(
            db, redis, identifier=body.identifier, tenant=body.tenant, dev_reveal=dev_reveal,
        )
    except PasswordResetUnavailableError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Try again shortly") from exc

    # The message is sent after the response, so the time taken says nothing about whether the account exists or
    # has a verified address. The same answer in every case.
    if outcome.mail is not None:
        background.add_task(deliver, outcome.mail, kind="password_reset")
    # The code is returned ONLY outside production, to a caller holding the developer-tooling reveal key (config.py:
    # DEV_TOOLING_RESET_CODE_REVEAL_KEY). In production it only ever travels in the e-mail.
    if dev_reveal and outcome.dev_code is not None:
        return {"detail": "If the identifier exists, a reset code has been issued.", "dev_reset_code": outcome.dev_code}
    return {"detail": "If the identifier exists, a reset code has been issued."}


@password_router.post("/password-reset/confirm", status_code=status.HTTP_204_NO_CONTENT)
async def confirm_password_reset_route(
    body: PasswordResetConfirmRequest,
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> None:
    try:
        await password_service.confirm_password_reset(
            db, redis, reset_code=body.reset_code, new_password=body.new_password,
        )
    except password_service.PasswordError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except PasswordResetUnavailableError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Try again shortly") from exc


@password_router.post("/email/verification", status_code=status.HTTP_202_ACCEPTED)
async def request_email_verification_route(
    background: BackgroundTasks,
    user_id: str = Depends(require_human_user_id),
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> dict:
    """Sends a one-time code to the signed-in account's own address."""
    try:
        await check_rate_limit(redis, f"rate_limit:email-verification:{user_id}")
    except RateLimitExceeded as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests") from exc
    try:
        mail = await password_service.request_email_verification(db, redis, user_id=user_id)
    except password_service.VerificationError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except PasswordResetUnavailableError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Try again shortly") from exc
    background.add_task(deliver, mail, kind="email_verification")
    return {"detail": "A confirmation code has been sent to your e-mail address."}


@password_router.post("/email/verification/confirm", status_code=status.HTTP_204_NO_CONTENT)
async def confirm_email_verification_route(
    body: EmailVerificationConfirmRequest, request: Request,
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> None:
    client_ip = request.client.host if request.client else "unknown"
    try:
        await check_rate_limit(redis, f"rate_limit:email-verification-confirm:{client_ip}")
    except RateLimitExceeded as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests") from exc
    try:
        await password_service.confirm_email_verification(db, redis, code=body.code)
    except password_service.VerificationError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except PasswordResetUnavailableError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Try again shortly") from exc
