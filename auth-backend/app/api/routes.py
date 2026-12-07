from __future__ import annotations

import asyncio
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, get_redis
from app.core.config import settings
from app.core.database import check_db_connection
from app.core.keys import signing_keys
from app.core.mfa_keys import SecondFactorUnavailable
from app.core.rate_limit import RateLimitExceeded, check_rate_limit
from app.core.security import InvalidToken
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    MeResponse,
    RefreshRequest,
    SecondFactorRequest,
    TokenResponse,
)
from app.services import auth_service

router = APIRouter(prefix="/auth", tags=["auth"])
health_router = APIRouter(tags=["health"])
jwks_router = APIRouter(tags=["jwks"])
_bearer = HTTPBearer(auto_error=False)


@router.post("/login", response_model=TokenResponse)
async def login_route(
    body: LoginRequest, request: Request,
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> TokenResponse:
    client_ip = request.client.host if request.client else "unknown"
    try:
        await check_rate_limit(redis, f"rate_limit:login:{client_ip}")
    except RateLimitExceeded as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many login attempts") from exc

    started = time.monotonic()
    try:
        access_token, refresh_token = await auth_service.login(
            db, identifier=body.identifier, password=body.password, tenant_id=body.tenant_id,
            tenant=body.tenant,
            user_agent=request.headers.get("user-agent"), ip_address=client_ip, redis=redis,
        )
    except auth_service.AccountLoginThrottledError as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many login attempts") from exc
    except auth_service.TenantSelectionRequiredError as exc:
        # 409, not 400: the request is well-formed, it's the account state
        # that makes it ambiguous -- same posture as Core's own identical
        # exception (app/core/exceptions.py there).
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {"error_code": "TENANT_SELECTION_REQUIRED", "tenant_ids": [str(t) for t in exc.tenant_ids]},
        ) from exc
    except auth_service.SecondFactorRequired as exc:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, {"error_code": "SECOND_FACTOR_REQUIRED", "challenge": exc.challenge},
        ) from exc
    except auth_service.SecondFactorUnreachable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Try again shortly") from exc
    except auth_service.SecondFactorEnrolmentRequired as exc:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            {"error_code": "SECOND_FACTOR_ENROLMENT_REQUIRED",
             "message": "Set up an authenticator app at your product's sign-in page"},
        ) from exc
    except auth_service.AuthenticationError as exc:
        await _not_too_fast(started)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc

    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


async def _not_too_fast(started: float) -> None:
    if settings.PASSWORD_HASH_SCHEME == "argon2id":
        await asyncio.sleep(max(0.0, settings.LOGIN_FAILURE_MIN_SECONDS - (time.monotonic() - started)))


@router.post("/login/mfa", response_model=TokenResponse)
async def login_second_factor_route(
    body: SecondFactorRequest, request: Request,
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> TokenResponse:
    client_ip = request.client.host if request.client else "unknown"
    try:
        await check_rate_limit(redis, f"rate_limit:login-mfa:{client_ip}")
        access_token, refresh_token = await auth_service.complete_second_factor(
            db, redis, challenge=body.challenge, code=body.code, recovery_code=body.recovery_code,
            user_agent=request.headers.get("user-agent"), ip_address=client_ip,
        )
    except (RateLimitExceeded, auth_service.AccountLoginThrottledError) as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many login attempts") from exc
    except (auth_service.SecondFactorUnreachable, SecondFactorUnavailable) as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Try again shortly") from exc
    except auth_service.AuthenticationError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc
    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh", response_model=TokenResponse)
async def refresh_route(
    body: RefreshRequest, db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> TokenResponse:
    try:
        access_token, refresh_token = await auth_service.refresh(
            db, refresh_token=body.refresh_token, tenant_id=body.tenant_id, redis=redis,
        )
    except auth_service.TenantSelectionRequiredError as exc:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {"error_code": "TENANT_SELECTION_REQUIRED", "tenant_ids": [str(t) for t in exc.tenant_ids]},
        ) from exc
    except auth_service.AuthenticationError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc
    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout_route(
    body: LogoutRequest, db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> None:
    await auth_service.logout(
        db, redis, refresh_token=body.refresh_token, all_devices=body.all_devices,
    )


@router.get("/me", response_model=MeResponse)
async def me_route(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    redis: Redis = Depends(get_redis),
    db: AsyncSession = Depends(get_db),
) -> MeResponse:
    if credentials is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing bearer token")
    try:
        claims = await auth_service.verify_access_token(redis, credentials.credentials)
    except InvalidToken as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc
    identifier = await auth_service.get_identifier(db, user_id=claims["sub"])
    return MeResponse(
        sub=claims["sub"], iss=claims["iss"], aud=claims["aud"], type=claims["type"], identifier=identifier,
        tid=claims.get("tid"), tsl=claims.get("tsl"), rol=claims.get("rol"),
        arc=claims.get("arc"), fac=claims.get("fac"),
    )


@jwks_router.get("/.well-known/jwks.json")
async def jwks(response: Response) -> dict:
    # Five minutes: short enough that a new signing key reaches verifiers quickly (they also refetch on an unknown kid),
    # long enough that products do not ask on every request. Found missing by the staging validation, 6 Dec.
    response.headers["Cache-Control"] = "public, max-age=300"
    return signing_keys().jwks()


@health_router.get("/health")
async def health(response: Response, redis: Redis = Depends(get_redis)) -> dict:
    """Unlike Core's/Superadmin's own /health (flagged in the prior audit
    for always returning 200 regardless of DB state), this sets a real
    503 when ANY dependency is degraded -- a status-code-only probe can
    tell the difference. Checks all three things this service actually
    needs to function: database, Redis, and a loadable signing key
    (Phase 3C: a missing/unreadable JWT_PRIVATE_KEY in production, or an
    unwritable dev-key path, must not be silently reported as healthy).
    """
    db_ok = await check_db_connection()

    try:
        await redis.ping()
        redis_ok = True
    except Exception:
        redis_ok = False

    try:
        signing_keys()  # cached after first successful load; cheap to call again
        keys_ok = True
    except Exception:
        keys_ok = False

    all_ok = db_ok and redis_ok and keys_ok
    if not all_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {
        "status": "ok" if all_ok else "degraded",
        "database": "ok" if db_ok else "unreachable",
        "redis": "ok" if redis_ok else "unreachable",
        "signing_key": "ok" if keys_ok else "unavailable",
    }
