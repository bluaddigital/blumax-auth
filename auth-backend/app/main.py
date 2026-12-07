"""Standalone Blumax Auth service -- Phase 1 (see MIGRATION.md): built and
tested in parallel, not yet consumed by any production application. Core
remains the production authentication authority until a later migration
phase explicitly repoints a consumer at this service.
"""
from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.deps import get_redis
from app.api.grant_routes import grant_router
from app.api.identity_routes import identity_router
from app.api.internal_routes import internal_router
from app.api.mfa_routes import mfa_router
from app.api.oauth_routes import oauth_router
from app.api.password_routes import password_router
from app.api.provisioning_routes import invitation_router, provisioning_router
from app.api.routes import health_router, jwks_router, router
from app.api.service_routes import service_router
from app.api.session_routes import session_router
from app.api.sso_routes import sso_router
from app.core import mfa_keys
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.log_safety import exception_processor, redact_sensitive_keys
from app.core.oidc_cors import OidcCorsMiddleware
from app.core.request_context import CallerContextMiddleware
from app.services import event_publisher, session_cleanup

structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.add_log_level,
        redact_sensitive_keys,
        # Exceptions render as a text traceback (type, message, frames) with no
        # local variables. Without this, exc_info was dropped entirely.
        exception_processor(),
        # Never log secrets: passwords, hashes, private keys, or raw
        # token values are never passed as log fields anywhere in this
        # service -- only user_id/jti/identifier/reason, confirmed by
        # inspection of every logger.* call site in app/services and
        # app/core.
        structlog.processors.JSONRenderer(),
    ]
)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    if settings.MFA_SECRET_KEY_FILE.strip():
        mfa_keys.keys()  # a bad key file stops the start, not a later sign-in
    tasks = []
    if settings.SESSION_CLEANUP_INTERVAL_SECONDS > 0:
        tasks.append(asyncio.create_task(session_cleanup.run_periodically(
            AsyncSessionLocal,
            interval_seconds=settings.SESSION_CLEANUP_INTERVAL_SECONDS,
            retention_days=settings.REFRESH_ROW_RETENTION_DAYS,
            record_retention_days=settings.SESSION_RECORD_RETENTION_DAYS,
            outbox_retention_days=settings.OUTBOX_RETENTION_DAYS,
        )))
    if settings.EVENT_STREAM_NAME.strip():
        tasks.append(asyncio.create_task(event_publisher.run_periodically(
            AsyncSessionLocal, get_redis(),
            stream=settings.EVENT_STREAM_NAME.strip(), maxlen=settings.EVENT_STREAM_MAXLEN,
            interval_seconds=settings.EVENT_PUBLISH_INTERVAL_SECONDS,
        )))
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task


def create_app() -> FastAPI:
    app = FastAPI(
        lifespan=lifespan,
        title="Blumax Auth",
        description="Centralized identity/authentication. Verification-only "
        "consumers should keep using the blumax_auth package; this service "
        "is the issuer.",
    )
    # Phase 4I-1: Superadmin's console is this service's first browser-direct
    # consumer (see ALLOWED_ORIGINS's own docstring in app/core/config.py).
    # Bearer-token-only API, no cookie ever crosses this boundary, so
    # allow_credentials stays False even once origins are configured.
    if settings.ALLOWED_ORIGINS:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.ALLOWED_ORIGINS,
            allow_credentials=False,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    # Added after the fixed-list middleware so it runs first: the products' browsers on the three public OIDC endpoints.
    app.add_middleware(OidcCorsMiddleware)

    app.include_router(router)
    app.include_router(jwks_router)
    app.include_router(health_router)
    app.include_router(sso_router)
    app.include_router(service_router)
    app.include_router(password_router)
    app.include_router(identity_router)
    app.include_router(grant_router)
    app.include_router(internal_router)
    app.include_router(session_router)
    app.include_router(mfa_router)
    app.include_router(provisioning_router)
    app.include_router(invitation_router)
    app.include_router(oauth_router)
    app.add_middleware(CallerContextMiddleware)
    return app


app = create_app()
