"""Cross-origin access for the products' browsers, on the three public OpenID Connect endpoints only.

A product's single-page app (for example the Doctor Portal) reads the discovery document and the signing keys and posts
the code to the token endpoint from its own address, so the browser asks this service for permission. The origins that
get it are exactly the origins of the redirect addresses of ACTIVE registered clients (nothing else, never a wildcard,
no cookies). Everything else keeps the fixed list in ALLOWED_ORIGINS (the Superadmin console).

The set is read from the database and kept for a short time, so a newly registered or disabled product takes effect
within a minute without a restart.
"""
from __future__ import annotations

import time
from urllib.parse import urlsplit

import structlog
from sqlalchemy import select
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.core.database import AsyncSessionLocal
from app.models.oauth_client import OAuthClient

logger = structlog.get_logger()

PUBLIC_PATHS = frozenset({"/.well-known/openid-configuration", "/.well-known/jwks.json", "/oauth/token"})
CACHE_SECONDS = 60.0

_cache: tuple[float, frozenset[str]] | None = None


def clear_cache() -> None:
    global _cache
    _cache = None


def _origin(uri: str) -> str | None:
    parts = urlsplit(uri)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else None


async def client_origins() -> frozenset[str]:
    """Origins of the redirect addresses of active clients. A database failure answers 'none' (and is not cached)."""
    global _cache
    now = time.monotonic()
    if _cache is not None and now - _cache[0] < CACHE_SECONDS:
        return _cache[1]
    try:
        async with AsyncSessionLocal() as db:
            rows = (await db.execute(select(OAuthClient.redirect_uris).where(OAuthClient.status == "active"))).scalars().all()
    except Exception:  # noqa: BLE001 - never break the endpoint because the cross-origin list could not be read
        logger.warning("oidc_cors.lookup_failed")
        return frozenset()
    found = frozenset(o for uris in rows for uri in (uris or []) if (o := _origin(uri)))
    _cache = (now, found)
    return found


class OidcCorsMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        origin = request.headers.get("origin")
        if origin is None or request.url.path not in PUBLIC_PATHS:
            return await call_next(request)
        allowed = origin in await client_origins()
        if request.method == "OPTIONS" and request.headers.get("access-control-request-method"):
            if not allowed:
                return await call_next(request)  # the fixed list (ALLOWED_ORIGINS) decides, as before
            return Response(status_code=204, headers={
                "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "Access-Control-Allow-Headers": "content-type", "Access-Control-Max-Age": "600", "Vary": "Origin",
            })
        response = await call_next(request)
        if allowed:
            response.headers["Access-Control-Allow-Origin"] = origin
        response.headers.append("Vary", "Origin")
        return response
