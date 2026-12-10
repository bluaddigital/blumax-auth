"""Headers, CORS, documentation endpoints, container and dependency settings, log content. Scope (6)."""
from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.core import oidc_cors
from app.core.config import settings
from app.main import create_app
from app.models.oauth_client import OAuthClient
from sec_helpers import PW, make_user

BACKEND = Path(__file__).resolve().parents[2]


def _client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


# ── CORS ─────────────────────────────────────────────────────────────────────────────────────────────────

async def test_no_cross_origin_access_by_default(client):
    r = await client.options("/auth/login", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in r.headers
    r = await client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers


async def test_fixed_origin_list_is_exact_and_never_with_credentials(monkeypatch):
    monkeypatch.setattr(settings, "ALLOWED_ORIGINS", ["https://console.example.test"])
    async with _client(create_app()) as c:
        for origin, allowed in (("https://console.example.test", True), ("https://console.example.test.evil.example", False),
                                ("http://console.example.test", False), ("null", False)):
            r = await c.options("/auth/login", headers={"Origin": origin, "Access-Control-Request-Method": "POST"})
            assert (r.headers.get("access-control-allow-origin") == origin) is allowed, origin
            assert "access-control-allow-credentials" not in r.headers
            assert r.headers.get("access-control-allow-origin") != "*"


async def test_client_origins_apply_only_to_the_three_public_oidc_paths(client, db_session):
    db_session.add(OAuthClient(client_id="doctor-portal", name="D", audience="blumax-hms", redirect_uris=["https://doctor.example.test/cb"]))
    await db_session.commit()
    oidc_cors.clear_cache()
    origin = {"Origin": "https://doctor.example.test"}
    assert client.headers.get("x") is None
    ok = await client.get("/.well-known/openid-configuration", headers=origin)
    assert ok.headers.get("access-control-allow-origin") == "https://doctor.example.test"
    assert "access-control-allow-credentials" not in ok.headers
    for path in ("/health", "/auth/me", "/oauth/authorize"):
        r = await client.get(path, headers=origin)
        assert "access-control-allow-origin" not in r.headers, path
    pre = await client.options("/auth/login", headers={**origin, "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in pre.headers
    evil = await client.get("/.well-known/jwks.json", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in evil.headers
    oidc_cors.clear_cache()


# ── response headers ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.xfail(strict=True, reason="finding SR-09: token-bearing JSON answers carry no Cache-Control: no-store (RFC 6749 section 5.1)")
async def test_token_responses_are_not_cacheable(client, test_user, no_address_limit, make_service_account):
    r = await client.post("/auth/login", json={"identifier": "alice", "password": PW})
    assert r.status_code == 200
    account, secret = await make_service_account()
    s = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    for resp in (r, s):
        assert "no-store" in resp.headers.get("cache-control", "")


@pytest.mark.xfail(strict=True, reason="finding SR-09: JSON answers carry no X-Content-Type-Options: nosniff")
async def test_json_answers_carry_nosniff(client):
    r = await client.get("/health")
    assert r.headers.get("x-content-type-options") == "nosniff"


@pytest.mark.xfail(strict=True, reason="finding SR-10: interactive API documentation is served without authentication in every environment")
async def test_api_documentation_is_not_served_in_production(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    async with _client(create_app()) as c:
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert (await c.get(path)).status_code == 404, path


async def test_health_reports_status_words_only(client):
    body = (await client.get("/health")).json()
    assert set(body) == {"status", "database", "redis", "signing_key"}
    assert set(body.values()) <= {"ok", "degraded", "unreachable", "unavailable"}


async def test_error_answers_do_not_carry_stack_traces_or_internals(client):
    for r in (await client.get("/nope"), await client.post("/auth/login", content="{not json", headers={"content-type": "application/json"}),
              await client.put("/auth/login")):
        assert "Traceback" not in r.text and "/app/" not in r.text and "sqlalchemy" not in r.text.lower()


# ── container and dependency settings (read from the files, offline) ─────────────────────────────────────

def test_container_runs_as_a_non_root_user_without_secrets_in_the_image():
    text = (BACKEND / "Dockerfile").read_text()
    assert re.search(r"^USER appuser$", text, re.M) and "useradd --uid 1001" in text
    assert text.index("USER appuser") > text.rindex("COPY ")
    assert not re.search(r"^ENV .*(SECRET|PASSWORD|PRIVATE|TOKEN)", text, re.M | re.I)
    assert "--proxy-headers" in text and "HEALTHCHECK" in text
    assert "0.0.0.0" in text  # listens inside the container; the compose file decides who can reach it


def test_compose_publishes_the_service_on_loopback_only():
    text = (BACKEND / "docker-compose.yml").read_text()
    assert '"127.0.0.1:8040:8040"' in text and not re.search(r'^\s+- "?8040:8040', text, re.M)


@pytest.mark.xfail(strict=True, reason="finding SR-20: python-jose is only required >=3.3.0 (3.3.0 predates the CVE-2024-33663/33664 fixes; from memory, not verified offline) and nothing is locked")
def test_dependency_floors_exclude_known_vulnerable_python_jose():
    text = (BACKEND / "pyproject.toml").read_text()
    m = re.search(r'"python-jose\[cryptography\]>=(\d+)\.(\d+)', text)
    assert m and (int(m.group(1)), int(m.group(2))) >= (3, 4)


def test_installed_python_jose_is_not_the_old_release():
    from importlib.metadata import version

    major, minor = (int(x) for x in version("python-jose").split(".")[:2])
    assert (major, minor) >= (3, 4)


# ── log content ──────────────────────────────────────────────────────────────────────────────────────────

def test_log_processor_masks_credential_shaped_fields():
    from app.core.log_safety import redact_sensitive_keys

    out = redact_sensitive_keys(None, "info", {"event": "x", "password": "p", "refresh_token": "r", "Authorization": "a",
                                               "nested": {"client_secret": "s", "ok": 1}, "reset_code_hash": "h"})
    assert out["password"] == out["refresh_token"] == out["Authorization"] == "[redacted]"
    assert out["nested"] == {"client_secret": "[redacted]", "ok": 1}


async def test_a_full_sign_in_refresh_logout_leaves_no_credential_in_the_log(client, test_user, no_address_limit):
    from structlog.testing import capture_logs

    with capture_logs() as logs:
        r = await client.post("/auth/login", json={"identifier": "alice", "password": PW})
        tokens = r.json()
        again = await client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
        await client.post("/auth/logout", json={"refresh_token": again.json()["refresh_token"]})
    text = str(logs)
    for secret in (PW, tokens["access_token"], tokens["refresh_token"], again.json()["access_token"], again.json()["refresh_token"]):
        assert secret not in text


async def test_service_secret_never_reaches_the_log(client, make_service_account):
    from structlog.testing import capture_logs

    account, secret = await make_service_account()
    with capture_logs() as logs:
        await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
        await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": "wrong-" + secret})
    assert secret not in str(logs)
