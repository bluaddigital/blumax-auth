"""ADMIN_ACTIONS_END_REFRESH_SESSIONS: an administrator's password reset or deactivation leaves no refresh session behind."""
from __future__ import annotations

import pytest
from httpx import AsyncClient

from app.core.config import settings
from app.models.user import User

PASSWORD = "correct-horse-battery-staple"


async def _admin(client: AsyncClient, make_service_account) -> dict:
    account, secret = await make_service_account(may_manage_identities=True)
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


async def _sign_in(client: AsyncClient) -> str:
    r = await client.post("/auth/login", json={"identifier": "alice@example.test", "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["refresh_token"]


async def _marker_expires(redis) -> None:
    """The access-token marker lives about a day; what is left afterwards is what the database says."""
    await redis.flushdb()


async def _refresh(client: AsyncClient, token: str) -> int:
    return (await client.post("/auth/refresh", json={"refresh_token": token})).status_code


def test_off_by_default() -> None:
    assert type(settings).model_fields["ADMIN_ACTIONS_END_REFRESH_SESSIONS"].default is False


@pytest.mark.parametrize("on", [False, True])
async def test_admin_password_reset(client: AsyncClient, test_user: User, make_service_account, _fresh_redis_per_test, monkeypatch, on) -> None:
    monkeypatch.setattr(settings, "ADMIN_ACTIONS_END_REFRESH_SESSIONS", on)
    admin = await _admin(client, make_service_account)
    token = await _sign_in(client)
    r = await client.post(f"/admin/identities/{test_user.id}/set-password", headers=admin, json={"new_password": "another-password-2"})
    assert r.status_code == 204, r.text
    await _marker_expires(_fresh_redis_per_test)
    assert await _refresh(client, token) == (401 if on else 200)


@pytest.mark.parametrize("on", [False, True])
async def test_deactivate_then_reactivate(client: AsyncClient, test_user: User, make_service_account, _fresh_redis_per_test, monkeypatch, on) -> None:
    monkeypatch.setattr(settings, "ADMIN_ACTIONS_END_REFRESH_SESSIONS", on)
    admin = await _admin(client, make_service_account)
    token = await _sign_in(client)
    for action in ("deactivate", "activate"):
        r = await client.post(f"/admin/identities/{test_user.id}/{action}", headers=admin)
        assert r.status_code == 204, r.text
    await _marker_expires(_fresh_redis_per_test)
    assert await _refresh(client, token) == (401 if on else 200)
