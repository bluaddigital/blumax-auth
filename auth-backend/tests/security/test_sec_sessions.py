"""Session and refresh-token attacks: reuse of a rotated token, replay, logout and revocation, cross-account session
access, and what an administrator's action leaves alive. Scope (1) of the review."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select, update

from app.api.deps import get_redis
from app.core.config import settings
from app.main import app
from app.models.refresh_token import RefreshToken
from app.models.session import AuthSession
from sec_helpers import PW, bearer, login, make_user, service_headers, signed_in

pytestmark = pytest.mark.usefixtures("no_address_limit")


async def _refresh(client, token, **extra):
    return await client.post("/auth/refresh", json={"refresh_token": token, **extra})


async def _me(client, access):
    return await client.get("/auth/me", headers=bearer(access))


async def test_rotated_refresh_token_reuse_ends_the_whole_session(client, test_user, monkeypatch):
    monkeypatch.setattr(settings, "REFRESH_REPLAY_GRACE_SECONDS", 0)
    monkeypatch.setattr("app.services.auth_service._REUSE_GRACE_WINDOW", timedelta(seconds=0))
    _h, _a, r0 = await signed_in(client)
    r1 = (await _refresh(client, r0)).json()["refresh_token"]
    assert (await _refresh(client, r0)).status_code == 401            # the stolen, already-rotated token
    assert (await _refresh(client, r1)).status_code == 401            # and the legitimate descendant is dead too


async def test_replay_inside_the_grace_window_returns_the_same_pair_not_a_second_branch(client, test_user, monkeypatch):
    monkeypatch.setattr(settings, "REFRESH_REPLAY_GRACE_SECONDS", 30)
    _h, _a, r0 = await signed_in(client)
    first = (await _refresh(client, r0)).json()
    again = (await _refresh(client, r0)).json()
    assert again["refresh_token"] == first["refresh_token"] and again["access_token"] == first["access_token"]


async def test_replay_copy_cannot_be_opened_with_a_different_token(client, db_session, test_user):
    """The stored replay copy is sealed under the OLD token: reading the database alone yields nothing."""
    from app.services import refresh_replay

    row_id = uuid.uuid4()
    blob = refresh_replay.seal("old-token-value", row_id, "access.jwt.value", "refresh.jwt.value")
    assert b"access.jwt.value" not in blob
    assert refresh_replay.open_sealed("another-token", row_id, blob) is None
    assert refresh_replay.open_sealed("old-token-value", uuid.uuid4(), blob) is None
    assert refresh_replay.open_sealed("old-token-value", row_id, blob) == ("access.jwt.value", "refresh.jwt.value")


async def test_logout_kills_the_refresh_token_and_that_sessions_access_token(client, test_user):
    _h, access, refresh = await signed_in(client)
    assert (await client.post("/auth/logout", json={"refresh_token": refresh})).status_code == 204
    assert (await _refresh(client, refresh)).status_code == 401
    assert (await _me(client, access)).status_code == 401


async def test_logout_of_one_session_leaves_the_other_session_alone(client, test_user):
    _h1, a1, r1 = await signed_in(client)
    _h2, a2, _r2 = await signed_in(client)
    await client.post("/auth/logout", json={"refresh_token": r1})
    assert (await _me(client, a1)).status_code == 401
    assert (await _me(client, a2)).status_code == 200


async def test_logout_everywhere_ends_every_session(client, test_user):
    _h1, a1, r1 = await signed_in(client)
    _h2, a2, r2 = await signed_in(client)
    await client.post("/auth/logout", json={"refresh_token": r1, "all_devices": True})
    for access, refresh in ((a1, r1), (a2, r2)):
        assert (await _me(client, access)).status_code == 401
        assert (await _refresh(client, refresh)).status_code == 401


async def test_logout_with_a_forged_or_garbage_token_ends_nothing(client, test_user):
    _h, access, refresh = await signed_in(client)
    assert (await client.post("/auth/logout", json={"refresh_token": "garbage", "all_devices": True})).status_code == 204
    assert (await _me(client, access)).status_code == 200
    assert (await _refresh(client, refresh)).status_code == 200


async def test_password_change_ends_every_refresh_token_and_access_token(client, test_user):
    h, access, refresh = await signed_in(client)
    _h2, other_access, other_refresh = await signed_in(client)
    r = await client.post("/auth/change-password", headers=h,
                          json={"current_password": PW, "new_password": "a-brand-new-passphrase-1"})
    assert r.status_code == 204
    for tok in (refresh, other_refresh):
        assert (await _refresh(client, tok)).status_code == 401
    for tok in (access, other_access):
        assert (await _me(client, tok)).status_code == 401


async def test_deactivated_account_cannot_refresh(client, db_session, test_user):
    _h, _a, refresh = await signed_in(client)
    test_user.is_active = False
    await db_session.commit()
    assert (await _refresh(client, refresh)).status_code == 401


async def test_session_past_its_absolute_lifetime_cannot_be_refreshed(client, db_session, test_user):
    _h, _a, refresh = await signed_in(client)
    await db_session.execute(update(AuthSession).values(absolute_expires_at=datetime.now(UTC) - timedelta(minutes=1)))
    await db_session.commit()
    assert (await _refresh(client, refresh)).status_code == 401


async def test_refresh_rows_never_outlive_the_session_maximum(client, db_session, test_user):
    await signed_in(client)
    row = (await db_session.execute(select(RefreshToken))).scalar_one()
    session = (await db_session.execute(select(AuthSession))).scalar_one()
    assert row.expires_at <= session.absolute_expires_at


async def test_one_account_cannot_list_or_end_another_accounts_session(client, db_session, test_user):
    await make_user(db_session, identifier="bob@example.test", username="bob")
    ha, _a, _r = await signed_in(client, "alice")
    hb, _b, _rb = await signed_in(client, "bob")
    alice_session = (await client.get("/auth/sessions", headers=ha)).json()[0]["id"]
    bob_list = (await client.get("/auth/sessions", headers=hb)).json()
    assert alice_session not in [s["id"] for s in bob_list]
    r = await client.delete(f"/auth/sessions/{alice_session}", headers=hb)
    missing = await client.delete(f"/auth/sessions/{uuid.uuid4()}", headers=hb)
    assert r.status_code == missing.status_code == 404 and r.json() == missing.json()
    assert (await client.get("/auth/sessions", headers=ha)).json()[0]["id"] == alice_session


async def test_revocation_check_fails_closed_when_redis_is_unreachable(client, test_user):
    _h, access, _r = await signed_in(client)
    dead = aioredis.from_url("redis://127.0.0.1:1/0", decode_responses=True, socket_connect_timeout=0.2)
    previous = app.dependency_overrides[get_redis]
    app.dependency_overrides[get_redis] = lambda: dead
    try:
        assert settings.SESSION_REVOCATION_FAIL_MODE == "closed"
        assert (await _me(client, access)).status_code == 401
    finally:
        app.dependency_overrides[get_redis] = previous
        await dead.aclose()


async def test_login_fails_closed_not_open_when_redis_is_unreachable(client, test_user):
    dead = aioredis.from_url("redis://127.0.0.1:1/0", decode_responses=True, socket_connect_timeout=0.2)
    previous = app.dependency_overrides[get_redis]
    app.dependency_overrides[get_redis] = lambda: dead
    try:
        with pytest.raises(Exception):  # the address limiter cannot count: the request errors out, it never passes unthrottled
            await login(client)
    finally:
        app.dependency_overrides[get_redis] = previous
        await dead.aclose()


# ── what an administrator's action leaves alive ───────────────────────────────────────────────────────────

async def _identity_admin(client, make_service_account):
    account, secret = await make_service_account(may_manage_identities=True)
    return await service_headers(client, account, secret)


@pytest.mark.xfail(strict=True, reason="finding SR-01: admin set-password leaves refresh rows alive once the 26 h Redis marker has expired")
async def test_admin_password_reset_durably_ends_a_stolen_refresh_token(client, test_user, make_service_account, _fresh_redis_per_test):
    _h, _a, stolen = await signed_in(client)
    admin = await _identity_admin(client, make_service_account)
    r = await client.post(f"/admin/identities/{test_user.id}/set-password", headers=admin,
                          json={"new_password": "an-admin-chosen-passphrase-9"})
    assert r.status_code == 204
    assert (await _refresh(client, stolen)).status_code == 401        # blocked by the marker for now ...
    await _fresh_redis_per_test.flushdb()                              # ... simulate the marker expiring (26 h)
    assert (await _refresh(client, stolen)).status_code == 401        # ... must STILL be dead


async def test_admin_password_reset_ends_refresh_rows_when_the_switch_is_on(client, db_session, test_user, make_service_account, monkeypatch, _fresh_redis_per_test):
    monkeypatch.setattr(settings, "ADMIN_ACTIONS_END_REFRESH_SESSIONS", True)
    _h, _a, stolen = await signed_in(client)
    admin = await _identity_admin(client, make_service_account)
    await client.post(f"/admin/identities/{test_user.id}/set-password", headers=admin,
                      json={"new_password": "an-admin-chosen-passphrase-9"})
    await _fresh_redis_per_test.flushdb()
    assert (await _refresh(client, stolen)).status_code == 401


@pytest.mark.xfail(strict=True, reason="finding SR-01: admin deactivate then re-activate brings an old refresh token back to life by default")
async def test_deactivation_and_reactivation_does_not_resurrect_old_refresh_tokens(client, test_user, make_service_account, _fresh_redis_per_test):
    _h, _a, old = await signed_in(client)
    admin = await _identity_admin(client, make_service_account)
    await client.post(f"/admin/identities/{test_user.id}/deactivate", headers=admin)
    await _fresh_redis_per_test.flushdb()
    await client.post(f"/admin/identities/{test_user.id}/activate", headers=admin)
    assert (await _refresh(client, old)).status_code == 401
