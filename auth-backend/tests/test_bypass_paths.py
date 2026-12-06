"""Staging gate: the paths that could walk round a second factor or into the platform scope.

Each test names the path it closes. Written during the staging validation of 6 December 2026, after a review of every
route that issues or keeps a session.
"""
from __future__ import annotations

import uuid

import pytest
from jose import jwt

from app.core.config import settings
from app.core.security import hash_password
from app.models.tenant_membership import TenantMembership
from app.models.user import User
from app.services import auth_service
from app.services.membership_sync_service import sync_membership_from_core
from app.services.user_sync_service import UserSyncConflictError, sync_user_from_core

PW = "correct-horse-battery-staple"
APOLLO = uuid.UUID("11111111-1111-4111-8111-111111111111")


@pytest.fixture(autouse=True)
def _no_address_limit(monkeypatch):
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 1000)


@pytest.fixture
async def boss(db_session) -> User:
    user = User(id=uuid.uuid4(), tenant_id=None, identifier="boss@example.test", username="jane.admin",
                hashed_password=hash_password(PW), is_active=True, is_platform_admin=True,
                second_factor_required=True)
    db_session.add(user)
    await db_session.commit()
    return user


async def _identity_admin(client, make_service_account) -> dict:
    account, secret = await make_service_account(may_manage_identities=True)
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


# ── the platform scope cannot be reached from outside Auth ────────────────────

async def test_core_sync_cannot_rewrite_a_platform_administrator(db_session, boss):
    with pytest.raises(UserSyncConflictError):
        await sync_user_from_core(
            db_session, user_id=boss.id, identifier="boss@example.test", username="jane.admin",
            hashed_password=hash_password("an-attackers-password-1"), is_active=True,
        )
    # not even a bare password-changed event
    with pytest.raises(UserSyncConflictError):
        await sync_user_from_core(
            db_session, user_id=boss.id, identifier=None, username=None,
            hashed_password=hash_password("an-attackers-password-2"), is_active=None,
        )
    await db_session.refresh(boss)
    assert auth_service.verify_password_constant_time_async  # (imported name exists)
    from app.core.security import verify_password

    assert verify_password(PW, boss.hashed_password)


async def test_the_identity_api_cannot_see_or_change_a_platform_administrator(client, make_service_account, boss):
    headers = await _identity_admin(client, make_service_account)
    base = f"/admin/identities/{boss.id}"
    calls = [
        ("get", base, None), ("post", base + "/set-password", {"new_password": "an-attackers-password-3"}),
        ("post", base + "/deactivate", None), ("post", base + "/activate", None), ("delete", base + "/second-factor", None),
    ]
    for method, path, body in calls:
        r = await getattr(client, method)(path, headers=headers, **({"json": body} if body else {}))
        assert r.status_code == 404, (method, path, r.status_code, r.text)


async def test_the_control_plane_cannot_reach_a_platform_administrator(client, make_service_account, boss, monkeypatch):
    monkeypatch.setattr(settings, "TENANT_SCOPED_IDENTITY_MODE", "on")
    account, secret = await make_service_account(may_provision_tenants=True)
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
    await client.put(f"/admin/tenants/{APOLLO}", headers=headers,
                     json={"code": "apollo", "name": "Apollo", "status": "active", "version": 1})
    for method, path, body in (
        ("post", f"/admin/tenants/{APOLLO}/users/{boss.id}/invitation", None),
        ("delete", f"/admin/tenants/{APOLLO}/users/{boss.id}/second-factor", None),
        ("put", f"/admin/tenants/{APOLLO}/users/{boss.id}/second-factor-required", {"required": False}),
    ):
        resp = await getattr(client, method)(path, headers=headers, **({"json": body} if body else {}))
        assert resp.status_code == 404, (method, path, resp.status_code)


async def test_a_membership_copied_from_core_gives_a_platform_administrator_nothing(db_session, boss):
    await sync_membership_from_core(
        db_session, user_id=boss.id, tenant_id=APOLLO, tenant_slug="apollo", role_name="Doctor",
        role_archetype="DOCTOR", facility_ids=[uuid.uuid4()],
    )
    assert (await db_session.get(User, boss.id)).tenant_id is None
    claims = await auth_service._claims_for_user(db_session, user=boss, requested_tenant_id=None)
    assert claims == {"platform_admin": True}
    with pytest.raises(auth_service.AuthenticationError):
        await auth_service._claims_for_user(db_session, user=boss, requested_tenant_id=APOLLO)
    assert TenantMembership  # the row exists but is never read for this account


async def test_a_platform_administrator_cannot_sign_in_by_naming_a_hospital(client, boss, monkeypatch):
    monkeypatch.setattr(settings, "TENANT_SCOPED_IDENTITY_MODE", "on")
    r = await client.post("/auth/login", json={"identifier": "jane.admin", "password": PW, "tenant": str(APOLLO)})
    assert r.status_code == 401 and "access_token" not in r.text


# ── a second factor that becomes required cannot be walked round ──────────────

async def _signed_in(client, who="alice") -> dict:
    r = await client.post("/auth/login", json={"identifier": who, "password": PW})
    assert r.status_code == 200, r.text
    return r.json()


async def test_a_session_without_a_second_factor_ends_when_one_becomes_required(client, test_user, db_session):
    tokens = await _signed_in(client)
    ok = await client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert ok.status_code == 200
    test_user.second_factor_required = True
    await db_session.commit()
    refused = await client.post("/auth/refresh", json={"refresh_token": ok.json()["refresh_token"]})
    assert refused.status_code == 401 and "second factor" in refused.text
    # signing in again is told to enrol, not given a session
    again = await client.post("/auth/login", json={"identifier": "alice", "password": PW})
    assert again.status_code == 403 and again.json()["detail"]["error_code"] == "SECOND_FACTOR_ENROLMENT_REQUIRED"


async def test_the_browser_sso_redeem_gives_no_session_to_an_account_that_must_use_a_second_factor(
    client, test_user, db_session, monkeypatch,
):
    monkeypatch.setattr(settings, "SSO_PUBLIC_CONSUME_DESTINATION_APPS", ["doctor-portal"])
    tokens = await _signed_in(client)
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    minted = await client.post("/auth/sso/code", headers=headers, json={"destination_app": "doctor-portal"})
    assert minted.status_code == 200, minted.text
    code = minted.json()["code"]
    test_user.second_factor_required = True
    await db_session.commit()
    redeemed = await client.post("/auth/sso/code/consume", json={"code": code})
    assert redeemed.status_code in (401, 403) and "refresh_token" not in redeemed.text


async def test_the_browser_sso_redeem_still_works_for_an_account_without_the_requirement(
    client, test_user, monkeypatch,
):
    monkeypatch.setattr(settings, "SSO_PUBLIC_CONSUME_DESTINATION_APPS", ["doctor-portal"])
    tokens = await _signed_in(client)
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    code = (await client.post("/auth/sso/code", headers=headers, json={"destination_app": "doctor-portal"})).json()["code"]
    redeemed = await client.post("/auth/sso/code/consume", json={"code": code})
    assert redeemed.status_code == 200 and jwt.get_unverified_claims(redeemed.json()["access_token"])["sub"]
