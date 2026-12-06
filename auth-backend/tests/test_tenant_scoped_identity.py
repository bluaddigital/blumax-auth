"""Accounts of one organisation each (owner decisions 2026-11-28 and 2026-12-06):

One account belongs to exactly one organisation. The username is the login name and is unique across the whole
platform; the e-mail may repeat across organisations but is never a login name. The same person at Apollo and at
Yashoda holds two accounts -- different ids, usernames, credentials and roles, never linked automatically -- and a
token carries exactly one tenant with that account's id as `sub`. The organisation comes from the account, never
from the request.
"""
from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import verify_password_constant_time
from app.models.tenant_membership import TenantMembership
from app.models.user import User

APOLLO = uuid.UUID("11111111-1111-4111-8111-111111111111")
YASHODA = uuid.UUID("22222222-2222-4222-8222-222222222222")
APOLLO_PW = "apollo-ravi-password-1"
YASHODA_PW = "yashoda-ravi-password-1"
REVEAL = {"X-Dev-Tooling-Reveal-Key": settings.DEV_TOOLING_RESET_CODE_REVEAL_KEY}
SYNC = {"X-Blumax-Auth-User-Sync-Key": settings.CORE_USER_SYNC_SERVICE_KEY}


@pytest.fixture
def mode_on(monkeypatch):
    monkeypatch.setattr(settings, "TENANT_SCOPED_IDENTITY_MODE", "on")


async def _admin_headers(client: AsyncClient, make_service_account) -> dict:
    account, secret = await make_service_account(may_manage_identities=True)
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


NAMES = {
    "apollo": "ravi.apollo", str(APOLLO): "ravi.apollo",
    "yashoda": "ravi.yashoda", str(YASHODA): "ravi.yashoda",
}


async def _create(client, headers, *, tenant_id, password, tenant_slug=None,
                  identifier="ravi@example.test", username="ravi.apollo"):
    body = {"identifier": identifier, "username": username, "password": password, "tenant_id": str(tenant_id)}
    if tenant_slug is not None:
        body["tenant_slug"] = tenant_slug
    return await client.post("/admin/identities", json=body, headers=headers)


@pytest.fixture
async def two_ravis(client: AsyncClient, make_service_account, mode_on) -> dict:
    headers = await _admin_headers(client, make_service_account)
    a = await _create(client, headers, tenant_id=APOLLO, tenant_slug="apollo", password=APOLLO_PW,
                      username="ravi.apollo")
    y = await _create(client, headers, tenant_id=YASHODA, tenant_slug="Yashoda", password=YASHODA_PW,
                      username="ravi.yashoda")
    assert a.status_code == 201, a.text
    assert y.status_code == 201, y.text
    return {"apollo": a.json()["id"], "yashoda": y.json()["id"], "headers": headers}


async def _login(client, *, tenant, password, identifier=None, **extra):
    """By default signs in as the username of the account at `tenant` (the hospital code is only a check)."""
    identifier = identifier or NAMES.get(str(tenant).lower(), "ravi.apollo")
    body = {"identifier": identifier, "password": password, **extra}
    if tenant is not None:
        body["tenant"] = tenant
    return await client.post("/auth/login", json=body)


async def _me(client, access):
    return await client.get("/auth/me", headers={"Authorization": f"Bearer {access}"})


# --- identity creation -------------------------------------------------------


async def test_mode_off_refuses_tenant_scoped_creation(client: AsyncClient, make_service_account):
    assert settings.TENANT_SCOPED_IDENTITY_MODE == "off"  # the default
    headers = await _admin_headers(client, make_service_account)
    r = await _create(client, headers, tenant_id=APOLLO, password=APOLLO_PW)
    assert r.status_code == 400


async def test_two_organisations_two_accounts_with_the_same_email(two_ravis, db_session: AsyncSession):
    assert two_ravis["apollo"] != two_ravis["yashoda"]
    rows = (await db_session.execute(select(User).order_by(User.tenant_id))).scalars().all()
    assert [(r.tenant_id, r.username_normalized, r.identifier) for r in rows] == [
        (APOLLO, "ravi.apollo", "ravi@example.test"), (YASHODA, "ravi.yashoda", "ravi@example.test"),
    ]


@pytest.mark.parametrize("tenant,identifier,username", [
    (APOLLO, "other@example.test", " RAVI.Apollo "),      # same username, other case/spaces, same organisation
    (YASHODA, "other@example.test", "Ravi.Apollo"),       # same username in ANOTHER organisation
    (APOLLO, "RAVI@example.test", "someone-else"),        # same e-mail, other case, same organisation
])
async def test_duplicate_rejected(client, two_ravis, tenant, identifier, username):
    r = await _create(client, two_ravis["headers"], tenant_id=tenant, password="p-123456789-long",
                      identifier=identifier, username=username)
    assert r.status_code == 409, r.text


@pytest.mark.parametrize("username", [None, "", "ab", "a b c", "-start", "name@host", "x" * 65, "ravi/x"])
async def test_username_is_required_and_plain(client, two_ravis, username):
    r = await _create(client, two_ravis["headers"], tenant_id=APOLLO, password="p-123456789-long",
                      identifier="fresh@example.test", username=username)
    assert r.status_code == 400, r.text


async def test_tenant_slug_cannot_be_repointed(client, two_ravis):
    r = await _create(client, two_ravis["headers"], tenant_id=uuid.uuid4(), tenant_slug="apollo",
                      password="p-123456789", identifier="new@example.test", username="newperson")
    assert r.status_code == 409
    r = await _create(client, two_ravis["headers"], tenant_id=APOLLO, tenant_slug="apollo-2",
                      password="p-123456789", identifier="new@example.test", username="newperson")
    assert r.status_code == 409


async def test_global_accounts_share_the_one_username_namespace(client, two_ravis):
    """A legacy global account may not take a username that exists inside an organisation, nor an identifier that
    is somebody's username; it may reuse an e-mail."""
    headers = two_ravis["headers"]
    r = await client.post("/admin/identities", json={
        "identifier": "ravi@example.test", "username": "RAVI.apollo", "password": "global-pw-123",
    }, headers=headers)
    assert r.status_code == 409
    r = await client.post("/admin/identities", json={"identifier": "ravi.yashoda", "password": "global-pw-123"},
                          headers=headers)
    assert r.status_code == 409
    r = await client.post("/admin/identities", json={
        "identifier": "ravi@example.test", "username": "ravi.global", "password": "global-pw-123",
    }, headers=headers)
    assert r.status_code == 201, r.text
    assert r.json()["tenant_id"] is None
    r = await client.post("/admin/identities", json={
        "identifier": "RAVI@example.test", "password": "global-pw-123",
    }, headers=headers)
    assert r.status_code == 409  # two GLOBAL accounts cannot share an identifier
    # And an organisation account may not take a username that is a global account's identifier.
    r = await _create(client, headers, tenant_id=APOLLO, password="p-123456789-long",
                      identifier="n@example.test", username="ravi@example.test")
    assert r.status_code == 400


# --- login -------------------------------------------------------------------


async def test_each_tenant_password_authenticates_only_its_own_account(client, two_ravis):
    ok_a = await _login(client, tenant="apollo", password=APOLLO_PW)
    ok_y = await _login(client, tenant="YASHODA", password=YASHODA_PW)
    assert ok_a.status_code == 200 and ok_y.status_code == 200

    me_a = (await _me(client, ok_a.json()["access_token"])).json()
    me_y = (await _me(client, ok_y.json()["access_token"])).json()
    assert (me_a["sub"], me_a["tid"], me_a["tsl"]) == (two_ravis["apollo"], str(APOLLO), "apollo")
    assert (me_y["sub"], me_y["tid"], me_y["tsl"]) == (two_ravis["yashoda"], str(YASHODA), "yashoda")
    assert me_a["arc"] == "VIEWER" and me_a["fac"] == []  # no membership -> most restrictive

    # One tenant's password never authenticates the other tenant's account.
    assert (await _login(client, tenant="yashoda", password=APOLLO_PW)).status_code == 401
    assert (await _login(client, tenant="apollo", password=YASHODA_PW)).status_code == 401
    # Username in other case with spaces, with the organisation named by UUID.
    r = await _login(client, tenant=str(APOLLO), password=APOLLO_PW, identifier=" RAVI.Apollo ")
    assert r.status_code == 200
    assert (await _me(client, r.json()["access_token"])).json()["sub"] == two_ravis["apollo"]


async def test_username_alone_signs_in_and_the_organisation_comes_from_the_account(client, two_ravis):
    r = await _login(client, tenant=None, password=APOLLO_PW)
    assert r.status_code == 200, r.text
    me = (await _me(client, r.json()["access_token"])).json()
    assert (me["sub"], me["tid"]) == (two_ravis["apollo"], str(APOLLO))
    # The e-mail is not a login name for an account of an organisation, even though it is unique within it.
    for who in ("ravi@example.test", "RAVI@EXAMPLE.TEST"):
        assert (await _login(client, tenant=None, password=APOLLO_PW, identifier=who)).status_code == 401
    # A hospital code naming another organisation does not find the account, however it is spelt.
    r = await _login(client, tenant="yashoda", password=APOLLO_PW, identifier="ravi.apollo")
    assert r.status_code == 401
    r = await _login(client, tenant=None, password=APOLLO_PW, tenant_id=str(YASHODA))
    assert r.status_code == 401


async def test_unknown_tenant_and_conflicting_tenant_id_refused(client, two_ravis):
    assert (await _login(client, tenant="no-such-hospital", password=APOLLO_PW)).status_code == 401
    r = await _login(client, tenant="apollo", password=APOLLO_PW, tenant_id=str(YASHODA))
    assert r.status_code == 401


async def test_membership_of_another_tenant_never_used(client, two_ravis, db_session: AsyncSession):
    db_session.add(TenantMembership(
        user_id=uuid.UUID(two_ravis["apollo"]), tenant_id=APOLLO, tenant_slug="apollo",
        role_name="Pharmacist", role_archetype="CLINICIAN", facility_ids=[],
    ))
    await db_session.commit()
    r = await _login(client, tenant="apollo", password=APOLLO_PW)
    me = (await _me(client, r.json()["access_token"])).json()
    assert (me["tid"], me["rol"], me["arc"]) == (str(APOLLO), "Pharmacist", "CLINICIAN")

    # Core's membership push for a tenant-scoped account naming another tenant is refused.
    r = await client.post("/internal/memberships/sync", headers=SYNC, json={
        "user_id": two_ravis["apollo"], "tenant_id": str(YASHODA), "role_name": "Admin",
    })
    assert r.status_code == 409
    rows = (await db_session.execute(select(TenantMembership))).scalars().all()
    assert [(m.user_id, m.tenant_id) for m in rows] == [(uuid.UUID(two_ravis["apollo"]), APOLLO)]


async def test_core_user_sync_cannot_rewrite_tenant_scoped_account(client, two_ravis, db_session):
    r = await client.post("/internal/users/sync", headers=SYNC, json={
        "user_id": two_ravis["apollo"], "identifier": "x@example.test", "hashed_password": "$2b$12$x",
    })
    assert r.status_code == 409
    row = await db_session.get(User, uuid.UUID(two_ravis["apollo"]))
    await db_session.refresh(row)
    assert verify_password_constant_time(APOLLO_PW, row.hashed_password)


async def test_legacy_global_user_keeps_working_with_mode_on(client, test_user: User, mode_on, db_session):
    r = await client.post("/auth/login", json={
        "identifier": "alice@example.test", "password": "correct-horse-battery-staple",
    })
    assert r.status_code == 200
    # With a tenant: bound through its membership in that tenant only.
    db_session.add(TenantMembership(
        user_id=test_user.id, tenant_id=APOLLO, tenant_slug="apollo", role_name="Nurse", role_archetype="CLINICIAN",
        facility_ids=[],
    ))
    await db_session.commit()
    r = await _login(client, tenant=str(APOLLO), identifier="alice", password="correct-horse-battery-staple")
    assert r.status_code == 200
    me = (await _me(client, r.json()["access_token"])).json()
    assert (me["sub"], me["tid"]) == (str(test_user.id), str(APOLLO))
    r = await _login(client, tenant=str(YASHODA), identifier="alice", password="correct-horse-battery-staple")
    assert r.status_code == 401


async def test_mode_off_ignores_tenant_field(client, test_user: User):
    r = await _login(client, tenant="anything", identifier="alice@example.test",
                     password="correct-horse-battery-staple")
    assert r.status_code == 200
    assert (await _me(client, r.json()["access_token"])).json()["tid"] is None


# --- refresh / logout / revocation / reset stay tenant-bound ------------------


async def test_refresh_stays_bound_to_own_tenant(client, two_ravis):
    refresh = (await _login(client, tenant="apollo", password=APOLLO_PW)).json()["refresh_token"]
    r = await client.post("/auth/refresh", json={"refresh_token": refresh, "tenant_id": str(YASHODA)})
    assert r.status_code == 401

    refresh = (await _login(client, tenant="apollo", password=APOLLO_PW)).json()["refresh_token"]
    r = await client.post("/auth/refresh", json={"refresh_token": refresh})
    assert r.status_code == 200
    me = (await _me(client, r.json()["access_token"])).json()
    assert (me["sub"], me["tid"]) == (two_ravis["apollo"], str(APOLLO))


async def test_logout_everywhere_in_one_tenant_leaves_the_other_alone(client, two_ravis):
    a = (await _login(client, tenant="apollo", password=APOLLO_PW)).json()
    y = (await _login(client, tenant="yashoda", password=YASHODA_PW)).json()
    r = await client.post("/auth/logout", json={"refresh_token": a["refresh_token"], "all_devices": True})
    assert r.status_code == 204
    assert (await _me(client, a["access_token"])).status_code == 401
    assert (await _me(client, y["access_token"])).status_code == 200
    assert (await client.post("/auth/refresh", json={"refresh_token": y["refresh_token"]})).status_code == 200


async def test_password_reset_starts_from_the_username(client, two_ravis, db_session):
    y = (await _login(client, tenant="yashoda", password=YASHODA_PW)).json()

    # The e-mail alone finds nothing (and the answer is the same): no code issued.
    r = await client.post("/auth/password-reset/request", json={"identifier": "ravi@example.test"}, headers=REVEAL)
    assert r.status_code == 202 and "dev_reset_code" not in r.json()
    # A hospital code naming another organisation finds nothing either.
    r = await client.post("/auth/password-reset/request",
                          json={"identifier": "ravi.apollo", "tenant": "yashoda"}, headers=REVEAL)
    assert "dev_reset_code" not in r.json()

    r = await client.post("/auth/password-reset/request", json={"identifier": "Ravi.Apollo"}, headers=REVEAL)
    code = r.json()["dev_reset_code"]
    r = await client.post("/auth/password-reset/confirm", json={"reset_code": code, "new_password": "new-apollo-pw-1"})
    assert r.status_code == 204

    assert (await _login(client, tenant="apollo", password="new-apollo-pw-1")).status_code == 200
    assert (await _login(client, tenant="apollo", password=APOLLO_PW)).status_code == 401
    # The other organisation's account: same e-mail, untouched password, same live session.
    assert (await _login(client, tenant="yashoda", password=YASHODA_PW)).status_code == 200
    assert (await _me(client, y["access_token"])).status_code == 200
    assert (await client.post("/auth/refresh", json={"refresh_token": y["refresh_token"]})).status_code == 200


async def test_admin_deactivate_is_per_account(client, two_ravis):
    r = await client.post(f"/admin/identities/{two_ravis['apollo']}/deactivate", headers=two_ravis["headers"])
    assert r.status_code == 204
    assert (await _login(client, tenant="apollo", password=APOLLO_PW)).status_code == 401
    assert (await _login(client, tenant="yashoda", password=YASHODA_PW)).status_code == 200


# --- follow-ups 2026-11-28: session bound to the login's tenant; per-account limit


async def test_legacy_account_refresh_cannot_switch_to_its_other_tenant(client, test_user: User, mode_on, db_session):
    """A global legacy account with memberships in two tenants signs in on
    Apollo's page: its refresh token is bound to Apollo, so naming Yashoda
    on refresh is refused and a plain refresh stays in Apollo."""
    for tid, slug in ((APOLLO, "apollo"), (YASHODA, "yashoda")):
        db_session.add(TenantMembership(
            user_id=test_user.id, tenant_id=tid, tenant_slug=slug, role_name="Nurse",
            role_archetype="CLINICIAN", facility_ids=[],
        ))
    await db_session.commit()
    pw = "correct-horse-battery-staple"
    refresh = (await _login(client, tenant=str(APOLLO), identifier="alice", password=pw)).json()["refresh_token"]
    r = await client.post("/auth/refresh", json={"refresh_token": refresh, "tenant_id": str(YASHODA)})
    assert r.status_code == 401
    # the refused attempt did not rotate or revoke the session
    r = await client.post("/auth/refresh", json={"refresh_token": refresh})
    assert r.status_code == 200, r.text
    assert (await _me(client, r.json()["access_token"])).json()["tid"] == str(APOLLO)
    # and the rotated token carries the same binding
    r2 = await client.post("/auth/refresh", json={"refresh_token": r.json()["refresh_token"], "tenant_id": str(YASHODA)})
    assert r2.status_code == 401


async def test_login_without_hospital_keeps_old_refresh_behaviour(client, test_user: User, mode_on, db_session):
    db_session.add(TenantMembership(
        user_id=test_user.id, tenant_id=APOLLO, tenant_slug="apollo", role_name="Nurse",
        role_archetype="CLINICIAN", facility_ids=[],
    ))
    await db_session.commit()
    r = await client.post("/auth/login", json={"identifier": "alice@example.test", "password": "correct-horse-battery-staple"})
    assert r.status_code == 200
    r = await client.post("/auth/refresh", json={"refresh_token": r.json()["refresh_token"], "tenant_id": str(APOLLO)})
    assert r.status_code == 200


async def test_failed_logins_are_limited_per_account_in_a_tenant(client, two_ravis, monkeypatch, _fresh_redis_per_test):
    monkeypatch.setattr(settings, "LOGIN_ACCOUNT_FAILURE_LIMIT", 3)
    monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 100)
    for _ in range(3):
        assert (await _login(client, tenant="apollo", password="wrong")).status_code == 401
    # even the right password is refused while the limit holds
    assert (await _login(client, tenant="apollo", password=APOLLO_PW)).status_code == 429
    # the other organisation's account is a different account, unaffected
    assert (await _login(client, tenant="yashoda", password=YASHODA_PW)).status_code == 200


async def test_unknown_hospital_code_is_limited_like_a_wrong_password(client, two_ravis, monkeypatch):
    monkeypatch.setattr(settings, "LOGIN_ACCOUNT_FAILURE_LIMIT", 2)
    monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 100)
    for _ in range(2):
        r = await _login(client, tenant="no-such-hospital", password=APOLLO_PW)
        assert (r.status_code, r.json()["detail"]) == (401, "Invalid credentials")
    assert (await _login(client, tenant="no-such-hospital", password=APOLLO_PW)).status_code == 429


async def test_successful_login_clears_the_account_counter(client, two_ravis, monkeypatch):
    monkeypatch.setattr(settings, "LOGIN_ACCOUNT_FAILURE_LIMIT", 3)
    monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 100)
    for _ in range(2):
        await _login(client, tenant="apollo", password="wrong")
    assert (await _login(client, tenant="apollo", password=APOLLO_PW)).status_code == 200
    for _ in range(2):
        assert (await _login(client, tenant="apollo", password="wrong")).status_code == 401
    assert (await _login(client, tenant="apollo", password=APOLLO_PW)).status_code == 200
