"""Scoped service tokens and service-account grants (POST /auth/service-token/scoped, /admin/service-grants), the internal
shared-key routes, and the service secret lifecycle. Scope (4) of the review."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.core.config import Settings
from app.core.security import decode_token, hash_password, verify_password
from app.models.service_account import ServiceAccount
from app.models.service_account_grant import ServiceAccountGrant
from sec_helpers import bearer, make_user, service_headers

SCOPED = "/auth/service-token/scoped"
TENANT_A, TENANT_B = uuid.uuid4(), uuid.uuid4()
BASE = {"DATABASE_URL": "postgresql+asyncpg://u:p@h/db", "REDIS_URL": "redis://h:6379/0"}


async def _grant(db, account, *, tenant=TENANT_A, audience="blumax-core", actions=("view_patient",)):
    db.add(ServiceAccountGrant(service_account_id=account.id, audience=audience, tenant_id=tenant,
                               actions=list(actions), granted_by="test"))
    await db.commit()


def _body(account, secret, *, tenant=TENANT_A, audience="blumax-core", actions=("view_patient",)):
    return {"client_id": account.client_id, "client_secret": secret, "audience": audience,
            "tenant_id": str(tenant), "actions": list(actions)}


@pytest.fixture(autouse=True)
def _open(no_address_limit):
    return None


# ── authentication of the caller ─────────────────────────────────────────────────────────────────────────

async def test_wrong_secret_and_unknown_client_are_the_same_401(client, make_service_account, db_session):
    account, _secret = await make_service_account()
    await _grant(db_session, account)
    a = await client.post(SCOPED, json=_body(account, "wrong-secret-value"))
    b = await client.post(SCOPED, json={**_body(account, "x"), "client_id": "no-such-client"})
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


async def test_deactivated_service_account_gets_no_token(client, make_service_account, db_session):
    account, secret = await make_service_account(is_active=False)
    await _grant(db_session, account)
    assert (await client.post(SCOPED, json=_body(account, secret))).status_code == 401
    assert (await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})).status_code == 401


async def test_secret_is_stored_only_as_a_hash(client, make_service_account, db_session):
    account, secret = await make_service_account()
    row = (await db_session.execute(select(ServiceAccount).where(ServiceAccount.id == account.id))).scalar_one()
    assert secret not in row.client_secret_hash and row.client_secret_hash.startswith("$2")
    assert verify_password(secret, row.client_secret_hash)


async def test_an_expired_secret_and_an_expired_previous_secret_are_refused(client, make_service_account, db_session):
    account, secret = await make_service_account()
    await _grant(db_session, account)
    account.secret_expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()
    assert (await client.post(SCOPED, json=_body(account, secret))).status_code == 401
    account.secret_expires_at = None
    account.previous_secret_hash = hash_password("the-old-secret-value")
    account.previous_secret_expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()
    assert (await client.post(SCOPED, json=_body(account, "the-old-secret-value"))).status_code == 401
    account.previous_secret_expires_at = datetime.now(UTC) + timedelta(hours=1)
    await db_session.commit()
    assert (await client.post(SCOPED, json=_body(account, "the-old-secret-value"))).status_code == 200


async def test_per_address_limit_applies_to_service_secret_guessing(client, make_service_account, monkeypatch):
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 10)
    account, _s = await make_service_account()
    codes = [(await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": f"g{i}"})).status_code for i in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]


@pytest.mark.xfail(strict=True, reason="finding SR-08: no per-account throttle on service secrets; only the per-address limit exists")
async def test_service_secret_guessing_from_many_addresses_is_throttled_per_account(client_from, make_service_account):
    account, _s = await make_service_account()
    statuses = []
    for n in range(40):
        c = client_from(f"10.8.0.{n + 1}")
        statuses.append((await c.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": f"guess-{n}"})).status_code)
    assert 429 in statuses


# ── audience / tenant / action enforcement ───────────────────────────────────────────────────────────────

async def test_granted_request_yields_a_short_token_for_one_tenant_and_the_requested_subset(client, make_service_account, db_session):
    account, secret = await make_service_account()
    await _grant(db_session, account, actions=("view_patient", "view_provider"))
    r = await client.post(SCOPED, json=_body(account, secret, actions=("view_patient",)))
    assert r.status_code == 200
    c = decode_token(r.json()["access_token"], expected_type="service")
    assert c["scope"] == "view_patient" and c["tid"] == str(TENANT_A) and c["aud"][1] == "blumax-core"
    assert c["exp"] - c["iat"] <= 600 and "act" not in c and "adm" not in c


async def test_more_actions_than_granted_is_refused_as_a_whole(client, make_service_account, db_session):
    account, secret = await make_service_account()
    await _grant(db_session, account)
    r = await client.post(SCOPED, json=_body(account, secret, actions=("view_patient", "create_patient")))
    assert r.status_code == 403 and "access_token" not in r.text


async def test_another_tenant_and_another_audience_are_refused_with_one_generic_answer(client, make_service_account, db_session):
    account, secret = await make_service_account()
    await _grant(db_session, account)
    other_tenant = await client.post(SCOPED, json=_body(account, secret, tenant=TENANT_B))
    other_aud = await client.post(SCOPED, json=_body(account, secret, audience="blumax-billing"))
    assert other_tenant.status_code == other_aud.status_code == 403
    assert other_tenant.json() == other_aud.json() == {"detail": "Not permitted"}


async def test_a_grant_row_for_an_audience_outside_the_allow_list_is_never_honoured(client, make_service_account, db_session):
    account, secret = await make_service_account()
    await _grant(db_session, account, audience="blumax-evil")
    assert (await client.post(SCOPED, json=_body(account, secret, audience="blumax-evil"))).status_code == 403


async def test_malformed_action_lists_are_refused(client, make_service_account, db_session):
    account, secret = await make_service_account()
    await _grant(db_session, account)
    for actions in ([], [""], ["   "], ["view_patient create_patient"], ["view_patient\tcreate_patient"]):
        r = await client.post(SCOPED, json=_body(account, secret, actions=actions))
        assert r.status_code in (403, 422), actions


async def test_a_scope_cannot_be_smuggled_in_through_the_actions_list(client, make_service_account, db_session):
    """`scope` is a space-separated claim: an action holding a space would add a second action. Refused."""
    account, secret = await make_service_account()
    await _grant(db_session, account, actions=("view_patient",))
    r = await client.post(SCOPED, json=_body(account, secret, actions=["view_patient admin"]))
    assert r.status_code == 403


async def test_revoking_the_grant_stops_new_tokens_at_once(client, make_service_account, db_session):
    account, secret = await make_service_account()
    await _grant(db_session, account)
    assert (await client.post(SCOPED, json=_body(account, secret))).status_code == 200
    for g in (await db_session.execute(select(ServiceAccountGrant))).scalars():
        await db_session.delete(g)
    await db_session.commit()
    assert (await client.post(SCOPED, json=_body(account, secret))).status_code == 403


async def test_a_scoped_token_cannot_administer_anything(client, make_service_account, db_session):
    account, secret = await make_service_account()
    await _grant(db_session, account)
    token = (await client.post(SCOPED, json=_body(account, secret))).json()["access_token"]
    for method, path in (("get", "/admin/service-grants"), ("get", f"/admin/identities/{uuid.uuid4()}"),
                         ("get", f"/admin/tenants/{TENANT_A}")):
        assert (await getattr(client, method)(path, headers=bearer(token))).status_code == 403, path


# ── grant administration ─────────────────────────────────────────────────────────────────────────────────

async def test_grant_administration_needs_the_grant_flag(client, make_service_account):
    plain, secret = await make_service_account()
    headers = await service_headers(client, plain, secret)
    assert (await client.get("/admin/service-grants", headers=headers)).status_code == 403
    assert (await client.put(f"/admin/service-grants/tenants/{TENANT_A}", headers=headers,
                             json={"audience": "blumax-core", "grants": []})).status_code == 403


async def test_a_grant_manager_cannot_grant_itself_or_another_manager_anything(client, make_service_account):
    manager, secret = await make_service_account(may_manage_grants=True)
    other, _ = await make_service_account(may_manage_grants=True)
    headers = await service_headers(client, manager, secret)
    for target in (manager, other):
        r = await client.put(f"/admin/service-grants/tenants/{TENANT_A}", headers=headers,
                             json={"audience": "blumax-core", "grants": [{"service": target.name, "actions": ["view_patient"]}]})
        assert r.status_code == 422, target.name


async def test_grants_cannot_be_written_for_an_unlisted_audience_or_unknown_service(client, make_service_account):
    manager, secret = await make_service_account(may_manage_grants=True)
    headers = await service_headers(client, manager, secret)
    r = await client.put(f"/admin/service-grants/tenants/{TENANT_A}", headers=headers,
                         json={"audience": "blumax-evil", "grants": []})
    assert r.status_code == 422
    r = await client.put(f"/admin/service-grants/tenants/{TENANT_A}", headers=headers,
                         json={"audience": "blumax-core", "grants": [{"service": "ghost", "actions": ["x"]}]})
    assert r.status_code == 422


async def test_pushing_grants_for_one_tenant_never_touches_another_tenant(client, make_service_account, db_session):
    manager, msecret = await make_service_account(may_manage_grants=True)
    worker, _w = await make_service_account(name="worker-one")
    await _grant(db_session, worker, tenant=TENANT_B)
    headers = await service_headers(client, manager, msecret)
    r = await client.put(f"/admin/service-grants/tenants/{TENANT_A}", headers=headers,
                         json={"audience": "blumax-core", "grants": []})
    assert r.status_code == 200 and r.json()["deleted"] == 0
    rows = (await db_session.execute(select(ServiceAccountGrant).where(ServiceAccountGrant.tenant_id == TENANT_B))).scalars().all()
    assert len(rows) == 1


# ── internal shared-key routes ───────────────────────────────────────────────────────────────────────────

SYNC_HEADER, MINT_HEADER = "X-Blumax-Auth-User-Sync-Key", "X-Blumax-Auth-Token-Mint-Key"


async def test_internal_routes_refuse_a_missing_or_wrong_key(client, test_user):
    calls = [("/internal/users/sync", {"user_id": str(uuid.uuid4()), "hashed_password": "x"}, SYNC_HEADER),
             ("/internal/memberships/revoke", {"user_id": str(uuid.uuid4()), "tenant_id": str(TENANT_A)}, SYNC_HEADER),
             ("/internal/tokens/mint-for-verified-identity", {"user_id": str(test_user.id)}, MINT_HEADER)]
    for path, body, header in calls:
        assert (await client.post(path, json=body)).status_code == 401, path
        assert (await client.post(path, json=body, headers={header: "wrong"})).status_code == 401, path
        assert (await client.post(path, json=body, headers={header: ""})).status_code == 401, path


async def test_the_sync_key_cannot_mint_and_the_mint_key_cannot_sync(client, test_user):
    from app.core.config import settings

    mint = await client.post("/internal/tokens/mint-for-verified-identity", json={"user_id": str(test_user.id)},
                             headers={MINT_HEADER: settings.CORE_USER_SYNC_SERVICE_KEY})
    sync = await client.post("/internal/users/sync", json={"user_id": str(test_user.id), "hashed_password": "x"},
                             headers={SYNC_HEADER: settings.CORE_TOKEN_MINT_SERVICE_KEY})
    assert mint.status_code == sync.status_code == 401


async def test_mint_for_verified_identity_never_mints_for_a_platform_administrator_or_a_disabled_account(client, db_session):
    from app.core.config import settings

    admin = await make_user(db_session, identifier="boss@example.test", username="boss", is_platform_admin=True)
    off = await make_user(db_session, identifier="off@example.test", username="off")
    off.is_active = False
    await db_session.commit()
    for user in (admin, off):
        r = await client.post("/internal/tokens/mint-for-verified-identity", json={"user_id": str(user.id)},
                              headers={MINT_HEADER: settings.CORE_TOKEN_MINT_SERVICE_KEY})
        assert r.status_code == 422 and "access_token" not in r.text, user.username


async def test_core_sync_cannot_overwrite_a_tenant_account(client, db_session, mode_on):
    from app.core.config import settings
    from sec_helpers import APOLLO

    tenant_user = await make_user(db_session, identifier="t@example.test", username="tenant.user", tenant_id=APOLLO)
    r = await client.post("/internal/users/sync", headers={SYNC_HEADER: settings.CORE_USER_SYNC_SERVICE_KEY},
                          json={"user_id": str(tenant_user.id), "hashed_password": hash_password("attacker-chosen-1")})
    assert r.status_code == 409


def test_production_refuses_the_development_keys():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **BASE, ENVIRONMENT="production")


@pytest.mark.xfail(strict=True, reason="finding SR-04: production accepts the same value for the sync key and the mint key, and any 32-character value")
def test_production_requires_distinct_high_entropy_service_keys():
    same = "k" * 40
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **BASE, ENVIRONMENT="production",
                 CORE_USER_SYNC_SERVICE_KEY=same, CORE_TOKEN_MINT_SERVICE_KEY=same)


@pytest.mark.parametrize("spelling", ["Production", "PRODUCTION", " production ", "production"])
def test_environment_spelling_cannot_switch_off_the_production_behaviour(spelling):
    """SR-03 (fixed): the guard and is_production read one normalised name, so no spelling of production is development."""
    s = Settings(_env_file=None, **BASE, ENVIRONMENT=spelling,
                 CORE_USER_SYNC_SERVICE_KEY="s" * 40, CORE_TOKEN_MINT_SERVICE_KEY="m" * 40)
    assert s.is_production and s.environment_name == "production"


@pytest.mark.parametrize("spelling", ["Production", " production "])
def test_a_differently_spelled_production_still_refuses_the_development_keys(spelling):
    with pytest.raises(ValidationError, match="REFUSED in production"):
        Settings(_env_file=None, **BASE, ENVIRONMENT=spelling)


# ── mass assignment ──────────────────────────────────────────────────────────────────────────────────────

async def test_identity_creation_ignores_privilege_fields_in_the_body(client, db_session, make_service_account):
    account, secret = await make_service_account(may_manage_identities=True)
    headers = await service_headers(client, account, secret)
    r = await client.post("/admin/identities", headers=headers, json={
        "identifier": "new@example.test", "username": "new.person", "password": "a-passphrase-for-testing-1",
        "is_platform_admin": True, "second_factor_required": False, "is_active": False, "id": str(uuid.uuid4()),
        "email_verified_at": "2026-01-01T00:00:00Z", "version": 99,
    })
    assert r.status_code == 201
    from app.models.user import User

    row = (await db_session.execute(select(User).where(User.identifier == "new@example.test"))).scalar_one()
    assert not row.is_platform_admin and row.is_active and row.email_verified_at is None and row.version < 99
    assert str(row.id) != "" and r.json()["id"] == str(row.id)


async def test_invitation_body_cannot_set_a_password_or_a_role(client, db_session, make_service_account, mode_on):
    from app.models.tenant_namespace import TenantNamespace
    from app.models.user import User

    account, secret = await make_service_account(may_provision_tenants=True)
    headers = await service_headers(client, account, secret)
    db_session.add(TenantNamespace(tenant_id=TENANT_A, slug="apollo", name="Apollo", status="active", source_version=1))
    await db_session.commit()
    r = await client.post(f"/admin/tenants/{TENANT_A}/invitations", headers=headers, json={
        "request_id": str(uuid.uuid4()), "email": "n@example.test", "username": "n.person",
        "password": "attacker-chosen-pass-1", "hashed_password": hash_password("attacker-chosen-pass-1"),
        "is_platform_admin": True, "role": "ADMIN",
    })
    assert r.status_code == 201
    row = (await db_session.execute(select(User).where(User.username == "n.person"))).scalar_one()
    assert row.hashed_password is None and not row.is_platform_admin and row.tenant_id == TENANT_A
