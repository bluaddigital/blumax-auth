"""Authorisation on every route, tenant isolation and IDOR on the admin, provisioning and invitation routes. Scope (5)."""
from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.routing import APIRoute
from sqlalchemy import select

from app.main import app
from app.models.invitation import Invitation
from app.models.tenant_namespace import TenantNamespace
from app.models.user import User
from sec_helpers import APOLLO, YASHODA, PW, bearer, login, make_user, service_headers, signed_in

pytestmark = pytest.mark.usefixtures("no_address_limit")

#: Routes that are open to an unauthenticated caller ON PURPOSE, each with the credential that actually protects it.
PUBLIC_BY_DESIGN = {
    "/.well-known/jwks.json": "public keys",
    "/.well-known/openid-configuration": "public discovery",
    "/health": "liveness",
    "/auth/login": "password (+ throttles)",
    "/auth/login/mfa": "challenge + code (+ throttles)",
    "/auth/refresh": "refresh token",
    "/auth/logout": "refresh token",
    "/auth/service-token": "client secret",
    "/auth/service-token/scoped": "client secret + grant",
    "/auth/password-reset/request": "none; answers identically, rate limited",
    "/auth/password-reset/confirm": "one-time code",
    "/auth/email/verification/confirm": "one-time code",
    "/auth/invitations/accept": "invitation token",
    "/auth/sso/code/consume": "one-time code, allow-listed destinations",
    "/oauth/authorize": "OIDC; registered redirect only",
    "/oauth/authorize/signin": "password + browser-bound transaction",
    "/oauth/authorize/second-factor": "challenge + code + transaction",
    "/oauth/authorize/enrol": "ticket + transaction",
    "/oauth/authorize/enrolled": "ticket + transaction",
    "/oauth/token": "code+PKCE / refresh / client secret",
    "/oauth/logout": "signed id_token_hint",
}
AUTH_DEPENDENCIES = {"require_human_user_id", "require_service_account", "require_core_user_sync_key",
                     "require_core_token_mint_key", "_signed_in", "_changing", "_require_identity_scope",
                     "_require_grant_scope", "_require_provisioning"}


def _walk(dep, acc):
    for d in dep.dependencies:
        if d.call is not None:
            acc.add(getattr(d.call, "__name__", ""))
        _walk(d, acc)


def _routes():
    out = []
    for r in app.routes:
        inner = getattr(r, "original_router", None)
        prefix = getattr(getattr(r, "include_context", None), "prefix", "") if inner is not None else ""
        for rr in (inner.routes if inner is not None else [r]):
            if isinstance(rr, APIRoute):
                acc: set[str] = set()
                _walk(rr.dependant, acc)
                out.append((prefix + rr.path, sorted(rr.methods - {"HEAD"}), acc))
    return out


def test_every_route_is_either_guarded_or_listed_as_public_with_its_reason():
    """Adding a route with no auth dependency fails this test until someone writes down what protects it."""
    found = _routes()
    assert len(found) >= 50
    open_paths = {p for p, _m, deps in found if not deps & AUTH_DEPENDENCIES}
    # /auth/me checks its bearer inline (HTTPBearer + verify_access_token)
    assert open_paths - {"/auth/me"} == set(PUBLIC_BY_DESIGN), sorted(open_paths ^ set(PUBLIC_BY_DESIGN))


async def test_me_checks_its_bearer_inline(client):
    assert (await client.get("/auth/me")).status_code == 401


GUARDED = [  # (method, path, flag the service account needs, or None for 'human token')
    ("post", "/admin/identities", "may_manage_identities"),
    ("get", f"/admin/identities/{uuid.uuid4()}", "may_manage_identities"),
    ("post", f"/admin/identities/{uuid.uuid4()}/activate", "may_manage_identities"),
    ("post", f"/admin/identities/{uuid.uuid4()}/deactivate", "may_manage_identities"),
    ("post", f"/admin/identities/{uuid.uuid4()}/set-password", "may_manage_identities"),
    ("delete", f"/admin/identities/{uuid.uuid4()}/second-factor", "may_manage_identities"),
    ("get", "/admin/service-grants", "may_manage_grants"),
    ("put", f"/admin/service-grants/tenants/{APOLLO}", "may_manage_grants"),
    ("put", f"/admin/tenants/{APOLLO}", "may_provision_tenants"),
    ("get", f"/admin/tenants/{APOLLO}", "may_provision_tenants"),
    ("post", f"/admin/tenants/{APOLLO}/invitations", "may_provision_tenants"),
    ("post", f"/admin/tenants/{APOLLO}/users/{uuid.uuid4()}/invitation", "may_provision_tenants"),
    ("delete", f"/admin/tenants/{APOLLO}/users/{uuid.uuid4()}/second-factor", "may_provision_tenants"),
    ("put", f"/admin/tenants/{APOLLO}/users/{uuid.uuid4()}/second-factor-required", "may_provision_tenants"),
]
FLAGS = ("may_manage_identities", "may_manage_grants", "may_provision_tenants")


@pytest.mark.parametrize("method,path,flag", GUARDED)
async def test_admin_route_refuses_no_token_a_human_token_and_every_other_capability(client, test_user, make_service_account, method, path, flag):
    call = getattr(client, method)
    assert (await call(path)).status_code == 401
    assert (await call(path, headers={"Authorization": "Bearer garbage"})).status_code == 401
    human = await login(client)
    assert (await call(path, headers=bearer(human.json()["access_token"]))).status_code == 401
    account, secret = await make_service_account()                       # no capability at all
    assert (await call(path, headers=await service_headers(client, account, secret))).status_code == 403
    for other in FLAGS:
        if other == flag:
            continue
        acc, sec = await make_service_account(**{other: True})           # the WRONG capability
        assert (await call(path, headers=await service_headers(client, acc, sec))).status_code == 403, other


@pytest.mark.parametrize("method,path,flag", GUARDED[:3])
async def test_a_service_token_stops_working_the_moment_the_account_is_deactivated(client, make_service_account, db_session, method, path, flag):
    account, secret = await make_service_account(**{flag: True})
    headers = await service_headers(client, account, secret)
    account.is_active = False
    await db_session.commit()
    assert (await getattr(client, method)(path, headers=headers)).status_code == 401


# ── tenant isolation ─────────────────────────────────────────────────────────────────────────────────────

async def _provisioner(client, make_service_account):
    account, secret = await make_service_account(may_provision_tenants=True)
    return await service_headers(client, account, secret)


async def _tenants(db):
    for tid, slug in ((APOLLO, "apollo"), (YASHODA, "yashoda")):
        db.add(TenantNamespace(tenant_id=tid, slug=slug, name=slug.title(), status="active", source_version=1))
    await db.commit()


async def test_provisioning_routes_will_not_touch_an_account_of_another_tenant(client, db_session, make_service_account, mode_on, _fresh_redis_per_test):
    await _tenants(db_session)
    victim = await make_user(db_session, identifier="v@example.test", username="victim.user", tenant_id=YASHODA)
    headers = await _provisioner(client, make_service_account)
    base = f"/admin/tenants/{APOLLO}/users/{victim.id}"
    for method, path, body in (("post", base + "/invitation", None), ("delete", base + "/second-factor", None),
                               ("put", base + "/second-factor-required", {"required": False})):
        r = await getattr(client, method)(path, headers=headers, **({"json": body} if body else {}))
        assert r.status_code == 404, path
    assert (await db_session.execute(select(Invitation))).first() is None


async def test_invitation_is_single_use_expires_and_is_replaced_by_a_new_one(client, db_session, make_service_account, mode_on):
    await _tenants(db_session)
    headers = await _provisioner(client, make_service_account)
    r = await client.post(f"/admin/tenants/{APOLLO}/invitations", headers=headers,
                          json={"request_id": str(uuid.uuid4()), "email": "n@example.test", "username": "n.person"})
    token, user_id = r.json()["invitation_token"], r.json()["user_id"]
    row = (await db_session.execute(select(Invitation))).scalar_one()
    assert row.token_hash == hashlib.sha256(token.encode()).hexdigest() and token not in str(row.__dict__)
    again = await client.post(f"/admin/tenants/{APOLLO}/users/{user_id}/invitation", headers=headers)
    assert (await client.post("/auth/invitations/accept", json={"token": token, "password": "a-long-chosen-passphrase-1"})).status_code == 400
    fresh = again.json()["invitation_token"]
    assert (await client.post("/auth/invitations/accept", json={"token": fresh, "password": "short"})).status_code == 400   # weak: not burnt
    assert (await client.post("/auth/invitations/accept", json={"token": fresh, "password": "a-long-chosen-passphrase-1"})).status_code == 204
    assert (await client.post("/auth/invitations/accept", json={"token": fresh, "password": "a-long-chosen-passphrase-2"})).status_code == 400


async def test_an_expired_invitation_and_one_for_a_suspended_tenant_are_refused(client, db_session, make_service_account, mode_on):
    await _tenants(db_session)
    headers = await _provisioner(client, make_service_account)
    r = await client.post(f"/admin/tenants/{APOLLO}/invitations", headers=headers,
                          json={"request_id": str(uuid.uuid4()), "email": "n@example.test", "username": "n.person"})
    token = r.json()["invitation_token"]
    row = (await db_session.execute(select(Invitation))).scalar_one()
    row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()
    assert (await client.post("/auth/invitations/accept", json={"token": token, "password": "a-long-chosen-passphrase-1"})).status_code == 400
    row.expires_at = datetime.now(UTC) + timedelta(hours=1)
    ns = await db_session.get(TenantNamespace, APOLLO)
    ns.status = "suspended"
    await db_session.commit()
    assert (await client.post("/auth/invitations/accept", json={"token": token, "password": "a-long-chosen-passphrase-1"})).status_code == 400
    r = await client.post(f"/admin/tenants/{APOLLO}/invitations", headers=headers,
                          json={"request_id": str(uuid.uuid4()), "email": "m@example.test", "username": "m.person"})
    assert r.status_code == 409


async def test_invitation_token_guessing_is_limited_per_address(client, monkeypatch):
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 10)
    codes = [(await client.post("/auth/invitations/accept", json={"token": f"guess{i}", "password": "x" * 20})).status_code for i in range(12)]
    assert codes[:10] == [400] * 10 and 429 in codes[10:]


async def test_a_tenant_record_cannot_be_rolled_back_or_given_another_tenants_code(client, db_session, make_service_account):
    await _tenants(db_session)
    headers = await _provisioner(client, make_service_account)
    put = lambda tid, code, version: client.put(f"/admin/tenants/{tid}", headers=headers, json={"code": code, "name": "X", "status": "active", "version": version})  # noqa: E731
    assert (await put(APOLLO, "apollo", 5)).status_code == 200
    assert (await put(APOLLO, "apollo", 3)).status_code == 409                 # older version
    assert (await put(YASHODA, "apollo", 9)).status_code == 409                # another tenant's code


# ── IDOR / mass assignment on the identity API and the platform scope ────────────────────────────────────

async def test_identity_api_cannot_see_or_change_a_platform_administrator(client, db_session, make_service_account):
    boss = await make_user(db_session, identifier="boss@example.test", username="boss", is_platform_admin=True)
    account, secret = await make_service_account(may_manage_identities=True)
    headers = await service_headers(client, account, secret)
    for method, path, body in (("get", "", None), ("post", "/set-password", {"new_password": "an-attackers-passphrase-1"}),
                               ("post", "/deactivate", None), ("delete", "/second-factor", None)):
        r = await getattr(client, method)(f"/admin/identities/{boss.id}{path}", headers=headers, **({"json": body} if body else {}))
        assert r.status_code == 404, path


@pytest.mark.xfail(strict=True, reason="finding SR-11: an identity-admin credential is not bound to a tenant; set-password plus second-factor reset takes over any tenant account")
async def test_an_identity_admin_cannot_take_over_a_tenant_account_with_a_second_factor(client, db_session, make_service_account, mode_on):
    victim = await make_user(db_session, identifier="v@example.test", username="victim.user", tenant_id=YASHODA, second_factor_required=True)
    account, secret = await make_service_account(may_manage_identities=True)
    headers = await service_headers(client, account, secret)
    r1 = await client.post(f"/admin/identities/{victim.id}/set-password", headers=headers, json={"new_password": "an-attackers-passphrase-1"})
    r2 = await client.delete(f"/admin/identities/{victim.id}/second-factor", headers=headers)
    assert r1.status_code in (403, 404) and r2.status_code in (403, 404)


async def test_user_cannot_confirm_another_users_pending_second_factor_enrolment(client, db_session, mfa_key):
    import pyotp

    await make_user(db_session)
    await make_user(db_session, identifier="bob@example.test", username="bob")
    ha, _a, _r = await signed_in(client, "alice")
    hb, _b, _rb = await signed_in(client, "bob")
    begun = await client.post("/auth/mfa/totp", headers=ha, json={"current_password": PW})
    code = pyotp.TOTP(begun.json()["secret"]).now()
    r = await client.post("/auth/mfa/totp/confirm", headers=hb, json={"factor_id": begun.json()["factor_id"], "code": code})
    assert r.status_code == 400
    assert (await client.get("/auth/mfa", headers=hb)).json() == []


async def test_sso_mint_on_behalf_is_limited_to_its_listed_destinations_and_never_for_a_second_factor_account(client, db_session, make_service_account, mfa_key):
    target = await make_user(db_session)
    account, secret = await make_service_account(may_mint_on_behalf=True, allowed_mint_destinations=["labs"])
    headers = await service_headers(client, account, secret)
    ok = await client.post("/auth/sso/code/on-behalf", headers=headers, json={"user_id": str(target.id), "destination_app": "labs"})
    other = await client.post("/auth/sso/code/on-behalf", headers=headers, json={"user_id": str(target.id), "destination_app": "pharmacy"})
    assert ok.status_code == 200 and other.status_code == 403
    target.second_factor_required = True
    await db_session.commit()
    assert (await client.post("/auth/sso/code/on-behalf", headers=headers, json={"user_id": str(target.id), "destination_app": "labs"})).status_code == 403


async def test_sso_code_is_single_use_and_bound_to_the_destination_service(client, db_session, make_service_account):
    await make_user(db_session)
    h, _a, _r = await signed_in(client)
    code = (await client.post("/auth/sso/code", headers=h, json={"destination_app": "labs"})).json()["code"]
    wrong, ws = await make_service_account(destination_app="pharmacy")
    right, rs = await make_service_account(destination_app="labs")
    assert (await client.post("/auth/sso/exchange", headers=await service_headers(client, wrong, ws), json={"code": code})).status_code == 401
    # the wrong service has burnt the code (consumed first): the right one now fails too, nothing is replayable
    assert (await client.post("/auth/sso/exchange", headers=await service_headers(client, right, rs), json={"code": code})).status_code == 401


async def test_public_sso_consume_refuses_destinations_that_are_not_allow_listed(client, db_session):
    await make_user(db_session)
    h, _a, _r = await signed_in(client)
    code = (await client.post("/auth/sso/code", headers=h, json={"destination_app": "labs"})).json()["code"]
    assert (await client.post("/auth/sso/code/consume", json={"code": code})).status_code == 401
