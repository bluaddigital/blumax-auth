"""Platform administrators (a platform-level scope), the second-factor policy, and confidential clients.

Owner decisions 6 December 2026: platform administrators stay in Auth as a distinct scope (not tenant accounts); a
second factor is required of them first, then of tenant administrators; product sign-in is OpenID with server-side
(confidential) clients preferred.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
import time
import uuid
from urllib.parse import parse_qs, urlencode, urlsplit

import pyotp
import pytest
from cryptography.fernet import Fernet
from jose import jwt
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError

from app.core.config import settings
from app.core.security import hash_password
from app.models.oauth_client import OAuthClient
from app.models.tenant_namespace import TenantNamespace
from app.models.user import User
from app.services import auth_service, mfa_service

PW = "correct-horse-battery-staple"
APOLLO = uuid.UUID("11111111-1111-4111-8111-111111111111")
CONSOLE = "https://console.example.test/auth/callback"
PORTAL = "https://doctor.example.test/auth/callback"
FORM = {"content-type": "application/x-www-form-urlencoded"}


@pytest.fixture(autouse=True)
def _no_address_limit(monkeypatch):
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 1000)


@pytest.fixture
def mfa_key(tmp_path, monkeypatch):
    path = tmp_path / "mfa.key"
    path.write_text(Fernet.generate_key().decode() + "\n")
    monkeypatch.setattr(settings, "MFA_SECRET_KEY_FILE", str(path))


@pytest.fixture
async def clients(db_session):
    db_session.add_all([
        OAuthClient(client_id="superadmin", name="Superadmin", audience="blumax-superadmin", kind="platform",
                    redirect_uris=[CONSOLE]),
        OAuthClient(client_id="doctor-portal", name="Doctor Portal", audience="blumax-hms", redirect_uris=[PORTAL]),
    ])
    await db_session.commit()


@pytest.fixture
async def boss(db_session) -> User:
    user = User(id=uuid.uuid4(), tenant_id=None, identifier="boss@example.test", username="jane.admin",
                hashed_password=hash_password(PW), is_active=True, is_platform_admin=True,
                second_factor_required=True)
    db_session.add(user)
    await db_session.commit()
    return user


@pytest.fixture
async def ravi(db_session, monkeypatch) -> User:
    monkeypatch.setattr(settings, "TENANT_SCOPED_IDENTITY_MODE", "on")
    user = User(id=uuid.uuid4(), tenant_id=APOLLO, identifier="ravi@example.test", username="ravi.apollo",
                hashed_password=hash_password(PW), is_active=True)
    db_session.add(user)
    await db_session.commit()
    return user


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


async def _authorize(client, challenge, client_id, redirect):
    return await client.get("/oauth/authorize", params={
        "client_id": client_id, "redirect_uri": redirect, "response_type": "code", "scope": "openid",
        "state": "s1", "code_challenge": challenge, "code_challenge_method": "S256"})


def _field(html: str, name: str) -> str:
    return re.search(rf"name={name} value='([^']+)'", html).group(1)


async def _post(client, path, cookie, **form):
    return await client.post(path, content=urlencode(form), headers=FORM, cookies={"oidc_browser": cookie})


async def _sign_in(client, client_id, redirect, who, password=PW):
    verifier, challenge = _pkce()
    page = await _authorize(client, challenge, client_id, redirect)
    txn, cookie = _field(page.text, "txn"), page.cookies["oidc_browser"]
    return verifier, txn, cookie, await _post(client, "/oauth/authorize/signin", cookie, txn=txn, username=who,
                                              password=password)


def _code_of(response, redirect) -> str:
    assert response.status_code == 303, response.text
    assert response.headers["location"].startswith(redirect + "?")
    return parse_qs(urlsplit(response.headers["location"]).query)["code"][0]


async def _exchange(client, client_id, redirect, code, verifier, **extra):
    return await client.post("/oauth/token", content=urlencode({
        "grant_type": "authorization_code", "client_id": client_id, "code": code, "redirect_uri": redirect,
        "code_verifier": verifier, **extra}), headers=FORM)


def _claims(token):
    return jwt.get_unverified_claims(token)


async def _enrol_through_the_page(client, boss, mfa_key_unused=None):
    """Signs the platform administrator in for the first time: the page makes them set up an authenticator."""
    verifier, txn, cookie, page = await _sign_in(client, "superadmin", CONSOLE, "jane.admin")
    assert page.status_code == 200 and "Set up a second factor" in page.text and "location" not in page.headers
    ticket = _field(page.text, "ticket")
    secret = re.search(r"letter-spacing:1px;word-break:break-all'>([A-Z2-7]+)<", page.text).group(1)
    return verifier, txn, cookie, ticket, secret


# ── the platform scope ────────────────────────────────────────────────────────

async def test_a_platform_admin_cannot_belong_to_an_organisation(db_session):
    db_session.add(User(id=uuid.uuid4(), tenant_id=APOLLO, identifier="x@example.test", username="x.admin",
                        hashed_password="h", is_active=True, is_platform_admin=True))
    with pytest.raises(IntegrityError):
        await db_session.commit()


async def test_the_platform_token_has_adm_and_no_tenant(client, boss, db_session, mfa_key, clients):
    verifier, txn, cookie, ticket, secret = await _enrol_through_the_page(client, boss)
    bad = await _post(client, "/oauth/authorize/enrol", cookie, txn=txn, ticket=ticket, code="000000")
    assert bad.status_code == 401 and "not valid" in bad.text and "location" not in bad.headers
    ok = await _post(client, "/oauth/authorize/enrol", cookie, txn=txn, ticket=ticket,
                     code=pyotp.TOTP(secret).now())
    assert ok.status_code == 200 and "Save your recovery codes" in ok.text and "location" not in ok.headers
    assert len(re.findall(r"<code>", ok.text)) == 10
    done = await _post(client, "/oauth/authorize/enrolled", cookie, txn=txn, ticket=ticket)
    tokens = (await _exchange(client, "superadmin", CONSOLE, _code_of(done, CONSOLE), verifier)).json()
    access = _claims(tokens["access_token"])
    assert access["adm"] is True and "tid" not in access
    assert access["aud"] == [settings.JWT_AUDIENCE, "blumax-superadmin"]
    assert access["amr"] == ["pwd", "otp"]
    assert await mfa_service.has_second_factor(db_session, boss.id)


async def test_the_enrolment_ticket_is_single_use_and_tied_to_its_sign_in(client, boss, mfa_key, clients):
    verifier, txn, cookie, ticket, secret = await _enrol_through_the_page(client, boss)
    # the continue step is refused until the factor is confirmed
    early = await _post(client, "/oauth/authorize/enrolled", cookie, txn=txn, ticket=ticket)
    assert early.status_code == 400 and "location" not in early.headers
    await _post(client, "/oauth/authorize/enrol", cookie, txn=txn, ticket=ticket, code=pyotp.TOTP(secret).now())
    # a ticket from one sign-in is no use in another
    _, txn2, cookie2, _ = await _sign_in(client, "superadmin", CONSOLE, "nobody", "nothing")
    other = await _post(client, "/oauth/authorize/enrolled", cookie, txn=txn2, ticket=ticket)
    assert other.status_code == 400
    first = await _post(client, "/oauth/authorize/enrolled", cookie, txn=txn, ticket=ticket)
    assert first.status_code == 303
    again = await _post(client, "/oauth/authorize/enrolled", cookie, txn=txn, ticket=ticket)
    assert again.status_code == 400


async def test_wrong_enrolment_codes_run_out(client, boss, mfa_key, clients):
    _, txn, cookie, ticket, _ = await _enrol_through_the_page(client, boss)
    codes = [(await _post(client, "/oauth/authorize/enrol", cookie, txn=txn, ticket=ticket, code="000000")).status_code
             for _ in range(settings.MFA_CHALLENGE_MAX_ATTEMPTS + 1)]
    assert codes[0] == 401 and codes[-1] == 400


async def test_after_enrolment_the_next_sign_in_asks_for_the_code(client, boss, db_session, mfa_key, clients):
    verifier, txn, cookie, ticket, secret = await _enrol_through_the_page(client, boss)
    await _post(client, "/oauth/authorize/enrol", cookie, txn=txn, ticket=ticket, code=pyotp.TOTP(secret).now())
    _, _, _, page = await _sign_in(client, "superadmin", CONSOLE, "jane.admin")
    assert "Verification code" in page.text and "location" not in page.headers


async def test_platform_admins_and_organisation_accounts_use_different_clients(client, boss, ravi, clients, mfa_key):
    for who, cid, redirect in (("jane.admin", "doctor-portal", PORTAL), ("ravi.apollo", "superadmin", CONSOLE)):
        _, _, _, r = await _sign_in(client, cid, redirect, who)
        assert r.status_code == 401 and "Sign-in failed" in r.text and "location" not in r.headers
    _, _, _, ok = await _sign_in(client, "doctor-portal", PORTAL, "ravi.apollo")
    assert ok.status_code == 303


async def test_a_code_for_the_wrong_kind_of_client_is_not_exchanged(client, ravi, db_session, clients):
    verifier, txn, cookie, done = await _sign_in(client, "doctor-portal", PORTAL, "ravi.apollo")
    code = _code_of(done, PORTAL)
    await db_session.execute(update(User).where(User.id == ravi.id).values(is_platform_admin=False))
    await db_session.execute(update(OAuthClient).where(OAuthClient.client_id == "doctor-portal").values(kind="platform"))
    await db_session.commit()
    r = await _exchange(client, "doctor-portal", PORTAL, code, verifier)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


async def test_a_platform_admin_cannot_ask_for_a_tenant(client, boss, db_session):
    with pytest.raises(auth_service.AuthenticationError):
        await auth_service._claims_for_user(db_session, user=boss, requested_tenant_id=APOLLO)


async def test_the_older_login_route_tells_a_platform_admin_to_enrol_not_to_walk_in(client, boss, mfa_key):
    r = await client.post("/auth/login", json={"identifier": "jane.admin", "password": PW})
    assert r.status_code == 403
    assert r.json()["detail"]["error_code"] == "SECOND_FACTOR_ENROLMENT_REQUIRED"
    assert "access_token" not in r.text


async def test_core_and_services_cannot_vouch_for_an_account_that_must_have_a_second_factor(
    client, boss, ravi, db_session,
):
    with pytest.raises(auth_service.AuthenticationError):
        await auth_service.mint_for_verified_identity(db_session, user_id=boss.id)
    await db_session.execute(update(User).where(User.id == ravi.id).values(second_factor_required=True))
    await db_session.commit()
    with pytest.raises(auth_service.AuthenticationError):
        await auth_service.mint_for_verified_identity(db_session, user_id=ravi.id)


# ── the policy ────────────────────────────────────────────────────────────────

async def test_an_account_and_an_organisation_can_require_it(db_session, ravi):
    assert not await mfa_service.second_factor_required(db_session, ravi)
    ravi.second_factor_required = True
    await db_session.commit()
    assert await mfa_service.second_factor_required(db_session, ravi)
    ravi.second_factor_required = False
    db_session.add(TenantNamespace(tenant_id=APOLLO, slug="apollo", name="Apollo", require_second_factor=True))
    await db_session.commit()
    assert await mfa_service.second_factor_required(db_session, ravi)


async def test_a_required_second_factor_cannot_be_removed_by_its_owner(client, ravi, db_session, mfa_key, clients):
    first = await client.post("/auth/login", json={"identifier": "ravi.apollo", "password": PW})
    headers = {"Authorization": f"Bearer {first.json()['access_token']}"}
    r = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": PW})
    secret = r.json()["secret"]
    await client.post("/auth/mfa/totp/confirm", headers=headers,
                      json={"factor_id": r.json()["factor_id"], "code": pyotp.TOTP(secret).now()})
    await db_session.execute(update(User).where(User.id == ravi.id).values(second_factor_required=True))
    await db_session.commit()
    gone = await client.post("/auth/mfa/remove", headers=headers, json={
        "current_password": PW, "code": pyotp.TOTP(secret).at(int(time.time()) + 30)})
    assert gone.status_code == 409
    assert await mfa_service.has_second_factor(db_session, ravi.id)


async def test_the_control_plane_sets_the_policy(client, make_service_account, db_session, ravi, clients):
    account, secret = await make_service_account(may_provision_tenants=True)
    token = (await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret}))
    headers = {"Authorization": f"Bearer {token.json()['access_token']}"}
    put = await client.put(f"/admin/tenants/{APOLLO}", headers=headers, json={
        "code": "apollo", "name": "Apollo", "status": "active", "version": 1, "require_second_factor": True})
    assert put.status_code == 200 and put.json()["require_second_factor"] is True
    # leaving the field out leaves the policy alone
    again = await client.put(f"/admin/tenants/{APOLLO}", headers=headers, json={
        "code": "apollo", "name": "Apollo", "status": "active", "version": 2})
    assert again.json()["require_second_factor"] is True
    one = await client.put(f"/admin/tenants/{APOLLO}/users/{ravi.id}/second-factor-required", headers=headers,
                           json={"required": True})
    assert one.status_code == 204
    await db_session.refresh(ravi)
    assert ravi.second_factor_required is True
    missing = await client.put(f"/admin/tenants/{APOLLO}/users/{uuid.uuid4()}/second-factor-required",
                               headers=headers, json={"required": True})
    assert missing.status_code == 404


async def test_a_first_administrator_must_use_a_second_factor(client, make_service_account, db_session):
    settings.TENANT_SCOPED_IDENTITY_MODE = "on"
    try:
        account, secret = await make_service_account(may_provision_tenants=True)
        token = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
        headers = {"Authorization": f"Bearer {token.json()['access_token']}"}
        await client.put(f"/admin/tenants/{APOLLO}", headers=headers,
                         json={"code": "apollo", "name": "Apollo", "status": "active", "version": 1})
        for name, first in (("first.admin", True), ("nurse.one", False)):
            r = await client.post(f"/admin/tenants/{APOLLO}/invitations", headers=headers, json={
                "request_id": str(uuid.uuid4()), "email": f"{name}@example.test", "username": name,
                "first_administrator": first})
            assert r.status_code == 201, r.text
        rows = {u.username: u.second_factor_required for u in (await db_session.execute(select(User))).scalars()}
        assert rows == {"first.admin": True, "nurse.one": False}
    finally:
        settings.TENANT_SCOPED_IDENTITY_MODE = "off"


# ── confidential clients ──────────────────────────────────────────────────────

async def test_a_confidential_client_must_present_its_secret(client, ravi, db_session):
    db_session.add(OAuthClient(client_id="admin-portal", name="Admin", audience="blumax-hms", redirect_uris=[PORTAL],
                               secret_hash=hash_password("the-portal-server-secret")))
    await db_session.commit()
    verifier, txn, cookie, done = await _sign_in(client, "admin-portal", PORTAL, "ravi.apollo")
    code = _code_of(done, PORTAL)
    for extra in ({}, {"client_secret": "wrong"}):
        r = await _exchange(client, "admin-portal", PORTAL, code, verifier, **extra)
        assert r.status_code == 401 and r.json()["error"] == "invalid_client"
    # the failed attempts did not use the code up
    ok = await _exchange(client, "admin-portal", PORTAL, code, verifier, client_secret="the-portal-server-secret")
    assert ok.status_code == 200
    refresh = await client.post("/oauth/token", content=urlencode({
        "grant_type": "refresh_token", "client_id": "admin-portal", "refresh_token": ok.json()["refresh_token"]}),
        headers=FORM)
    assert refresh.status_code == 401
    refresh = await client.post("/oauth/token", content=urlencode({
        "grant_type": "refresh_token", "client_id": "admin-portal", "client_secret": "the-portal-server-secret",
        "refresh_token": ok.json()["refresh_token"]}), headers=FORM)
    assert refresh.status_code == 200


async def test_a_public_client_ignores_a_secret_it_does_not_have(client, ravi, clients):
    verifier, txn, cookie, done = await _sign_in(client, "doctor-portal", PORTAL, "ravi.apollo")
    r = await _exchange(client, "doctor-portal", PORTAL, _code_of(done, PORTAL), verifier, client_secret="whatever")
    assert r.status_code == 200
