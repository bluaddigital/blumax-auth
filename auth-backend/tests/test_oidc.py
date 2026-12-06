"""Phase 6b: OpenID Connect sign-in (authorization code + PKCE) for the products."""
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
from sqlalchemy import select

from app.core.config import settings
from app.core.security import hash_password
from app.models.oauth_client import OAuthClient
from app.models.session import AuthSession
from app.models.user import User

PW = "correct-horse-battery-staple"
APOLLO = uuid.UUID("11111111-1111-4111-8111-111111111111")
REDIRECT = "https://doctor.example.test/auth/callback"
LOGOUT_TO = "https://doctor.example.test/signed-out"


@pytest.fixture(autouse=True)
def _no_address_limit(monkeypatch):
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 1000)


@pytest.fixture
async def product(db_session) -> OAuthClient:
    row = OAuthClient(
        client_id="doctor-portal", name="Doctor Portal", audience="blumax-hms",
        redirect_uris=[REDIRECT], post_logout_redirect_uris=[LOGOUT_TO],
    )
    db_session.add(row)
    await db_session.commit()
    return row


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _params(challenge: str, **over) -> dict:
    base = {
        "client_id": "doctor-portal", "redirect_uri": REDIRECT, "response_type": "code", "scope": "openid",
        "state": "st-123", "nonce": "no-456", "code_challenge": challenge, "code_challenge_method": "S256",
    }
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


async def _authorize(client, challenge, **over):
    return await client.get("/oauth/authorize", params=_params(challenge, **over))


def _txn_of(response) -> tuple[str, str]:
    txn = re.search(r"name=txn value='([^']+)'", response.text).group(1)
    return txn, response.cookies["oidc_browser"]


async def _post(client, path, cookie, **form):
    return await client.post(
        path, content=urlencode(form), headers={"content-type": "application/x-www-form-urlencoded"},
        cookies={"oidc_browser": cookie} if cookie else None,
    )


def _code_from(response) -> str:
    assert response.status_code == 303, response.text
    location = response.headers["location"]
    assert location.startswith(REDIRECT + "?")
    query = parse_qs(urlsplit(location).query)
    assert query["state"] == ["st-123"]
    assert query["iss"] == [settings.JWT_ISSUER]
    return query["code"][0]


async def _sign_in(client, challenge, username="alice", password=PW, **over):
    page = await _authorize(client, challenge, **over)
    assert page.status_code == 200
    txn, cookie = _txn_of(page)
    return txn, cookie, await _post(client, "/oauth/authorize/signin", cookie, txn=txn, username=username,
                                    password=password)


async def _exchange(client, code, verifier, **over):
    form = {
        "grant_type": "authorization_code", "client_id": "doctor-portal", "code": code,
        "redirect_uri": REDIRECT, "code_verifier": verifier,
    }
    form.update(over)
    return await client.post("/oauth/token", content=urlencode(form),
                             headers={"content-type": "application/x-www-form-urlencoded"})


async def _tokens(client, **kw) -> tuple[dict, str]:
    verifier, challenge = _pkce()
    _, _, done = await _sign_in(client, challenge, **kw)
    r = await _exchange(client, _code_from(done), verifier)
    assert r.status_code == 200, r.text
    return r.json(), verifier


def _claims(token: str) -> dict:
    return jwt.get_unverified_claims(token)


async def test_discovery_lists_the_endpoints(client):
    r = await client.get("/.well-known/openid-configuration")
    body = r.json()
    assert body["issuer"] == settings.JWT_ISSUER
    assert body["code_challenge_methods_supported"] == ["S256"]
    assert body["token_endpoint"].endswith("/oauth/token")
    assert body["jwks_uri"].endswith("/.well-known/jwks.json")


async def test_unknown_client_and_unregistered_address_are_shown_not_redirected(client, product):
    _, challenge = _pkce()
    for over in ({"client_id": "nobody"}, {"redirect_uri": "https://evil.example.test/cb"},
                 {"redirect_uri": REDIRECT + "/"}, {"redirect_uri": REDIRECT + "?x=1"}):
        r = await _authorize(client, challenge, **over)
        assert r.status_code == 400
        assert "location" not in r.headers


async def test_a_disabled_client_cannot_start(client, product, db_session):
    product.status = "disabled"
    await db_session.commit()
    _, challenge = _pkce()
    assert (await _authorize(client, challenge)).status_code == 400


async def test_pkce_is_required_and_errors_go_back_to_the_client(client, product):
    _, challenge = _pkce()
    for over, error in (
        ({"code_challenge": None}, "invalid_request"), ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"code_challenge_method": None}, "invalid_request"), ({"response_type": "token"}, "unsupported_response_type"),
        ({"scope": "profile"}, "invalid_scope"),
    ):
        r = await _authorize(client, challenge, **over)
        assert r.status_code == 303, over
        query = parse_qs(urlsplit(r.headers["location"]).query)
        assert r.headers["location"].startswith(REDIRECT) and query["error"] == [error]
        assert query["state"] == ["st-123"]


async def test_the_sign_in_page_is_locked_down(client, product):
    _, challenge = _pkce()
    r = await _authorize(client, challenge)
    assert r.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert "form-action 'self' https://doctor.example.test" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert "<script" not in r.text


async def test_full_flow_gives_a_product_token_without_roles(client, product, test_user, db_session):
    tokens, _ = await _tokens(client)
    access = _claims(tokens["access_token"])
    assert access["sub"] == str(test_user.id)
    assert access["aud"] == [settings.JWT_AUDIENCE, "blumax-hms"]
    assert access["type"] == "access" and access["amr"] == ["pwd"]
    assert access["sid"] and access["auth_time"]
    assert not {"rol", "arc", "fac", "tsl"} & set(access)
    ident = _claims(tokens["id_token"])
    assert ident["aud"] == "doctor-portal" and ident["nonce"] == "no-456" and ident["sid"] == access["sid"]
    assert ident["sub"] == access["sub"] and ident["preferred_username"] == "alice"
    assert "type" not in ident  # an id_token is never accepted as an access token
    session = (await db_session.execute(select(AuthSession))).scalar_one()
    assert session.client_id == "doctor-portal"
    assert tokens["token_type"] == "Bearer" and tokens["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60


async def test_the_token_is_accepted_by_me_and_the_id_token_is_not(client, product, test_user):
    tokens, _ = await _tokens(client)
    ok = await client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert ok.status_code == 200
    bad = await client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['id_token']}"})
    assert bad.status_code == 401


async def test_tenant_comes_from_the_account_not_the_request(client, product, db_session, monkeypatch):
    monkeypatch.setattr(settings, "TENANT_SCOPED_IDENTITY_MODE", "on")
    db_session.add(User(
        id=uuid.uuid4(), tenant_id=APOLLO, identifier="ravi@example.test", username="ravi.apollo",
        hashed_password=hash_password(PW), is_active=True,
    ))
    await db_session.commit()
    # an organisation in the address or the form is ignored: the browser has nowhere to put one that counts
    tokens, _ = await _tokens(client, username="Ravi.Apollo ")
    assert _claims(tokens["access_token"])["tid"] == str(APOLLO)
    assert _claims(tokens["id_token"])["tid"] == str(APOLLO)
    # the e-mail is not a login name
    _, _, refused = await _sign_in(client, _pkce()[1], username="ravi@example.test")
    assert refused.status_code == 401


async def test_wrong_password_shows_one_message_and_no_code(client, product, test_user):
    for who, pw in (("alice", "wrong-password-here"), ("nobody", PW)):
        _, _, r = await _sign_in(client, _pkce()[1], username=who, password=pw)
        assert r.status_code == 401 and "Sign-in failed" in r.text and "location" not in r.headers


async def test_a_code_works_once_and_only_for_its_verifier_client_and_address(client, product, test_user, db_session):
    verifier, challenge = _pkce()
    code = _code_from((await _sign_in(client, challenge))[2])
    assert (await _exchange(client, code, _pkce()[0])).json()["error"] == "invalid_grant"  # wrong verifier burns it
    assert (await _exchange(client, code, verifier)).json()["error"] == "invalid_grant"

    verifier, challenge = _pkce()
    code = _code_from((await _sign_in(client, challenge))[2])
    assert (await _exchange(client, code, verifier, redirect_uri=REDIRECT + "/x")).status_code == 400
    code = _code_from((await _sign_in(client, challenge))[2])
    other = OAuthClient(client_id="other-portal", name="o", audience="blumax-labs", redirect_uris=[REDIRECT])
    db_session.add(other)
    await db_session.commit()
    assert (await _exchange(client, code, verifier, client_id="other-portal")).json()["error"] == "invalid_grant"
    code = _code_from((await _sign_in(client, challenge))[2])
    first = await _exchange(client, code, verifier)
    second = await _exchange(client, code, verifier)
    assert first.status_code == 200 and second.status_code == 400


async def test_the_browser_that_opened_the_page_must_be_the_one_signing_in(client, product, test_user):
    _, challenge = _pkce()
    txn, cookie = _txn_of(await _authorize(client, challenge))
    client.cookies.clear()  # this test client would otherwise send the page's cookie by itself
    for ck in (None, "someone-elses-cookie"):
        r = await _post(client, "/oauth/authorize/signin", ck, txn=txn, username="alice", password=PW)
        assert r.status_code == 400 and "expired" in r.text and "location" not in r.headers
    r = await _post(client, "/oauth/authorize/signin", cookie, txn="not-a-transaction", username="alice", password=PW)
    assert r.status_code == 400


async def test_a_transaction_is_used_up_by_a_successful_sign_in(client, product, test_user):
    _, challenge = _pkce()
    txn, cookie = _txn_of(await _authorize(client, challenge))
    assert (await _post(client, "/oauth/authorize/signin", cookie, txn=txn, username="alice", password=PW)).status_code == 303
    again = await _post(client, "/oauth/authorize/signin", cookie, txn=txn, username="alice", password=PW)
    assert again.status_code == 400


async def test_refresh_keeps_the_audience_and_belongs_to_its_client(client, product, test_user, db_session):
    tokens, _ = await _tokens(client)
    r = await client.post("/oauth/token", content=urlencode({
        "grant_type": "refresh_token", "client_id": "doctor-portal", "refresh_token": tokens["refresh_token"],
    }), headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 200, r.text
    renewed = r.json()
    assert _claims(renewed["access_token"])["aud"] == [settings.JWT_AUDIENCE, "blumax-hms"]
    assert _claims(renewed["access_token"])["sid"] == _claims(tokens["access_token"])["sid"]
    assert "rol" not in _claims(renewed["access_token"])

    db_session.add(OAuthClient(client_id="other-portal", name="o", audience="blumax-labs", redirect_uris=[REDIRECT]))
    await db_session.commit()
    stolen = await client.post("/oauth/token", content=urlencode({
        "grant_type": "refresh_token", "client_id": "other-portal", "refresh_token": renewed["refresh_token"],
    }), headers={"content-type": "application/x-www-form-urlencoded"})
    assert stolen.status_code == 400 and stolen.json()["error"] == "invalid_grant"
    # the refused attempt rotated nothing: the real client's token still works
    again = await client.post("/oauth/token", content=urlencode({
        "grant_type": "refresh_token", "client_id": "doctor-portal", "refresh_token": renewed["refresh_token"],
    }), headers={"content-type": "application/x-www-form-urlencoded"})
    assert again.status_code == 200


async def test_a_disabled_client_stops_refreshing(client, product, test_user, db_session):
    tokens, _ = await _tokens(client)
    product.status = "disabled"
    await db_session.commit()
    r = await client.post("/oauth/token", content=urlencode({
        "grant_type": "refresh_token", "client_id": "doctor-portal", "refresh_token": tokens["refresh_token"],
    }), headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 401 and r.json()["error"] == "invalid_client"
    plain = await client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert plain.status_code == 401


async def test_token_endpoint_refuses_other_grants(client, product):
    r = await client.post("/oauth/token", content=urlencode({"grant_type": "password", "client_id": "doctor-portal"}),
                          headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 400 and r.json()["error"] == "unsupported_grant_type"
    assert r.headers["cache-control"] == "no-store"


async def test_logout_ends_that_session_and_redirects_only_to_a_registered_address(
    client, product, test_user, db_session,
):
    tokens, _ = await _tokens(client)
    bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
    bad = await client.get("/oauth/logout", params={
        "id_token_hint": tokens["id_token"], "post_logout_redirect_uri": "https://evil.example.test/", "state": "s"})
    assert bad.status_code == 200 and "location" not in bad.headers  # still signed out, nobody redirected
    assert (await client.get("/auth/me", headers=bearer)).status_code == 401

    tokens, _ = await _tokens(client)
    bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
    ok = await client.get("/oauth/logout", params={
        "id_token_hint": tokens["id_token"], "post_logout_redirect_uri": LOGOUT_TO, "state": "s"})
    assert ok.status_code == 303 and ok.headers["location"] == LOGOUT_TO + "?state=s"
    assert (await client.get("/auth/me", headers=bearer)).status_code == 401
    refresh = await client.post("/oauth/token", content=urlencode({
        "grant_type": "refresh_token", "client_id": "doctor-portal", "refresh_token": tokens["refresh_token"]}),
        headers={"content-type": "application/x-www-form-urlencoded"})
    assert refresh.status_code == 400


async def test_logout_without_a_valid_hint_ends_nothing(client, product, test_user):
    tokens, _ = await _tokens(client)
    bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
    for hint in ("", "garbage", tokens["access_token"][:-3] + "abc"):
        r = await client.get("/oauth/logout", params={"id_token_hint": hint, "post_logout_redirect_uri": LOGOUT_TO})
        assert r.status_code == 200 and "location" not in r.headers
    assert (await client.get("/auth/me", headers=bearer)).status_code == 200


async def test_an_account_with_a_second_factor_is_asked_for_it(client, product, test_user, db_session, tmp_path, monkeypatch):
    path = tmp_path / "mfa.key"
    path.write_text(Fernet.generate_key().decode() + "\n")
    monkeypatch.setattr(settings, "MFA_SECRET_KEY_FILE", str(path))
    first = await client.post("/auth/login", json={"identifier": "alice", "password": PW})
    headers = {"Authorization": f"Bearer {first.json()['access_token']}"}
    r = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": PW})
    secret = r.json()["secret"]
    await client.post("/auth/mfa/totp/confirm", headers=headers,
                      json={"factor_id": r.json()["factor_id"], "code": pyotp.TOTP(secret).now()})

    verifier, challenge = _pkce()
    txn, cookie, step = await _sign_in(client, challenge)
    assert step.status_code == 200 and "Verification code" in step.text and "location" not in step.headers
    chal = re.search(r"name=challenge value='([^']+)'", step.text).group(1)
    wrong = await _post(client, "/oauth/authorize/second-factor", cookie, txn=txn, challenge=chal, code="000000")
    assert wrong.status_code == 401 and "location" not in wrong.headers
    code = pyotp.TOTP(secret).at(int(time.time()) + 30)
    done = await _post(client, "/oauth/authorize/second-factor", cookie, txn=txn, challenge=chal, code=code)
    tokens = (await _exchange(client, _code_from(done), verifier)).json()
    assert _claims(tokens["access_token"])["amr"] == ["pwd", "otp"]


async def test_a_spent_second_factor_code_cannot_be_used_again_in_the_browser_flow(
    client, product, test_user, db_session, tmp_path, monkeypatch,
):
    """Found by the staging browser test: the handler did not keep the 'used' mark, so the same authenticator code
    (and the same recovery code) signed in again."""
    path = tmp_path / "mfa.key"
    path.write_text(Fernet.generate_key().decode() + "\n")
    monkeypatch.setattr(settings, "MFA_SECRET_KEY_FILE", str(path))
    first = await client.post("/auth/login", json={"identifier": "alice", "password": PW})
    headers = {"Authorization": f"Bearer {first.json()['access_token']}"}
    r = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": PW})
    secret = r.json()["secret"]
    confirmed = await client.post("/auth/mfa/totp/confirm", headers=headers,
                                  json={"factor_id": r.json()["factor_id"], "code": pyotp.TOTP(secret).now()})
    recovery = confirmed.json()["recovery_codes"][0]

    async def second_factor_with(code: str):
        _, challenge = _pkce()
        txn, cookie, step = await _sign_in(client, challenge)
        chal = re.search(r"name=challenge value='([^']+)'", step.text).group(1)
        return await _post(client, "/oauth/authorize/second-factor", cookie, txn=txn, challenge=chal, code=code)

    code = pyotp.TOTP(secret).at(int(time.time()) + 30)   # a step after the one used to confirm
    assert (await second_factor_with(code)).status_code == 303
    again = await second_factor_with(code)
    assert again.status_code == 401 and "location" not in again.headers

    assert (await second_factor_with(recovery)).status_code == 303
    again = await second_factor_with(recovery)
    assert again.status_code == 401 and "location" not in again.headers


async def test_a_second_factor_answer_needs_the_same_browser(client, product, test_user, db_session, tmp_path, monkeypatch):
    path = tmp_path / "mfa.key"
    path.write_text(Fernet.generate_key().decode() + "\n")
    monkeypatch.setattr(settings, "MFA_SECRET_KEY_FILE", str(path))
    first = await client.post("/auth/login", json={"identifier": "alice", "password": PW})
    headers = {"Authorization": f"Bearer {first.json()['access_token']}"}
    r = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": PW})
    secret = r.json()["secret"]
    await client.post("/auth/mfa/totp/confirm", headers=headers,
                      json={"factor_id": r.json()["factor_id"], "code": pyotp.TOTP(secret).now()})
    txn, _cookie, step = await _sign_in(client, _pkce()[1])
    chal = re.search(r"name=challenge value='([^']+)'", step.text).group(1)
    client.cookies.clear()
    r = await _post(client, "/oauth/authorize/second-factor", "another-browser", txn=txn, challenge=chal,
                    code=pyotp.TOTP(secret).at(int(time.time()) + 30))
    assert r.status_code == 400 and "location" not in r.headers


async def test_the_published_signing_keys_can_be_cached_for_a_short_time(client):
    r = await client.get("/.well-known/jwks.json")
    assert r.status_code == 200 and r.json()["keys"]
    assert r.headers["cache-control"] == "public, max-age=300"


async def test_the_client_script_can_disable_a_client_and_rotate_its_secret(client, product, db_session):
    """`disable` crashed on a missing --redirect-uri attribute (found when the staging clean-up did not disable the test
    clients)."""
    import argparse

    from scripts.provision_oauth_client import run

    await run(argparse.Namespace(command="disable", client_id="doctor-portal"))
    await db_session.refresh(product)
    assert product.status == "disabled"
    r = await _authorize(client, _pkce()[1])
    assert r.status_code == 400   # a disabled client is not offered to anybody
    product.status = "active"
    product.secret_hash = "x"
    await db_session.commit()
    await run(argparse.Namespace(command="rotate-secret", client_id="doctor-portal"))
    await db_session.refresh(product)
    assert product.secret_hash != "x"


async def test_a_registered_products_browser_may_use_the_public_oidc_endpoints_and_nobody_else(client, product, db_session):
    from app.core import oidc_cors

    oidc_cors.clear_cache()
    product_origin = "https://doctor.example.test"
    for path in ("/.well-known/openid-configuration", "/.well-known/jwks.json"):
        ok = await client.get(path, headers={"Origin": product_origin})
        assert ok.headers["access-control-allow-origin"] == product_origin and "Origin" in ok.headers["vary"]
        other = await client.get(path, headers={"Origin": "https://evil.example.test"})
        assert other.status_code == 200 and "access-control-allow-origin" not in other.headers
        assert "access-control-allow-origin" not in (await client.get(path)).headers
    preflight = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"}
    ok = await client.options("/oauth/token", headers={"Origin": product_origin, **preflight})
    assert ok.status_code == 204 and ok.headers["access-control-allow-origin"] == product_origin
    assert "access-control-allow-credentials" not in ok.headers
    bad = await client.options("/oauth/token", headers={"Origin": "https://evil.example.test", **preflight})
    assert bad.status_code != 204 and "access-control-allow-origin" not in bad.headers
    # the answer to the real POST carries the header too, so the browser lets the page read the tokens
    post = await client.post("/oauth/token", headers={"Origin": product_origin}, content="grant_type=nope",
                             )
    assert post.headers["access-control-allow-origin"] == product_origin
    # only the three public endpoints: the sign-in API and the session list stay closed to a product's origin
    closed = await client.options("/auth/login", headers={"Origin": product_origin, **preflight})
    assert "access-control-allow-origin" not in closed.headers
    # a disabled product's origin stops working (after the short cache)
    product.status = "disabled"
    await db_session.commit()
    oidc_cors.clear_cache()
    gone = await client.get("/.well-known/jwks.json", headers={"Origin": product_origin})
    assert "access-control-allow-origin" not in gone.headers


async def test_prompt_none_never_shows_a_page_and_asks_the_product_to_sign_in_itself(client, product):
    """The Doctor Portal asks with prompt=none on every page it opens without a session; it must be answered by a
    redirect carrying login_required, not by the sign-in page (and an unregistered address still gets no redirect)."""
    _, challenge = _pkce()
    r = await _authorize(client, challenge, prompt="none")
    assert r.status_code == 303
    query = parse_qs(urlsplit(r.headers["location"]).query)
    assert r.headers["location"].startswith(REDIRECT + "?")
    assert query["error"] == ["login_required"] and query["state"] == ["st-123"] and query["iss"] == [settings.JWT_ISSUER]
    assert "code" not in query and "oidc_browser" not in r.headers.get("set-cookie", "")
    bad = await _authorize(client, challenge, prompt="none", redirect_uri="https://evil.example.test/cb")
    assert bad.status_code == 400 and "location" not in bad.headers
    shown = await _authorize(client, challenge, prompt="login")
    assert shown.status_code == 200 and "name=txn" in shown.text


# ── single sign-on session (OIDC_SSO_ENABLED) ────────────────────────────────

SSO = "oidc_sso"


async def _signed_in_browser(client, **over) -> tuple[str, dict]:
    """Signs in through the page and returns the browser's sign-in session cookie and the tokens."""
    client.cookies.clear()
    verifier, challenge = _pkce()
    _, _, done = await _sign_in(client, challenge, **over)
    cookie = done.cookies.get(SSO)
    tokens = (await _exchange(client, _code_from(done), verifier)).json()
    client.cookies.clear()  # the test sends the cookie itself, so what the server reads is never an accident
    return cookie, tokens


async def _silent(client, cookie, **over):
    verifier, challenge = _pkce()
    r = await client.get("/oauth/authorize", params=_params(challenge, **over), cookies={SSO: cookie} if cookie else None)
    return r, verifier


@pytest.fixture
def sso_on(monkeypatch):
    monkeypatch.setattr(settings, "OIDC_SSO_ENABLED", True)


async def test_sso_is_off_by_default_nothing_is_set_and_prompt_none_still_needs_sign_in(client, product, test_user):
    _, challenge = _pkce()
    _, _, done = await _sign_in(client, challenge)
    assert SSO not in done.headers.get("set-cookie", "")
    r, _ = await _silent(client, "anything", prompt="none")
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["login_required"]


async def test_sign_in_starts_a_session_and_a_silent_request_gets_a_code_without_a_page(client, product, test_user, sso_on):
    cookie, first = await _signed_in_browser(client)
    assert cookie
    r, verifier = await _silent(client, cookie, prompt="none")
    code = _code_from(r)
    assert "text/html" not in r.headers.get("content-type", "") and r.headers["cache-control"] == "no-store"
    second = (await _exchange(client, code, verifier)).json()
    a, b = _claims(second["access_token"]), _claims(first["access_token"])
    assert a["sub"] == b["sub"] and a.get("tid") == b.get("tid")
    assert a["sid"] != b["sid"]                                  # each sign-in into a product is its own session
    assert a["auth_time"] == b["auth_time"]                      # and says when the password was really checked
    assert _claims(second["id_token"])["nonce"] == "no-456"
    assert "roles" not in a and "rol" not in a


async def test_the_cookie_is_http_only_scoped_to_oauth_and_holds_no_account_data(client, product, test_user, sso_on):
    client.cookies.clear()
    _, challenge = _pkce()
    _, _, done = await _sign_in(client, challenge)
    header = next(h for h in done.headers.get_list("set-cookie") if h.startswith(SSO + "="))
    low = header.lower()
    assert "httponly" in low and "path=/oauth" in low and "samesite=lax" in low
    assert f"max-age={settings.OIDC_SSO_TTL_SECONDS}" in low
    value = header.split(";")[0].split("=", 1)[1]
    assert str(test_user.id) not in value and "alice" not in value


async def test_a_missing_or_unknown_cookie_is_login_required_and_prompt_login_always_shows_the_page(
    client, product, test_user, sso_on,
):
    cookie, _ = await _signed_in_browser(client)
    for bad in (None, "garbage", cookie[:-2] + "xx"):
        r, _ = await _silent(client, bad, prompt="none")
        assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["login_required"]
    shown, _ = await _silent(client, cookie, prompt="login")
    assert shown.status_code == 200 and "name=txn" in shown.text
    both, _ = await _silent(client, cookie, prompt="none login")  # OIDC Core 3.1.2.1: none stands alone
    assert both.status_code == 303 and parse_qs(urlsplit(both.headers["location"]).query)["error"] == ["invalid_request"]


async def test_without_prompt_a_valid_session_skips_the_page_too(client, product, test_user, sso_on):
    cookie, _ = await _signed_in_browser(client)
    r, verifier = await _silent(client, cookie)
    assert (await _exchange(client, _code_from(r), verifier)).status_code == 200


async def test_the_session_ends_when_the_account_does(client, product, test_user, db_session, sso_on):
    cookie, _ = await _signed_in_browser(client)
    test_user.is_active = False
    await db_session.commit()
    r, _ = await _silent(client, cookie, prompt="none")
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["login_required"]


async def test_ending_the_accounts_sessions_ends_the_sign_in_session(client, product, test_user, sso_on, _fresh_redis_per_test):
    from app.core.session_revocation import revoke_user_sessions

    cookie, _ = await _signed_in_browser(client)
    assert await revoke_user_sessions(_fresh_redis_per_test, str(test_user.id))  # what a password change/admin does
    r, _ = await _silent(client, cookie, prompt="none")
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["login_required"]


async def test_a_session_made_without_the_second_factor_stops_working_once_the_account_must_have_one(
    client, product, test_user, sso_on, monkeypatch,
):
    cookie, _ = await _signed_in_browser(client)
    from app.services import mfa_service

    async def required(db, user):
        return True

    monkeypatch.setattr(mfa_service, "second_factor_required", required)
    r, _ = await _silent(client, cookie, prompt="none")
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["login_required"]


async def test_a_platform_client_never_continues_a_tenant_accounts_session(client, product, test_user, db_session, sso_on):
    cookie, _ = await _signed_in_browser(client)
    db_session.add(OAuthClient(
        client_id="platform-console", name="Console", audience="blumax-platform", kind="platform",
        redirect_uris=["https://console.example.test/cb"], post_logout_redirect_uris=[],
    ))
    await db_session.commit()
    r, _ = await _silent(client, cookie, prompt="none", client_id="platform-console",
                         redirect_uri="https://console.example.test/cb")
    assert r.status_code == 303 and parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["login_required"]


async def test_the_session_has_an_absolute_life(client, product, test_user, sso_on, monkeypatch, _fresh_redis_per_test):
    cookie, _ = await _signed_in_browser(client)
    keys = await _fresh_redis_per_test.keys("oidc_sso:*")
    assert len(keys) == 1
    ttl = await _fresh_redis_per_test.ttl(keys[0])
    assert 0 < ttl <= settings.OIDC_SSO_TTL_SECONDS
    await _fresh_redis_per_test.delete(keys[0])
    r, _ = await _silent(client, cookie, prompt="none")
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["login_required"]


async def test_a_new_sign_in_replaces_the_browsers_earlier_session(client, product, test_user, sso_on, _fresh_redis_per_test):
    old, _ = await _signed_in_browser(client)
    client.cookies.clear()
    _, challenge = _pkce()
    page = await client.get("/oauth/authorize", params=_params(challenge, prompt="login"), cookies={SSO: old})
    txn, browser = _txn_of(page)
    r = await client.post(
        "/oauth/authorize/signin", content=urlencode({"txn": txn, "username": "alice", "password": PW}),
        headers={"content-type": "application/x-www-form-urlencoded"}, cookies={"oidc_browser": browser, SSO: old},
    )
    new = r.cookies.get(SSO)
    assert new and new != old
    assert len(await _fresh_redis_per_test.keys("oidc_sso:*")) == 1
    gone, _ = await _silent(client, old, prompt="none")
    assert parse_qs(urlsplit(gone.headers["location"]).query)["error"] == ["login_required"]


async def test_signing_out_of_a_product_ends_the_sign_in_session_so_a_silent_request_cannot_bring_them_back(
    client, product, test_user, sso_on,
):
    cookie, tokens = await _signed_in_browser(client)
    out = await client.get("/oauth/logout", cookies={SSO: cookie}, params={
        "id_token_hint": tokens["id_token"], "post_logout_redirect_uri": LOGOUT_TO, "state": "s"})
    assert out.status_code == 303
    cleared = next(h for h in out.headers.get_list("set-cookie") if h.startswith(SSO + "="))
    assert "max-age=0" in cleared.lower() or "expires=" in cleared.lower()
    r, _ = await _silent(client, cookie, prompt="none")
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["login_required"]


async def test_a_logout_without_a_valid_id_token_leaves_the_sign_in_session_alone(client, product, test_user, sso_on):
    cookie, _ = await _signed_in_browser(client)
    for hint in ("", "garbage"):
        out = await client.get("/oauth/logout", cookies={SSO: cookie}, params={"id_token_hint": hint})
        assert out.status_code == 200 and SSO not in out.headers.get("set-cookie", "")
    r, verifier = await _silent(client, cookie, prompt="none")
    assert (await _exchange(client, _code_from(r), verifier)).status_code == 200


async def test_outside_development_the_cookie_is_secure(client, product, test_user, sso_on, monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    client.cookies.clear()
    _, challenge = _pkce()
    _, _, done = await _sign_in(client, challenge)
    header = next(h for h in done.headers.get_list("set-cookie") if h.startswith(SSO + "="))
    assert "secure" in header.lower()
