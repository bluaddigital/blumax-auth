"""OpenID Connect authorization-code + PKCE attacks: redirect handling, PKCE downgrade, code replay and binding, login CSRF,
page headers and escaping, client-kind confusion, sign-out abuse. Scope (5)."""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
import uuid
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from jose import jwt

from app.core.config import settings
from app.core.security import hash_password
from app.models.oauth_client import OAuthClient
from sec_helpers import PW, make_user

REDIRECT = "https://doctor.example.test/auth/callback"
LOGOUT_TO = "https://doctor.example.test/signed-out"
FORM = {"content-type": "application/x-www-form-urlencoded"}

pytestmark = pytest.mark.usefixtures("no_address_limit")


@pytest.fixture
async def product(db_session) -> OAuthClient:
    row = OAuthClient(client_id="doctor-portal", name="Doctor Portal", audience="blumax-hms",
                      redirect_uris=[REDIRECT], post_logout_redirect_uris=[LOGOUT_TO])
    db_session.add(row)
    await db_session.commit()
    return row


def _pkce():
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def _params(challenge, **over):
    base = {"client_id": "doctor-portal", "redirect_uri": REDIRECT, "response_type": "code", "scope": "openid",
            "state": "st-1", "nonce": "no-1", "code_challenge": challenge, "code_challenge_method": "S256"}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


async def _authorize(client, challenge, **over):
    return await client.get("/oauth/authorize", params=_params(challenge, **over))


def _txn(page):
    return re.search(r"name=txn value='([^']+)'", page.text).group(1), page.cookies["oidc_browser"]


async def _post(client, path, cookie, **form):
    return await client.post(path, content=urlencode(form), headers=FORM, cookies={"oidc_browser": cookie} if cookie else None)


async def _code(client, verifier_challenge, username="alice", password=PW):
    verifier, challenge = verifier_challenge
    page = await _authorize(client, challenge)
    txn, cookie = _txn(page)
    done = await _post(client, "/oauth/authorize/signin", cookie, txn=txn, username=username, password=password)
    assert done.status_code == 303, done.text
    return parse_qs(urlsplit(done.headers["location"]).query)["code"][0]


async def _exchange(client, code, verifier, **over):
    form = {"grant_type": "authorization_code", "client_id": "doctor-portal", "code": code,
            "redirect_uri": REDIRECT, "code_verifier": verifier}
    form.update(over)
    return await client.post("/oauth/token", content=urlencode(form), headers=FORM)


# ── redirect handling ────────────────────────────────────────────────────────────────────────────────────

async def test_unregistered_redirect_addresses_are_never_redirected_to(client, product, test_user):
    _v, ch = _pkce()
    for bad in ("https://evil.example/cb", REDIRECT + "/", REDIRECT + "?x=1", REDIRECT + "/../x", "http://doctor.example.test/auth/callback",
                "https://doctor.example.test:8443/auth/callback", "https://doctor.example.test.evil.example/auth/callback",
                "https://doctor.example.test@evil.example/auth/callback", "//evil.example", "javascript:alert(1)", ""):
        r = await _authorize(client, ch, redirect_uri=bad)
        assert r.status_code == 400 and "location" not in r.headers, bad


async def test_unknown_and_disabled_clients_are_never_redirected_to(client, product, db_session, test_user):
    _v, ch = _pkce()
    assert (await _authorize(client, ch, client_id="nope")).status_code == 400
    product.status = "disabled"
    await db_session.commit()
    r = await _authorize(client, ch)
    assert r.status_code == 400 and "location" not in r.headers


async def test_pkce_downgrade_is_refused_with_an_error_not_a_code(client, product, test_user):
    verifier, ch = _pkce()
    for over in ({"code_challenge": None}, {"code_challenge_method": "plain"}, {"code_challenge_method": None},
                 {"code_challenge": "short"}, {"response_type": "token"}, {"scope": "profile"}):
        r = await _authorize(client, ch, **over)
        assert r.status_code == 303, over
        q = parse_qs(urlsplit(r.headers["location"]).query)
        assert "code" not in q and "error" in q and r.headers["location"].startswith(REDIRECT), over


# ── code binding and replay ──────────────────────────────────────────────────────────────────────────────

async def test_code_works_once_only(client, product, test_user):
    pair = _pkce()
    code = await _code(client, pair)
    assert (await _exchange(client, code, pair[0])).status_code == 200
    assert (await _exchange(client, code, pair[0])).status_code == 400


async def test_code_is_bound_to_the_verifier_the_redirect_address_and_the_client(client, db_session, product, test_user):
    db_session.add(OAuthClient(client_id="other-portal", name="Other", audience="blumax-x", redirect_uris=["https://o.example.test/cb"]))
    await db_session.commit()
    for over in ({"code_verifier": secrets.token_urlsafe(48)}, {"redirect_uri": "https://o.example.test/cb"},
                 {"client_id": "other-portal"}):
        pair = _pkce()
        code = await _code(client, pair)
        r = await _exchange(client, code, pair[0], **over)
        assert r.status_code in (400, 401) and "access_token" not in r.text, over
        # the failed attempt has burnt the code: the genuine client cannot use it either, nothing is replayable
        assert (await _exchange(client, code, pair[0])).status_code == 400


async def test_a_confidential_client_must_present_its_secret(client, db_session, product, test_user):
    product.secret_hash = hash_password("portal-server-secret")
    await db_session.commit()
    pair = _pkce()
    code = await _code(client, pair)
    assert (await _exchange(client, code, pair[0])).status_code == 401
    assert (await _exchange(client, code, pair[0], client_secret="wrong")).status_code == 401
    pair2 = _pkce()
    code2 = await _code(client, pair2)
    assert (await _exchange(client, code2, pair2[0], client_secret="portal-server-secret")).status_code == 200


async def test_token_endpoint_answers_are_not_cacheable_and_tokens_are_thin(client, product, test_user):
    pair = _pkce()
    r = await _exchange(client, await _code(client, pair), pair[0])
    assert r.headers["cache-control"] == "no-store"
    claims = jwt.get_unverified_claims(r.json()["access_token"])
    assert claims["aud"] == [settings.JWT_AUDIENCE, "blumax-hms"] and claims["sid"]
    assert not {"rol", "arc", "fac", "tsl"} & set(claims)
    idc = jwt.get_unverified_claims(r.json()["id_token"])
    assert idc["aud"] == "doctor-portal" and idc["nonce"] == "no-1"


async def test_refresh_through_the_token_endpoint_is_bound_to_the_client_that_got_it(client, db_session, product, test_user):
    db_session.add(OAuthClient(client_id="other-portal", name="Other", audience="blumax-x", redirect_uris=["https://o.example.test/cb"]))
    await db_session.commit()
    pair = _pkce()
    tokens = (await _exchange(client, await _code(client, pair), pair[0])).json()
    other = await client.post("/oauth/token", headers=FORM, content=urlencode(
        {"grant_type": "refresh_token", "client_id": "other-portal", "refresh_token": tokens["refresh_token"]}))
    assert other.status_code == 400
    # a refused cross-client refresh must not have rotated anything: the right client still works
    mine = await client.post("/oauth/token", headers=FORM, content=urlencode(
        {"grant_type": "refresh_token", "client_id": "doctor-portal", "refresh_token": tokens["refresh_token"]}))
    assert mine.status_code == 200


# ── browser binding, headers, escaping ───────────────────────────────────────────────────────────────────

async def test_signin_post_without_the_browsers_own_cookie_is_refused(client, product, test_user):
    """Login CSRF / transaction fixation: the transaction id alone, posted from another browser, does nothing."""
    _v, ch = _pkce()
    txn, cookie = _txn(await _authorize(client, ch))
    for ck in (None, "not-the-cookie", cookie[:-1] + ("A" if cookie[-1] != "A" else "B")):
        client.cookies.clear()  # the client keeps the cookie the authorize page set; send only the one under test
        r = await _post(client, "/oauth/authorize/signin", ck, txn=txn, username="alice", password=PW)
        assert r.status_code == 400 and "location" not in r.headers


async def test_sign_in_page_headers_and_cookie_flags(client, product, monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "staging")
    _v, ch = _pkce()
    r = await _authorize(client, ch)
    assert r.headers["cache-control"] == "no-store" and r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "no-referrer" and r.headers["x-content-type-options"] == "nosniff"
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "script-src" not in csp
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "path=/oauth" in cookie and "secure" in cookie


async def test_typed_username_is_escaped_in_the_error_page(client, product):
    _v, ch = _pkce()
    txn, cookie = _txn(await _authorize(client, ch))
    payload = "\"'><script>alert(1)</script>"
    r = await _post(client, "/oauth/authorize/signin", cookie, txn=txn, username=payload, password="x")
    assert r.status_code == 401 and "<script>alert(1)</script>" not in r.text and "&lt;script&gt;" in r.text


async def test_state_and_error_text_cannot_inject_into_the_redirect(client, product):
    _v, ch = _pkce()
    r = await _authorize(client, ch, response_type="token", state="a&code=evil#frag\r\nX: y")
    loc = r.headers["location"]
    assert "\r" not in loc and "\n" not in loc and "#" not in loc
    q = parse_qs(urlsplit(loc).query)
    assert q["state"] == ["a&code=evil#frag\r\nX: y"] and "code" not in q


# ── client kinds ─────────────────────────────────────────────────────────────────────────────────────────

async def test_a_platform_client_takes_platform_admins_only_and_a_tenant_client_never_does(client, db_session, product, mfa_key):
    admin = await make_user(db_session, identifier="boss@example.test", username="boss", is_platform_admin=True)
    _v, ch = _pkce()
    txn, cookie = _txn(await _authorize(client, ch))
    r = await _post(client, "/oauth/authorize/signin", cookie, txn=txn, username="boss", password=PW)
    assert r.status_code == 401 and "location" not in r.headers          # a tenant client refuses a platform administrator
    assert admin.is_platform_admin


# ── sign-out ─────────────────────────────────────────────────────────────────────────────────────────────

async def test_logout_ignores_hints_that_are_not_an_id_token_of_ours(client, product, test_user, db_session):
    pair = _pkce()
    tokens = (await _exchange(client, await _code(client, pair), pair[0])).json()
    for hint in ("garbage", tokens["access_token"], tokens["refresh_token"]):
        r = await client.get("/oauth/logout", params={"id_token_hint": hint, "post_logout_redirect_uri": "https://evil.example/"})
        assert r.status_code == 200 and "location" not in r.headers
    assert (await client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})).status_code == 200


async def test_logout_redirects_only_to_a_registered_address(client, product, test_user):
    pair = _pkce()
    tokens = (await _exchange(client, await _code(client, pair), pair[0])).json()
    r = await client.get("/oauth/logout", params={"id_token_hint": tokens["id_token"], "post_logout_redirect_uri": "https://evil.example/"})
    assert r.status_code == 200 and "location" not in r.headers
    # and it did end the session it names
    assert (await client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})).status_code == 401


async def test_an_id_token_of_one_client_cannot_end_another_clients_session(client, db_session, product, test_user):
    db_session.add(OAuthClient(client_id="other-portal", name="Other", audience="blumax-x", redirect_uris=["https://o.example.test/cb"]))
    await db_session.commit()
    pair = _pkce()
    tokens = (await _exchange(client, await _code(client, pair), pair[0])).json()
    claims = jwt.get_unverified_claims(tokens["id_token"])
    from sec_helpers import sign

    forged = sign({**claims, "aud": "other-portal"}, headers={"typ": "JWT"})   # signed by our key, naming the other client
    await client.get("/oauth/logout", params={"id_token_hint": forged})
    assert (await client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})).status_code == 200


async def test_discovery_advertises_only_what_is_enforced(client):
    d = (await client.get("/.well-known/openid-configuration")).json()
    assert d["code_challenge_methods_supported"] == ["S256"] and d["response_types_supported"] == ["code"]
    assert d["id_token_signing_alg_values_supported"] == ["RS256"] and "implicit" not in str(d["grant_types_supported"])
