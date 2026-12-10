"""Token verification attacks against Auth's own verifier (the one /auth/me, /auth/refresh, /auth/logout and every human-only
route use). Scope (2) of the review: algorithm pinning, kid handling, issuer/audience/expiry/nbf, token-type confusion, JWKS."""
from __future__ import annotations

import time
import uuid

import pytest

from app.core.config import settings
from app.core.keys import signing_keys
from app.core.security import InvalidToken, decode_token

from sec_helpers import PW, bearer, claims, hs256_with_public_key_as_secret, login, sign, unsigned

pytestmark = pytest.mark.usefixtures("no_address_limit")


async def _me(client, token):
    return await client.get("/auth/me", headers=bearer(token))


async def test_alg_none_token_is_refused(client, test_user):
    token = unsigned(claims(str(test_user.id)), {"alg": "none", "typ": "JWT", "kid": signing_keys().kid})
    assert (await _me(client, token)).status_code == 401


async def test_alg_none_in_mixed_case_is_refused(client, test_user):
    for alg in ("None", "NONE", "nOnE"):
        token = unsigned(claims(str(test_user.id)), {"alg": alg, "typ": "JWT", "kid": signing_keys().kid})
        assert (await _me(client, token)).status_code == 401, alg


async def test_hs256_signed_with_the_public_key_is_refused(client, test_user):
    token = hs256_with_public_key_as_secret(claims(str(test_user.id)))
    r = await _me(client, token)
    assert r.status_code == 401
    assert "unsupported algorithm" in r.json()["detail"]


async def test_other_asymmetric_algorithms_are_refused(client, test_user):
    for alg in ("RS384", "RS512", "PS256", "ES256", "EdDSA"):
        token = unsigned(claims(str(test_user.id)), {"alg": alg, "kid": signing_keys().kid}) + "AAAA"
        assert (await _me(client, token)).status_code == 401, alg


async def test_token_without_kid_is_refused(client, test_user):
    assert (await _me(client, sign(claims(str(test_user.id)), kid=None))).status_code == 401


async def test_token_with_unknown_kid_is_refused_without_a_key_lookup_elsewhere(client, test_user):
    r = await _me(client, sign(claims(str(test_user.id)), kid="0000000000000000"))
    assert r.status_code == 401 and "unknown kid" in r.json()["detail"]


async def test_kid_header_is_not_used_as_a_path_or_url(client, test_user):
    # jku / x5u / jwk headers are the other classic ways to make a verifier fetch the attacker's key.
    for extra in ({"jku": "http://127.0.0.1:1/jwks.json"}, {"x5u": "http://127.0.0.1:1/c.pem"},
                  {"jwk": {"kty": "RSA", "n": "AQAB", "e": "AQAB"}}):
        token = sign(claims(str(test_user.id)), headers=extra)
        # accepted only because the SIGNATURE is ours; the extra header changed nothing about which key verified it
        r = await _me(client, token)
        assert r.status_code == 200, extra
    assert (await _me(client, sign(claims(str(test_user.id)), kid="../../etc/passwd"))).status_code == 401


async def test_token_signed_by_a_foreign_key_with_our_kid_is_refused(client, test_user):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from jose import jwt

    foreign = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = foreign.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    token = jwt.encode(claims(str(test_user.id)), pem, algorithm="RS256", headers={"kid": signing_keys().kid})
    assert (await _me(client, token)).status_code == 401


async def test_tampered_payload_is_refused(client, test_user):
    import base64
    import json

    token = sign(claims(str(test_user.id)))
    head, _payload, sig = token.split(".")
    forged = base64.urlsafe_b64encode(json.dumps(claims(str(uuid.uuid4()), tid=str(uuid.uuid4()))).encode()).rstrip(b"=").decode()
    assert (await _me(client, f"{head}.{forged}.{sig}")).status_code == 401


async def test_expired_token_is_refused(client, test_user):
    past = int(time.time()) - 3600
    assert (await _me(client, sign(claims(str(test_user.id), iat=past - 60, exp=past)))).status_code == 401


async def test_token_valid_in_the_future_is_refused(client, test_user):
    future = int(time.time()) + 3600
    assert (await _me(client, sign(claims(str(test_user.id), nbf=future)))).status_code == 401


async def test_token_from_another_issuer_is_refused(client, test_user):
    assert (await _me(client, sign(claims(str(test_user.id), iss="https://evil.example")))).status_code == 401


async def test_token_for_another_audience_is_refused(client, test_user):
    assert (await _me(client, sign(claims(str(test_user.id), aud="some-other-service")))).status_code == 401
    assert (await _me(client, sign(claims(str(test_user.id), aud=["other-a", "other-b"])))).status_code == 401


@pytest.mark.xfail(strict=True, reason="finding SR-12: decode_token does not require aud (jose checks it only when present)")
async def test_token_without_an_audience_is_refused(client, test_user):
    r = await client.get("/auth/me", headers=bearer(sign(claims(str(test_user.id), aud=None))))
    assert r.status_code == 401


async def test_refresh_token_cannot_be_used_as_an_access_token(client, test_user):
    r = await login(client)
    assert (await _me(client, r.json()["refresh_token"])).status_code == 401


async def test_access_token_cannot_be_used_as_a_refresh_token(client, test_user):
    r = await login(client)
    out = await client.post("/auth/refresh", json={"refresh_token": r.json()["access_token"]})
    assert out.status_code == 401
    out = await client.post("/auth/logout", json={"refresh_token": r.json()["access_token"], "all_devices": True})
    assert out.status_code == 204                     # a no-op, and it must not have ended anything:
    assert (await _me(client, r.json()["access_token"])).status_code == 200


async def test_service_token_cannot_be_used_on_human_routes(client, make_service_account):
    account, secret = await make_service_account()
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    token = r.json()["access_token"]
    assert (await _me(client, token)).status_code == 401
    assert (await client.get("/auth/sessions", headers=bearer(token))).status_code == 401
    assert (await client.post("/auth/sso/code", headers=bearer(token), json={"destination_app": "labs"})).status_code == 401


async def test_human_token_cannot_be_used_on_service_routes(client, test_user):
    r = await login(client)
    headers = bearer(r.json()["access_token"])
    for path in ("/admin/identities", "/admin/service-grants"):
        method = client.get if path.endswith("grants") else client.post
        out = await method(path, headers=headers, **({} if method == client.get else {"json": {"identifier": "x@example.test"}}))
        assert out.status_code == 401, path


async def test_id_token_cannot_be_used_as_an_access_token(client, test_user):
    # An OpenID id_token is signed with the same key; its audience is the client id, never the platform audience.
    token = sign(claims(str(test_user.id), typ=None, aud="doctor-portal", sid=str(uuid.uuid4())))
    assert (await _me(client, token)).status_code == 401


async def test_token_for_a_deleted_or_unknown_subject_cannot_create_state(client):
    # A correctly signed token for a subject that no longer exists must not reach a state-changing path.
    token = sign(claims(str(uuid.uuid4())))
    r = await client.post("/auth/change-password", headers=bearer(token),
                          json={"current_password": PW, "new_password": "a-brand-new-passphrase-1"})
    assert r.status_code == 400  # "Invalid credentials": nothing written


def test_jwks_publishes_only_public_rsa_material():
    jwks = signing_keys().jwks()
    assert jwks["keys"], "no key published"
    for key in jwks["keys"]:
        assert key["kty"] == "RSA" and key["alg"] == "RS256" and key["use"] == "sig"
        assert set(key) == {"kty", "use", "alg", "kid", "n", "e"}, "private parameters leaked into the JWKS"
        assert key["kid"] and len(key["kid"]) == 16


async def test_jwks_endpoint_is_cacheable_and_lists_only_the_signing_and_previous_key(client):
    r = await client.get("/.well-known/jwks.json")
    assert r.status_code == 200 and "max-age=300" in r.headers["cache-control"]
    assert len(r.json()["keys"]) <= 2


def test_jwks_rotation_keeps_old_tokens_valid_and_a_dropped_key_invalid(monkeypatch):
    """Rotation sequence of app/core/keys.py: previous public key stays verifiable until it is dropped."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from jose import jwt

    from app.core import keys as keys_module

    old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    old_pem = old.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    old_pub = old.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY", old_pem)
    keys_module.signing_keys.cache_clear()
    try:
        old_kid = keys_module.signing_keys().kid
        token = jwt.encode(claims(), keys_module.signing_keys().signing_key, algorithm="RS256", headers={"kid": old_kid})
        # rotate: a new key signs, the old public key moves to JWT_PREVIOUS_PUBLIC_KEY
        new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        monkeypatch.setattr(settings, "JWT_PRIVATE_KEY", new.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())
        monkeypatch.setattr(settings, "JWT_PREVIOUS_PUBLIC_KEY", old_pub)
        keys_module.signing_keys.cache_clear()
        assert {k["kid"] for k in keys_module.signing_keys().jwks()["keys"]} == {keys_module.signing_keys().kid, old_kid}
        assert decode_token(token, expected_type="access")["type"] == "access"
        # step 5: previous key dropped -> the old token no longer verifies
        monkeypatch.setattr(settings, "JWT_PREVIOUS_PUBLIC_KEY", "")
        keys_module.signing_keys.cache_clear()
        with pytest.raises(InvalidToken, match="unknown kid"):
            decode_token(token, expected_type="access")
    finally:
        monkeypatch.undo()
        keys_module.signing_keys.cache_clear()


def test_key_file_and_inline_key_together_refuse_to_start(monkeypatch, tmp_path):
    from app.core import keys as keys_module

    pem = tmp_path / "k.pem"
    pem.write_text(signing_keys().private_pem())
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY", signing_keys().private_pem())
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", str(pem))
    with pytest.raises(RuntimeError, match="not both"):
        keys_module._configured_private_pem()


@pytest.mark.xfail(strict=True, reason="finding SR-12: decode_token does not require exp/iat")
async def test_a_signed_token_without_an_expiry_is_refused(client, test_user):
    """Defence in depth: a token that never expires must not verify even if the signature is ours (the library's
    TokenVerifier already sets require_exp/require_aud/require_iat; Auth's own decode_token does not)."""
    body = claims(str(test_user.id))
    del body["exp"]
    assert (await _me(client, sign(body))).status_code == 401


@pytest.mark.xfail(strict=True, reason="finding SR-12: a token without iat makes /auth/me answer 500, not 401")
async def test_a_signed_token_without_iat_is_refused_not_an_error(client, test_user):
    body = claims(str(test_user.id))
    del body["iat"]
    r = await client.get("/auth/me", headers=bearer(sign(body)))
    assert r.status_code == 401
