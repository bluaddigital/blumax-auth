"""The shared verification library (src/blumax_auth) as every module uses it: algorithm pinning, audience profiles, JWKS outage
and rotation behaviour, revocation defaults. Scope (7). Imports the library from the repository's own src/ directory."""
from __future__ import annotations

import sys
import time
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
pytest.importorskip("blumax_auth")

from blumax_auth.errors import InvalidToken  # noqa: E402
from blumax_auth.jwks import JwksCache  # noqa: E402
from blumax_auth.verify import MultiIssuerTokenVerifier, TokenVerifier  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.keys import signing_keys  # noqa: E402
from sec_helpers import claims, hs256_with_public_key_as_secret, sign, unsigned  # noqa: E402

PRODUCT = "blumax-hms"
TID = str(uuid.uuid4())


def _cache() -> JwksCache:
    cache = JwksCache("http://127.0.0.1:1/jwks.json", max_stale_seconds=3600)
    cache.seed(signing_keys().jwks())
    return cache


def _core() -> TokenVerifier:
    return TokenVerifier(_cache(), issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE)


def _auth() -> TokenVerifier:
    return TokenVerifier(_cache(), issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE, profile="auth", product_audience=PRODUCT)


def _human(**over):
    base = {"aud": [settings.JWT_AUDIENCE, PRODUCT], "sid": str(uuid.uuid4()), "tid": TID}
    base.update(over)
    return claims(**base)


# ── algorithm pinning and claim checks, both profiles ────────────────────────────────────────────────────

@pytest.mark.parametrize("make", [
    lambda: unsigned(claims(), {"alg": "none", "kid": signing_keys().kid}),
    lambda: hs256_with_public_key_as_secret(claims()),
    lambda: sign(claims(), kid="ffffffffffffffff"),
    lambda: sign(claims(iss="https://evil.example")),
    lambda: sign(claims(aud="other")),
    lambda: sign(claims(exp=int(time.time()) - 3600, iat=int(time.time()) - 3700)),
    lambda: sign({k: v for k, v in claims().items() if k != "exp"}),
    lambda: sign({k: v for k, v in claims().items() if k != "iat"}),
    lambda: sign({k: v for k, v in claims().items() if k != "aud"}),
    lambda: sign(claims(typ="refresh")),
    lambda: "not.a.token",
])
async def test_core_profile_refuses_forged_and_malformed_tokens(make):
    with pytest.raises(InvalidToken):
        await _core().verify(make())


async def test_a_token_without_kid_is_accepted_only_when_exactly_one_key_is_published():
    one = _core()
    assert (await one.verify(sign(claims(), kid=None))).user_id
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    extra = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    from app.core.keys import SigningKeys

    two = signing_keys().jwks()
    two["keys"].append(SigningKeys(rsa.generate_private_key(public_exponent=65537, key_size=2048), extra)._jwk("aaaaaaaaaaaaaaaa", extra))
    cache = JwksCache("http://127.0.0.1:1/jwks.json")
    cache.seed(two)
    verifier = TokenVerifier(cache, issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE)
    with pytest.raises(InvalidToken):
        await verifier.verify(sign(claims(), kid=None))
    assert serialization  # imported for the key-type check above


# ── the "auth" profile ───────────────────────────────────────────────────────────────────────────────────

def test_auth_profile_cannot_be_built_without_its_own_audience():
    with pytest.raises(ValueError):
        TokenVerifier(_cache(), issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE, profile="auth")


async def test_auth_profile_accepts_a_proper_thin_token_and_ignores_role_claims():
    ctx = await _auth().verify(sign(_human(rol="SUPERUSER", arc="TENANT_ADMIN", fac=[str(uuid.uuid4())], afc=str(uuid.uuid4()))))
    assert ctx.archetype == "VIEWER" and ctx.facility_ids == frozenset() and ctx.role is None and str(ctx.tenant_id) == TID


@pytest.mark.parametrize("make", [
    lambda: claims(sid=str(uuid.uuid4()), tid=TID),                                           # no product audience
    lambda: claims(aud=[settings.JWT_AUDIENCE, "blumax-pharmacy"], sid=str(uuid.uuid4()), tid=TID),   # another product's token
    lambda: _human(sid=None),                                                                   # human token without a session id
    lambda: {k: v for k, v in _human().items() if k != "tid"},                                  # neither organisation nor platform scope
    lambda: _human(adm=True),                                                                   # both
    lambda: _human(adm="yes"),                                                                  # malformed flag
    lambda: _human(act={"sub": str(uuid.uuid4())}),                                             # a delegated token
    lambda: claims(typ="service", aud=[settings.JWT_AUDIENCE, PRODUCT], tid=TID),               # service token without scope
    lambda: claims(typ="service", aud=[settings.JWT_AUDIENCE, PRODUCT], scope="view_patient"),  # service token without organisation
    lambda: claims(typ="service", aud=[settings.JWT_AUDIENCE, PRODUCT], tid=TID, scope="x", adm=True),
])
async def test_auth_profile_refuses_tokens_that_are_not_for_this_service(make):
    with pytest.raises(InvalidToken):
        await _auth().verify(sign(make()))


async def test_a_plain_service_token_from_auth_is_not_a_scoped_one(client, make_service_account):
    account, secret = await make_service_account()
    token = (await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})).json()["access_token"]
    with pytest.raises(InvalidToken):
        await _auth().verify(token)


async def test_a_real_scoped_token_reaches_the_module_with_its_actions_and_tenant(client, make_service_account, db_session):
    from app.models.service_account_grant import ServiceAccountGrant

    account, secret = await make_service_account()
    tenant = uuid.uuid4()
    db_session.add(ServiceAccountGrant(service_account_id=account.id, audience=PRODUCT, tenant_id=tenant, actions=["a.b", "c.d"], granted_by="t"))
    await db_session.commit()
    settings.SCOPED_TOKEN_AUDIENCES.append(PRODUCT)
    try:
        r = await client.post("/auth/service-token/scoped", json={"client_id": account.client_id, "client_secret": secret,
                                                                  "audience": PRODUCT, "tenant_id": str(tenant), "actions": ["a.b"]})
    finally:
        settings.SCOPED_TOKEN_AUDIENCES.remove(PRODUCT)
    ctx = await _auth().verify(r.json()["access_token"])
    assert ctx.is_service and ctx.tenant_id == tenant and ctx.service_actions == frozenset({"a.b"})
    other = TokenVerifier(_cache(), issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE, profile="auth", product_audience="blumax-billing")
    with pytest.raises(InvalidToken):
        await other.verify(r.json()["access_token"])


async def test_multi_issuer_routing_by_unverified_issuer_still_checks_the_signature():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from jose import jwt

    foreign = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = foreign.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    token = jwt.encode(claims(), pem, algorithm="RS256", headers={"kid": signing_keys().kid})
    multi = MultiIssuerTokenVerifier([_core()])
    with pytest.raises(InvalidToken):
        await multi.verify(token)
    with pytest.raises(InvalidToken, match="Untrusted issuer"):
        await multi.verify(sign(claims(iss="https://elsewhere.example")))


# ── JWKS outage, staleness, rotation ─────────────────────────────────────────────────────────────────────

class _Net:
    """Stands in for httpx.AsyncClient: counts requests, can fail or serve a given key set."""

    def __init__(self, jwks=None):
        self.jwks, self.gets = jwks, 0

    def __call__(self, *a, **k):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def get(self, url):
        self.gets += 1
        if self.jwks is None:
            raise OSError("auth unreachable")

        class R:
            def raise_for_status(_s): ...
            def json(_s):
                return self.jwks
        return R()


async def test_cold_process_with_auth_down_fails_closed(monkeypatch):
    monkeypatch.setattr("blumax_auth.jwks.httpx.AsyncClient", _Net(None))
    verifier = TokenVerifier(JwksCache("http://x/jwks.json"), issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE)
    with pytest.raises(InvalidToken):
        await verifier.verify(sign(claims()))


async def test_keys_older_than_the_stale_bound_are_not_trusted_when_auth_is_down(monkeypatch):
    net = _Net(None)
    monkeypatch.setattr("blumax_auth.jwks.httpx.AsyncClient", net)
    cache = JwksCache("http://x/jwks.json", ttl_seconds=1, max_stale_seconds=5, min_refetch_interval=0)
    cache.seed(signing_keys().jwks())
    verifier = TokenVerifier(cache, issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE)
    assert (await verifier.verify(sign(claims()))).user_id           # fresh
    cache._fetched_at -= 3                                           # past the TTL, inside the bound: served from memory
    assert (await verifier.verify(sign(claims()))).user_id
    cache._fetched_at -= 10                                          # past the bound with Auth still down: refused
    with pytest.raises(InvalidToken):
        await verifier.verify(sign(claims()))


async def test_a_withdrawn_key_stops_verifying_once_the_set_is_refreshed(monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from app.core.keys import SigningKeys

    other = SigningKeys(rsa.generate_private_key(public_exponent=65537, key_size=2048), None)
    net = _Net(other.jwks())
    monkeypatch.setattr("blumax_auth.jwks.httpx.AsyncClient", net)
    cache = JwksCache("http://x/jwks.json", ttl_seconds=1, max_stale_seconds=3600, min_refetch_interval=0)
    cache.seed(signing_keys().jwks())
    verifier = TokenVerifier(cache, issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE)
    cache._fetched_at -= 5
    with pytest.raises(InvalidToken):
        await verifier.verify(sign(claims()))                        # our old key is no longer published


async def test_unknown_kid_flood_makes_at_most_one_refetch_per_interval(monkeypatch):
    net = _Net(signing_keys().jwks())
    monkeypatch.setattr("blumax_auth.jwks.httpx.AsyncClient", net)
    cache = JwksCache("http://x/jwks.json", min_refetch_interval=60)
    cache.seed(signing_keys().jwks())
    verifier = TokenVerifier(cache, issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE)
    for i in range(50):
        with pytest.raises(InvalidToken):
            await verifier.verify(sign(claims(), kid=f"{i:016x}"))
    assert net.gets <= 2


# ── session revocation defaults ──────────────────────────────────────────────────────────────────────────

async def _revoked_ctx(redis_url):
    import redis.asyncio as aioredis
    from datetime import UTC, datetime

    ctx = await _core().verify(sign(claims(iat=int(time.time()) - 5)))
    r = aioredis.from_url(redis_url, decode_responses=True)
    await r.set(f"session_revoked_at:{ctx.user_id}", datetime.now(UTC).isoformat())
    await r.aclose()
    return ctx


@pytest.fixture
def redis_url():
    return settings.REDIS_URL


async def test_enforce_mode_rejects_a_revoked_session_and_fails_closed_when_the_store_is_down(redis_url):
    from blumax_auth import session_revocation as sr

    ctx = await _revoked_ctx(redis_url)
    try:
        sr.configure_session_revocation(redis_url, mode="enforce", fail_mode="closed")
        with pytest.raises(InvalidToken):
            await sr.check_session_revocation(ctx, None)
        sr.configure_session_revocation("redis://127.0.0.1:1/0", mode="enforce", fail_mode="closed")
        with pytest.raises(InvalidToken):
            await sr.check_session_revocation(ctx, None)
    finally:
        sr.reset_session_revocation()


@pytest.mark.xfail(strict=True, reason="finding SR-07: library defaults are warn mode + fail-open; a service that only calls configure_session_revocation(url) never rejects a revoked session")
async def test_default_configuration_rejects_a_revoked_session(redis_url):
    from blumax_auth import session_revocation as sr

    ctx = await _revoked_ctx(redis_url)
    try:
        sr.configure_session_revocation(redis_url)          # no mode, no fail_mode: the documented minimum
        with pytest.raises(InvalidToken):
            await sr.check_session_revocation(ctx, None)
    finally:
        sr.reset_session_revocation()


@pytest.mark.xfail(strict=True, reason="finding SR-07: an unconfigured service passes every revoked session (warn/not_configured)")
async def test_unconfigured_service_does_not_silently_pass_revoked_sessions(redis_url):
    from blumax_auth import session_revocation as sr

    ctx = await _revoked_ctx(redis_url)
    sr.reset_session_revocation()
    with pytest.raises(Exception):
        await sr.check_session_revocation(ctx, None)
