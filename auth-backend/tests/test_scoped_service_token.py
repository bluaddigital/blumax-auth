"""Organization-scoped service tokens (note 44, step S2): only within a grant, one tenant, narrow actions, 10 minutes."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from jose import jwt as jose_jwt

from app.core.config import settings
from app.core.keys import ALGORITHM, signing_keys
from app.core.security import InvalidToken, decode_token
from app.models.service_account_grant import ServiceAccountGrant

TENANT_A, TENANT_B = uuid.uuid4(), uuid.uuid4()
CHARGE, FINAL = "billing.charge.create", "billing.ipd.final_invoice.create"
URL = "/auth/service-token/scoped"


async def _grant(db_session, account, *, tenant=TENANT_A, audience="blumax-billing", actions=(CHARGE,)):
    db_session.add(ServiceAccountGrant(service_account_id=account.id, audience=audience, tenant_id=tenant,
                                       actions=list(actions), granted_by="test"))
    await db_session.commit()


def _body(account, secret, *, tenant=TENANT_A, audience="blumax-billing", actions=(CHARGE,)):
    return {"client_id": account.client_id, "client_secret": secret, "audience": audience,
            "tenant_id": str(tenant), "actions": list(actions)}


async def test_a_granted_request_gets_a_ten_minute_token_for_that_tenant_and_actions(client: AsyncClient, make_service_account, db_session):
    account, secret = await make_service_account(name="blumax-ipd")
    await _grant(db_session, account, actions=(CHARGE, FINAL))
    r = await client.post(URL, json=_body(account, secret, actions=(FINAL, CHARGE)))
    assert r.status_code == 200
    assert r.json()["expires_in"] == settings.SERVICE_TOKEN_EXPIRE_MINUTES * 60 == 600

    claims = decode_token(r.json()["access_token"], expected_type="service")
    assert claims["sub"] == str(account.id) and claims["snm"] == "blumax-ipd"
    assert claims["tid"] == str(TENANT_A)
    assert claims["aud"] == [settings.JWT_AUDIENCE, "blumax-billing"]
    assert claims["scope"] == f"{CHARGE} {FINAL}"                       # space-separated (RFC 9068), sorted
    assert "act" not in claims                                         # RFC 8693 actor claim: refused on service tokens
    assert claims["exp"] - claims["iat"] == 600


async def test_no_grant_is_refused(client: AsyncClient, make_service_account):
    account, secret = await make_service_account(name="svc-no-grant")
    r = await client.post(URL, json=_body(account, secret))
    assert r.status_code == 403 and r.json()["detail"] == "Not permitted"


async def test_another_tenant_is_refused(client: AsyncClient, make_service_account, db_session):
    account, secret = await make_service_account(name="svc-tenant-a-only")
    await _grant(db_session, account, tenant=TENANT_A)
    r = await client.post(URL, json=_body(account, secret, tenant=TENANT_B))
    assert r.status_code == 403 and r.json()["detail"] == "Not permitted"


async def test_an_action_outside_the_grant_refuses_the_whole_request(client: AsyncClient, make_service_account, db_session):
    """Charge permission does not include the IPD final invoice; the request is refused, never trimmed."""
    account, secret = await make_service_account(name="svc-charge-only")
    await _grant(db_session, account, actions=(CHARGE,))
    r = await client.post(URL, json=_body(account, secret, actions=(CHARGE, FINAL)))
    assert r.status_code == 403


async def test_another_service_accounts_grant_does_not_count(client: AsyncClient, make_service_account, db_session):
    granted, _ = await make_service_account(name="svc-granted")
    other, other_secret = await make_service_account(name="svc-other")
    await _grant(db_session, granted)
    assert (await client.post(URL, json=_body(other, other_secret))).status_code == 403


@pytest.mark.parametrize("audience", ["blumax", "blumax-pharmacy", "blumax-billing-x"])
async def test_an_audience_outside_the_allow_list_is_refused_even_with_a_grant(client: AsyncClient, make_service_account, db_session, audience):
    account, secret = await make_service_account(name=f"svc-aud-{audience}")
    await _grant(db_session, account, audience=audience)
    assert (await client.post(URL, json=_body(account, secret, audience=audience))).status_code == 403


@pytest.mark.parametrize("actions", [[], [" "], [f"{CHARGE} {FINAL}"]])
async def test_empty_or_space_smuggled_actions_are_refused(client: AsyncClient, make_service_account, db_session, actions):
    account, secret = await make_service_account(name=f"svc-actions-{len(actions)}-{uuid.uuid4().hex[:6]}")
    await _grant(db_session, account, actions=(CHARGE, FINAL))
    assert (await client.post(URL, json=_body(account, secret, actions=actions))).status_code in (403, 422)


async def test_bad_credentials_are_401_with_the_same_message_as_the_plain_endpoint(client: AsyncClient, make_service_account, db_session):
    account, _ = await make_service_account(name="svc-bad-secret")
    await _grant(db_session, account)
    r = await client.post(URL, json=_body(account, "wrong"))
    assert r.status_code == 401 and r.json()["detail"] == "Invalid credentials"


async def test_a_deactivated_account_is_refused_even_with_a_grant(client: AsyncClient, make_service_account, db_session):
    account, secret = await make_service_account(name="svc-inactive-granted", is_active=False)
    await _grant(db_session, account)
    assert (await client.post(URL, json=_body(account, secret))).status_code == 401


async def test_revoking_the_grant_stops_new_tokens_at_once(client: AsyncClient, make_service_account, db_session):
    account, secret = await make_service_account(name="svc-revoke")
    await _grant(db_session, account)
    assert (await client.post(URL, json=_body(account, secret))).status_code == 200
    grant = (await db_session.execute(ServiceAccountGrant.__table__.select())).first()
    await db_session.execute(ServiceAccountGrant.__table__.delete().where(ServiceAccountGrant.__table__.c.id == grant.id))
    await db_session.commit()
    assert (await client.post(URL, json=_body(account, secret))).status_code == 403


def test_an_expired_scoped_token_is_rejected():
    now = datetime.now(UTC)
    keys = signing_keys()
    token = jose_jwt.encode(
        {"iss": settings.JWT_ISSUER, "aud": [settings.JWT_AUDIENCE, "blumax-billing"], "sub": str(uuid.uuid4()),
         "type": "service", "snm": "svc", "tid": str(TENANT_A), "scope": CHARGE, "jti": str(uuid.uuid4()),
         "iat": now - timedelta(minutes=20), "exp": now - timedelta(minutes=10)},
        keys.private_pem(), algorithm=ALGORITHM, headers={"kid": keys.kid},
    )
    with pytest.raises(InvalidToken):
        decode_token(token, expected_type="service")


async def test_the_plain_service_token_is_unchanged(client: AsyncClient, make_service_account, db_session):
    """S2 adds an endpoint; the existing one still issues the thin token (no tid, no scope), grant or not."""
    account, secret = await make_service_account(name="svc-plain-still-thin")
    await _grant(db_session, account)
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    claims = decode_token(r.json()["access_token"], expected_type="service")
    assert set(claims) == {"iss", "aud", "sub", "type", "snm", "jti", "iat", "exp"}


async def test_the_shared_verifier_accepts_the_scoped_token_and_reads_its_tenant(client: AsyncClient, make_service_account, db_session):
    """What Billing does: blumax_auth's TokenVerifier (base audience 'blumax') accepts it as a service token with
    tenant_id = tid -- and does not trip over the claim names (`act` would be refused)."""
    import pathlib
    import sys

    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "src"))   # this checkout's blumax_auth
    from blumax_auth.jwks import JwksCache
    from blumax_auth.verify import TokenVerifier

    account, secret = await make_service_account(name="svc-verifier")
    await _grant(db_session, account)
    token = (await client.post(URL, json=_body(account, secret))).json()["access_token"]
    cache = JwksCache(jwks_url="http://unused.invalid/jwks.json")
    cache.seed(signing_keys().jwks())
    ctx = await TokenVerifier(cache, issuer=settings.JWT_ISSUER, audience=settings.JWT_AUDIENCE).verify(token)
    assert ctx.is_service is True and ctx.tenant_id == TENANT_A
