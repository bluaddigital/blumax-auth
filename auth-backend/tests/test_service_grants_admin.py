"""Grants pushed by the control plane (note 44, S3): desired state per tenant + audience, idempotent, fail closed."""
from __future__ import annotations

import uuid

from httpx import AsyncClient

T1, T2 = uuid.uuid4(), uuid.uuid4()
CHARGE, FINAL = "billing.charge.create", "billing.ipd.final_invoice.create"


async def _token(client, account, secret) -> dict:
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


async def _manager(client, make_service_account, name="superadmin-grants"):
    acc, secret = await make_service_account(name=name, may_manage_grants=True)
    return await _token(client, acc, secret)


def _put(client, h, tenant, grants, audience="blumax-billing"):
    return client.put(f"/admin/service-grants/tenants/{tenant}", headers=h, json={"audience": audience, "grants": grants})


async def test_set_then_scoped_token_works_for_that_tenant_only(client: AsyncClient, make_service_account):
    h = await _manager(client, make_service_account)
    ipd, ipd_secret = await make_service_account(name="blumax-ipd")
    r = await _put(client, h, T1, [{"service": "blumax-ipd", "actions": [FINAL, CHARGE]}])
    assert r.status_code == 200 and r.json() == {"tenant_id": str(T1), "audience": "blumax-billing", "created": 1, "updated": 0, "deleted": 0, "unchanged": 0}

    body = {"client_id": ipd.client_id, "client_secret": ipd_secret, "audience": "blumax-billing", "actions": [FINAL]}
    assert (await client.post("/auth/service-token/scoped", json={**body, "tenant_id": str(T1)})).status_code == 200
    assert (await client.post("/auth/service-token/scoped", json={**body, "tenant_id": str(T2)})).status_code == 403


async def test_resending_the_same_set_is_a_no_op_and_a_new_set_replaces_the_old(client: AsyncClient, make_service_account):
    h = await _manager(client, make_service_account)
    await make_service_account(name="blumax-ipd")
    await make_service_account(name="blumax-pharmacy")
    await _put(client, h, T1, [{"service": "blumax-ipd", "actions": [CHARGE]}, {"service": "blumax-pharmacy", "actions": [CHARGE]}])
    again = await _put(client, h, T1, [{"service": "blumax-pharmacy", "actions": [CHARGE]}, {"service": "blumax-ipd", "actions": [CHARGE]}])
    assert again.json()["unchanged"] == 2 and again.json()["created"] == again.json()["updated"] == again.json()["deleted"] == 0

    # tenant lost Pharmacy, IPD gained the final invoice
    r = await _put(client, h, T1, [{"service": "blumax-ipd", "actions": [CHARGE, FINAL]}])
    assert (r.json()["updated"], r.json()["deleted"]) == (1, 1)
    listed = (await client.get(f"/admin/service-grants?tenant_id={T1}", headers=h)).json()
    assert [(g["service"], g["actions"], g["granted_by"]) for g in listed] == [("blumax-ipd", [CHARGE, FINAL], "superadmin-grants")]


async def test_an_empty_set_removes_every_grant_of_that_tenant_and_audience_only(client: AsyncClient, make_service_account):
    h = await _manager(client, make_service_account)
    await make_service_account(name="blumax-ipd")
    await _put(client, h, T1, [{"service": "blumax-ipd", "actions": [CHARGE]}])
    await _put(client, h, T2, [{"service": "blumax-ipd", "actions": [CHARGE]}])
    assert (await _put(client, h, T1, [])).json()["deleted"] == 1
    assert [g["tenant_id"] for g in (await client.get("/admin/service-grants", headers=h)).json()] == [str(T2)]


async def test_without_the_capability_the_api_is_refused(client: AsyncClient, make_service_account):
    acc, secret = await make_service_account(name="not-a-manager", may_manage_identities=True)
    h = await _token(client, acc, secret)
    assert (await _put(client, h, T1, [])).status_code == 403
    assert (await client.get("/admin/service-grants", headers=h)).status_code == 403
    assert (await client.get("/admin/service-grants")).status_code in (401, 403)


async def test_a_human_token_is_refused(client: AsyncClient, test_user):
    from app.core.security import create_access_token

    token, _ = create_access_token(user_id=test_user.id)
    assert (await _put(client, {"Authorization": f"Bearer {token}"}, T1, [])).status_code == 401


async def test_bad_sets_are_refused_as_a_whole(client: AsyncClient, make_service_account):
    h = await _manager(client, make_service_account)
    await make_service_account(name="blumax-ipd")
    await make_service_account(name="svc-off", is_active=False)
    cases = [
        ([{"service": "blumax-ipd", "actions": [CHARGE]}], "blumax-pharmacy"),            # audience not allowed
        ([{"service": "never-existed", "actions": [CHARGE]}], "blumax-billing"),
        ([{"service": "svc-off", "actions": [CHARGE]}], "blumax-billing"),               # inactive
        ([{"service": "superadmin-grants", "actions": [CHARGE]}], "blumax-billing"),     # self-escalation
        ([{"service": "blumax-ipd", "actions": [CHARGE]}, {"service": "blumax-ipd", "actions": [FINAL]}], "blumax-billing"),
        ([{"service": "blumax-ipd", "actions": [f"{CHARGE} {FINAL}"]}], "blumax-billing"),
        ([{"service": "blumax-ipd", "actions": []}], "blumax-billing"),
    ]
    for grants, audience in cases:
        assert (await _put(client, h, T1, grants, audience=audience)).status_code == 422, (grants, audience)
    assert (await client.get("/admin/service-grants", headers=h)).json() == []          # nothing was written
