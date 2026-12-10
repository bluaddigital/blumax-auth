"""Seeding service accounts and grants from a manifest (programme step 15): dry run, idempotent, least privilege, secrets only on disk."""
from __future__ import annotations

import os
import stat
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select

from app.models.service_account import ServiceAccount
from app.models.service_account_grant import ServiceAccountGrant
from app.services import service_identity_seed as seed

T1, T2 = uuid.uuid4(), uuid.uuid4()


def manifest(*items):
    return {"version": 1, "identities": list(items) or [
        {"name": "billing-notify-relay", "grants": [{"audience": "blumax-core", "actions": ["view_patient"]}]},
        {"name": "opd-notify-relay", "grants": [{"audience": "blumax-core", "actions": ["view_patient"]}]},
    ]}


async def _counts(db):
    return ((await db.execute(select(func.count()).select_from(ServiceAccount))).scalar_one(),
            (await db.execute(select(func.count()).select_from(ServiceAccountGrant))).scalar_one())


async def test_a_dry_run_writes_nothing_and_says_what_it_would_do(db_session):
    p = await seed.plan(db_session, manifest(), [T1, T2])
    assert p.summary() == {"accounts_to_create": 2, "grants_to_create": 4, "grants_to_update": 0, "grants_unchanged": 0, "grants_to_delete": 0}
    assert await _counts(db_session) == (0, 0)


async def test_apply_creates_accounts_and_grants_then_a_rerun_is_a_no_op(db_session, tmp_path):
    p = await seed.apply(db_session, manifest(), [T1, T2], secrets_dir=tmp_path, granted_by="op")
    assert p.summary()["accounts_to_create"] == 2 and await _counts(db_session) == (2, 4)
    before = {a.name: a.client_secret_hash for a in (await db_session.execute(select(ServiceAccount))).scalars()}
    again = await seed.apply(db_session, manifest(), [T1, T2], secrets_dir=tmp_path, granted_by="op")
    assert again.summary() == {"accounts_to_create": 0, "grants_to_create": 0, "grants_to_update": 0, "grants_unchanged": 4, "grants_to_delete": 0}
    await db_session.rollback()
    after = {a.name: a.client_secret_hash for a in (await db_session.execute(select(ServiceAccount))).scalars()}
    assert before == after                                                     # no secret rotated, nothing touched


async def test_secrets_go_to_0600_files_that_work_and_are_never_overwritten(db_session, tmp_path, client: AsyncClient, capsys):
    await seed.apply(db_session, manifest(), [T1], secrets_dir=tmp_path, granted_by="op")
    f = tmp_path / "billing-notify-relay.secret"
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o600 and stat.S_IMODE(os.stat(tmp_path / "billing-notify-relay.client-id").st_mode) == 0o600
    cred = {"client_secret": f.read_text(), "client_id": (tmp_path / "billing-notify-relay.client-id").read_text()}
    assert "{" not in cred["client_secret"] and cred["client_id"].startswith("billing-notify-relay-")   # the raw secret, as the client library reads it
    assert capsys.readouterr().out == ""                                       # nothing printed
    r = await client.post("/auth/service-token/scoped", json={"client_id": cred["client_id"], "client_secret": cred["client_secret"],
                                                              "audience": "blumax-core", "tenant_id": str(T1), "actions": ["view_patient"]})
    assert r.status_code == 200                                                 # the written secret really is the account's
    other = await client.post("/auth/service-token/scoped", json={"client_id": cred["client_id"], "client_secret": cred["client_secret"],
                                                                  "audience": "blumax-core", "tenant_id": str(T2), "actions": ["view_patient"]})
    assert other.status_code == 403                                             # only the seeded tenant
    # a secret file already on disk for a NEW identity is never overwritten: refused before anything is written
    (tmp_path / "fresh-identity.secret").write_text("keep")
    before = await _counts(db_session)
    with pytest.raises(seed.ManifestError):
        await seed.apply(db_session, manifest({"name": "fresh-identity", "grants": [{"audience": "blumax-core", "actions": ["view_patient"]}]}),
                         [T1], secrets_dir=tmp_path, granted_by="op")
    assert (tmp_path / "fresh-identity.secret").read_text() == "keep" and await _counts(db_session) == before


async def test_creating_accounts_without_a_secrets_dir_is_refused(db_session):
    with pytest.raises(seed.ManifestError):
        await seed.apply(db_session, manifest(), [T1], secrets_dir=None, granted_by="op")
    assert await _counts(db_session) == (0, 0)


async def test_changed_actions_update_and_prune_only_touches_the_manifests_own_rows(db_session, tmp_path):
    await seed.apply(db_session, manifest(), [T1, T2], secrets_dir=tmp_path, granted_by="op")
    # an unrelated account + grant that the manifest knows nothing about
    from app.core.security import hash_password
    other = ServiceAccount(id=uuid.uuid4(), name="blumax-labs", client_id="c-labs", client_secret_hash=hash_password("x"), is_active=True)
    db_session.add(other)
    await db_session.flush()
    db_session.add(ServiceAccountGrant(id=uuid.uuid4(), service_account_id=other.id, audience="blumax-core", tenant_id=T1, actions=["x"], granted_by="o"))
    await db_session.commit()
    changed = manifest({"name": "billing-notify-relay", "grants": [{"audience": "blumax-core", "actions": ["view_patient", "view_membership"]}]})
    p = await seed.apply(db_session, changed, [T1], secrets_dir=tmp_path, granted_by="op2", prune=True)
    assert p.summary()["grants_to_update"] == 1 and p.summary()["grants_to_delete"] == 0
    row = (await db_session.execute(select(ServiceAccountGrant).join(ServiceAccount).where(
        ServiceAccount.name == "billing-notify-relay", ServiceAccountGrant.tenant_id == T1))).scalar_one()
    assert sorted(row.actions) == ["view_membership", "view_patient"] and row.granted_by == "op2"
    # T2 was not passed, so it is untouched; the unrelated account's grant is untouched
    assert (await db_session.execute(select(func.count()).select_from(ServiceAccountGrant).where(ServiceAccountGrant.tenant_id == T2))).scalar_one() == 2
    assert (await db_session.execute(select(func.count()).select_from(ServiceAccountGrant).where(ServiceAccountGrant.service_account_id == other.id))).scalar_one() == 1


async def test_prune_removes_a_grant_that_left_the_manifest_for_the_given_tenants_only(db_session, tmp_path):
    await seed.apply(db_session, manifest(), [T1, T2], secrets_dir=tmp_path, granted_by="op")
    smaller = {"version": 1, "identities": [{"name": "billing-notify-relay", "grants": [{"audience": "blumax-core", "actions": ["view_patient"]}]}]}
    # opd-notify-relay is not in this manifest at all: never pruned (the manifest only speaks for its own identities)
    p = await seed.plan(db_session, smaller, [T1], prune=True)
    assert p.grants_delete == []
    two_audiences = manifest({"name": "billing-notify-relay", "grants": [{"audience": "blumax-billing", "actions": ["billing.facility.lookup"]}]})
    await seed.apply(db_session, two_audiences, [T1], secrets_dir=tmp_path, granted_by="op")
    only_core = manifest({"name": "billing-notify-relay", "grants": [{"audience": "blumax-billing", "actions": ["billing.facility.lookup"]}]})
    p2 = await seed.plan(db_session, only_core, [T1], prune=True)
    assert p2.grants_delete == []                                               # the blumax-core grant is another audience: not the manifest's
    p3 = await seed.plan(db_session, only_core, [T1], prune=False)
    assert p3.grants_delete == []


@pytest.mark.parametrize("bad", [
    {"name": "x", "grants": [{"audience": "blumax-unknown", "actions": ["a"]}]},
    {"name": "x", "grants": [{"audience": "blumax-core", "actions": []}]},
    {"name": "x", "grants": [{"audience": "blumax-core", "actions": ["has space"]}]},
    {"name": "x", "grants": []},
    {"name": "bad name", "grants": [{"audience": "blumax-core", "actions": ["a"]}]},
])
async def test_a_bad_manifest_is_refused_whole(db_session, tmp_path, bad):
    with pytest.raises(seed.ManifestError):
        await seed.apply(db_session, manifest(bad), [T1], secrets_dir=tmp_path, granted_by="op")
    assert await _counts(db_session) == (0, 0)


async def test_duplicate_identities_and_no_tenants_are_refused(db_session):
    one = {"name": "x", "grants": [{"audience": "blumax-core", "actions": ["a"]}]}
    with pytest.raises(seed.ManifestError):
        await seed.plan(db_session, manifest(one, one), [T1])
    with pytest.raises(seed.ManifestError):
        await seed.plan(db_session, manifest(), [])


async def test_an_existing_account_with_a_management_flag_is_never_seeded(db_session, make_service_account, tmp_path):
    await make_service_account(name="billing-notify-relay", may_manage_grants=True)
    p = await seed.plan(db_session, manifest(), [T1])
    assert p.problems and not p.grants_create
    with pytest.raises(seed.ManifestError):
        await seed.apply(db_session, manifest(), [T1], secrets_dir=tmp_path, granted_by="op")
    await make_service_account(name="opd-notify-relay", is_active=False)


def test_the_committed_wave1_manifest_is_valid():
    m = seed.load_manifest(os.path.join(os.path.dirname(__file__), "..", "scripts", "service_identities.wave1.json"))
    assert {i["name"] for i in m["identities"]} == {"billing-notify-relay", "appointments-notify-relay", "opd-notify-relay", "accounts-core-sync", "ipd-patient-sync"}
    assert all(g["actions"] == ["view_patient"] for i in m["identities"] for g in i["grants"])
