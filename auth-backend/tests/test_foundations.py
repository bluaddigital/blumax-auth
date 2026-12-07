"""Phase 4 foundations: bringing a tenant and its people into Auth without Core, sessions, the security record and
the outgoing events. One account belongs to exactly one tenant (owner decision, 5 December 2026).
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from jose import jwt
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from app.core.config import settings
from app.core.security import create_refresh_token
from app.models.invitation import Invitation
from app.models.outbox import OutboxEvent, ProcessedEvent
from app.models.refresh_token import RefreshToken
from app.models.security_event import SecurityEvent
from app.models.session import AuthSession
from app.models.user import User
from app.services import session_cleanup
from app.services.user_sync_service import sync_user_from_core

APOLLO = uuid.UUID("11111111-1111-4111-8111-111111111111")
YASHODA = uuid.UUID("22222222-2222-4222-8222-222222222222")
PW = "correct-horse-battery-staple"
APOLLO_PW = "apollo-ravi-password-1"
YASHODA_PW = "yashoda-ravi-password-1"
SYNC = {"X-Blumax-Auth-User-Sync-Key": settings.CORE_USER_SYNC_SERVICE_KEY}


@pytest.fixture
def mode_on(monkeypatch):
    monkeypatch.setattr(settings, "TENANT_SCOPED_IDENTITY_MODE", "on")


@pytest.fixture
def no_address_limit(monkeypatch):
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 1000)


async def _service(client, make_service_account, **rights) -> dict:
    account, secret = await make_service_account(**rights)
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
async def control(client, make_service_account, mode_on, no_address_limit) -> dict:
    return await _service(client, make_service_account, may_provision_tenants=True)


async def _tenant(client, headers, tenant_id=APOLLO, code="apollo", name="Apollo", status="active", version=1):
    return await client.put(
        f"/admin/tenants/{tenant_id}", headers=headers,
        json={"code": code, "name": name, "status": status, "version": version},
    )


NAMES = {APOLLO: "ravi.apollo", YASHODA: "ravi.yashoda"}
LOGIN_NAMES = {"apollo": "ravi.apollo", "yashoda": "ravi.yashoda"}


async def _invite(client, headers, tenant_id=APOLLO, email="ravi@example.test", username=None, **extra):
    """Ravi's e-mail is the same in every organisation; his username (the login name) cannot be."""
    body = {"request_id": str(uuid.uuid4()), "email": email, "username": username or NAMES[tenant_id], **extra}
    return await client.post(f"/admin/tenants/{tenant_id}/invitations", headers=headers, json=body)


async def _accept(client, token, password):
    return await client.post("/auth/invitations/accept", json={"token": token, "password": password})


async def _login(client, who, password, tenant=None):
    if who == "ravi":  # the account Ravi has in the organisation named
        who = LOGIN_NAMES[tenant or "apollo"]
    body = {"identifier": who, "password": password}
    if tenant:
        body["tenant"] = tenant
    return await client.post("/auth/login", json=body)


async def _refresh(client, token):
    return await client.post("/auth/refresh", json={"refresh_token": token})


async def _member(client, headers, tenant_id=APOLLO, code="apollo", password=APOLLO_PW) -> str:
    """A tenant with one person who has accepted their invitation. Returns the account id."""
    assert (await _tenant(client, headers, tenant_id, code, code.title())).status_code == 200
    invited = await _invite(client, headers, tenant_id)
    assert invited.status_code == 201, invited.text
    assert (await _accept(client, invited.json()["invitation_token"], password)).status_code == 204
    return invited.json()["user_id"]


async def _all(db, model, *where):
    await db.rollback()
    return list((await db.execute(select(model).where(*where))).scalars())


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# -- a tenant's first administrator, with no Core anywhere ----------------------------

async def test_first_administrator_of_a_new_tenant_can_be_created_and_sign_in(client, control, db_session):
    assert (await _tenant(client, control)).status_code == 200
    invited = await _invite(client, control, first_administrator=True)
    assert invited.status_code == 201, invited.text
    user_id = invited.json()["user_id"]

    assert (await _login(client, "ravi", APOLLO_PW, "apollo")).status_code == 401  # no password yet
    assert (await _accept(client, invited.json()["invitation_token"], APOLLO_PW)).status_code == 204
    assert (await _login(client, "ravi@example.test", APOLLO_PW)).status_code == 401  # the e-mail is not a login name
    # the first administrator must use a second factor: the plain route refuses until one is set up
    needs = await _login(client, " Ravi.Apollo ", APOLLO_PW)
    assert needs.status_code == 403 and needs.json()["detail"]["error_code"] == "SECOND_FACTOR_ENROLMENT_REQUIRED"
    lifted = await client.put(
        f"/admin/tenants/{APOLLO}/users/{user_id}/second-factor-required", headers=control, json={"required": False},
    )
    assert lifted.status_code == 204
    signed_in = await _login(client, " Ravi.Apollo ", APOLLO_PW)  # no organisation named: the account carries it
    assert signed_in.status_code == 200, signed_in.text
    claims = jwt.get_unverified_claims(signed_in.json()["access_token"])
    assert (claims["sub"], claims["tid"]) == (user_id, str(APOLLO))

    events = await _all(db_session, OutboxEvent, OutboxEvent.aggregate_id == uuid.UUID(user_id))
    by_type = {e.event_type: e for e in events}
    assert by_type["account.created"].payload["first_administrator"] is True
    assert "account.activated" in by_type
    assert len({e.aggregate_version for e in events}) == len(events)
    assert all("ravi" not in str(e.payload) for e in events)
    recorded = {e.event_type for e in await _all(db_session, SecurityEvent, SecurityEvent.tenant_id == APOLLO)}
    assert {"tenant_saved", "account_created", "invitation_created", "invitation_accepted", "sign_in"} <= recorded


async def test_repeating_an_invitation_request_creates_nothing(client, control, db_session):
    await _tenant(client, control)
    request_id = str(uuid.uuid4())
    body = {"request_id": request_id, "email": "ravi@example.test", "username": "ravi.apollo"}
    first = await client.post(f"/admin/tenants/{APOLLO}/invitations", headers=control, json=body)
    again = await client.post(f"/admin/tenants/{APOLLO}/invitations", headers=control, json=body)
    assert (first.status_code, again.status_code) == (201, 200)
    assert again.json()["user_id"] == first.json()["user_id"]
    assert again.json()["already_processed"] is True and again.json()["invitation_token"] is None
    assert len(await _all(db_session, User, User.tenant_id == APOLLO)) == 1


async def test_only_the_hash_of_an_invitation_is_stored_and_it_works_once(client, control, db_session):
    await _tenant(client, control)
    token = (await _invite(client, control)).json()["invitation_token"]
    (row,) = await _all(db_session, Invitation)
    assert token not in (row.token_hash, str(row.user_id))
    assert (await _accept(client, token, "short")).status_code == 400
    assert (await _accept(client, token, APOLLO_PW)).status_code == 204
    assert (await _accept(client, token, "another-password-123")).status_code == 400
    assert (await _accept(client, "made-up", APOLLO_PW)).status_code == 400


async def test_an_expired_invitation_is_refused_and_a_new_one_replaces_it(client, control, db_session):
    await _tenant(client, control)
    invited = (await _invite(client, control)).json()
    await db_session.execute(update(Invitation).values(expires_at=datetime.now(UTC) - timedelta(minutes=1)))
    await db_session.commit()
    assert (await _accept(client, invited["invitation_token"], APOLLO_PW)).status_code == 400

    url = f"/admin/tenants/{APOLLO}/users/{invited['user_id']}/invitation"
    second = (await client.post(url, headers=control)).json()["invitation_token"]
    third = (await client.post(url, headers=control)).json()["invitation_token"]
    assert (await _accept(client, second, APOLLO_PW)).status_code == 400  # replaced
    assert (await _accept(client, third, APOLLO_PW)).status_code == 204


async def test_an_administrator_reset_ends_the_sessions_when_used(client, control):
    user_id = await _member(client, control)
    old = (await _login(client, "ravi", APOLLO_PW, "apollo")).json()
    link = (await client.post(f"/admin/tenants/{APOLLO}/users/{user_id}/invitation", headers=control)).json()
    assert (await _login(client, "ravi", APOLLO_PW, "apollo")).status_code == 200  # still works until used
    assert (await _accept(client, link["invitation_token"], "a-brand-new-password")).status_code == 204
    assert (await _refresh(client, old["refresh_token"])).status_code == 401
    assert (await _login(client, "ravi", APOLLO_PW, "apollo")).status_code == 401
    assert (await _login(client, "ravi", "a-brand-new-password", "apollo")).status_code == 200


async def test_an_invited_account_cannot_get_in_through_password_reset(client, control):
    await _tenant(client, control)
    await _invite(client, control)
    for who in ("ravi@example.test", "ravi.apollo"):
        r = await client.post(
            "/auth/password-reset/request", json={"identifier": who, "tenant": "apollo"},
            headers={"X-Dev-Tooling-Reveal-Key": settings.DEV_TOOLING_RESET_CODE_REVEAL_KEY},
        )
        assert r.status_code == 202 and "dev_reset_code" not in r.json()


# -- one account per tenant -------------------------------------------------------------

async def test_the_same_person_in_two_tenants_has_two_independent_accounts(client, control, make_service_account):
    apollo = await _member(client, control, APOLLO, "apollo", APOLLO_PW)
    yashoda = await _member(client, control, YASHODA, "yashoda", YASHODA_PW)
    assert apollo != yashoda
    assert (await _login(client, "ravi", YASHODA_PW, "apollo")).status_code == 401
    there = (await _login(client, "ravi", YASHODA_PW, "yashoda")).json()

    admin = await _service(client, make_service_account, may_manage_identities=True)
    assert (await client.post(f"/admin/identities/{apollo}/deactivate", headers=admin)).status_code == 204
    assert (await _login(client, "ravi", APOLLO_PW, "apollo")).status_code == 401
    assert (await _refresh(client, there["refresh_token"])).status_code == 200
    assert (await _login(client, "ravi", YASHODA_PW, "yashoda")).status_code == 200


async def test_one_tenant_cannot_reissue_for_another_tenants_account(client, control):
    apollo = await _member(client, control)
    await _tenant(client, control, YASHODA, "yashoda", "Yashoda")
    r = await client.post(f"/admin/tenants/{YASHODA}/users/{apollo}/invitation", headers=control)
    assert r.status_code == 404


@pytest.mark.parametrize("second", [
    {"email": "RAVI@example.test", "username": "other.person"},   # same e-mail in the same organisation
    {"email": "other@example.test", "username": "Ravi.Apollo "},   # same username, other case and spaces
])
async def test_names_are_unique_inside_a_tenant(client, control, second):
    await _tenant(client, control)
    assert (await _invite(client, control)).status_code == 201
    assert (await _invite(client, control, **second)).status_code == 409


async def test_a_username_is_unique_across_tenants_but_an_email_is_not(client, control):
    await _tenant(client, control)
    await _tenant(client, control, YASHODA, "yashoda", "Yashoda")
    assert (await _invite(client, control)).status_code == 201
    # Another organisation may not take the username, in any spelling ...
    for taken in ("ravi.apollo", "RAVI.APOLLO", " Ravi.Apollo"):
        r = await _invite(client, control, YASHODA, email="other@example.test", username=taken)
        assert r.status_code == 409, r.text
    # ... but the same e-mail address is fine: it is another account, linked to nothing.
    assert (await _invite(client, control, YASHODA)).status_code == 201


@pytest.mark.parametrize("username", [None, "", "ab", "has space", "at@sign"])
async def test_an_invitation_needs_a_plain_username(client, control, username):
    await _tenant(client, control)
    body = {"request_id": str(uuid.uuid4()), "email": "ravi@example.test"}
    if username is not None:
        body["username"] = username
    r = await client.post(f"/admin/tenants/{APOLLO}/invitations", headers=control, json=body)
    assert r.status_code == 422, r.text


# -- the tenant directory -----------------------------------------------------------------

async def test_provisioning_needs_its_own_right(client, make_service_account, mode_on, no_address_limit):
    other = await _service(client, make_service_account, may_manage_identities=True, may_manage_grants=True)
    assert (await _tenant(client, other)).status_code == 403
    assert (await _invite(client, other)).status_code == 403


async def test_tenant_versions_and_codes(client, control):
    assert (await _tenant(client, control, version=5)).status_code == 200
    assert (await _tenant(client, control, version=5)).status_code == 200  # same again: no change
    assert (await _tenant(client, control, name="Changed", version=5)).status_code == 409
    assert (await _tenant(client, control, name="Older", version=4)).status_code == 409
    assert (await _tenant(client, control, name="Newer", version=6)).json()["name"] == "Newer"
    assert (await _tenant(client, control, YASHODA, "apollo", "Y")).status_code == 409
    assert (await _tenant(client, control, YASHODA, "bad code!", "Y")).status_code == 422


async def test_a_suspended_tenant_cannot_sign_in_or_refresh(client, control):
    await _member(client, control)
    session = (await _login(client, "ravi", APOLLO_PW, "apollo")).json()
    assert (await _tenant(client, control, status="suspended", version=2)).status_code == 200
    assert (await _login(client, "ravi", APOLLO_PW, "apollo")).status_code == 401
    assert (await _refresh(client, session["refresh_token"])).status_code == 401
    assert (await _invite(client, control, email="new@example.test", username="newperson")).status_code == 409
    assert (await _tenant(client, control, status="active", version=3)).status_code == 200
    assert (await _refresh(client, session["refresh_token"])).status_code == 200  # nothing was destroyed


# -- sessions -------------------------------------------------------------------------------

async def test_reusing_a_rotated_token_ends_only_its_own_session(client, test_user, db_session):
    ward = (await _login(client, "alice", PW)).json()
    desk = (await _login(client, "alice", PW)).json()
    newer = (await _refresh(client, ward["refresh_token"])).json()
    long_ago = datetime.now(UTC) - timedelta(hours=1)
    await db_session.execute(
        update(RefreshToken).where(RefreshToken.replaced_by_id.is_not(None))
        .values(replay_expires_at=long_ago, last_used_at=long_ago)
    )
    await db_session.commit()
    assert (await _refresh(client, ward["refresh_token"])).status_code == 401
    assert (await _refresh(client, newer["refresh_token"])).status_code == 401
    assert (await _refresh(client, desk["refresh_token"])).status_code == 200
    ended = await _all(db_session, AuthSession, AuthSession.ended_at.is_not(None))
    assert [s.end_reason for s in ended] == ["reuse_detected"]
    assert await _all(db_session, SecurityEvent, SecurityEvent.event_type == "refresh_token_reuse")


async def test_a_token_from_before_sessions_gets_one_when_refreshed(client, test_user, db_session):
    row = RefreshToken(id=uuid.uuid4(), user_id=test_user.id, expires_at=datetime.now(UTC) + timedelta(days=3))
    db_session.add(row)
    await db_session.commit()
    row_id = row.id
    r = await _refresh(client, create_refresh_token(user_id=test_user.id, token_id=row_id))
    assert r.status_code == 200, r.text
    (session,) = await _all(db_session, AuthSession)
    session_id = session.id
    assert {t.session_id for t in await _all(db_session, RefreshToken)} == {session_id}


async def test_a_session_ends_at_its_absolute_limit(client, test_user, db_session):
    pair = (await _login(client, "alice", PW)).json()
    await db_session.execute(update(AuthSession).values(absolute_expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    await db_session.commit()
    assert (await _refresh(client, pair["refresh_token"])).status_code == 401
    (session,) = await _all(db_session, AuthSession)
    assert session.end_reason == "expired"


async def test_a_person_can_see_and_end_their_own_sessions_only(client, test_user, db_session):
    from app.core.security import hash_password

    db_session.add(User(id=uuid.uuid4(), identifier="bob@example.test", hashed_password=hash_password(PW), is_active=True))
    await db_session.commit()
    ward = (await _login(client, "alice", PW)).json()
    desk = (await _login(client, "alice", PW)).json()
    bob = (await _login(client, "bob@example.test", PW)).json()

    mine = (await client.get("/auth/sessions", headers=_bearer(desk["access_token"]))).json()
    assert len(mine) == 2
    oldest = mine[-1]["id"]
    assert (await client.delete(f"/auth/sessions/{oldest}", headers=_bearer(bob["access_token"]))).status_code == 404
    assert (await client.delete(f"/auth/sessions/{oldest}", headers=_bearer(desk["access_token"]))).status_code == 204
    assert (await _refresh(client, ward["refresh_token"])).status_code == 401
    assert (await _refresh(client, desk["refresh_token"])).status_code == 200


async def test_sign_out_and_password_change_end_sessions_with_a_reason(client, test_user, db_session):
    first = (await _login(client, "alice", PW)).json()
    second = (await _login(client, "alice", PW)).json()
    assert (await client.post("/auth/logout", json={"refresh_token": first["refresh_token"]})).status_code == 204
    r = await client.post(
        "/auth/change-password", headers=_bearer(second["access_token"]),
        json={"current_password": PW, "new_password": "a-brand-new-password"},
    )
    assert r.status_code == 204, r.text
    assert sorted(s.end_reason for s in await _all(db_session, AuthSession)) == ["logout", "password_changed"]


async def test_a_signed_out_token_is_refused_without_ending_other_sessions(client, test_user, db_session):
    gone = (await _login(client, "alice", PW)).json()
    kept = (await _login(client, "alice", PW)).json()
    await client.post("/auth/logout", json={"refresh_token": gone["refresh_token"]})
    assert (await _refresh(client, gone["refresh_token"])).status_code == 401
    assert (await _refresh(client, kept["refresh_token"])).status_code == 200
    assert not await _all(db_session, SecurityEvent, SecurityEvent.event_type == "refresh_token_reuse")


async def test_ending_sessions_at_the_same_time_does_not_deadlock(client, test_user, db_session):
    import asyncio

    pairs = [(await _login(client, "alice", PW)).json() for _ in range(4)]
    replies = await asyncio.gather(
        *[client.post("/auth/logout", json={"refresh_token": p["refresh_token"]}) for p in pairs[:3]],
        client.post(
            "/auth/change-password", headers=_bearer(pairs[3]["access_token"]),
            json={"current_password": PW, "new_password": "a-brand-new-password"},
        ),
    )
    assert all(r.status_code in (204, 401) for r in replies), [r.status_code for r in replies]
    assert all(s.ended_at is not None for s in await _all(db_session, AuthSession))


# -- the security record ----------------------------------------------------------------------

async def test_a_failed_sign_in_is_recorded_without_the_typed_name(client, test_user, db_session):
    assert (await _login(client, "alice", "wrong")).status_code == 401
    assert (await _login(client, "somebody@example.test", "wrong")).status_code == 401
    rows = await _all(db_session, SecurityEvent, SecurityEvent.outcome == "failure")
    assert len(rows) == 2
    unknown = next(r for r in rows if r.subject_user_id is None)
    assert unknown.details["reason"] == "invalid_credentials" and unknown.details["name_digest"]
    assert all("somebody" not in str(r.details) and "wrong" not in str(r.details) for r in rows)


@pytest.mark.parametrize("statement", [
    "UPDATE security_events SET outcome = 'success'", "DELETE FROM security_events", "TRUNCATE security_events",
])
async def test_the_security_record_cannot_be_changed(client, test_user, db_session, statement):
    await _login(client, "alice", "wrong")
    with pytest.raises(DBAPIError, match="append only"):
        await db_session.execute(text(statement))


async def test_the_repeating_disabled_user_sweep_records_the_change_once(client, test_user, db_session):
    user_id, hashed = test_user.id, test_user.hashed_password
    for _ in range(3):
        await sync_user_from_core(
            db_session, user_id=user_id, identifier="alice@example.test", username="alice",
            hashed_password=hashed, is_active=False,
        )
    assert len(await _all(db_session, SecurityEvent, SecurityEvent.event_type == "account_disabled")) == 1
    assert len(await _all(db_session, OutboxEvent, OutboxEvent.event_type == "account.disabled")) == 1


async def test_a_change_and_its_record_commit_together(client, test_user, db_session, monkeypatch):
    from app.services import records

    def broken(*_, **__):
        raise RuntimeError("record failed")

    pair = (await _login(client, "alice", PW)).json()
    monkeypatch.setattr(records, "record", broken)
    with pytest.raises(RuntimeError):
        await client.post("/auth/logout", json={"refresh_token": pair["refresh_token"]})
    monkeypatch.undo()
    assert (await _refresh(client, pair["refresh_token"])).status_code == 200  # the sign-out did not half happen


# -- clean-up ---------------------------------------------------------------------------------

async def test_cleanup_removes_finished_sessions_invitations_and_marks(client, control, db_session):
    await _member(client, control)
    live = (await _login(client, "ravi", APOLLO_PW, "apollo")).json()
    gone = (await _login(client, "ravi", APOLLO_PW, "apollo")).json()
    await client.post("/auth/logout", json={"refresh_token": gone["refresh_token"]})
    old = datetime.now(UTC) - timedelta(days=120)
    await db_session.execute(update(AuthSession).where(AuthSession.ended_at.is_not(None)).values(ended_at=old))
    await db_session.execute(update(Invitation).values(expires_at=old))
    await db_session.execute(update(ProcessedEvent).values(processed_at=old))
    await db_session.commit()

    result = await session_cleanup.cleanup_sessions(db_session, retention_days=7, record_retention_days=90)

    assert (result.sessions_deleted, result.invitations_deleted) == (1, 1)
    assert len(await _all(db_session, AuthSession)) == 1
    assert not await _all(db_session, ProcessedEvent)
    assert (await _refresh(client, live["refresh_token"])).status_code == 200
