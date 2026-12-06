"""The session id in access tokens, ending one session's token at once, and sending the outgoing events."""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

from blumax_auth.session_revocation import _Checker
from jose import jwt
from sqlalchemy import select, update

from app.core.config import settings
from app.models.outbox import OutboxEvent
from app.models.session import AuthSession
from app.models.user import User
from app.services import auth_service, event_publisher, session_cleanup

PW = "correct-horse-battery-staple"
STREAM = "test:auth:events"


async def _login(client):
    r = await client.post("/auth/login", json={"identifier": "alice@example.test", "password": PW})
    assert r.status_code == 200, r.text
    return r.json()


def _claims(pair: dict) -> dict:
    return jwt.get_unverified_claims(pair["access_token"])


async def _me(client, pair: dict) -> int:
    return (await client.get("/auth/me", headers={"Authorization": f"Bearer {pair['access_token']}"})).status_code


async def _library_says_revoked(redis, pair: dict) -> bool:
    """What a product service using blumax_auth concludes about this access token."""
    claims = _claims(pair)
    revoked, reason, _ = await _Checker(redis, mode="enforce").is_revoked(
        claims["sub"], datetime.fromtimestamp(claims["iat"], tz=UTC), claims["jti"], session_id=claims["sid"],
    )
    assert reason is None
    return revoked


async def test_access_token_names_its_session(client, db_session, test_user: User):
    first = await _login(client)
    claims = _claims(first)
    session = (await db_session.execute(select(AuthSession))).scalar_one()
    assert claims["sid"] == str(session.id) and claims["amr"] == ["pwd"]
    assert claims["auth_time"] == int(session.auth_time.timestamp())
    refreshed = await client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})
    again = _claims(refreshed.json())
    assert (again["sid"], again["auth_time"], again["amr"]) == (claims["sid"], claims["auth_time"], ["pwd"])
    # The refresh token is unchanged in shape.
    assert "sid" not in jwt.get_unverified_claims(first["refresh_token"])


async def test_signing_out_one_device_ends_only_its_token(client, test_user: User, _fresh_redis_per_test):
    here, there = await _login(client), await _login(client)
    assert await _me(client, here) == 200 and not await _library_says_revoked(_fresh_redis_per_test, here)
    r = await client.post("/auth/logout", json={"refresh_token": here["refresh_token"]})
    assert r.status_code in (200, 204), r.text
    assert await _me(client, here) == 401 and await _library_says_revoked(_fresh_redis_per_test, here)
    assert await _me(client, there) == 200 and not await _library_says_revoked(_fresh_redis_per_test, there)


async def test_ending_a_listed_session_ends_its_token(client, test_user: User, _fresh_redis_per_test):
    here, there = await _login(client), await _login(client)
    r = await client.delete(
        f"/auth/sessions/{_claims(there)['sid']}", headers={"Authorization": f"Bearer {here['access_token']}"},
    )
    assert r.status_code == 204, r.text
    assert await _me(client, there) == 401 and await _me(client, here) == 200
    assert await _library_says_revoked(_fresh_redis_per_test, there)


async def test_reuse_of_a_refresh_token_ends_that_sessions_token(
    client, test_user: User, _fresh_redis_per_test, monkeypatch,
):
    monkeypatch.setattr(settings, "REFRESH_REPLAY_GRACE_SECONDS", 0)
    monkeypatch.setattr(auth_service, "_REUSE_GRACE_WINDOW", timedelta(0))
    here, there = await _login(client), await _login(client)
    first = await client.post("/auth/refresh", json={"refresh_token": here["refresh_token"]})
    assert first.status_code == 200
    stolen = await client.post("/auth/refresh", json={"refresh_token": here["refresh_token"]})
    assert stolen.status_code == 401
    assert await _library_says_revoked(_fresh_redis_per_test, first.json())
    assert await _me(client, first.json()) == 401
    assert await _me(client, there) == 200


async def test_events_are_sent_oldest_first_and_once(client, db_session, test_user: User, _fresh_redis_per_test):
    here = await _login(client)
    await client.post("/auth/logout", json={"refresh_token": here["refresh_token"]})
    redis = _fresh_redis_per_test
    sent = await event_publisher.publish_pending(db_session, redis, stream=STREAM, maxlen=1000)
    entries = [fields for _, fields in await redis.xrange(STREAM)]
    assert sent == len(entries) >= 1
    ended = next(e for e in entries if e["event_type"] == "session.ended")
    assert set(ended) == {
        "event_id", "tenant_id", "aggregate_type", "aggregate_id", "aggregate_version", "event_type",
        "schema_version", "occurred_at", "idempotency_key", "payload",
    }
    payload = json.loads(ended["payload"])
    assert payload["session_id"] == _claims(here)["sid"] and payload["reason"] == "logout"
    assert "alice" not in ended["payload"]
    assert await event_publisher.publish_pending(db_session, redis, stream=STREAM, maxlen=1000) == 0
    assert len(await redis.xrange(STREAM)) == sent


def _event(version: int, at: datetime) -> OutboxEvent:
    who = uuid.UUID("33333333-3333-4333-8333-333333333333")
    return OutboxEvent(
        aggregate_type="user", aggregate_id=who, aggregate_version=version, event_type="account.changed",
        schema_version=1, idempotency_key=f"user:{who}:{version}", payload={}, occurred_at=at,
    )


async def test_a_failure_holds_back_what_follows(db_session, _fresh_redis_per_test):
    now = datetime.now(UTC)
    # The version-3 event began first; within a batch the account's versions still go in order.
    db_session.add_all([_event(3, now - timedelta(seconds=9)), _event(2, now - timedelta(seconds=8))])
    await db_session.commit()

    class Down:
        async def xadd(self, *a, **kw):
            raise ConnectionError("down")

    assert await event_publisher.publish_pending(db_session, Down(), stream=STREAM, maxlen=10) == 0
    db_session.expire_all()
    rows = (await db_session.execute(select(OutboxEvent).order_by(OutboxEvent.aggregate_version))).scalars().all()
    assert [r.attempts for r in rows] == [0, 1] or [r.attempts for r in rows] == [1, 0]
    assert all(r.published_at is None for r in rows)
    failed = next(r for r in rows if r.attempts)
    assert failed.last_error == "ConnectionError" and failed.next_attempt_at > now

    redis = _fresh_redis_per_test
    # Still pausing: nothing overtakes it.
    if failed.aggregate_version == 3:
        assert await event_publisher.publish_pending(db_session, redis, stream=STREAM, maxlen=10) == 0
    await db_session.execute(update(OutboxEvent).values(next_attempt_at=now - timedelta(seconds=1)))
    await db_session.commit()
    assert await event_publisher.publish_pending(db_session, redis, stream=STREAM, maxlen=10) == 2
    assert [f["aggregate_version"] for _, f in await redis.xrange(STREAM)] == ["2", "3"]


async def test_only_sent_events_are_cleaned_up(db_session):
    old = datetime.now(UTC) - timedelta(days=400)
    sent, unsent = _event(2, old), _event(3, old)
    sent.published_at = old
    db_session.add_all([sent, unsent])
    await db_session.commit()
    await session_cleanup.cleanup_sessions(db_session, retention_days=7)
    left = (await db_session.execute(select(OutboxEvent.aggregate_version))).scalars().all()
    assert left == [3]


# ---------------- sessions and sign-out belong to one account

APOLLO = uuid.UUID("11111111-1111-4111-8111-111111111111")
YASHODA = uuid.UUID("22222222-2222-4222-8222-222222222222")


async def _two_accounts_of_one_person(db_session, monkeypatch):
    """Ravi at Apollo and Ravi at Yashoda: same e-mail, different usernames, nothing linking them."""
    from app.core.security import hash_password

    monkeypatch.setattr(settings, "TENANT_SCOPED_IDENTITY_MODE", "on")
    db_session.add_all([
        User(id=uuid.uuid4(), tenant_id=tenant, identifier="ravi@example.test", username=name,
             hashed_password=hash_password(PW))
        for tenant, name in ((APOLLO, "ravi.apollo"), (YASHODA, "ravi.yashoda"))
    ])
    await db_session.commit()


async def _login_as(client, name):
    r = await client.post("/auth/login", json={"identifier": name, "password": PW})
    assert r.status_code == 200, r.text
    return r.json()


async def test_the_token_names_the_account_its_organisation_and_its_session(
    client, db_session, monkeypatch, _fresh_redis_per_test,
):
    await _two_accounts_of_one_person(db_session, monkeypatch)
    pair = await _login_as(client, "ravi.yashoda")
    claims = _claims(pair)
    session = (await db_session.execute(select(AuthSession))).scalar_one()
    user = await db_session.get(User, session.user_id)
    assert (claims["sub"], claims["tid"], claims["sid"]) == (str(user.id), str(YASHODA), str(session.id))
    assert user.username == "ravi.yashoda"


async def test_signing_out_one_account_leaves_the_persons_other_account_alone(
    client, db_session, monkeypatch, _fresh_redis_per_test,
):
    await _two_accounts_of_one_person(db_session, monkeypatch)
    apollo, yashoda = await _login_as(client, "ravi.apollo"), await _login_as(client, "ravi.yashoda")
    r = await client.post("/auth/logout", json={"refresh_token": apollo["refresh_token"]})
    assert r.status_code in (200, 204)
    assert await _me(client, apollo) == 401 and await _me(client, yashoda) == 200
    assert not await _library_says_revoked(_fresh_redis_per_test, yashoda)
    # Everywhere, too: one account's devices only.
    again = await _login_as(client, "ravi.apollo")
    r = await client.post("/auth/logout", json={"refresh_token": again["refresh_token"], "all_devices": True})
    assert r.status_code in (200, 204)
    assert await _me(client, again) == 401 and await _me(client, yashoda) == 200
    assert (await client.post("/auth/refresh", json={"refresh_token": yashoda["refresh_token"]})).status_code == 200


async def test_an_account_cannot_end_another_accounts_session(client, db_session, monkeypatch):
    await _two_accounts_of_one_person(db_session, monkeypatch)
    apollo, yashoda = await _login_as(client, "ravi.apollo"), await _login_as(client, "ravi.yashoda")
    theirs = _claims(apollo)["sid"]
    r = await client.delete(f"/auth/sessions/{theirs}", headers={"Authorization": f"Bearer {yashoda['access_token']}"})
    assert r.status_code == 404  # answers as for a session that does not exist
    assert await _me(client, apollo) == 200
    mine = await client.get("/auth/sessions", headers={"Authorization": f"Bearer {yashoda['access_token']}"})
    assert [s["id"] for s in mine.json()] == [_claims(yashoda)["sid"]]
