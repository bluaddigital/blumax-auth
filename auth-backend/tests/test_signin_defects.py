"""Regression tests for the sign-in and session defects found on 2026-12-05."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core import security
from app.core.keys import signing_keys
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.services import identity_service
from app.services.user_sync_service import UserSyncConflictError, sync_user_from_core

PW = "correct-horse-battery-staple"


async def _login(client, who, password=PW):
    return await client.post("/auth/login", json={"identifier": who, "password": password})


def _user(**kw) -> User:
    kw.setdefault("id", uuid.uuid4())
    kw.setdefault("hashed_password", security.hash_password(PW))
    kw.setdefault("is_active", True)
    return User(**kw)


# -- letter case and spaces --------------------------------------------------

@pytest.mark.parametrize("typed", ["Alice@Example.test", "  alice@example.test ", "ALICE"])
async def test_login_name_ignores_case_and_outer_spaces(client, test_user, typed):
    assert (await _login(client, typed)).status_code == 200


async def test_existing_mixed_case_identifier_still_signs_in(client, db_session):
    db_session.add(_user(identifier="Old.Style@Example.test"))
    await db_session.commit()
    assert (await _login(client, "old.style@example.test")).status_code == 200


async def test_identity_api_stores_the_identifier_in_lower_case(db_session):
    user, _ = await identity_service.create_identity(db_session, identifier=" New@Example.TEST ", password=PW)
    assert user.identifier == "new@example.test"


# -- names that differ only by case ------------------------------------------

@pytest.mark.parametrize("second", [
    {"identifier": "two@example.test", "username": "ravi"},
    {"identifier": "ONE@example.test", "username": "other"},
    {"identifier": "two@example.test", "username": "one@EXAMPLE.test"},
    {"identifier": "RAVI", "username": "someone"},
])
async def test_identity_api_refuses_a_name_that_would_be_ambiguous(db_session, second):
    await identity_service.create_identity(db_session, identifier="one@example.test", username="Ravi", password=PW)
    with pytest.raises(identity_service.DuplicateIdentifierError):
        await identity_service.create_identity(db_session, password=PW, **second)


@pytest.mark.parametrize("field", ["identifier", "username"])
async def test_database_refuses_global_names_differing_only_by_case(db_session, field):
    names = {"identifier": "a@example.test", "username": "alpha"}
    db_session.add(_user(**names))
    await db_session.commit()
    clash = {"identifier": "b@example.test", "username": "beta", field: names[field].upper()}
    db_session.add(_user(**clash))
    with pytest.raises(IntegrityError):
        await db_session.commit()


async def test_a_username_equal_to_another_identifier_never_breaks_sign_in(client, db_session):
    owner = _user(identifier="shared", username="owner", hashed_password=security.hash_password(PW))
    other = _user(identifier="x@example.test", username="shared", hashed_password=security.hash_password("another-password-1"))
    db_session.add_all([owner, other])
    await db_session.commit()
    r = await _login(client, "shared")  # the identifier match wins
    assert r.status_code == 200


async def test_core_sync_with_a_case_clash_is_a_conflict_not_a_server_error(db_session):
    db_session.add(_user(identifier="a@example.test", username="Ravi"))
    await db_session.commit()
    with pytest.raises(UserSyncConflictError):
        await sync_user_from_core(
            db_session, user_id=uuid.uuid4(), identifier="b@example.test", username="ravi",
            hashed_password="$2b$12$" + "a" * 53, is_active=True,
        )


# -- failed-attempt counting ---------------------------------------------------

@pytest.fixture
def no_address_limit(monkeypatch):
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 1000)


async def test_a_successful_login_clears_the_failure_count(client, test_user, no_address_limit):
    for _ in range(9):
        assert (await _login(client, "alice@example.test", "wrong")).status_code == 401
    assert (await _login(client, "alice@example.test")).status_code == 200
    for _ in range(9):
        assert (await _login(client, "alice@example.test", "wrong")).status_code == 401
    assert (await _login(client, "alice@example.test")).status_code == 200


async def test_email_and_username_share_one_failure_count(client, test_user, no_address_limit):
    for i in range(10):
        who = "alice@example.test" if i % 2 else "Alice"
        assert (await _login(client, who, "wrong")).status_code == 401
    assert (await _login(client, "alice@example.test", "wrong")).status_code == 429
    assert (await _login(client, "alice", "wrong")).status_code == 429


async def test_unknown_names_are_still_counted(client, no_address_limit):
    for _ in range(10):
        assert (await _login(client, "nobody@example.test", "wrong")).status_code == 401
    assert (await _login(client, "Nobody@Example.test", "wrong")).status_code == 429


# -- old session rows -------------------------------------------------------------

async def test_cleanup_removes_old_rows_and_expired_copies_only(db_session, test_user):
    from app.services import session_cleanup

    now = datetime.now(UTC)

    def row(**kw):
        r = RefreshToken(id=uuid.uuid4(), user_id=test_user.id, **kw)
        db_session.add(r)
        return r.id

    long_gone = row(expires_at=now - timedelta(days=40), revoked=True)
    just_expired = row(expires_at=now - timedelta(hours=1), revoked=False)
    rotated = row(expires_at=now + timedelta(days=10), revoked=True,
                  replay_ciphertext=b"sealed", replay_expires_at=now - timedelta(minutes=5))
    in_grace = row(expires_at=now + timedelta(days=10), revoked=True,
                   replay_ciphertext=b"sealed", replay_expires_at=now + timedelta(seconds=20))
    live = row(expires_at=now + timedelta(days=10), revoked=False)
    await db_session.commit()

    result = await session_cleanup.cleanup_sessions(db_session, retention_days=7)

    db_session.expire_all()
    rows = {r.id: r for r in (await db_session.execute(select(RefreshToken))).scalars()}
    assert long_gone not in rows
    assert {just_expired, rotated, in_grace, live} <= set(rows)  # revoked-but-unexpired rows stay: reuse detection
    assert rows[rotated].replay_ciphertext is None
    assert rows[in_grace].replay_ciphertext == b"sealed"
    assert (result.deleted, result.copies_cleared) == (1, 1)


# -- signing key -------------------------------------------------------------------

def test_signing_does_not_serialise_the_private_key_per_token(monkeypatch):
    keys = signing_keys()
    security.create_access_token(user_id=uuid.uuid4())  # warm
    calls = []
    real = type(keys).private_pem
    monkeypatch.setattr(type(keys), "private_pem", lambda self: calls.append(1) or real(self))
    tokens = [security.create_access_token(user_id=uuid.uuid4())[0] for _ in range(5)]
    assert calls == []
    assert security.decode_token(tokens[-1], expected_type="access")["type"] == "access"


async def test_the_running_service_cleans_up_and_stops_cleanly(db_session, test_user):
    import asyncio
    import contextlib

    from app.core.database import AsyncSessionLocal
    from app.services import session_cleanup

    old = RefreshToken(id=uuid.uuid4(), user_id=test_user.id, expires_at=datetime.now(UTC) - timedelta(days=40))
    db_session.add(old)
    await db_session.commit()
    old_id = old.id
    task = asyncio.create_task(session_cleanup.run_periodically(
        AsyncSessionLocal, interval_seconds=0.05, retention_days=7, first_delay_seconds=0,
    ))
    for _ in range(100):
        await asyncio.sleep(0.05)
        if await _row_gone(db_session, old_id):
            break
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    assert await _row_gone(db_session, old_id)


async def _row_gone(db, row_id) -> bool:
    found = (await db.execute(select(RefreshToken.id).where(RefreshToken.id == row_id))).scalar_one_or_none()
    await db.rollback()  # the next look starts a new transaction
    return found is None
