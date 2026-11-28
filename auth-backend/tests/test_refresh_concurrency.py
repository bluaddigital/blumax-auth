"""Refresh rotation under concurrency (2026-11-28): one rotation per refresh token, the same pair for a repeat within the grace
window, and nothing half-rotated after a failure. Real Postgres: two requests hold two connections, so the row lock is real."""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

from httpx import AsyncClient
from sqlalchemy import func, select, update

from app.core.config import settings
from app.core.security import create_refresh_token, hash_password
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.services import auth_service

PASSWORD = "correct-horse-battery-staple"


async def _login(client: AsyncClient, identifier: str = "alice@example.test") -> str:
    r = await client.post("/auth/login", json={"identifier": identifier, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["refresh_token"]


async def _refresh(client: AsyncClient, token: str):
    return await client.post("/auth/refresh", json={"refresh_token": token})


async def _rows(db_session, user_id) -> list[RefreshToken]:
    db_session.expire_all()
    return list((await db_session.execute(select(RefreshToken).where(RefreshToken.user_id == user_id))).scalars())


async def test_two_simultaneous_refreshes_rotate_once_and_get_the_same_pair(client, db_session, test_user: User):
    token = await _login(client)
    first, second = await asyncio.gather(_refresh(client, token), _refresh(client, token))
    assert first.status_code == second.status_code == 200, (first.text, second.text)
    assert first.json() == second.json()
    rows = await _rows(db_session, test_user.id)
    assert len(rows) == 2 and sum(not r.revoked for r in rows) == 1        # the login row, rotated once into one live row


async def test_many_simultaneous_refreshes_still_rotate_once(client, db_session, test_user: User):
    token = await _login(client)
    replies = await asyncio.gather(*[_refresh(client, token) for _ in range(6)])
    assert {r.status_code for r in replies} == {200}
    assert len({r.json()["refresh_token"] for r in replies}) == 1
    assert len(await _rows(db_session, test_user.id)) == 2


async def test_a_repeat_within_the_grace_window_gets_the_same_pair_and_the_new_token_works(client, test_user: User):
    token = await _login(client)
    first = await _refresh(client, token)
    again = await _refresh(client, token)
    assert again.status_code == 200 and again.json() == first.json()
    onward = await _refresh(client, first.json()["refresh_token"])
    assert onward.status_code == 200 and onward.json() != first.json()


async def test_after_the_grace_window_reuse_follows_the_reuse_rules(client, db_session, test_user: User):
    token = await _login(client)
    first = await _refresh(client, token)
    long_ago = datetime.now(UTC) - timedelta(seconds=settings.REFRESH_REPLAY_GRACE_SECONDS + 60)
    await db_session.execute(
        update(RefreshToken).where(RefreshToken.replaced_by_id.is_not(None))
        .values(replay_expires_at=long_ago, last_used_at=long_ago)
    )
    await db_session.commit()

    late = await _refresh(client, token)
    assert late.status_code == 401
    # Outside every grace rule this is reuse: the whole family ends, the newest token included.
    assert (await _refresh(client, first.json()["refresh_token"])).status_code == 401
    rows = await _rows(db_session, test_user.id)
    assert all(r.revoked for r in rows) and all(r.replay_ciphertext is None for r in rows if r.replay_expires_at)


async def test_no_replay_once_the_new_session_has_logged_out(client, test_user: User):
    token = await _login(client)
    first = await _refresh(client, token)
    assert (await client.post("/auth/logout", json={"refresh_token": first.json()["refresh_token"]})).status_code == 204
    assert (await _refresh(client, token)).status_code == 401


async def test_no_replay_for_a_deactivated_user(client, db_session, test_user: User):
    token = await _login(client)
    assert (await _refresh(client, token)).status_code == 200
    await db_session.execute(update(User).where(User.id == test_user.id).values(is_active=False))
    await db_session.commit()
    assert (await _refresh(client, token)).status_code == 401


async def test_invalid_expired_and_revoked_tokens_are_refused(client, db_session, test_user: User):
    assert (await _refresh(client, "not-a-token")).status_code == 401
    assert (await _refresh(client, create_refresh_token(user_id=test_user.id, token_id=uuid.uuid4()))).status_code == 401
    expired = RefreshToken(id=uuid.uuid4(), user_id=test_user.id, expires_at=datetime.now(UTC) - timedelta(minutes=1))
    revoked = RefreshToken(id=uuid.uuid4(), user_id=test_user.id, expires_at=datetime.now(UTC) + timedelta(days=1), revoked=True)
    db_session.add_all([expired, revoked])
    await db_session.commit()
    assert (await _refresh(client, create_refresh_token(user_id=test_user.id, token_id=expired.id))).status_code == 401
    assert (await _refresh(client, create_refresh_token(user_id=test_user.id, token_id=revoked.id))).status_code == 401


async def test_the_stored_copy_cannot_be_opened_with_another_token(client, db_session, test_user: User):
    token = await _login(client)
    assert (await _refresh(client, token)).status_code == 200
    (old,) = [r for r in await _rows(db_session, test_user.id) if r.replay_ciphertext]
    assert auth_service.refresh_replay.open_sealed(token + "x", old.id, old.replay_ciphertext) is None
    assert auth_service.refresh_replay.open_sealed(token, old.id, old.replay_ciphertext) is not None


async def test_different_sessions_refreshing_at_once_do_not_interfere(client, db_session, test_user: User):
    bob = User(id=uuid.uuid4(), identifier="bob@example.test", username="bob", hashed_password=hash_password(PASSWORD), is_active=True)
    db_session.add(bob)
    await db_session.commit()
    alice_a, alice_b, bob_token = await _login(client), await _login(client), await _login(client, "bob@example.test")
    replies = await asyncio.gather(_refresh(client, alice_a), _refresh(client, alice_b), _refresh(client, bob_token))
    assert [r.status_code for r in replies] == [200, 200, 200]
    assert len({r.json()["refresh_token"] for r in replies}) == 3
    for r in replies:
        assert (await _refresh(client, r.json()["refresh_token"])).status_code == 200


async def test_a_failure_before_commit_leaves_nothing_half_rotated(client, db_session, test_user: User, monkeypatch):
    token = await _login(client)

    def boom(**_):
        raise RuntimeError("signing failed")

    monkeypatch.setattr(auth_service, "create_access_token", boom)
    try:
        await _refresh(client, token)
    except RuntimeError:
        pass                                                   # the test client re-raises unhandled app errors
    monkeypatch.undo()

    rows = await _rows(db_session, test_user.id)
    assert len(rows) == 1 and not rows[0].revoked and rows[0].replay_ciphertext is None
    assert (await _refresh(client, token)).status_code == 200  # the untouched token still rotates normally
    assert (await db_session.execute(select(func.count()).select_from(RefreshToken))).scalar_one() == 2
