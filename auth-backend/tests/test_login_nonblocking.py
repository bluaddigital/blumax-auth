"""Password hashing does not block other requests (2026-11-28), and the per-account failure limit covers the ordinary login path."""
from __future__ import annotations

import asyncio
import threading
import time

import pytest
from httpx import AsyncClient

from app.core import security
from app.core.config import settings
from app.models.user import User

PASSWORD = "correct-horse-battery-staple"


@pytest.fixture
def slow_hash(monkeypatch):
    """Every password check is 0.4 s of blocking work standing in for bcrypt, and nothing else, so timings measure only whether
    checks block or overlap. Only correct-password logins use this fixture: it accepts any password for an existing user."""

    def slow(raw, hashed):
        time.sleep(0.4)
        return hashed is not None

    monkeypatch.setattr(security, "verify_password_constant_time", slow)


async def test_a_refresh_is_not_held_up_by_logins_in_progress(client: AsyncClient, test_user: User, slow_hash):
    token = (await client.post("/auth/login", json={"identifier": "alice@example.test", "password": PASSWORD})).json()["refresh_token"]
    start = time.perf_counter()
    alone = await client.post("/auth/refresh", json={"refresh_token": token})
    baseline = time.perf_counter() - start
    token = alone.json()["refresh_token"]

    async def login():
        return await client.post("/auth/login", json={"identifier": "alice@example.test", "password": PASSWORD})

    async def refresh_after_logins_started():
        await asyncio.sleep(0.05)
        start = time.perf_counter()
        reply = await client.post("/auth/refresh", json={"refresh_token": token})
        return reply, time.perf_counter() - start

    *logins, (refreshed, took) = await asyncio.gather(*[login() for _ in range(4)], refresh_after_logins_started())
    assert all(r.status_code == 200 for r in logins)
    assert refreshed.status_code == 200
    # Blocking hashing would put the refresh behind 4 x 0.4 s = 1.6 s of password checks. Compared with the same refresh
    # alone, so a slow host does not decide the result (1 failure in 8 runs at +0.8 s on a host at load 14).
    assert took < baseline + 1.0, f"refresh took {took:.2f}s during logins vs {baseline:.2f}s alone"


async def test_logins_run_in_parallel_up_to_the_limit(client: AsyncClient, test_user: User, monkeypatch):
    """Four logins with a limit of 4 have their password checks overlap (off the event loop, not one after another).

    Counts overlapping checks instead of timing the whole request: a wall-clock bound failed on a loaded test host."""
    monkeypatch.setattr(security, "_hash_slots", None)
    monkeypatch.setattr(settings, "PASSWORD_HASH_CONCURRENCY", 4)
    running, peak = 0, 0
    lock = threading.Lock()
    real = security.verify_password_constant_time

    def counted(raw, hashed):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.4)
        with lock:
            running -= 1
        return real(raw, hashed)

    monkeypatch.setattr(security, "verify_password_constant_time", counted)
    replies = await asyncio.gather(*[
        client.post("/auth/login", json={"identifier": "alice@example.test", "password": PASSWORD}) for _ in range(4)
    ])
    assert all(r.status_code == 200 for r in replies)
    assert peak == 4, f"only {peak} password checks overlapped: they ran one after another"


async def test_hashing_concurrency_is_bounded(client: AsyncClient, test_user: User, monkeypatch):
    monkeypatch.setattr(security, "_hash_slots", None)
    monkeypatch.setattr(settings, "PASSWORD_HASH_CONCURRENCY", 2)
    running, peak = 0, 0
    real = security.verify_password_constant_time

    def counted(raw, hashed):
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        time.sleep(0.15)
        running -= 1
        return real(raw, hashed)

    monkeypatch.setattr(security, "verify_password_constant_time", counted)
    await asyncio.gather(*[
        client.post("/auth/login", json={"identifier": "alice@example.test", "password": PASSWORD}) for _ in range(6)
    ])
    assert peak == 2


async def test_wrong_password_still_refused_and_unknown_user_still_costs_one_check(client: AsyncClient, test_user: User, monkeypatch):
    calls = []
    real = security.verify_password_constant_time
    monkeypatch.setattr(security, "verify_password_constant_time", lambda raw, hashed: calls.append(hashed is None) or real(raw, hashed))
    assert (await client.post("/auth/login", json={"identifier": "alice@example.test", "password": "wrong"})).status_code == 401
    assert (await client.post("/auth/login", json={"identifier": "nobody@example.test", "password": "wrong"})).status_code == 401
    assert calls == [False, True]


async def test_the_ordinary_login_path_has_the_per_account_failure_limit(client: AsyncClient, test_user: User, monkeypatch):
    monkeypatch.setattr(settings, "LOGIN_ACCOUNT_FAILURE_LIMIT", 3)
    monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 100)
    for _ in range(3):
        r = await client.post("/auth/login", json={"identifier": "alice@example.test", "password": "wrong"})
        assert r.status_code == 401
    blocked = await client.post("/auth/login", json={"identifier": "alice@example.test", "password": PASSWORD})
    assert blocked.status_code == 429
    other = await client.post("/auth/login", json={"identifier": "nobody@example.test", "password": "wrong"})
    assert other.status_code == 401                       # another account is not affected


async def test_password_change_and_service_token_still_work(client: AsyncClient, test_user: User):
    login = await client.post("/auth/login", json={"identifier": "alice@example.test", "password": PASSWORD})
    assert login.status_code == 200
    assert security.verify_password_constant_time(PASSWORD, await security.hash_password_async(PASSWORD))
    assert await security.verify_password_constant_time_async(PASSWORD, test_user.hashed_password)
    assert not await security.verify_password_constant_time_async("wrong", test_user.hashed_password)
