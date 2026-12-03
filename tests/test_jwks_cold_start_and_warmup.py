"""A process that has never held signing keys must still be able to verify tokens while Core is unreachable (dev finding 2 Dec 2026:
IPD with two server processes refused about a third of requests, 'signing keys unavailable'). Remedies are opt-in: warm_jwks() at start
and a persisted last-good key set; the stale bound and rotation rules are unchanged."""
from __future__ import annotations

import asyncio
import json
import os
import stat
import time as real_time

import httpx
import pytest

import blumax_auth
import blumax_auth.fastapi as bfa
import blumax_auth.jwks as jwks_module
from blumax_auth.errors import InvalidToken
from blumax_auth.jwks import JwksCache

URL = "http://core.test/.well-known/jwks.json"


def jwk(kid):
    return {"kid": kid, "kty": "RSA", "n": "x", "e": "AQAB"}


class Net:
    """Scripted JWKS endpoint replacing httpx.AsyncClient inside the jwks module."""

    def __init__(self):
        self.calls = 0
        self.down = False
        self.body = {"keys": [jwk("k1")]}

    def factory(self):
        net = self

        class _Client:
            def __init__(self, *a, **k): ...
            async def __aenter__(self): return self
            async def __aexit__(self, *e): return False

            async def get(self, url):
                net.calls += 1
                if net.down:
                    raise httpx.ConnectError("core down")
                import types
                return types.SimpleNamespace(raise_for_status=lambda: None, json=lambda: net.body)

        return _Client


@pytest.fixture()
def net(monkeypatch):
    n = Net()
    monkeypatch.setattr(jwks_module.httpx, "AsyncClient", n.factory())
    return n


@pytest.fixture(autouse=True)
def _clean():
    bfa.reset()
    yield
    bfa.reset()


# ── persisted last-good keys ───────────────────────────────────────────


async def test_a_cold_process_with_core_down_verifies_from_the_persisted_keys(net, tmp_path):
    warm = JwksCache(URL, persist_dir=str(tmp_path))
    assert (await warm.get_key("k1"))["kid"] == "k1"                  # a first process fetched and saved them
    net.down = True
    cold = JwksCache(URL, persist_dir=str(tmp_path))                   # a second process that has never fetched
    assert (await cold.get_key("k1"))["kid"] == "k1"
    assert net.calls == 1                                              # served from disk: no refetch attempt while the copy is fresh


async def test_the_persisted_file_is_private_and_holds_only_public_keys(net, tmp_path):
    cache = JwksCache(URL, persist_dir=str(tmp_path))
    await cache.get_key("k1")
    [path] = list(tmp_path.iterdir())
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    saved = json.loads(path.read_text())
    assert set(saved) == {"fetched_at", "keys"} and saved["keys"][0]["kid"] == "k1"


async def test_the_persisted_copy_is_refused_past_the_stale_bound(net, tmp_path):
    JwksCache(URL, persist_dir=str(tmp_path), max_stale_seconds=3600)
    cache = JwksCache(URL, persist_dir=str(tmp_path), max_stale_seconds=3600)
    await cache.get_key("k1")
    [path] = list(tmp_path.iterdir())
    saved = json.loads(path.read_text()); saved["fetched_at"] = real_time.time() - 7200; path.write_text(json.dumps(saved))
    net.down = True
    cold = JwksCache(URL, persist_dir=str(tmp_path), max_stale_seconds=3600)
    with pytest.raises(InvalidToken):
        await cold.get_key("k1")                                       # older than the bound: fails closed, as for a held key


async def test_a_withdrawn_key_is_not_trusted_from_disk_once_core_answers(net, tmp_path):
    first = JwksCache(URL, persist_dir=str(tmp_path), ttl_seconds=1)
    await first.get_key("k1")
    [path] = list(tmp_path.iterdir())
    saved = json.loads(path.read_text()); saved["fetched_at"] = real_time.time() - 100; path.write_text(json.dumps(saved))
    net.body = {"keys": [jwk("k2")]}                                    # Core rotated k1 out
    cold = JwksCache(URL, persist_dir=str(tmp_path), ttl_seconds=1)
    with pytest.raises(InvalidToken):
        await cold.get_key("k1")                                       # TTL expired: refreshed, k1 is gone
    assert (await cold.get_key("k2"))["kid"] == "k2"


async def test_rotation_is_honoured_when_core_is_up(net, tmp_path):
    cache = JwksCache(URL, persist_dir=str(tmp_path), min_refetch_interval=0.0)
    await cache.get_key("k1")
    net.body = {"keys": [jwk("k1"), jwk("k2")]}
    assert (await cache.get_key("k2"))["kid"] == "k2"                  # unknown kid: one refetch finds the new key


async def test_a_corrupt_or_missing_file_is_ignored_and_core_is_asked(net, tmp_path):
    (tmp_path / ("jwks-" + __import__("hashlib").sha256(URL.encode()).hexdigest()[:16] + ".json")).write_text("{not json")
    cache = JwksCache(URL, persist_dir=str(tmp_path))
    assert (await cache.get_key("k1"))["kid"] == "k1" and net.calls == 1


async def test_nothing_is_written_or_read_unless_configured(net, tmp_path, monkeypatch):
    monkeypatch.delenv("BLUMAX_AUTH_JWKS_CACHE_DIR", raising=False)
    cache = JwksCache(URL)
    await cache.get_key("k1")
    assert list(tmp_path.iterdir()) == [] and cache._persist_path is None


async def test_an_unwritable_directory_never_breaks_authentication(net, tmp_path):
    blocker = tmp_path / "file"; blocker.write_text("x")
    cache = JwksCache(URL, persist_dir=str(blocker / "sub"))
    assert (await cache.get_key("k1"))["kid"] == "k1"


async def test_an_unknown_key_is_still_refused_with_the_persisted_copy(net, tmp_path):
    await JwksCache(URL, persist_dir=str(tmp_path)).get_key("k1")
    net.down = True
    cold = JwksCache(URL, persist_dir=str(tmp_path), min_refetch_interval=0.0)
    with pytest.raises(InvalidToken):
        await cold.get_key("forged")                                   # no accept-anything fallback


# ── warm-up ────────────────────────────────────────────────────────────


async def test_warm_fetches_so_the_process_holds_keys_before_it_serves(net):
    cache = JwksCache(URL)
    assert await cache.warm() is True and net.calls == 1
    net.down = True
    assert (await cache.get_key("k1"))["kid"] == "k1"                  # Core went down after start: still verifies


async def test_warm_with_core_down_returns_false_and_never_raises(net):
    net.down = True
    assert await JwksCache(URL).warm() is False


async def test_warm_jwks_retries_in_the_background_until_core_is_back(net, monkeypatch):
    blumax_auth.configure(jwks_url=URL, issuer="iss", audience="aud")
    net.down = True
    sleeps = []
    real_sleep = asyncio.sleep

    async def quick(delay):
        sleeps.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", quick)
    assert await blumax_auth.warm_jwks() is False                      # starts anyway
    net.down = False
    for _ in range(50):
        await real_sleep(0)
        if blumax_auth.jwks_cache()._keys:
            break
    assert blumax_auth.jwks_cache()._keys and sleeps[0] == 1.0         # recovered by itself, with back-off from 1 s


async def test_warm_jwks_covers_every_configured_issuer(net):
    blumax_auth.configure(jwks_url=URL, issuer="iss", audience="aud", also_trust=[
        blumax_auth.TrustAnchor(jwks_url="http://auth.test/jwks.json", issuer="iss2", audience="aud")])
    assert await blumax_auth.warm_jwks() is True and net.calls == 2


async def test_a_service_that_never_calls_warm_behaves_as_before(net):
    cache = JwksCache(URL)
    assert net.calls == 0                                              # nothing fetched at construction
    await cache.get_key("k1")
    assert net.calls == 1
