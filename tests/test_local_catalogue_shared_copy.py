"""The shared copy of the permission catalogue (PERMISSION_CATALOGUE_CACHE_DIR): a process that never fetched it can still answer while Core is down."""
from __future__ import annotations

import json
import os

import httpx
import pytest
from test_local_permissions import HELD, NOT_HELD, FakeClock, FakeCore, FakeRedis, bearer, build_app, configure, mint

import blumax_auth
from blumax_auth import local_permissions as lp
from blumax_auth.permissions import PermissionCheckUnavailable  # noqa: F401 -- the refusal these tests are about

ENV = "PERMISSION_CATALOGUE_CACHE_DIR"


class DeadCore(FakeCore):
    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        raise httpx.ConnectError("Core is down", request=request)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for name in (ENV, "PERMISSION_LOCAL_MODE", "PERMISSION_AUTHZ_VER_REDIS_URL", "PERMISSION_AUTHZ_VER_CACHE_SECONDS",
                 "PERMISSION_CATALOGUE_TIMEOUT_SECONDS"):
        monkeypatch.delenv(name, raising=False)
    yield
    blumax_auth.reset_permissions()
    blumax_auth.reset()


@pytest.fixture
def signer():
    from test_verification import Signer
    return Signer()


def process(signer, core: FakeCore, redis: FakeRedis | None = None) -> httpx.AsyncClient:
    """A fresh server process of the service: its own checker, holding no catalogue."""
    blumax_auth.reset_permissions()
    app = build_app(signer)
    configure(core, FakeClock(), redis or FakeRedis(), local_mode="local", retry_on_no_answer=False)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


async def settle() -> None:
    task = blumax_auth.permissions._checker.local._cat_task
    if task is not None:
        await task


async def warm(signer, **mint_kw) -> None:
    """One process serves a request while Core is up, which fetches the catalogue."""
    core, token = FakeCore(), mint(signer, **mint_kw)
    core.catalogue_version = mint_kw.get("cv", 3)
    core.grant(token, HELD)
    async with process(signer, core) as c:
        assert (await c.get("/held", headers=bearer(token))).status_code == 200
        await settle()


def copies(directory) -> list:
    return sorted(directory.glob("authz-catalogue-*.json")) if directory.exists() else []


async def cold_status(signer, path: str = "/held", redis: FakeRedis | None = None, **mint_kw) -> tuple[int, DeadCore]:
    core = DeadCore()
    async with process(signer, core, redis) as c:
        response = await c.get(path, headers=bearer(mint(signer, **mint_kw)))
    return response.status_code, core


async def test_unset_writes_nothing_and_a_cold_process_still_refuses(signer, tmp_path):
    await warm(signer)
    assert (await cold_status(signer))[0] == 503
    assert copies(tmp_path) == []


async def test_cold_process_answers_from_the_copy_with_core_down(signer, tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, str(tmp_path / "cache"))
    await warm(signer)
    [copy] = copies(tmp_path / "cache")
    assert copy.stat().st_mode & 0o777 == 0o600
    status, core = await cold_status(signer)  # the very first request of the new process
    assert status == 200 and core.requests == []
    assert (await cold_status(signer, "/not-held"))[0] == 403


async def test_a_running_cold_process_takes_a_copy_written_later(signer, tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, str(tmp_path))
    core, token = DeadCore(), mint(signer)
    async with process(signer, core) as c:
        assert (await c.get("/held", headers=bearer(token))).status_code == 503
        await settle()
        other = lp.LocalEvaluator(core_url="http://unused", timeout_seconds=1, transport=None, clock=FakeClock())
        other._cat_path = blumax_auth.permissions._checker.local._cat_path  # a sibling process of the same service
        other._save({"version": 3, "entries": [{"idx": i, "code": code} for code, i in FakeCore().codes.items()]})
        assert (await c.get("/held", headers=bearer(token))).status_code == 200


async def test_the_freshness_rule_is_unchanged(signer, tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, str(tmp_path))
    await warm(signer)
    assert (await cold_status(signer, redis=FakeRedis("8")))[0] == 503  # authorization changed since the token: ask Core, which is down


@pytest.mark.parametrize("spoil", ["old", "writable_by_others", "corrupt", "behind_the_token"])
async def test_an_untrustworthy_copy_is_ignored(signer, tmp_path, monkeypatch, spoil):
    monkeypatch.setenv(ENV, str(tmp_path))
    await warm(signer)
    [copy] = copies(tmp_path)
    if spoil == "old":
        saved = json.loads(copy.read_text())
        saved["fetched_at"] -= lp.MAX_CATALOGUE_COPY_AGE_SECONDS + 60
        copy.write_text(json.dumps(saved))
    elif spoil == "writable_by_others":
        os.chmod(copy, 0o666)
    elif spoil == "corrupt":
        copy.write_text("{not json")
    assert (await cold_status(signer, cv=4 if spoil == "behind_the_token" else 3))[0] == 503


async def test_a_newer_catalogue_replaces_the_copy(signer, tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, str(tmp_path))
    await warm(signer)
    core, token = FakeCore(), mint(signer, cv=4)
    core.catalogue_version = 4
    core.grant(token, HELD)
    async with process(signer, core) as c:
        assert (await c.get("/held", headers=bearer(token))).status_code == 200
        await settle()
    [copy] = copies(tmp_path)
    assert json.loads(copy.read_text())["catalogue"]["version"] == 4
    assert (await cold_status(signer, cv=4))[0] == 200


async def test_a_disk_that_cannot_be_written_changes_nothing(signer, tmp_path, monkeypatch):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setenv(ENV, str(blocker / "sub"))  # a directory under a file cannot be created
    await warm(signer)
    assert (await cold_status(signer))[0] == 503
