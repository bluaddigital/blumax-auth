"""AuthServiceTokenClient: cache, single flight, refusal vs unavailable, secret handling."""
import asyncio
import json
import uuid

import httpx
import pytest

from blumax_auth import AuthServiceTokenClient, ServiceTokenRefused, ServiceTokenUnavailable

TENANT = uuid.uuid4()
SECRET = "s3cret-value-never-to-appear"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _handler(calls, status=200, ttl=600):
    def h(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content))
        if status != 200:
            return httpx.Response(status, json={"detail": "no"})
        return httpx.Response(200, json={"access_token": f"tok{len(calls)}", "token_type": "bearer", "expires_in": ttl})
    return h


def _client(calls, clock=None, status=200, ttl=600, **kw):
    return AuthServiceTokenClient(
        auth_url="http://auth.test/", client_id="svc-a", client_secret=SECRET,
        transport=httpx.MockTransport(_handler(calls, status, ttl)),
        async_transport=httpx.MockTransport(_handler(calls, status, ttl)),
        clock=clock or Clock(), **kw,
    )


def test_request_shape_and_cache_sync():
    calls = []
    c = _client(calls)
    t1 = c.token_sync(audience="blumax-opd", tenant_id=TENANT, actions=["b.read", "a.read", "a.read"])
    t2 = c.token_sync(audience="blumax-opd", tenant_id=str(TENANT), actions=["a.read", "b.read"])
    assert t1 == t2 == "tok1" and len(calls) == 1
    assert calls[0] == {"client_id": "svc-a", "client_secret": SECRET, "audience": "blumax-opd",
                        "tenant_id": str(TENANT), "actions": ["a.read", "b.read"]}


def test_different_audience_tenant_or_actions_are_different_tokens():
    calls = []
    c = _client(calls)
    c.token_sync(audience="blumax-opd", tenant_id=TENANT, actions=["a"])
    c.token_sync(audience="blumax-ipd", tenant_id=TENANT, actions=["a"])
    c.token_sync(audience="blumax-opd", tenant_id=uuid.uuid4(), actions=["a"])
    c.token_sync(audience="blumax-opd", tenant_id=TENANT, actions=["a", "b"])
    assert len(calls) == 4


def test_token_is_renewed_before_it_expires():
    calls, clock = [], Clock()
    c = _client(calls, clock=clock, ttl=600, refresh_margin_seconds=60)
    c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    clock.t += 530
    assert c.token_sync(audience="x", tenant_id=TENANT, actions=["a"]) == "tok1"
    clock.t += 20  # 550 s: inside the one-minute margin
    assert c.token_sync(audience="x", tenant_id=TENANT, actions=["a"]) == "tok2"


def test_invalidate_forces_a_new_token():
    calls = []
    c = _client(calls)
    c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    c.invalidate(audience="other")
    c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    assert len(calls) == 1
    c.invalidate(audience="x")
    c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    assert len(calls) == 2


@pytest.mark.parametrize("code", [401, 403])
def test_refusal_is_terminal_and_remembered_briefly(code):
    calls, clock = [], Clock()
    c = _client(calls, clock=clock, status=code, refusal_seconds=10)
    with pytest.raises(ServiceTokenRefused) as e:
        c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    assert e.value.status_code == code
    with pytest.raises(ServiceTokenRefused):
        c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    assert len(calls) == 1  # not asked again inside the window
    clock.t += 11
    with pytest.raises(ServiceTokenRefused):
        c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    assert len(calls) == 2


@pytest.mark.parametrize("code", [429, 500, 503])
def test_server_trouble_is_unavailable_and_not_remembered(code):
    calls = []
    c = _client(calls, status=code)
    for _ in range(2):
        with pytest.raises(ServiceTokenUnavailable):
            c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    assert len(calls) == 2


def test_network_failure_and_garbage_are_unavailable():
    def boom(request):
        raise httpx.ConnectError("down", request=request)
    c = AuthServiceTokenClient(auth_url="http://a", client_id="c", client_secret=SECRET, transport=httpx.MockTransport(boom))
    with pytest.raises(ServiceTokenUnavailable):
        c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    c2 = AuthServiceTokenClient(auth_url="http://a", client_id="c", client_secret=SECRET,
                                transport=httpx.MockTransport(lambda r: httpx.Response(200, text="not json")))
    with pytest.raises(ServiceTokenUnavailable):
        c2.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    c3 = AuthServiceTokenClient(auth_url="http://a", client_id="c", client_secret=SECRET,
                                transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"access_token": "", "expires_in": 5})))
    with pytest.raises(ServiceTokenUnavailable):
        c3.token_sync(audience="x", tenant_id=TENANT, actions=["a"])


def test_secret_not_in_repr_or_errors(tmp_path):
    calls = []
    c = _client(calls, status=401)
    assert SECRET not in repr(c)
    with pytest.raises(ServiceTokenRefused) as e:
        c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    assert SECRET not in str(e.value)
    f = tmp_path / "missing"
    c2 = AuthServiceTokenClient(auth_url="http://a", client_id="c", client_secret_file=str(f))
    with pytest.raises(ServiceTokenUnavailable) as e2:
        c2.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    assert str(f) not in str(e2.value)


def test_secret_from_file_is_read_each_time_so_rotation_needs_no_restart(tmp_path):
    f = tmp_path / "s"
    f.write_text("first\n")
    seen = []
    def h(request):
        seen.append(json.loads(request.content)["client_secret"])
        return httpx.Response(200, json={"access_token": "t", "expires_in": 600})
    c = AuthServiceTokenClient(auth_url="http://a", client_id="c", client_secret_file=str(f), transport=httpx.MockTransport(h))
    c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    f.write_text("second\n")
    c.invalidate()
    c.token_sync(audience="x", tenant_id=TENANT, actions=["a"])
    assert seen == ["first", "second"]


@pytest.mark.parametrize("kw", [
    {}, {"client_secret": "a", "client_secret_file": "b"},
])
def test_exactly_one_secret_source(kw):
    with pytest.raises(ValueError):
        AuthServiceTokenClient(auth_url="http://a", client_id="c", **kw)


def test_bad_inputs_are_refused_before_any_call():
    calls = []
    c = _client(calls)
    for kw in ({"audience": "", "tenant_id": TENANT, "actions": ["a"]},
               {"audience": "x", "tenant_id": TENANT, "actions": []},
               {"audience": "x", "tenant_id": TENANT, "actions": ["a b"]},
               {"audience": "x", "tenant_id": "not-a-uuid", "actions": ["a"]}):
        with pytest.raises(ValueError):
            c.token_sync(**kw)
    assert calls == []


def test_async_single_flight_one_request_for_many_waiters():
    calls = []
    async def run():
        c = _client(calls)
        return await asyncio.gather(*[c.token(audience="x", tenant_id=TENANT, actions=["a"]) for _ in range(20)])
    tokens = asyncio.run(run())
    assert set(tokens) == {"tok1"} and len(calls) == 1


def test_async_refusal():
    calls = []
    async def run():
        c = _client(calls, status=403)
        with pytest.raises(ServiceTokenRefused):
            await c.token(audience="x", tenant_id=TENANT, actions=["a"])
    asyncio.run(run())
