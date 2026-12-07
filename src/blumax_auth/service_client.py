"""Getting a scoped service token from BluMax Auth (the calling side of service-to-service authentication).

A service that calls another BluMax service asks Auth for a short-lived token for ONE audience (the service it is calling),
ONE organisation (tenant) and the named actions, using its own service-account credentials. Auth issues it only inside a
grant it holds for exactly that audience and tenant (it never trims a request to what is granted: a refusal is a refusal).
The receiving service verifies it with the "auth" token profile (`TokenVerifier(profile="auth", product_audience=...)`)
and reads the granted actions from `AuthContext.service_actions`.

This module only ASKS for a token and keeps it until shortly before it expires. It never issues or verifies one, and it
needs no call to Core. The secret is never logged, never placed in an exception message, and not shown by repr().

  client = AuthServiceTokenClient(auth_url="http://auth:8040", client_id="billing-notify-relay", client_secret_file="/run/secrets/x")
  token = await client.token(audience="blumax-opd", tenant_id=tenant_id, actions=["patients.read"])   # or client.token_sync(...)

Failures are two distinct exceptions, because a caller reacts differently:
  ServiceTokenRefused      Auth answered 401 or 403 (wrong credentials, or no grant covers this request). Retrying the same
                           request will not help; the refusal is remembered for `refusal_seconds` so a loop does not hammer Auth.
  ServiceTokenUnavailable  Auth could not be reached or answered 5xx/429 or something unreadable. Transient: try again later.
"""
from __future__ import annotations

import asyncio
import threading
import time
import uuid
from collections.abc import Iterable
from pathlib import Path

import httpx

_PATH = "/auth/service-token/scoped"


class ServiceTokenError(Exception):
    """Base class for everything this module raises."""


class ServiceTokenRefused(ServiceTokenError):
    """Auth definitively refused these credentials or this grant."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ServiceTokenUnavailable(ServiceTokenError):
    """Auth could not give a token right now."""


_Key = tuple[str, str, tuple[str, ...]]


def _key(audience: str, tenant_id: uuid.UUID | str, actions: Iterable[str]) -> _Key:
    acts = tuple(sorted({a.strip() for a in actions if a and a.strip()}))
    if not audience or not acts:
        raise ValueError("a service token needs an audience and at least one action")
    if any(" " in a for a in acts):
        raise ValueError("an action must not contain a space")
    return audience, str(uuid.UUID(str(tenant_id))), acts


class AuthServiceTokenClient:
    def __init__(
        self,
        *,
        auth_url: str,
        client_id: str,
        client_secret: str | None = None,
        client_secret_file: str | None = None,
        timeout: float = 5.0,
        refresh_margin_seconds: float = 60.0,
        refusal_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
        clock=time.monotonic,
    ) -> None:
        if not auth_url or not client_id:
            raise ValueError("auth_url and client_id are required")
        if bool(client_secret) == bool(client_secret_file):
            raise ValueError("give exactly one of client_secret or client_secret_file")
        self._url = auth_url.rstrip("/") + _PATH
        self._client_id = client_id
        self._secret = client_secret
        self._secret_file = client_secret_file
        self._timeout = timeout
        self._margin = refresh_margin_seconds
        self._refusal_seconds = refusal_seconds
        self._transport = transport
        self._async_transport = async_transport
        self._clock = clock
        self._cache: dict[_Key, tuple[str, float]] = {}
        self._refused: dict[_Key, tuple[ServiceTokenRefused, float]] = {}
        self._tlock = threading.Lock()
        self._alocks: dict[_Key, asyncio.Lock] = {}
        self._slocks: dict[_Key, threading.Lock] = {}

    def __repr__(self) -> str:  # never the secret
        return f"AuthServiceTokenClient(client_id={self._client_id!r}, url={self._url!r})"

    # ---- shared pieces -------------------------------------------------------------------------------------------

    def _read_secret(self) -> str:
        if self._secret_file:
            try:
                return Path(self._secret_file).read_text(encoding="utf-8").strip()
            except OSError as exc:  # the path is not a secret, the content is
                raise ServiceTokenUnavailable("the client secret file cannot be read") from exc
        return self._secret or ""

    def _body(self, key: _Key) -> dict:
        audience, tenant, actions = key
        return {
            "client_id": self._client_id, "client_secret": self._read_secret(),
            "audience": audience, "tenant_id": tenant, "actions": list(actions),
        }

    def _fresh(self, key: _Key) -> str | None:
        now = self._clock()
        with self._tlock:
            hit = self._cache.get(key)
            if hit and hit[1] - self._margin > now:
                return hit[0]
            ref = self._refused.get(key)
            if ref and ref[1] > now:
                raise ref[0]
        return None

    def _accept(self, key: _Key, response: httpx.Response) -> str:
        code = response.status_code
        if code in (401, 403):
            err = ServiceTokenRefused("BluMax Auth refused the service credentials or grant", code)
            with self._tlock:
                self._refused[key] = (err, self._clock() + self._refusal_seconds)
                self._cache.pop(key, None)
            raise err
        if code != 200:
            raise ServiceTokenUnavailable(f"BluMax Auth answered {code}")
        try:
            data = response.json()
            token = data["access_token"]
            ttl = float(data["expires_in"])
        except (ValueError, KeyError, TypeError) as exc:
            raise ServiceTokenUnavailable("BluMax Auth gave an unreadable answer") from exc
        if not isinstance(token, str) or not token or ttl <= 0:
            raise ServiceTokenUnavailable("BluMax Auth gave an unusable token")
        with self._tlock:
            self._cache[key] = (token, self._clock() + ttl)
            self._refused.pop(key, None)
        return token

    def invalidate(self, *, audience: str | None = None) -> None:
        """Forget cached tokens (for one audience, or all): call after a receiver answered 401 for a token still in the cache."""
        with self._tlock:
            for k in [k for k in self._cache if audience is None or k[0] == audience]:
                del self._cache[k]

    # ---- async ---------------------------------------------------------------------------------------------------

    async def token(self, *, audience: str, tenant_id: uuid.UUID | str, actions: Iterable[str]) -> str:
        key = _key(audience, tenant_id, actions)
        cached = self._fresh(key)
        if cached:
            return cached
        lock = self._alocks.setdefault(key, asyncio.Lock())
        async with lock:  # one request to Auth per key however many callers wait
            cached = self._fresh(key)
            if cached:
                return cached
            try:
                async with httpx.AsyncClient(timeout=self._timeout, transport=self._async_transport) as http:
                    response = await http.post(self._url, json=self._body(key))
            except httpx.HTTPError as exc:
                raise ServiceTokenUnavailable(f"BluMax Auth could not be reached ({type(exc).__name__})") from None
            return self._accept(key, response)

    # ---- sync (workers and sweepers that are not async) ----------------------------------------------------------

    def token_sync(self, *, audience: str, tenant_id: uuid.UUID | str, actions: Iterable[str]) -> str:
        key = _key(audience, tenant_id, actions)
        cached = self._fresh(key)
        if cached:
            return cached
        with self._tlock:
            lock = self._slocks.setdefault(key, threading.Lock())
        with lock:
            cached = self._fresh(key)
            if cached:
                return cached
            try:
                with httpx.Client(timeout=self._timeout, transport=self._transport) as http:
                    response = http.post(self._url, json=self._body(key))
            except httpx.HTTPError as exc:
                raise ServiceTokenUnavailable(f"BluMax Auth could not be reached ({type(exc).__name__})") from None
            return self._accept(key, response)
