"""JWKS fetch and cache.

The only network call this package makes, and it is off the request path
whenever the cache is warm. Verification itself is CPU-only, so a service that
has fetched the key set once keeps authenticating requests even while Core is
unreachable — which is the failure-isolation property that made claim-based
authorization worth choosing over calling Core per request.

Rotation
--------
Core publishes the current key and, during a rotation, the retiring one. A
token whose `kid` is not in the cache triggers exactly one refetch (rate-limited
so an attacker cannot turn unknown kids into a request amplifier against Core).
That is what lets Core rotate without every service restarting in lockstep.

Maximum stale age
-----------------
While Core is unreachable the cache keeps serving the keys it holds, so a Core
outage does not stop authentication. That grace is bounded: once the keys are
older than `max_stale_seconds` (default 24h; env BLUMAX_AUTH_JWKS_MAX_STALE_SECONDS
when the argument is not given; 0 disables the bound) and a refresh still
fails, verification fails closed. Otherwise a key Core has withdrawn (e.g. a
compromised key rotated out) would be trusted indefinitely by a service that
cannot reach Core.

Serving stale keys without a refresh storm (APP-005)
----------------------------------------------------
Once the TTL has expired the cache used to try a refresh on EVERY request until one
succeeded. With Core unreachable each of those attempts waited out its own timeout
(5 s) behind the lock, so a burst of requests queued for N x 5 s although perfectly
usable keys were held. Now, while the held keys are still inside the stale bound,
a request whose key is held is answered AT ONCE, at most one caller tries the
refresh, and after a failed attempt no new attempt starts for `min_refetch_interval`.
The stale bound itself is unchanged: past it, verification still fails closed.

Cold processes (a process that has never held keys)
---------------------------------------------------
Everything above protects a process that already holds keys. A process that has NEVER fetched them (a fresh server worker, a restarted container,
the second of two uvicorn workers) has nothing to serve while Core is down, and answers 401 "signing keys unavailable" for every token it
cannot verify. Found on dev 2 Dec 2026 (Core stopped: about one request in three refused). Two additive, opt-in remedies:

* `warm()` / `blumax_auth.warm_jwks()`: fetch (with retry and back-off) at process start, so a worker holds keys before it serves, and as soon as
  Core is reachable if it was down at boot.
* Persisted last-good keys: when BLUMAX_AUTH_JWKS_CACHE_DIR (or `persist_dir`) is set, every successful fetch also writes the PUBLIC key set to
  that directory (atomic, mode 0600, with the wall-clock time it was fetched) and a cold process loads it. The stale bound still applies, measured
  from the original fetch time, so a withdrawn key is still not trusted past `max_stale_seconds`. The directory must be writable only by this
  service (a container's own /tmp): whoever can write there chooses which keys are trusted, the same trust as shipping keys as config (`seed`).
  Off unless set: nothing is written or read and behaviour is exactly as before.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import time
from time import time as _wall_time  # wall clock for the persisted copy; a distinct name so a test's `time` shim cannot affect it
from typing import Any

import httpx

from blumax_auth.errors import InvalidToken

DEFAULT_MAX_STALE_SECONDS = 24 * 3600.0
_log = logging.getLogger(__name__)


class JwksCache:
    """Caches Core's public keys, refetching on TTL expiry or an unknown kid."""

    def __init__(
        self,
        jwks_url: str,
        *,
        ttl_seconds: float = 3600.0,
        timeout_seconds: float = 5.0,
        min_refetch_interval: float = 10.0,
        max_stale_seconds: float | None = None,
        persist_dir: str | None = None,
    ) -> None:
        self._url = jwks_url
        self._ttl = ttl_seconds
        self._timeout = timeout_seconds
        # Floor between unknown-kid refetches. Without it, a stream of tokens
        # carrying random kids becomes a request amplifier pointed at Core.
        self._min_refetch_interval = min_refetch_interval

        if max_stale_seconds is None:
            raw = os.environ.get("BLUMAX_AUTH_JWKS_MAX_STALE_SECONDS", "").strip()
            try:
                max_stale_seconds = float(raw) if raw else DEFAULT_MAX_STALE_SECONDS
            except ValueError as exc:
                raise ValueError(
                    "BLUMAX_AUTH_JWKS_MAX_STALE_SECONDS must be a number of seconds"
                ) from exc
        if max_stale_seconds < 0:
            raise ValueError("max_stale_seconds must be >= 0 (0 disables the bound)")
        self._max_stale = max_stale_seconds

        persist_dir = persist_dir if persist_dir is not None else os.environ.get("BLUMAX_AUTH_JWKS_CACHE_DIR", "").strip()
        self._persist_path = (
            os.path.join(persist_dir, "jwks-" + hashlib.sha256(jwks_url.encode()).hexdigest()[:16] + ".json") if persist_dir else None
        )
        self._persist_tried = False

        self._keys: dict[str, dict[str, Any]] = {}
        self._fetched_at: float = 0.0
        self._last_attempt: float = 0.0
        self._last_failed = False
        self._lock = asyncio.Lock()

    # ── Test / bootstrap seam ────────────────────────────────────────────

    def seed(self, jwks: dict[str, Any]) -> None:
        """Install a key set directly, bypassing the network.

        Used by tests, and by any deployment that ships Core's public keys as
        config rather than discovering them.
        """
        self._install(jwks, persist=False)

    def clear(self) -> None:
        self._keys = {}
        self._fetched_at = 0.0
        self._last_attempt = 0.0
        self._last_failed = False
        self._persist_tried = False

    # ── Lookup ───────────────────────────────────────────────────────────

    async def get_key(self, kid: str | None) -> dict[str, Any]:
        """Return the JWK for `kid`, refetching once if it is unknown."""
        if not self._keys:
            self._load_persisted()  # a cold process: the last good keys saved by a previous run, if any (no-op unless configured)
        held = self._match(kid)
        if held is not None and self._is_fresh():
            return held

        if held is not None and self._within_stale_bound():
            # TTL expired but the key is still allowed: never make the request wait for Core. One caller (not already in flight, not inside the
            # failure back-off) tries the refresh; everyone else is served the held key immediately.
            if self._lock.locked() or not self._attempt_allowed():
                return held
            await self._refresh(force=False)
            if (renewed := self._match(kid)) is not None:
                return renewed
            if self._last_failed:
                return held  # Core unreachable: keep serving, within the stale bound
            # The refresh worked and the key is no longer published (withdrawn / rotated out): fall through to the unknown-kid handling below.

        await self._refresh(force=False)
        self._enforce_max_stale()
        if (key := self._match(kid)) is not None:
            return key

        # Unknown kid against a fresh cache: either a rotation we have not seen
        # yet, or a forged header. One more fetch distinguishes them.
        if time.monotonic() - self._last_attempt >= self._min_refetch_interval:
            await self._refresh(force=True)
            self._enforce_max_stale()
            if (key := self._match(kid)) is not None:
                return key

        raise InvalidToken("Token signed with an unrecognised key")

    def _within_stale_bound(self) -> bool:
        """Keys are held and not older than the hard stale bound (0 disables the bound)."""
        return bool(self._keys) and (self._max_stale <= 0 or (time.monotonic() - self._fetched_at) <= self._max_stale)

    def _attempt_allowed(self) -> bool:
        """No new refresh attempt while the last one failed less than `min_refetch_interval` ago."""
        return not self._last_failed or (time.monotonic() - self._last_attempt) >= self._min_refetch_interval

    def _enforce_max_stale(self) -> None:
        """Fail closed if the held keys are older than the hard stale bound."""
        if (
            self._max_stale > 0
            and self._keys
            and (time.monotonic() - self._fetched_at) > self._max_stale
        ):
            raise InvalidToken("Cannot verify tokens: signing keys are too stale")

    def _match(self, kid: str | None) -> dict[str, Any] | None:
        if kid:
            return self._keys.get(kid)
        # No kid in the header. Unambiguous only when exactly one key is
        # published; during a rotation there are two and guessing would mean
        # accepting a token we cannot attribute to a key.
        if len(self._keys) == 1:
            return next(iter(self._keys.values()))
        return None

    def _is_fresh(self) -> bool:
        # Never "fresh" past the stale bound, even if it was set below the TTL.
        limit = min(self._ttl, self._max_stale) if self._max_stale > 0 else self._ttl
        return bool(self._keys) and (time.monotonic() - self._fetched_at) < limit

    async def _refresh(self, *, force: bool) -> None:
        async with self._lock:
            # Re-check inside the lock: several concurrent requests hitting a
            # cold cache should produce one fetch, not one each.
            if not force and self._is_fresh():
                return
            if not force and not self._attempt_allowed():
                # Back-off after a failed fetch: do not queue another full timeout behind it.
                if not self._keys:
                    raise InvalidToken("Cannot verify tokens: signing keys unavailable")
                return
            self._last_attempt = time.monotonic()
            try:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    response = await client.get(self._url)
                    response.raise_for_status()
                    installed = self._install(response.json())
                self._last_failed = not installed  # a 200 with no usable keys is a failed refresh: back off, keep the held keys
            except Exception as exc:
                self._last_failed = True
                # Keep serving the keys we already hold. Core being briefly
                # unreachable must not stop a ward from authenticating; the
                # only tokens affected are those signed with a key we have
                # never seen.
                if not self._keys:
                    raise InvalidToken(
                        "Cannot verify tokens: signing keys unavailable"
                    ) from exc

    def _install(self, jwks: dict[str, Any], *, persist: bool = True) -> bool:
        keys = {k["kid"]: k for k in jwks.get("keys", []) if k.get("kid")}
        if keys:
            self._keys = keys
            self._fetched_at = time.monotonic()
            if persist:
                self._save_persisted(keys)
            return True
        return False

    # ── Warm-up and persisted copy (opt-in; see the module docstring) ─────

    async def warm(self) -> bool:
        """Hold keys now: from the persisted copy or, failing that, from the network. True when keys are held afterwards. Never raises."""
        if not self._keys:
            self._load_persisted()
        if self._is_fresh():
            return True
        try:
            await self._refresh(force=True)
        except InvalidToken:
            pass
        return bool(self._keys)

    def _save_persisted(self, keys: dict[str, dict[str, Any]]) -> None:
        if not self._persist_path:
            return
        try:
            os.makedirs(os.path.dirname(self._persist_path), mode=0o700, exist_ok=True)
            tmp = f"{self._persist_path}.{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as handle:
                json.dump({"fetched_at": _wall_time(), "keys": list(keys.values())}, handle)
            os.replace(tmp, self._persist_path)
        except Exception:  # noqa: BLE001 - a read-only or full disk must never break authentication
            _log.warning("could not persist the key set to %s", self._persist_path, exc_info=False)

    def _load_persisted(self) -> None:
        """Install the last good key set saved by a previous process, if allowed. Once per cold start; never raises."""
        if not self._persist_path or self._persist_tried or self._keys:
            return
        self._persist_tried = True
        try:
            with open(self._persist_path) as handle:
                saved = json.load(handle)
            age = max(0.0, _wall_time() - float(saved["fetched_at"]))
            if self._max_stale > 0 and age > self._max_stale:
                return  # too old to trust: same fail-closed bound as for a held key
            keys = {k["kid"]: k for k in saved["keys"] if isinstance(k, dict) and k.get("kid")}
            if keys:
                self._keys = keys
                self._fetched_at = time.monotonic() - age  # its real age, so the TTL and the stale bound count from the original fetch
        except FileNotFoundError:
            return
        except Exception:  # noqa: BLE001
            _log.warning("ignoring an unreadable persisted key set at %s", self._persist_path, exc_info=False)
