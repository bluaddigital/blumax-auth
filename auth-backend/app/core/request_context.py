"""The caller's address and browser, for the security record, without passing them through every function.

Plain ASGI middleware, so the context variable is visible to the request handler. The address is the one the server
resolved (--proxy-headers with FORWARDED_ALLOW_IPS), never a header read here.
"""
from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass


@dataclass(frozen=True)
class Caller:
    ip_address: str | None = None
    user_agent: str | None = None


_NOBODY = Caller()
_caller: ContextVar[Caller | None] = ContextVar("caller", default=None)


def current_caller() -> Caller:
    return _caller.get() or _NOBODY


class CallerContextMiddleware:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        agent = next((v for k, v in scope.get("headers", ()) if k == b"user-agent"), None)
        token = _caller.set(Caller(
            ip_address=client[0][:64] if client else None,
            user_agent=agent.decode("latin-1")[:500] if agent else None,
        ))
        try:
            await self.app(scope, receive, send)
        finally:
            _caller.reset(token)
