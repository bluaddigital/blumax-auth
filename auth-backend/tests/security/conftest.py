"""Fixtures and helpers for the security review tests (docs: _reviews/auth-programme-2026-12-07/AUTH-SECURITY-REVIEW.md).

Every test here is named for the attack it blocks. A test that passes proves a control exists at the `dev` tip it was written
against. A test marked `xfail(strict=True, reason="finding SR-NN")` makes a MISSING control executable: it fails today, and the
day the control is added the strict xfail turns the run red so the marker (and the finding) are removed on purpose.

Nothing here talks to a real service: the suite uses the same scratch Postgres/Redis as the rest of tests/.
"""
from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.main import app


@pytest.fixture
def no_address_limit(monkeypatch):
    """Lifts the per-address login limit so a test can exercise the per-ACCOUNT controls on their own."""
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 100000)


@pytest.fixture
def mode_on(monkeypatch):
    monkeypatch.setattr(settings, "TENANT_SCOPED_IDENTITY_MODE", "on")


@pytest_asyncio.fixture
async def client_from():
    """A factory for clients that arrive from a chosen network address (the limiter and the audit trail key on it)."""
    opened: list[AsyncClient] = []

    def make(ip: str) -> AsyncClient:
        c = AsyncClient(transport=ASGITransport(app=app, client=(ip, 40000)), base_url="http://test")
        opened.append(c)
        return c

    yield make
    for c in opened:
        await c.aclose()


@pytest.fixture
def mfa_key(tmp_path, monkeypatch):
    from cryptography.fernet import Fernet

    path = tmp_path / "mfa.key"
    path.write_text(Fernet.generate_key().decode() + "\n")
    monkeypatch.setattr(settings, "MFA_SECRET_KEY_FILE", str(path))
    return path
