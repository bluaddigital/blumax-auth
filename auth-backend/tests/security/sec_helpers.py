"""Helpers shared by the security review tests (see conftest.py for the fixtures)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from typing import Any

from cryptography.hazmat.primitives import serialization
from jose import jwt

from app.core.config import settings
from app.core.keys import ALGORITHM, signing_keys
from app.core.security import hash_password
from app.models.user import User

PW = "correct-horse-battery-staple"
APOLLO = uuid.UUID("11111111-1111-4111-8111-111111111111")
YASHODA = uuid.UUID("22222222-2222-4222-8222-222222222222")


async def make_user(db, *, identifier="alice@example.test", username="alice", password=PW, tenant_id=None, **extra) -> User:
    user = User(
        id=uuid.uuid4(), identifier=identifier, username=username, hashed_password=hash_password(password),
        is_active=True, tenant_id=tenant_id, **extra,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


async def login(client, who="alice", password=PW, **extra):
    return await client.post("/auth/login", json={"identifier": who, "password": password, **extra})


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


async def signed_in(client, who="alice", password=PW) -> tuple[dict, str, str]:
    """(auth header, access token, refresh token) of a plain sign-in."""
    r = await login(client, who, password)
    assert r.status_code == 200, r.text
    body = r.json()
    return bearer(body["access_token"]), body["access_token"], body["refresh_token"]


async def service_headers(client, account, secret) -> dict:
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    assert r.status_code == 200, r.text
    return bearer(r.json()["access_token"])


# ── token forging (the test holds the signing key, so it can make tokens Auth itself would never issue) ──────────

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def claims(sub: str | None = None, *, typ: str = "access", **over) -> dict[str, Any]:
    now = int(time.time())
    base = {
        "iss": settings.JWT_ISSUER, "aud": settings.JWT_AUDIENCE, "sub": sub or str(uuid.uuid4()), "type": typ,
        "jti": str(uuid.uuid4()), "iat": now, "exp": now + 600,
    }
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


def sign(body: dict, *, kid: str | None = "default", headers: dict | None = None) -> str:
    keys = signing_keys()
    hdr = {} if kid is None else {"kid": keys.kid if kid == "default" else kid}
    hdr.update(headers or {})
    return jwt.encode(body, keys.signing_key, algorithm=ALGORITHM, headers=hdr)


def unsigned(body: dict, header: dict) -> str:
    return b64(json.dumps(header).encode()) + "." + b64(json.dumps(body).encode()) + "."


def hs256_with_public_key_as_secret(body: dict) -> str:
    """The classic algorithm-confusion token: HMAC over the PUBLIC key, which anyone can read from the JWKS."""
    keys = signing_keys()
    secret = keys.public_key.public_bytes(
        encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": keys.kid}).encode())
    payload = b64(json.dumps(body).encode())
    sig = hmac.new(secret, f"{head}.{payload}".encode(), hashlib.sha256).digest()
    return f"{head}.{payload}.{b64(sig)}"
