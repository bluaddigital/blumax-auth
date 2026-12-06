"""Encryption of second-factor secrets. The key lives in a mounted file (MFA_SECRET_KEY_FILE), never in the database
or the environment: one Fernet key per line, the first encrypts, the others still decrypt (rotation).

Without the file, nobody can add or use an authenticator app.
"""
from __future__ import annotations

import hashlib
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings


class SecondFactorUnavailable(Exception):
    """No key is configured, or the key a secret was encrypted with is gone."""


@lru_cache(maxsize=4)
def _load(path: str) -> dict[str, Fernet]:
    try:
        with open(path, encoding="ascii") as fh:
            lines = [line.strip() for line in fh if line.strip()]
        keys = {hashlib.sha256(line.encode()).hexdigest()[:16]: Fernet(line.encode()) for line in lines}
    except (OSError, ValueError) as exc:  # the content is never put into the message
        raise SecondFactorUnavailable(f"MFA_SECRET_KEY_FILE cannot be used ({type(exc).__name__})") from None
    if not keys:
        raise SecondFactorUnavailable("MFA_SECRET_KEY_FILE holds no key")
    return keys


def keys() -> dict[str, Fernet]:
    path = settings.MFA_SECRET_KEY_FILE.strip()
    if not path:
        raise SecondFactorUnavailable("second factor is not configured (MFA_SECRET_KEY_FILE)")
    return _load(path)


def encrypt(secret: str) -> tuple[bytes, str]:
    key_id, fernet = next(iter(keys().items()))
    return fernet.encrypt(secret.encode()), key_id


def decrypt(blob: bytes, key_id: str) -> str:
    fernet = keys().get(key_id)
    if fernet is None:
        raise SecondFactorUnavailable("the key for this secret is not configured")
    try:
        return fernet.decrypt(blob).decode()
    except InvalidToken:
        raise SecondFactorUnavailable("the stored secret cannot be read") from None
