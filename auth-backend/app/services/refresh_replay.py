"""The short-lived copy of a rotation's result, for a refresh token presented again moments later.

The pair is sealed with AES-GCM under a key derived (HKDF-SHA256) from the OLD refresh token and bound to its row id. The database
alone cannot open it: whoever reads the row without the old token learns nothing. A wrong token fails authentication and is treated
as no copy at all. Nothing here is logged.
"""
from __future__ import annotations

import json
import os
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_INFO = b"blumax-auth refresh replay v1"


def _key(old_refresh_token: str, row_id: uuid.UUID) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=row_id.bytes, info=_INFO).derive(old_refresh_token.encode())


def seal(old_refresh_token: str, row_id: uuid.UUID, access_token: str, refresh_token: str) -> bytes:
    nonce = os.urandom(12)
    body = json.dumps({"a": access_token, "r": refresh_token}).encode()
    return nonce + AESGCM(_key(old_refresh_token, row_id)).encrypt(nonce, body, row_id.bytes)


def open_sealed(old_refresh_token: str, row_id: uuid.UUID, blob: bytes) -> tuple[str, str] | None:
    try:
        body = AESGCM(_key(old_refresh_token, row_id)).decrypt(blob[:12], blob[12:], row_id.bytes)
    except (InvalidTag, ValueError):
        return None
    data = json.loads(body)
    return data["a"], data["r"]
