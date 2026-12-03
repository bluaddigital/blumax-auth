"""The signing key can come from a mounted secret file (JWT_PRIVATE_KEY_FILE, owner decision 29 Nov, note 46)."""
from __future__ import annotations

import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core import keys
from app.core.config import settings


def _pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


@pytest.fixture
def production(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY", "")
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", "")
    monkeypatch.setattr(settings, "JWT_PREVIOUS_PUBLIC_KEY", "")


def test_the_key_file_signs(production, monkeypatch, tmp_path):
    pem = _pem()
    f = tmp_path / "auth_jwt_private_key"
    f.write_text(pem)
    os.chmod(f, 0o400)
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", str(f))
    built = keys._build()
    expected = serialization.load_pem_private_key(pem.encode(), password=None).public_key().public_numbers()
    assert built.public_key.public_numbers() == expected


def test_the_inline_key_still_works(production, monkeypatch):
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY", _pem())
    assert keys._build().kid


def test_both_set_is_refused(production, monkeypatch, tmp_path):
    f = tmp_path / "k"
    f.write_text(_pem())
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY", _pem())
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", str(f))
    with pytest.raises(RuntimeError, match="not both"):
        keys._build()


@pytest.mark.parametrize("content", [None, "", "  \n"])
def test_missing_or_empty_file_is_refused_without_falling_back(production, monkeypatch, tmp_path, content):
    f = tmp_path / "k"
    if content is not None:
        f.write_text(content)
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", str(f))
    with pytest.raises(RuntimeError, match="REFUSED"):
        keys._build()


def test_production_with_no_key_is_refused(production):
    with pytest.raises(RuntimeError, match="must be set in production"):
        keys._build()


def test_the_error_never_contains_the_key(production, monkeypatch, tmp_path):
    f = tmp_path / "k"
    f.write_text("-----BEGIN PRIVATE KEY-----\nnot-a-real-key-SECRETMATERIAL\n-----END PRIVATE KEY-----\n")
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", str(f))
    with pytest.raises(Exception) as exc:
        keys._build()
    assert "SECRETMATERIAL" not in str(exc.value)
