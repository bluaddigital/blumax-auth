"""Secret files: a missing, unreadable or empty key file must stop the service, never fall back to another key."""
import os

import pytest

from app.core import keys as keys_module
from app.core.config import settings


@pytest.fixture(autouse=True)
def _no_inline_key(monkeypatch):
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY", "")


def test_missing_signing_key_file_refuses_to_start(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", str(tmp_path / "absent.pem"))
    with pytest.raises(RuntimeError, match="cannot be read"):
        keys_module._configured_private_pem()


def test_empty_signing_key_file_refuses_to_start(monkeypatch, tmp_path):
    pem = tmp_path / "empty.pem"
    pem.write_text("  \n")
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", str(pem))
    with pytest.raises(RuntimeError, match="is empty"):
        keys_module._configured_private_pem()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file, so permission denial cannot be shown")
def test_unreadable_signing_key_file_refuses_to_start(monkeypatch, tmp_path):
    pem = tmp_path / "locked.pem"
    pem.write_text("x")
    pem.chmod(0)
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", str(pem))
    with pytest.raises(RuntimeError, match="cannot be read"):
        keys_module._configured_private_pem()


def test_error_text_never_contains_the_key_content(monkeypatch, tmp_path):
    pem = tmp_path / "dir_instead"
    pem.mkdir()
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", str(pem))
    with pytest.raises(RuntimeError) as err:
        keys_module._configured_private_pem()
    assert "BEGIN" not in str(err.value)


def test_production_without_any_signing_key_refuses_to_start(monkeypatch):
    monkeypatch.setattr(settings, "JWT_PRIVATE_KEY_FILE", "")
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    keys_module.signing_keys.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="REFUSED"):
            keys_module._build()
    finally:
        keys_module.signing_keys.cache_clear()
