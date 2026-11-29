"""Production refuses development or short values for Core's user-sync and token-mint keys (identity audit 28 Nov)."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import Settings

BASE = {"DATABASE_URL": "postgresql+asyncpg://u:p@h/db", "REDIS_URL": "redis://h:6379/0"}
STRONG_SYNC, STRONG_MINT = "s" * 40, "m" * 40


def _settings(**over):
    return Settings(_env_file=None, **{**BASE, **over})


def test_production_with_the_development_defaults_is_refused():
    with pytest.raises(ValidationError) as exc:
        _settings(ENVIRONMENT="production")
    text = str(exc.value)
    assert "CORE_USER_SYNC_SERVICE_KEY" in text and "CORE_TOKEN_MINT_SERVICE_KEY" in text
    assert "change-me" not in text            # the value itself is never echoed


@pytest.mark.parametrize("over", [{"CORE_USER_SYNC_SERVICE_KEY": STRONG_SYNC},
                                  {"CORE_TOKEN_MINT_SERVICE_KEY": STRONG_MINT},
                                  {"CORE_USER_SYNC_SERVICE_KEY": STRONG_SYNC, "CORE_TOKEN_MINT_SERVICE_KEY": "short"}])
def test_one_weak_key_is_enough_to_refuse(over):
    with pytest.raises(ValidationError):
        _settings(ENVIRONMENT="production", **over)


def test_production_with_real_keys_starts():
    s = _settings(ENVIRONMENT="production", CORE_USER_SYNC_SERVICE_KEY=STRONG_SYNC, CORE_TOKEN_MINT_SERVICE_KEY=STRONG_MINT)
    assert s.is_production


def test_development_keeps_its_defaults():
    assert not _settings(ENVIRONMENT="development").is_production


def test_the_refusal_never_contains_other_settings():
    """Pydantic would append input_value={...} with the head and tail of every setting (review 29 Nov)."""
    with pytest.raises(ValidationError) as exc:
        _settings(ENVIRONMENT="production", DATABASE_URL="postgresql+asyncpg://u:DBSECRETMARKER@h/db",
                  REDIS_URL="redis://:REDISSECRETMARKER@h:6379/0",
                  JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\nPRIVKEYMATERIAL\n-----END PRIVATE KEY-----")
    text = str(exc.value)
    assert "REFUSED in production" in text
    for marker in ("DBSECRETMARKER", "REDISSECRETMARKER", "PRIVKEYMATERIAL", "input_value"):
        assert marker not in text, marker
