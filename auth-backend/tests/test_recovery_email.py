"""Password recovery by verified e-mail, and proving control of the address (migration 015)."""
from __future__ import annotations

import hashlib
import re

import pytest
from sqlalchemy import select

from app.core import mailer as mailer_module
from app.core.config import settings
from app.core.mailer import memory_mailer
from app.core.security import verify_password_constant_time
from app.models.user import User
from test_foundations import (  # noqa: F401 -- fixtures and helpers shared with the tenant tests
    APOLLO,
    APOLLO_PW,
    YASHODA,
    YASHODA_PW,
    _login,
    _member,
    control,
    mode_on,
    no_address_limit,
)

SAME = "If the identifier exists, a reset code has been issued."


@pytest.fixture(autouse=True)
def mail(monkeypatch):
    monkeypatch.setattr(settings, "MAIL_PROVIDER", "memory")
    monkeypatch.setattr(settings, "MAIL_FROM", "no-reply@blumax.test")
    memory_mailer().sent.clear()
    memory_mailer().fail_with = None
    yield memory_mailer()
    memory_mailer().sent.clear()
    memory_mailer().fail_with = None


async def _verify(db, user_id):
    from datetime import UTC, datetime

    user = await db.get(User, user_id if not isinstance(user_id, str) else __import__("uuid").UUID(user_id))
    user.email_verified_at = datetime.now(UTC)
    await db.commit()


def _code(mail) -> str:
    m = re.search(r"code: (\S+)", mail.text)
    assert m, mail.text
    return m.group(1)


async def _redis_keys(redis, prefix):
    return [k async for k in redis.scan_iter(match=f"{prefix}:*")]


# -- recovery -----------------------------------------------------------------------------

async def test_a_verified_account_gets_the_code_by_mail_and_the_api_never_shows_it(
    client, test_user, db_session, mail,
):
    await _verify(db_session, test_user.id)
    r = await client.post("/auth/password-reset/request", json={"identifier": "alice"})
    assert r.status_code == 202 and r.json() == {"detail": SAME}
    assert len(mail.sent) == 1 and mail.sent[0].to == "alice@example.test"
    code = _code(mail.sent[0])
    done = await client.post("/auth/password-reset/confirm", json={"reset_code": code, "new_password": "reset-password-123"})
    assert done.status_code == 204
    await db_session.refresh(test_user)
    assert verify_password_constant_time("reset-password-123", test_user.hashed_password)


async def test_an_unverified_account_gets_no_code_and_the_answer_is_the_same(client, test_user, db_session, mail):
    unverified = await client.post("/auth/password-reset/request", json={"identifier": "alice"})
    unknown = await client.post("/auth/password-reset/request", json={"identifier": "nobody"})
    assert unverified.status_code == unknown.status_code == 202
    assert unverified.json() == unknown.json() == {"detail": SAME}
    assert mail.sent == []


async def test_no_mail_provider_means_no_code_is_minted(client, test_user, db_session, monkeypatch, _fresh_redis_per_test):
    await _verify(db_session, test_user.id)
    monkeypatch.setattr(settings, "MAIL_PROVIDER", "none")
    r = await client.post("/auth/password-reset/request", json={"identifier": "alice"})
    assert r.status_code == 202 and r.json() == {"detail": SAME}
    assert await _redis_keys(_fresh_redis_per_test, "password_reset_code") == []


async def test_only_a_hash_of_the_code_is_stored(client, test_user, db_session, mail, _fresh_redis_per_test):
    await _verify(db_session, test_user.id)
    await client.post("/auth/password-reset/request", json={"identifier": "alice"})
    code = _code(mail.sent[0])
    keys = await _redis_keys(_fresh_redis_per_test, "password_reset_code")
    assert keys == [f"password_reset_code:{hashlib.sha256(code.encode()).hexdigest()}"]
    assert code not in keys[0]


async def test_production_never_returns_the_code_even_with_the_reveal_key(
    client, test_user, db_session, mail, monkeypatch,
):
    await _verify(db_session, test_user.id)
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "MAIL_PROVIDER", "smtp")
    monkeypatch.setattr(settings, "MAIL_SMTP_HOST", "smtp.invalid")
    monkeypatch.setattr(mailer_module.SmtpMailer, "send", lambda self, m: mail.send(m))
    r = await client.post(
        "/auth/password-reset/request", json={"identifier": "alice"},
        headers={"X-Dev-Tooling-Reveal-Key": settings.DEV_TOOLING_RESET_CODE_REVEAL_KEY},
    )
    assert r.status_code == 202 and r.json() == {"detail": SAME}
    assert len(mail.sent) == 1  # it travelled only by e-mail


async def test_a_mail_failure_changes_nothing_the_caller_can_see(client, test_user, db_session, mail):
    await _verify(db_session, test_user.id)
    mail.fail_with = OSError("down")
    r = await client.post("/auth/password-reset/request", json={"identifier": "alice"})
    assert r.status_code == 202 and r.json() == {"detail": SAME}
    assert mail.sent == []


async def test_a_shared_address_resets_only_the_account_the_username_names(client, control, db_session, mail):
    apollo = await _member(client, control, APOLLO, "apollo", APOLLO_PW)
    yashoda = await _member(client, control, YASHODA, "yashoda", YASHODA_PW)
    await _verify(db_session, apollo)
    await _verify(db_session, yashoda)
    r = await client.post("/auth/password-reset/request", json={"identifier": "ravi.apollo"})
    assert r.status_code == 202
    assert len(mail.sent) == 1 and mail.sent[0].to == "ravi@example.test"
    done = await client.post(
        "/auth/password-reset/confirm", json={"reset_code": _code(mail.sent[0]), "new_password": "a-new-apollo-password-1"},
    )
    assert done.status_code == 204
    assert (await _login(client, "ravi", "a-new-apollo-password-1", "apollo")).status_code == 200
    assert (await _login(client, "ravi", YASHODA_PW, "yashoda")).status_code == 200  # the other account is untouched
    # the address alone does not start recovery: the e-mail is not a login name
    mail.sent.clear()
    await client.post("/auth/password-reset/request", json={"identifier": "ravi@example.test"})
    assert mail.sent == []


# -- proving control of the address ----------------------------------------------------------

async def _token(client, password="correct-horse-battery-staple"):
    r = await client.post("/auth/login", json={"identifier": "alice", "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


async def test_the_verification_code_turns_recovery_on_and_works_once(client, test_user, db_session, mail):
    headers = await _token(client)
    assert test_user.email_verified_at is None
    r = await client.post("/auth/email/verification", headers=headers)
    assert r.status_code == 202 and len(mail.sent) == 1 and mail.sent[0].to == "alice@example.test"
    code = _code(mail.sent[0])
    assert (await client.post("/auth/email/verification/confirm", json={"code": code})).status_code == 204
    await db_session.refresh(test_user)
    assert test_user.email_verified_at is not None
    assert (await client.post("/auth/email/verification/confirm", json={"code": code})).status_code == 400
    mail.sent.clear()
    await client.post("/auth/password-reset/request", json={"identifier": "alice"})
    assert len(mail.sent) == 1  # recovery now reaches the verified address


async def test_verification_is_refused_when_there_is_nothing_to_verify_or_no_way_to_send(
    client, test_user, db_session, mail, monkeypatch,
):
    headers = await _token(client)
    monkeypatch.setattr(settings, "MAIL_PROVIDER", "none")
    assert (await client.post("/auth/email/verification", headers=headers)).status_code == 409
    monkeypatch.setattr(settings, "MAIL_PROVIDER", "memory")
    await _verify(db_session, test_user.id)
    assert (await client.post("/auth/email/verification", headers=headers)).status_code == 409
    assert mail.sent == []


async def test_a_wrong_or_foreign_code_verifies_nothing(client, test_user, db_session, mail):
    assert (await client.post("/auth/email/verification/confirm", json={"code": "nonsense"})).status_code == 400
    await db_session.refresh(test_user)
    assert test_user.email_verified_at is None


async def test_accepting_an_invitation_verifies_the_address_it_was_sent_to(client, control, db_session):
    user_id = await _member(client, control, APOLLO, "apollo", APOLLO_PW)
    user = (await db_session.execute(select(User).where(User.id == __import__("uuid").UUID(user_id)))).scalar_one()
    assert user.email_verified_at is not None


async def test_the_address_is_unverified_until_proved_and_the_migration_adds_one_nullable_column():
    column = User.__table__.c.email_verified_at
    assert column.nullable is True
