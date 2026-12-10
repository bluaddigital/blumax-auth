"""Password recovery and e-mail verification: code entropy, single use, lifetime, storage, enumeration, rate limits, what leaves
the service outside development, and MAIL_PROVIDER=none. Scope (3) of the review."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest
from structlog.testing import capture_logs

from app.core import mailer
from app.core.config import settings
from sec_helpers import PW, bearer, login, make_user, signed_in

URL = "/auth/password-reset/request"
CONFIRM = "/auth/password-reset/confirm"
NEW_PW = "a-fresh-recovery-passphrase-7"


@pytest.fixture(autouse=True)
def _mail(monkeypatch, no_address_limit):
    monkeypatch.setattr(settings, "MAIL_PROVIDER", "memory")
    mailer.memory_mailer().sent.clear()
    yield mailer.memory_mailer()
    mailer.memory_mailer().sent.clear()


async def _verified(db, **kw):
    user = await make_user(db, **kw)
    user.email_verified_at = datetime.now(UTC)
    await db.commit()
    return user


def _code_of(mail) -> str:
    return mail.text.split("Your reset code: ")[1].split()[0]


async def _request(client, who="alice", **headers):
    return await client.post(URL, json={"identifier": who}, headers=headers)


async def test_reset_code_is_mailed_never_returned(client, db_session, _mail):
    await _verified(db_session)
    r = await _request(client)
    assert r.status_code == 202 and set(r.json()) == {"detail"}
    assert len(_mail.sent) == 1 and _mail.sent[0].to == "alice@example.test"


async def test_reset_code_has_at_least_256_bits_and_is_not_guessable(client, db_session, _mail):
    await _verified(db_session)
    await _request(client)
    code = _code_of(_mail.sent[0])
    assert len(code) >= 43  # token_urlsafe(32)


async def test_reset_code_is_stored_only_as_a_hash_with_a_lifetime(client, db_session, _mail, _fresh_redis_per_test):
    await _verified(db_session)
    await _request(client)
    code = _code_of(_mail.sent[0])
    keys = await _fresh_redis_per_test.keys("password_reset_code:*")
    assert len(keys) == 1 and code not in keys[0]
    assert 0 < await _fresh_redis_per_test.ttl(keys[0]) <= settings.PASSWORD_RESET_TTL_SECONDS <= 900
    assert code not in str(await _fresh_redis_per_test.mget(keys))


async def test_reset_code_works_once_and_ends_every_session(client, db_session, _mail):
    await _verified(db_session)
    _h, access, refresh = await signed_in(client)
    await _request(client)
    code = _code_of(_mail.sent[0])
    assert (await client.post(CONFIRM, json={"reset_code": code, "new_password": NEW_PW})).status_code == 204
    assert (await client.post(CONFIRM, json={"reset_code": code, "new_password": NEW_PW + "x"})).status_code == 400
    assert (await client.get("/auth/me", headers=bearer(access))).status_code == 401
    assert (await client.post("/auth/refresh", json={"refresh_token": refresh})).status_code == 401
    assert (await login(client, "alice", PW)).status_code == 401
    assert (await login(client, "alice", NEW_PW)).status_code == 200


async def test_a_refused_new_password_does_not_burn_the_code(client, db_session, _mail):
    await _verified(db_session)
    await _request(client)
    code = _code_of(_mail.sent[0])
    assert (await client.post(CONFIRM, json={"reset_code": code, "new_password": "short"})).status_code == 400
    assert (await client.post(CONFIRM, json={"reset_code": code, "new_password": NEW_PW})).status_code == 204


async def test_guessed_and_malformed_codes_are_refused(client, db_session):
    await _verified(db_session)
    for code in ("A" * 43, "", "../../x", "' OR 1=1 --", "x" * 5000):
        assert (await client.post(CONFIRM, json={"reset_code": code, "new_password": NEW_PW})).status_code == 400


async def test_a_reset_code_cannot_be_used_as_an_email_verification_code_or_the_reverse(client, db_session, _mail):
    user = await make_user(db_session)
    headers, _a, _r = await signed_in(client)
    await client.post("/auth/email/verification", headers=headers)
    verify_code = _mail.sent[-1].text.split("Your confirmation code: ")[1].split()[0]
    assert (await client.post(CONFIRM, json={"reset_code": verify_code, "new_password": NEW_PW})).status_code == 400
    user.email_verified_at = datetime.now(UTC)
    await db_session.commit()
    await _request(client)
    reset_code = _code_of(_mail.sent[-1])
    assert (await client.post("/auth/email/verification/confirm", json={"code": reset_code})).status_code == 400


async def test_request_answers_identically_for_every_kind_of_identifier(client, db_session, _mail):
    await _verified(db_session)
    await make_user(db_session, identifier="unverified@example.test", username="unverified")
    gone = await _verified(db_session, identifier="gone@example.test", username="gone")
    gone.is_active = False
    await db_session.commit()
    answers = []
    for who in ("alice", "unverified", "gone", "no-such-user", "ALICE"):
        r = await _request(client, who)
        answers.append((r.status_code, r.json()))
    assert len(set(map(str, answers))) == 1
    assert len(_mail.sent) == 2  # alice, ALICE only


async def test_unverified_address_gets_no_code_and_nothing_is_minted(client, db_session, _mail, _fresh_redis_per_test):
    await make_user(db_session)
    r = await _request(client)
    assert r.status_code == 202 and not _mail.sent
    assert await _fresh_redis_per_test.keys("password_reset_code:*") == []


async def test_without_a_mail_provider_no_code_is_minted_and_none_is_returned(client, db_session, monkeypatch, _fresh_redis_per_test):
    monkeypatch.setattr(settings, "MAIL_PROVIDER", "none")
    await _verified(db_session)
    r = await _request(client)
    assert r.status_code == 202 and set(r.json()) == {"detail"}
    assert await _fresh_redis_per_test.keys("password_reset_code:*") == []


async def test_reveal_key_header_is_ignored_without_the_right_value(client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "MAIL_PROVIDER", "none")
    await make_user(db_session)
    for headers in ({}, {"X-Dev-Tooling-Reveal-Key": "wrong"}, {"X-Dev-Tooling-Reveal-Key": ""}):
        assert "dev_reset_code" not in (await _request(client, **headers)).json()


async def test_reveal_key_never_reveals_a_code_in_production(client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "MAIL_PROVIDER", "none")
    await make_user(db_session)
    r = await _request(client, **{"X-Dev-Tooling-Reveal-Key": settings.DEV_TOOLING_RESET_CODE_REVEAL_KEY})
    assert "dev_reset_code" not in r.json()


async def test_request_is_limited_per_address(client, db_session, monkeypatch):
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 10)
    codes = [(await _request(client, f"u{i}")).status_code for i in range(12)]
    assert codes[:10] == [202] * 10 and codes[10:] == [429, 429]


@pytest.mark.xfail(strict=True, reason="finding SR-13: no per-account or per-address limit on recovery mail; many source addresses can flood one inbox")
async def test_one_inbox_cannot_be_flooded_from_many_addresses(client_from, db_session, _mail):
    await _verified(db_session)
    for n in range(25):
        await _request(client_from(f"10.9.0.{n + 1}"))
    assert len(_mail.sent) <= 5


async def test_email_verification_requires_a_session_and_a_single_use_code(client, db_session, _mail):
    await make_user(db_session)
    assert (await client.post("/auth/email/verification")).status_code == 401
    headers, _a, _r = await signed_in(client)
    assert (await client.post("/auth/email/verification", headers=headers)).status_code == 202
    code = _mail.sent[-1].text.split("Your confirmation code: ")[1].split()[0]
    assert (await client.post("/auth/email/verification/confirm", json={"code": code})).status_code == 204
    assert (await client.post("/auth/email/verification/confirm", json={"code": code})).status_code == 400


async def test_email_verification_cannot_target_another_account(client, db_session, _mail):
    """The code goes to the signed-in account's OWN address; there is no parameter to name another one."""
    await make_user(db_session)
    await make_user(db_session, identifier="victim@example.test", username="victim")
    headers, _a, _r = await signed_in(client, "alice")
    r = await client.post("/auth/email/verification", headers=headers, json={"identifier": "victim@example.test", "user_id": "x"})
    assert r.status_code == 202 and [m.to for m in _mail.sent] == ["alice@example.test"]


async def test_mail_failure_does_not_leak_the_message_into_logs(client, db_session, _mail):
    await _verified(db_session)
    _mail.fail_with = RuntimeError("smtp down")
    try:
        with capture_logs() as logs:
            r = await _request(client)
    finally:
        _mail.fail_with = None
    assert r.status_code == 202
    assert "Your reset code" not in str(logs)


async def test_logs_of_a_complete_recovery_hold_no_code_and_no_password(client, db_session, _mail):
    await _verified(db_session)
    with capture_logs() as logs:
        await _request(client)
        code = _code_of(_mail.sent[0])
        await client.post(CONFIRM, json={"reset_code": code, "new_password": NEW_PW})
        await login(client, "alice", NEW_PW)
    text = str(logs)
    assert code not in text and NEW_PW not in text and PW not in text


@pytest.mark.xfail(strict=True, reason="finding SR-14: email_verified_at survives a changed identifier, so recovery mail goes to a never-verified address")
async def test_changing_the_address_through_core_sync_clears_its_verification(db_session):
    from app.core.security import hash_password
    from app.services.user_sync_service import sync_user_from_core

    user = await _verified(db_session)
    await sync_user_from_core(
        db_session, user_id=user.id, identifier="attacker-chosen@example.test", username="alice",
        hashed_password=user.hashed_password, is_active=True,
    )
    await db_session.refresh(user)
    assert user.identifier == "attacker-chosen@example.test"
    assert user.email_verified_at is None
