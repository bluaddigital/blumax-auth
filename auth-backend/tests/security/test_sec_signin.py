"""Sign-in attacks: lockout and throttling, user enumeration, timing structure, password policy and hashing parameters,
second-factor bypass attempts. Scope (1) of the review."""
from __future__ import annotations

import time

import pyotp
import pytest
from sqlalchemy import select

from app.core.config import settings
from app.models.user import User
from sec_helpers import PW, bearer, login, make_user, signed_in


# ── lockout / throttling ────────────────────────────────────────────────────────────────────────────────────

async def test_account_is_locked_after_repeated_failures_even_for_the_right_password(client, test_user, no_address_limit):
    for _ in range(settings.LOGIN_ACCOUNT_FAILURE_LIMIT):
        assert (await login(client, "alice", "wrong-password-xx")).status_code == 401
    assert (await login(client, "alice", PW)).status_code == 429


async def test_lockout_holds_whichever_login_name_or_case_is_typed(client, test_user, no_address_limit):
    names = ["alice", "ALICE", " alice ", "alice@example.test", "Alice@Example.test"]
    for i in range(settings.LOGIN_ACCOUNT_FAILURE_LIMIT):
        await login(client, names[i % len(names)], "wrong-password-xx")
    for n in names:
        assert (await login(client, n, PW)).status_code == 429, n


async def test_unknown_names_are_throttled_exactly_like_real_ones(client, test_user, no_address_limit):
    for _ in range(settings.LOGIN_ACCOUNT_FAILURE_LIMIT):
        await login(client, "nobody-here", "wrong-password-xx")
    r = await login(client, "nobody-here", "wrong-password-xx")
    assert r.status_code == 429 and r.json()["detail"] == "Too many login attempts"


async def test_per_address_limit_stops_password_spraying(client, test_user):
    codes = [(await login(client, f"user{i}", "wrong-password-xx")).status_code for i in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]


async def test_a_successful_login_clears_the_failure_counter(client, test_user, no_address_limit):
    for _ in range(settings.LOGIN_ACCOUNT_FAILURE_LIMIT - 1):
        await login(client, "alice", "wrong-password-xx")
    assert (await login(client, "alice", PW)).status_code == 200
    assert (await login(client, "alice", "wrong-password-xx")).status_code == 401  # counter restarted


# ── enumeration ───────────────────────────────────────────────────────────────────────────────────────────

async def test_unknown_user_and_wrong_password_are_indistinguishable(client, test_user, no_address_limit):
    a = await login(client, "alice", "wrong-password-xx")
    b = await login(client, "no-such-user", "wrong-password-xx")
    assert (a.status_code, a.json(), dict(a.headers).keys() - {"date"}) == (b.status_code, b.json(), dict(b.headers).keys() - {"date"})


async def test_deactivated_account_with_wrong_password_looks_like_an_unknown_one(client, db_session, test_user, no_address_limit):
    test_user.is_active = False
    await db_session.commit()
    a = await login(client, "alice", "wrong-password-xx")
    b = await login(client, "no-such-user", "wrong-password-xx")
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


async def test_unknown_user_still_pays_for_one_password_hash_check(client, test_user, no_address_limit, monkeypatch):
    """The timing side channel of 'no such user' is closed structurally: one verify per attempt, real hash or dummy."""
    from app.core import security

    calls: list[bool] = []
    real = security.verify_password

    def spy(raw, hashed):
        calls.append(True)
        return real(raw, hashed)

    monkeypatch.setattr(security, "verify_password", spy)
    await login(client, "no-such-user", "wrong-password-xx")
    await login(client, "alice", "wrong-password-xx")
    assert len(calls) == 2


async def test_failed_logins_are_audited_without_the_typed_name(client, db_session, test_user, no_address_limit):
    from app.models.security_event import SecurityEvent

    await login(client, "Secret.Typed.Name", "wrong-password-xx")
    rows = (await db_session.execute(select(SecurityEvent).where(SecurityEvent.event_type == "sign_in"))).scalars().all()
    assert rows and all("secret.typed.name" not in str(r.details).lower() for r in rows)
    assert rows[0].details.get("name_digest")


@pytest.mark.xfail(strict=True, reason="finding SR-18: the typed login name is written to the application log in clear")
async def test_failed_login_does_not_log_the_typed_name(client, test_user, no_address_limit):
    from structlog.testing import capture_logs

    with capture_logs() as logs:
        await login(client, "typed-by-mistake-as-username", "wrong-password-xx")
    assert "typed-by-mistake-as-username" not in str(logs)


# ── input handling ────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.xfail(strict=True, reason="finding SR-19: a password over 4096 characters makes passlib raise and /auth/login answers 500")
async def test_oversized_password_is_refused_cleanly_not_with_a_server_error(client, test_user, no_address_limit):
    try:
        r = await login(client, "alice", "A" * 5000)
    except Exception:  # an unhandled error inside the app surfaces here: that IS the 500
        pytest.fail("server error")
    assert r.status_code in (401, 422)


@pytest.mark.xfail(strict=True, reason="finding SR-19: a NUL byte in the login name reaches Postgres and /auth/login answers 500")
async def test_nul_byte_in_the_login_name_is_refused_cleanly_not_with_a_server_error(client, test_user, no_address_limit):
    try:
        r = await login(client, "alice\x00", PW)
    except Exception:
        pytest.fail("server error")
    assert r.status_code in (401, 422)


async def test_sql_metacharacters_in_the_login_name_are_inert(client, test_user, no_address_limit):
    for name in ("alice' OR '1'='1", "alice'; DROP TABLE users;--", "%", "_lice", "alice%"):
        r = await login(client, name, PW)
        assert r.status_code == 401, name
    assert (await login(client, "alice", PW)).status_code == 200


# ── password hashing parameters and policy ────────────────────────────────────────────────────────────────

def test_default_hash_is_bcrypt_with_at_least_twelve_rounds():
    from app.core.security import hash_password

    h = hash_password("a-long-enough-passphrase")
    assert h.startswith("$2b$") and int(h.split("$")[2]) >= 12


def test_argon2id_parameters_meet_the_owasp_baseline(monkeypatch):
    from app.core.security import hash_password

    monkeypatch.setattr(settings, "PASSWORD_HASH_SCHEME", "argon2id")
    h = hash_password("a-long-enough-passphrase")
    assert h.startswith("$argon2id$") and "m=19456,t=2,p=1" in h


def test_hashes_are_salted():
    from app.core.security import hash_password

    assert hash_password("same-passphrase-1") != hash_password("same-passphrase-1")


async def test_tenant_accounts_need_fifteen_characters_without_a_second_factor(client, db_session, mode_on, no_address_limit):
    from app.models.tenant_membership import TenantMembership  # noqa: F401

    await make_user(db_session, identifier="t@example.test", username="tenant.user", tenant_id=__import__("sec_helpers").APOLLO)
    _h, access, _r = await signed_in(client, "tenant.user")
    r = await client.post("/auth/change-password", headers=bearer(access),
                          json={"current_password": PW, "new_password": "short-pass-1"})
    assert r.status_code == 400


@pytest.mark.xfail(strict=True, reason="finding SR-05: no common/breached-password list is shipped or enabled by default")
async def test_a_well_known_password_is_refused_for_a_tenant_account(client, db_session, mode_on, no_address_limit):
    await make_user(db_session, identifier="t@example.test", username="tenant.user", tenant_id=__import__("sec_helpers").APOLLO)
    _h, access, _r = await signed_in(client, "tenant.user")
    r = await client.post("/auth/change-password", headers=bearer(access),
                          json={"current_password": PW, "new_password": "password1234567"})
    assert r.status_code == 400


@pytest.mark.xfail(strict=True, reason="finding SR-05: legacy global accounts accept any 8-character password, even 'password'")
async def test_global_accounts_do_not_accept_the_word_password(client, test_user, no_address_limit):
    _h, access, _r = await signed_in(client)
    r = await client.post("/auth/change-password", headers=bearer(access),
                          json={"current_password": PW, "new_password": "password"})
    assert r.status_code == 400


@pytest.mark.xfail(strict=True, reason="finding SR-06: global accounts may set a password longer than bcrypt's 72 bytes, silently truncated")
async def test_password_longer_than_the_bcrypt_limit_is_not_silently_truncated(client, test_user, no_address_limit):
    _h, access, _r = await signed_in(client)
    long_pw = "x7Qm-" * 20  # 100 bytes
    r = await client.post("/auth/change-password", headers=bearer(access),
                          json={"current_password": PW, "new_password": long_pw})
    if r.status_code == 400:
        return  # refused up front: the control exists
    # accepted: then the truncated prefix must NOT sign in as the same password
    assert (await login(client, "alice", long_pw[:72])).status_code == 401


# ── second factor ─────────────────────────────────────────────────────────────────────────────────────────

async def _enrol(client, headers, password=PW):
    r = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": password})
    assert r.status_code == 201, r.text
    secret = r.json()["secret"]
    r2 = await client.post("/auth/mfa/totp/confirm", headers=headers,
                           json={"factor_id": r.json()["factor_id"], "code": pyotp.TOTP(secret).now()})
    assert r2.status_code == 200, r2.text
    return secret, r2.json()["recovery_codes"]


def _next_code(secret):
    return pyotp.TOTP(secret).at(int(time.time()) + 30)


async def _challenge(client, who="alice"):
    r = await login(client, who)
    assert r.status_code == 403 and r.json()["detail"]["error_code"] == "SECOND_FACTOR_REQUIRED"
    return r.json()["detail"]["challenge"]


async def test_enrolling_a_second_factor_needs_the_password_not_only_a_session(client, test_user, mfa_key, no_address_limit):
    headers, _a, _r = await signed_in(client)
    r = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": "not-the-password"})
    assert r.status_code == 400


async def test_a_totp_code_cannot_be_replayed(client, test_user, mfa_key, no_address_limit):
    headers, _a, _r = await signed_in(client)
    secret, _codes = await _enrol(client, headers)
    code = _next_code(secret)
    assert (await client.post("/auth/login/mfa", json={"challenge": await _challenge(client), "code": code})).status_code == 200
    again = await client.post("/auth/login/mfa", json={"challenge": await _challenge(client), "code": code})
    assert again.status_code == 401


async def test_a_challenge_works_once(client, test_user, mfa_key, no_address_limit):
    headers, _a, _r = await signed_in(client)
    secret, _codes = await _enrol(client, headers)
    challenge = await _challenge(client)
    assert (await client.post("/auth/login/mfa", json={"challenge": challenge, "code": _next_code(secret)})).status_code == 200
    r = await client.post("/auth/login/mfa", json={"challenge": challenge, "code": pyotp.TOTP(secret).at(int(time.time()) + 60)})
    assert r.status_code == 401


async def test_a_challenge_allows_only_five_wrong_codes(client, test_user, mfa_key, no_address_limit):
    headers, _a, _r = await signed_in(client)
    secret, _codes = await _enrol(client, headers)
    challenge = await _challenge(client)
    for _ in range(settings.MFA_CHALLENGE_MAX_ATTEMPTS):
        assert (await client.post("/auth/login/mfa", json={"challenge": challenge, "code": "000000"})).status_code == 401
    # the sixth try is refused even with the right code, and the challenge is gone
    r = await client.post("/auth/login/mfa", json={"challenge": challenge, "code": _next_code(secret)})
    assert r.status_code in (401, 429)


async def test_wrong_codes_across_fresh_challenges_still_lock_the_account(client, test_user, mfa_key, no_address_limit):
    headers, _a, _r = await signed_in(client)
    secret, _codes = await _enrol(client, headers)
    statuses = []
    for _ in range(settings.LOGIN_ACCOUNT_FAILURE_LIMIT + 2):
        challenge = await _challenge_or_none(client)
        if challenge is None:
            statuses.append(429)
            continue
        statuses.append((await client.post("/auth/login/mfa", json={"challenge": challenge, "code": "000000"})).status_code)
    assert 429 in statuses
    # once locked, the genuine code does not help either
    ch = await _challenge_or_none(client)
    if ch is not None:
        r = await client.post("/auth/login/mfa", json={"challenge": ch, "code": _next_code(secret)})
        assert r.status_code == 429


async def _challenge_or_none(client):
    r = await login(client, "alice")
    return r.json()["detail"]["challenge"] if r.status_code == 403 else None


async def test_a_challenge_guess_is_refused(client, test_user, mfa_key, no_address_limit):
    r = await client.post("/auth/login/mfa", json={"challenge": "A" * 43, "code": "123456"})
    assert r.status_code == 401


async def test_a_recovery_code_works_once(client, test_user, mfa_key, no_address_limit):
    headers, _a, _r = await signed_in(client)
    _secret, codes = await _enrol(client, headers)
    first = await client.post("/auth/login/mfa", json={"challenge": await _challenge(client), "recovery_code": codes[0]})
    assert first.status_code == 200
    second = await client.post("/auth/login/mfa", json={"challenge": await _challenge(client), "recovery_code": codes[0]})
    assert second.status_code == 401


async def test_password_alone_never_signs_in_an_account_with_a_second_factor(client, test_user, mfa_key, no_address_limit):
    headers, _a, _r = await signed_in(client)
    await _enrol(client, headers)
    r = await login(client)
    assert r.status_code == 403 and "access_token" not in r.text


async def test_an_account_that_must_have_a_second_factor_gets_no_token_without_one(client, db_session, mfa_key, no_address_limit):
    await make_user(db_session, identifier="boss@example.test", username="boss", second_factor_required=True)
    r = await login(client, "boss")
    assert r.status_code == 403 and r.json()["detail"]["error_code"] == "SECOND_FACTOR_ENROLMENT_REQUIRED"
    assert "access_token" not in r.text


async def test_owner_cannot_remove_a_second_factor_the_account_must_have(client, db_session, mfa_key, no_address_limit):
    user = await make_user(db_session, identifier="boss@example.test", username="boss", second_factor_required=True)
    user.second_factor_required = False
    await db_session.commit()
    headers, _a, _r = await signed_in(client, "boss")
    secret, _codes = await _enrol(client, headers)
    user.second_factor_required = True
    await db_session.commit()
    r = await client.post("/auth/mfa/remove", headers=headers, json={"current_password": PW, "code": _next_code(secret)})
    assert r.status_code == 409


async def test_removing_the_second_factor_needs_password_and_code(client, test_user, mfa_key, no_address_limit):
    headers, _a, _r = await signed_in(client)
    secret, _codes = await _enrol(client, headers)
    assert (await client.post("/auth/mfa/remove", headers=headers, json={"current_password": "wrong-password-xx", "code": _next_code(secret)})).status_code == 400
    assert (await client.post("/auth/mfa/remove", headers=headers, json={"current_password": PW, "code": "000000"})).status_code == 400
    assert (await client.post("/auth/mfa/remove", headers=headers, json={"current_password": PW, "code": _next_code(secret)})).status_code == 204


async def test_core_minted_sessions_cannot_walk_round_a_second_factor(client, test_user, db_session, mfa_key, no_address_limit):
    headers, _a, _r = await signed_in(client)
    await _enrol(client, headers)
    r = await client.post("/internal/tokens/mint-for-verified-identity",
                          headers={"X-Blumax-Auth-Token-Mint-Key": settings.CORE_TOKEN_MINT_SERVICE_KEY},
                          json={"user_id": str(test_user.id)})
    assert r.status_code == 422 and "access_token" not in r.text


async def test_second_factor_changes_are_rate_limited_per_account(client, test_user, mfa_key, monkeypatch, no_address_limit):
    from app.core import rate_limit  # the per-account limiter is key-specific; address limit is lifted above

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 5)
    headers, _a, _r = await signed_in(client)
    codes = [(await client.post("/auth/mfa/totp", headers=headers, json={"current_password": "wrong-password-xx"})).status_code for _ in range(8)]
    assert 429 in codes


async def test_password_change_is_refused_for_a_wrong_current_password_and_counts_nothing_else(client, test_user, no_address_limit):
    headers, _a, _r = await signed_in(client)
    r = await client.post("/auth/change-password", headers=headers,
                          json={"current_password": "wrong-password-xx", "new_password": "a-brand-new-passphrase-1"})
    assert r.status_code == 400
    assert (await login(client, "alice", PW)).status_code == 200
