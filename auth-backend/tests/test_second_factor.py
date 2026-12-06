"""Phase 5: new-password rules, Argon2id alongside bcrypt, the authenticator-app second factor with recovery codes,
the sign-in routes that must not walk round it, and rotating a service account's secret.
"""
from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from cryptography.fernet import Fernet
from jose import jwt
from sqlalchemy import select, update

from app.core import mfa_keys
from app.core.config import settings
from app.core.password_rules import PasswordRejected, check_new_password
from app.core.security import hash_password, needs_rehash, verify_password
from app.models.mfa import MfaFactor, RecoveryCode
from app.models.refresh_token import RefreshToken
from app.models.security_event import SecurityEvent
from app.models.service_account import ServiceAccount
from app.models.session import AuthSession
from app.models.tenant_membership import TenantMembership
from app.models.user import User
from scripts.provision_service_account import replace_secret

PW = "correct-horse-battery-staple"
APOLLO = uuid.UUID("11111111-1111-4111-8111-111111111111")
YASHODA = uuid.UUID("22222222-2222-4222-8222-222222222222")


@pytest.fixture
def no_address_limit(monkeypatch):
    from app.core import rate_limit

    monkeypatch.setitem(rate_limit.check_rate_limit.__kwdefaults__, "max_attempts", 1000)


@pytest.fixture
def mfa_key(tmp_path, monkeypatch, no_address_limit):
    path = tmp_path / "mfa.key"
    path.write_text(Fernet.generate_key().decode() + "\n")
    monkeypatch.setattr(settings, "MFA_SECRET_KEY_FILE", str(path))
    return path


@pytest.fixture
def mode_on(monkeypatch):
    monkeypatch.setattr(settings, "TENANT_SCOPED_IDENTITY_MODE", "on")


def _member(user_id) -> TenantMembership:
    return TenantMembership(user_id=user_id, tenant_id=APOLLO, role_name="Nurse", facility_ids=[])


async def _login(client, who="alice@example.test", password=PW, **extra):
    return await client.post("/auth/login", json={"identifier": who, "password": password, **extra})


def _bearer(response) -> dict:
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


async def _enrol(client, headers, password=PW) -> tuple[str, list[str]]:
    r = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": password})
    assert r.status_code == 201, r.text
    secret = r.json()["secret"]
    r2 = await client.post(
        "/auth/mfa/totp/confirm", headers=headers,
        json={"factor_id": r.json()["factor_id"], "code": pyotp.TOTP(secret).now()},
    )
    assert r2.status_code == 200, r2.text
    return secret, r2.json()["recovery_codes"]


async def _enrolled(client) -> tuple[dict, str, list[str]]:
    first = await _login(client)
    assert first.status_code == 200, first.text
    headers = _bearer(first)
    secret, codes = await _enrol(client, headers)
    return headers, secret, codes


def _next_code(secret: str) -> str:
    """A code for the following time step: accepted (one step of clock difference) and not yet used."""
    return pyotp.TOTP(secret).at(int(time.time()) + 30)


def _wrong_code(secret: str) -> str:
    near = {pyotp.TOTP(secret).at(int(time.time()) + d) for d in (-60, -30, 0, 30, 60)}
    return next(c for c in ("000000", "111111", "222222", "333333", "444444", "555555") if c not in near)


async def _challenge(client, **extra) -> str:
    r = await _login(client, **extra)
    assert r.status_code == 403, r.text
    assert r.json()["detail"]["error_code"] == "SECOND_FACTOR_REQUIRED"
    return r.json()["detail"]["challenge"]


async def _second(client, challenge, **body):
    return await client.post("/auth/login/mfa", json={"challenge": challenge, **body})


async def _count(db, model, *where) -> int:
    return len((await db.execute(select(model).where(*where))).scalars().all())


# ---------------- new-password rules

def test_strict_rules():
    with pytest.raises(PasswordRejected, match="at least 15"):
        check_new_password("fourteen-chars", strict=True)
    check_new_password("fifteen-chars-x", strict=True)
    check_new_password("eight-ch", strict=True, has_second_factor=True)
    with pytest.raises(PasswordRejected, match="at least 8"):
        check_new_password("seven-c", strict=True, has_second_factor=True)
    with pytest.raises(PasswordRejected, match="easy to guess"):
        check_new_password("a" * 20, strict=True)
    with pytest.raises(PasswordRejected, match="easy to guess"):
        check_new_password("ravi.kumar-2026!!", strict=True, context=("ravi.kumar@example.test",))
    with pytest.raises(PasswordRejected, match="easy to guess"):
        check_new_password("BluMax@123456789", strict=True)
    # Only the whole word dressed up is refused, not a long password that happens to contain it.
    check_new_password("ravi plants seven lemon trees", strict=True, context=("ravi",))
    with pytest.raises(PasswordRejected, match="at most 72 bytes"):
        check_new_password("abcd" * 20, strict=True)


def test_blocklist_file(tmp_path, monkeypatch):
    listed = tmp_path / "blocked.txt"
    listed.write_text("Tr0ub4dor-and-three\n")
    monkeypatch.setattr(settings, "PASSWORD_BLOCKLIST_FILE", str(listed))
    with pytest.raises(PasswordRejected, match="easy to guess"):
        check_new_password("tr0ub4dor-and-three", strict=True)


def test_older_global_accounts_keep_the_old_rule():
    check_new_password("password", strict=False)
    with pytest.raises(PasswordRejected, match="at least 8"):
        check_new_password("short", strict=False)


async def test_a_refused_new_password_does_not_use_up_the_reset_code(
    client, test_user: User, _fresh_redis_per_test, monkeypatch, no_address_limit,
):
    from app.core.password_reset import mint_reset_code

    monkeypatch.setattr(settings, "PASSWORD_STRICT_FOR_GLOBAL", True)
    code = await mint_reset_code(_fresh_redis_per_test, user_id=str(test_user.id))
    weak = await client.post("/auth/password-reset/confirm", json={"reset_code": code, "new_password": "too-short"})
    assert weak.status_code == 400, weak.text
    good = await client.post(
        "/auth/password-reset/confirm", json={"reset_code": code, "new_password": "a much longer passphrase"},
    )
    assert good.status_code in (200, 204), good.text
    again = await client.post(
        "/auth/password-reset/confirm", json={"reset_code": code, "new_password": "another longer passphrase"},
    )
    assert again.status_code == 400


# ---------------- hashing

def test_both_kinds_of_hash_verify(monkeypatch):
    old = hash_password(PW)
    monkeypatch.setattr(settings, "PASSWORD_HASH_SCHEME", "argon2id")
    new = hash_password(PW)
    assert old.startswith("$2") and new.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    assert verify_password(PW, old) and verify_password(PW, new)
    assert not verify_password("wrong", new) and not verify_password(PW, "$argon2id$broken")
    assert needs_rehash(old) and not needs_rehash(new)
    monkeypatch.setattr(settings, "PASSWORD_HASH_SCHEME", "bcrypt")
    assert verify_password(PW, new) and not needs_rehash(new) and not needs_rehash(old)


async def test_tenant_account_is_rehashed_at_sign_in_and_a_global_one_is_not(
    client, db_session, test_user: User, make_service_account, mode_on, monkeypatch, no_address_limit,
):
    mine = User(id=uuid.uuid4(), tenant_id=APOLLO, identifier="ravi@example.test", username="ravi.apollo",
                hashed_password=hash_password(PW))
    db_session.add(mine)
    await db_session.commit()
    await client.put(
        f"/admin/tenants/{APOLLO}", headers=await _control(client, make_service_account),
        json={"code": "apollo", "name": "Apollo", "status": "active", "version": 1},
    )
    mine_id, global_id, global_hash = mine.id, test_user.id, test_user.hashed_password
    monkeypatch.setattr(settings, "PASSWORD_HASH_SCHEME", "argon2id")
    monkeypatch.setattr(settings, "LOGIN_FAILURE_MIN_SECONDS", 0.3)

    started = time.monotonic()
    assert (await _login(client, "ravi.apollo", "not the password", tenant="apollo")).status_code == 401
    assert time.monotonic() - started >= 0.3

    db_session.add(_member(mine_id))
    await db_session.commit()
    assert (await _login(client, "ravi.apollo", PW, tenant="apollo")).status_code == 200
    assert (await _login(client)).status_code == 200
    db_session.expire_all()
    assert (await db_session.get(User, mine_id)).hashed_password.startswith("$argon2id$")
    assert (await db_session.get(User, global_id)).hashed_password == global_hash
    assert (await _login(client, "ravi.apollo", PW, tenant="apollo")).status_code == 200


async def _control(client, make_service_account) -> dict:
    account, secret = await make_service_account(may_provision_tenants=True, may_manage_identities=True)
    r = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


# ---------------- setting up the authenticator app

async def test_no_key_means_no_enrolment(client, test_user: User, monkeypatch, no_address_limit):
    monkeypatch.setattr(settings, "MFA_SECRET_KEY_FILE", "")
    headers = _bearer(await _login(client))
    r = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": PW})
    assert r.status_code == 503, r.text
    assert (await _login(client)).status_code == 200


async def test_enrolment_needs_the_password_and_a_right_code(client, db_session, test_user: User, mfa_key):
    headers = _bearer(await _login(client))
    refused = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": "nope"})
    assert refused.status_code == 400

    begun = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": PW})
    secret, factor_id = begun.json()["secret"], begun.json()["factor_id"]
    assert begun.json()["otpauth_uri"].startswith("otpauth://totp/BluMax:")
    # Not yet confirmed: sign-in is unchanged.
    assert (await _login(client)).status_code == 200

    wrong = await client.post(
        "/auth/mfa/totp/confirm", headers=headers, json={"factor_id": factor_id, "code": _wrong_code(secret)},
    )
    assert wrong.status_code == 400
    right = await client.post(
        "/auth/mfa/totp/confirm", headers=headers, json={"factor_id": factor_id, "code": pyotp.TOTP(secret).now()},
    )
    codes = right.json()["recovery_codes"]
    assert len(set(codes)) == 10 and all(len(c) == 19 for c in codes)

    stored = (await db_session.execute(select(MfaFactor))).scalar_one()
    assert secret.encode() not in stored.secret_encrypted
    rows = (await db_session.execute(select(RecoveryCode))).scalars().all()
    assert len(rows) == 10 and all(r.code_hash.startswith("$") for r in rows)
    assert not any(c.replace("-", "") in r.code_hash for c in codes for r in rows)
    listed = await client.get("/auth/mfa", headers=headers)
    assert [f["kind"] for f in listed.json()] == ["totp"] and "secret" not in listed.text
    again = await client.post("/auth/mfa/totp", headers=headers, json={"current_password": PW})
    assert again.status_code == 409
    events = (await db_session.execute(select(SecurityEvent))).scalars().all()
    assert "second_factor_added" in {e.event_type for e in events}
    assert not any(secret in str(e.details) for e in events)


# ---------------- signing in with it

async def test_password_alone_gives_nothing(client, db_session, test_user: User, mfa_key):
    _, secret, _ = await _enrolled(client)
    sessions, tokens = await _count(db_session, AuthSession), await _count(db_session, RefreshToken)
    challenge = await _challenge(client)
    assert (await _count(db_session, AuthSession), await _count(db_session, RefreshToken)) == (sessions, tokens)
    # A wrong password is answered as before and says nothing about the second factor.
    wrong = await _login(client, password="not it")
    assert wrong.status_code == 401 and "SECOND_FACTOR" not in wrong.text

    code = _next_code(secret)
    done = await _second(client, challenge, code=code)
    assert done.status_code == 200, done.text
    newest = (await db_session.execute(select(AuthSession).order_by(AuthSession.created_at.desc()))).scalars().first()
    assert newest.amr == ["pwd", "otp"]
    # The challenge is spent, and so is the code.
    assert (await _second(client, challenge, code=code)).status_code == 401
    assert (await _second(client, await _challenge(client), code=code)).status_code == 401


async def test_wrong_codes_end_the_challenge_and_count_against_the_account(
    client, test_user: User, mfa_key, monkeypatch,
):
    monkeypatch.setattr(settings, "MFA_CHALLENGE_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(settings, "LOGIN_ACCOUNT_FAILURE_LIMIT", 5)
    _, secret, _ = await _enrolled(client)
    challenge = await _challenge(client)
    for _ in range(3):
        assert (await _second(client, challenge, code=_wrong_code(secret))).status_code == 401
    assert (await _second(client, challenge, code=_next_code(secret))).status_code == 429
    assert (await _second(client, challenge, code=_next_code(secret))).status_code == 401  # gone

    # A fresh challenge does not reset the account's count.
    second = await _challenge(client)
    for _ in range(2):
        assert (await _second(client, second, code=_wrong_code(secret))).status_code == 401
    assert (await _second(client, await _challenge(client), code=_next_code(secret))).status_code == 429


async def test_a_recovery_code_works_once(client, db_session, test_user: User, mfa_key):
    _, _, codes = await _enrolled(client)
    used = codes[0].lower().replace("-", " ")
    assert (await _second(client, await _challenge(client), recovery_code=used)).status_code == 200
    newest = (await db_session.execute(select(AuthSession).order_by(AuthSession.created_at.desc()))).scalars().first()
    assert newest.amr == ["pwd", "rc"]
    assert (await _second(client, await _challenge(client), recovery_code=codes[0])).status_code == 401
    assert (await _second(client, await _challenge(client), recovery_code=codes[1])).status_code == 200


async def test_a_disabled_account_cannot_finish(client, db_session, test_user: User, mfa_key):
    user_id = test_user.id
    _, secret, _ = await _enrolled(client)
    challenge = await _challenge(client)
    await db_session.execute(update(User).where(User.id == user_id).values(is_active=False))
    await db_session.commit()
    assert (await _second(client, challenge, code=_next_code(secret))).status_code == 401


async def test_hospital_sign_in_asks_too_and_stays_bound(
    client, db_session, make_service_account, mfa_key, mode_on,
):
    mine = User(id=uuid.uuid4(), tenant_id=APOLLO, identifier="ravi@example.test", username="ravi.apollo",
                hashed_password=hash_password(PW))
    db_session.add(mine)
    await db_session.commit()
    db_session.add(_member(mine.id))
    await db_session.commit()
    await client.put(
        f"/admin/tenants/{APOLLO}", headers=await _control(client, make_service_account),
        json={"code": "apollo", "name": "Apollo", "status": "active", "version": 1},
    )
    first = await _login(client, "ravi.apollo", PW, tenant="apollo")
    secret, _ = await _enrol(client, _bearer(first))
    challenge = await _challenge(client, who="ravi.apollo", tenant="apollo")
    done = await _second(client, challenge, code=_next_code(secret))
    assert done.status_code == 200, done.text
    assert jwt.get_unverified_claims(done.json()["refresh_token"])["btid"] == str(APOLLO)


# ---------------- no way round

async def test_core_and_services_cannot_walk_round_it(client, test_user: User, make_service_account, mfa_key):
    user_id = str(test_user.id)
    account, secret = await make_service_account(may_mint_on_behalf=True, allowed_mint_destinations=["labs"])
    token = await client.post("/auth/service-token", json={"client_id": account.client_id, "client_secret": secret})
    service = {"Authorization": f"Bearer {token.json()['access_token']}"}
    mint = {"X-Blumax-Auth-Token-Mint-Key": settings.CORE_TOKEN_MINT_SERVICE_KEY}
    on_behalf = {"user_id": user_id, "destination_app": "labs"}
    assert (await client.post("/auth/sso/code/on-behalf", json=on_behalf, headers=service)).status_code == 200

    await _enrolled(client)
    r = await client.post("/internal/tokens/mint-for-verified-identity", json={"user_id": user_id}, headers=mint)
    assert r.status_code == 422, r.text
    assert (await client.post("/auth/sso/code/on-behalf", json=on_behalf, headers=service)).status_code == 403


# ---------------- changing and losing it

async def test_removing_needs_password_and_code(client, test_user: User, mfa_key):
    headers, secret, codes = await _enrolled(client)
    for body in (
        {"current_password": "nope", "code": _next_code(secret)},
        {"current_password": PW, "code": _wrong_code(secret)},
    ):
        assert (await client.post("/auth/mfa/remove", headers=headers, json=body)).status_code == 400
    ok = await client.post("/auth/mfa/remove", headers=headers, json={"current_password": PW, "code": codes[0]})
    assert ok.status_code == 204, ok.text
    assert (await _login(client)).status_code == 200


async def test_a_stolen_sign_in_cannot_guess_for_long(client, db_session, test_user: User, mfa_key):
    headers, secret, _ = await _enrolled(client)  # two changes
    body = {"current_password": PW, "code": _wrong_code(secret)}
    answers = [(await client.post("/auth/mfa/remove", headers=headers, json=body)).status_code for _ in range(20)]
    assert answers == [400] * 18 + [429] * 2
    failures = await _count(db_session, SecurityEvent, SecurityEvent.event_type == "second_factor_change")
    assert failures == 18


async def test_new_recovery_codes_replace_the_old(client, test_user: User, mfa_key):
    headers, secret, old = await _enrolled(client)
    r = await client.post(
        "/auth/mfa/recovery-codes", headers=headers, json={"current_password": PW, "code": _next_code(secret)},
    )
    assert r.status_code == 200, r.text
    new = r.json()["recovery_codes"]
    assert not set(new) & set(old)
    assert (await _second(client, await _challenge(client), recovery_code=old[0])).status_code == 401
    assert (await _second(client, await _challenge(client), recovery_code=new[0])).status_code == 200


async def test_a_second_factor_belongs_to_one_account_not_to_the_person(client, db_session, mfa_key, mode_on):
    """Ravi has an account at Apollo and another at Yashoda (same e-mail, different usernames). Setting up a second
    factor on one changes nothing for the other, and nothing ties the two together."""
    apollo = User(id=uuid.uuid4(), tenant_id=APOLLO, identifier="ravi@example.test", username="ravi.apollo",
                  hashed_password=hash_password(PW))
    yashoda = User(id=uuid.uuid4(), tenant_id=YASHODA, identifier="ravi@example.test", username="ravi.yashoda",
                   hashed_password=hash_password(PW))
    db_session.add_all([apollo, yashoda])
    await db_session.commit()
    first = await _login(client, "ravi.apollo", PW)  # no organisation named: the account carries it
    assert first.status_code == 200, first.text
    assert jwt.get_unverified_claims(first.json()["access_token"])["tid"] == str(APOLLO)
    secret, _ = await _enrol(client, _bearer(first))

    challenge = await _challenge(client, who="ravi.apollo")
    done = await _second(client, challenge, code=_next_code(secret))
    assert jwt.get_unverified_claims(done.json()["access_token"])["tid"] == str(APOLLO)
    other = await _login(client, "ravi.yashoda", PW)  # no challenge: another account, another factor (none)
    assert other.status_code == 200, other.text
    assert jwt.get_unverified_claims(other.json()["access_token"])["tid"] == str(YASHODA)
    assert await _count(db_session, MfaFactor, MfaFactor.user_id == yashoda.id) == 0
    # A challenge for one account is no use for the other.
    mixed = await _challenge(client, who="ravi.apollo")
    assert (await _second(client, mixed, code=_wrong_code(secret))).status_code == 401


async def test_lost_device_reset_by_the_right_tenant_only(
    client, db_session, make_service_account, mfa_key, mode_on,
):
    mine = User(id=uuid.uuid4(), tenant_id=APOLLO, identifier="ravi@example.test", username="ravi.apollo",
                hashed_password=hash_password(PW))
    db_session.add(mine)
    await db_session.commit()
    mine_id = mine.id
    db_session.add(_member(mine_id))
    await db_session.commit()
    control = await _control(client, make_service_account)
    await client.put(
        f"/admin/tenants/{APOLLO}", headers=control,
        json={"code": "apollo", "name": "Apollo", "status": "active", "version": 1},
    )
    first = await _login(client, "ravi.apollo", PW, tenant="apollo")
    await _enrol(client, _bearer(first))

    other = uuid.uuid4()
    assert (await client.delete(f"/admin/tenants/{other}/users/{mine_id}/second-factor", headers=control)).status_code == 404
    plain, secret = await make_service_account()
    token = await client.post("/auth/service-token", json={"client_id": plain.client_id, "client_secret": secret})
    refused = await client.delete(
        f"/admin/tenants/{APOLLO}/users/{mine_id}/second-factor",
        headers={"Authorization": f"Bearer {token.json()['access_token']}"},
    )
    assert refused.status_code == 403

    done = await client.delete(f"/admin/tenants/{APOLLO}/users/{mine_id}/second-factor", headers=control)
    assert done.status_code == 204, done.text
    assert await _count(db_session, AuthSession, AuthSession.user_id == mine_id, AuthSession.ended_at.is_(None)) == 0
    assert (await client.get("/auth/me", headers=_bearer(first))).status_code == 401
    assert (await _login(client, "ravi.apollo", PW, tenant="apollo")).status_code == 200


async def test_identity_administrator_can_reset(client, test_user: User, make_service_account, mfa_key):
    user_id = test_user.id
    await _enrolled(client)
    control = await _control(client, make_service_account)
    done = await client.delete(f"/admin/identities/{user_id}/second-factor", headers=control)
    assert done.status_code == 204, done.text
    assert (await _login(client)).status_code == 200


async def test_the_encryption_key_can_be_rotated(client, test_user: User, mfa_key):
    _, secret, _ = await _enrolled(client)
    old = mfa_key.read_text()
    mfa_key.write_text(Fernet.generate_key().decode() + "\n" + old)
    mfa_keys._load.cache_clear()
    assert (await _second(client, await _challenge(client), code=_next_code(secret))).status_code == 200

    mfa_key.write_text(Fernet.generate_key().decode() + "\n")
    mfa_keys._load.cache_clear()
    # The key is gone: the account is not let in without its second factor.
    assert (await _second(client, await _challenge(client), code=_next_code(secret))).status_code == 503


# ---------------- service secrets

async def test_service_secret_rotation_with_overlap(client, db_session, make_service_account, no_address_limit):
    account, old = await make_service_account()
    account_id, client_id = account.id, account.client_id

    async def works(secret: str) -> bool:
        r = await client.post("/auth/service-token", json={"client_id": client_id, "client_secret": secret})
        return r.status_code == 200

    row = await db_session.get(ServiceAccount, account_id)
    replace_secret(row, hash_password("the-new-secret"), overlap_hours=1, expires_days=30)
    await db_session.commit()
    assert await works("the-new-secret") and await works(old)

    past = datetime.now(UTC) - timedelta(seconds=1)
    await db_session.execute(update(ServiceAccount).values(previous_secret_expires_at=past))
    await db_session.commit()
    assert await works("the-new-secret") and not await works(old)

    await db_session.execute(update(ServiceAccount).values(secret_expires_at=past))
    await db_session.commit()
    assert not await works("the-new-secret")

    row = await db_session.get(ServiceAccount, account_id, populate_existing=True)
    replace_secret(row, hash_password("third-secret"), overlap_hours=0, expires_days=None)
    await db_session.commit()
    assert await works("third-secret") and not await works("the-new-secret")
