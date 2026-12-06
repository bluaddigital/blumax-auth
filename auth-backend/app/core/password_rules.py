"""What a NEW password must satisfy (decision D11, after NIST SP 800-63B-4): length, and not a known or obvious one.
No composition rules and no periodic change. Existing passwords are not re-judged.

Strict rules apply to tenant accounts, and to older global accounts once PASSWORD_STRICT_FOR_GLOBAL is on. No list
of leaked passwords ships with the service; point PASSWORD_BLOCKLIST_FILE at one (one password per line).
"""
from __future__ import annotations

from collections.abc import Iterable
from functools import lru_cache

from app.core.config import settings

_BCRYPT_BYTES = 72  # bcrypt ignores everything after this


class PasswordRejected(ValueError):
    pass


@lru_cache(maxsize=2)
def _blocklist(path: str) -> frozenset[str]:
    if not path:
        return frozenset()
    with open(path, encoding="utf-8", errors="replace") as fh:
        return frozenset(line.strip().casefold() for line in fh if line.strip())


def _letters(value: str) -> str:
    return "".join(c for c in value.casefold() if c.isalpha())


def check_new_password(
    password: str, *, strict: bool, has_second_factor: bool = False, context: Iterable[str | None] = (),
) -> None:
    """`context` is what an attacker would try first: the account's own names, the tenant code."""
    minimum = settings.PASSWORD_MIN_LENGTH
    if strict and not has_second_factor:
        minimum = max(minimum, settings.PASSWORD_MIN_LENGTH_WITHOUT_SECOND_FACTOR)
    if len(password) < minimum:
        raise PasswordRejected(f"password must be at least {minimum} characters")
    if not strict:
        return
    if len(password) > settings.PASSWORD_MAX_LENGTH:
        raise PasswordRejected(f"password must be at most {settings.PASSWORD_MAX_LENGTH} characters")
    if settings.PASSWORD_HASH_SCHEME == "bcrypt" and len(password.encode()) > _BCRYPT_BYTES:
        raise PasswordRejected(f"password must be at most {_BCRYPT_BYTES} bytes")
    own = {"blumax"}
    for value in context:
        if value:
            own.update({value.casefold(), value.split("@")[0].casefold()})
    known = _blocklist(settings.PASSWORD_BLOCKLIST_FILE)
    # Compared as a whole (NIST: not substrings): the password itself, or one of the own words dressed up with
    # digits and signs.
    folded = password.casefold()
    dressed = _letters(password)
    if folded in own or folded in known or (dressed and dressed in {_letters(w) for w in own}) or len(set(folded)) < 4:
        raise PasswordRejected("this password is too easy to guess")
