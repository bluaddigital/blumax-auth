"""Password hashing and JWT issuance/verification.

Password scheme (bcrypt via passlib) deliberately matches Core's own
app/core/security.py so an existing bcrypt hash verifies unchanged if/when
user rows are migrated later (see MIGRATION.md's password-migration
section) -- this service does not invent a new hashing scheme.

JWT claim set is intentionally THIN for Phase 1 -- see app/core/config.py's
module docstring. `iss`/`aud`/`sub`/`type`/`jti`/`iat`/`exp` only, no
tenant/role/facility claims. Header carries `kid` (see app/core/keys.py).
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import settings
from app.core.keys import ALGORITHM, signing_keys

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# A real-shaped (but not-for-anyone's-account) bcrypt hash, used ONLY to
# give a nonexistent-identifier login the same bcrypt computation cost as
# a real one -- see verify_password_constant_time's own docstring. This is
# not a secret: it verifies against no real password.
_DUMMY_HASH = _pwd_context.hash("not-a-real-password-just-for-constant-time-padding")


# OWASP's Argon2id baseline: 19 MiB, 2 passes, 1 lane.
_argon2 = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
_ARGON2_DUMMY = _argon2.hash("not-a-real-password-just-for-constant-time-padding")


def hash_password(raw: str) -> str:
    if settings.PASSWORD_HASH_SCHEME == "argon2id":
        return _argon2.hash(raw)
    return _pwd_context.hash(raw)


def verify_password(raw: str, hashed: str) -> bool:
    if hashed.startswith("$argon2"):
        try:
            return _argon2.verify(hashed, raw)
        except (VerificationError, InvalidHashError):
            return False
    return _pwd_context.verify(raw, hashed)


def needs_rehash(hashed: str) -> bool:
    """Whether a password that just verified should be stored again under the current scheme. Never back to bcrypt."""
    if settings.PASSWORD_HASH_SCHEME != "argon2id":
        return False
    return not hashed.startswith("$argon2") or _argon2.check_needs_rehash(hashed)


def verify_password_constant_time(raw: str, hashed: str | None) -> bool:
    """Always performs exactly one bcrypt verify, whether or not `hashed`
    is a real user's hash.

    The prior Core audit found a timing side-channel: Python's `or`
    short-circuit meant a nonexistent user's login request skipped the
    (deliberately slow) bcrypt call entirely, making "no such user" and
    "wrong password" distinguishable by response time even though the
    error message is identical. This function removes that gap at the
    call site -- always pay the bcrypt cost, dummy hash or real -- and
    never reports a match against the dummy hash as success.
    """
    is_real_user = hashed is not None
    dummy = _ARGON2_DUMMY if settings.PASSWORD_HASH_SCHEME == "argon2id" else _DUMMY_HASH
    result = verify_password(raw, hashed if is_real_user else dummy)
    return result if is_real_user else False


_hash_slots: asyncio.Semaphore | None = None


def _slots() -> asyncio.Semaphore:
    global _hash_slots
    if _hash_slots is None:
        _hash_slots = asyncio.Semaphore(max(1, settings.PASSWORD_HASH_CONCURRENCY))
    return _hash_slots


async def hash_password_async(raw: str) -> str:
    """hash_password on a worker thread (the bcrypt library releases the GIL), bounded by PASSWORD_HASH_CONCURRENCY."""
    async with _slots():
        return await asyncio.to_thread(hash_password, raw)


async def verify_password_constant_time_async(raw: str, hashed: str | None) -> bool:
    """verify_password_constant_time on a worker thread: same constant work, without blocking the event loop."""
    async with _slots():
        return await asyncio.to_thread(verify_password_constant_time, raw, hashed)


TokenType = Literal["access", "refresh", "service"]


class TokenClaims:
    """The human-identity claim set: iss/aud/sub/type/jti/iat/exp always
    present. tid/tsl/rol/arc/fac (2026-10-25, user-approved reversal of the
    Phase 1 thin-token default) are present only when the caller resolved a
    real tenant membership (see auth_service.login) -- omitted entirely
    otherwise, not null, so a refresh/service token (which never has a
    tenant) stays byte-identical to before this field existed. Same
    abbreviations as Core's own create_access_token (app/core/security.py
    there) -- tid=tenant_id, tsl=tenant_slug, rol=role, arc=archetype,
    fac=facility_ids -- so a service already parsing Core's claim shape
    (blumax_auth's own TokenVerifier) needs no new code to read these.
    No pid/prv/adm yet: this service's User model has no person_id/
    provider_id/is_platform_admin concept (Phase 1 scope) -- left absent,
    which TokenVerifier._to_context already defaults safely (None/False)."""

    def __init__(
        self, *, sub: str, token_type: Literal["access", "refresh"], jti: str,
        iat: datetime, exp: datetime,
        tenant_id: str | None = None, tenant_slug: str | None = None,
        role: str | None = None, archetype: str | None = None,
        facility_ids: list[str] | None = None,
        session_id: str | None = None, auth_time: int | None = None, amr: list[str] | None = None,
    ) -> None:
        self.session_id = session_id
        self.auth_time = auth_time
        self.amr = amr
        self.sub = sub
        self.type = token_type
        self.jti = jti
        self.iat = iat
        self.exp = exp
        self.tenant_id = tenant_id
        self.tenant_slug = tenant_slug
        self.role = role
        self.archetype = archetype
        self.facility_ids = facility_ids

    def to_dict(self) -> dict[str, Any]:
        out = {
            "iss": settings.JWT_ISSUER,
            "aud": settings.JWT_AUDIENCE,
            "sub": self.sub,
            "type": self.type,
            "jti": self.jti,
            "iat": self.iat,
            "exp": self.exp,
        }
        if self.session_id is not None:
            # sid: the sign-in this token belongs to (blumax_auth already honours session_revoked_sid:{sid}).
            # auth_time and amr: when and how the person proved who they are (OpenID Connect, RFC 8176).
            out["sid"] = self.session_id
            out["auth_time"] = self.auth_time
            out["amr"] = self.amr
        if self.tenant_id is not None:
            out["tid"] = self.tenant_id
            out["tsl"] = self.tenant_slug
            out["rol"] = self.role
            out["arc"] = self.archetype
            out["fac"] = self.facility_ids
        return out


class ServiceTokenClaims:
    """The service-identity claim set -- deliberately almost identical in
    shape to TokenClaims (same verification path, same decode_token
    function, same signature/issuer/audience/expiry checks), with exactly
    two differences, each justified on its own:

    type="service" (never "access"/"refresh")
        The structural discriminator. Every caller that needs to require a
        human vs a service presents `expected_type` to decode_token, which
        hard-rejects a mismatch -- not an optional flag a route might
        forget to check, but a parameter every decode call site must
        supply. This is why a single literal is sufficient and a second,
        separate boolean would add nothing: decode_token's own type
        checking already makes "service-ness" unforgeable and
        unskippable.

    snm (service account name, e.g. "blumax-labs")
        Identifies WHICH application this token speaks for, for logging/
        audit purposes only -- a relying party must never treat `snm` as
        authorization (it is exactly as trustworthy as any other claim on
        a token the relying party didn't itself verify against a live
        database row, i.e. not at all beyond "Blumax Auth attests this
        service account requested it"). No destination_app, scope, or
        permission list is embedded here -- those were already checked,
        server-side, against the ServiceAccount's own DB row at the moment
        this service minted or exchanged an SSO code (see app/core/
        sso_code.py); embedding them in the token would let a relying
        party trust a claim about authorization instead of asking the
        party that actually owns that decision, which is the opposite of
        this platform's "identity vs local authorization" principle
        applied to a service rather than a human.

    `sub` for a service token is the ServiceAccount's own `id` -- a
    completely separate UUID space from human `users.id` (a different
    table, a different sequence of values), so a service sub can never
    collide with or be confused for a human one even before `type` is
    checked.
    """

    def __init__(self, *, sub: str, name: str, jti: str, iat: datetime, exp: datetime) -> None:
        self.sub = sub
        self.name = name
        self.jti = jti
        self.iat = iat
        self.exp = exp

    def to_dict(self) -> dict[str, Any]:
        return {
            "iss": settings.JWT_ISSUER,
            "aud": settings.JWT_AUDIENCE,
            "sub": self.sub,
            "type": "service",
            "snm": self.name,
            "jti": self.jti,
            "iat": self.iat,
            "exp": self.exp,
        }


def create_access_token(
    *, user_id: uuid.UUID,
    tenant_id: uuid.UUID | None = None, tenant_slug: str | None = None,
    role: str | None = None, archetype: str | None = None,
    facility_ids: list[uuid.UUID] | None = None,
    session_id: uuid.UUID | None = None, auth_time: datetime | None = None, amr: list[str] | None = None,
    audience: str | None = None, thin: bool = False, platform_admin: bool = False,
) -> tuple[str, str]:
    """Returns (token, jti). Tenant/role/facility claims are embedded only
    when `tenant_id` is given -- see TokenClaims' own docstring."""
    now = datetime.now(UTC)
    jti = str(uuid.uuid4())
    claims = TokenClaims(
        sub=str(user_id), token_type="access", jti=jti, iat=now,
        exp=now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        tenant_id=str(tenant_id) if tenant_id is not None else None,
        tenant_slug=tenant_slug, role=role, archetype=archetype,
        facility_ids=[str(f) for f in facility_ids] if facility_ids is not None else None,
        session_id=str(session_id) if session_id is not None else None,
        auth_time=int(auth_time.timestamp()) if auth_time is not None else None,
        amr=list(amr) if amr is not None else None,
    )
    body = claims.to_dict()
    if audience is not None:
        body["aud"] = [settings.JWT_AUDIENCE, audience]  # the product's own audience next to the platform-wide one
    if platform_admin:
        body["adm"] = True  # the platform-level scope; the token has no `tid`
    if thin:
        # Product sign-in (OpenID): who, which organisation, which sign-in. Roles and facilities stay with the products.
        for key in ("tsl", "rol", "arc", "fac"):
            body.pop(key, None)
    keys = signing_keys()
    token = jwt.encode(body, keys.signing_key, algorithm=ALGORITHM, headers={"kid": keys.kid})
    return token, jti


def create_refresh_token(
    *, user_id: uuid.UUID, token_id: uuid.UUID, bound_tenant_id: uuid.UUID | None = None,
) -> str:
    """jti = the DB RefreshToken row's own id (same pattern Core uses) --
    the row is the revocation/expiry index, the JWT carries no secret of
    its own beyond the signature.

    `bound_tenant_id` (2026-11-28): set when the login named a hospital, so
    every refresh of this session stays in that tenant (claim `btid`).
    Absent otherwise, so older refresh tokens are byte-identical."""
    now = datetime.now(UTC)
    claims = TokenClaims(
        sub=str(user_id), token_type="refresh", jti=str(token_id), iat=now,
        exp=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    payload = claims.to_dict()
    if bound_tenant_id is not None:
        payload["btid"] = str(bound_tenant_id)
    keys = signing_keys()
    return jwt.encode(
        payload, keys.signing_key, algorithm=ALGORITHM,
        headers={"kid": keys.kid},
    )


def create_service_token(*, service_account_id: uuid.UUID, name: str) -> tuple[str, str]:
    """Returns (token, jti). No refresh token exists for a service identity
    -- a service simply requests a new one (POST /auth/service-token) when
    its short-lived token expires, rather than holding a second, longer-
    lived credential that would widen the blast radius of a leak."""
    now = datetime.now(UTC)
    jti = str(uuid.uuid4())
    claims = ServiceTokenClaims(
        sub=str(service_account_id), name=name, jti=jti, iat=now,
        exp=now + timedelta(minutes=settings.SERVICE_TOKEN_EXPIRE_MINUTES),
    )
    keys = signing_keys()
    token = jwt.encode(
        claims.to_dict(), keys.signing_key, algorithm=ALGORITHM,
        headers={"kid": keys.kid},
    )
    return token, jti


def create_scoped_service_token(
    *, service_account_id: uuid.UUID, name: str, audience: str, tenant_id: uuid.UUID, actions: list[str],
) -> tuple[str, str]:
    """An organization-scoped service token (note 44, S2): the plain service token plus

      aud    [JWT_AUDIENCE, audience] -- every existing verifier keeps enforcing its base audience; the relying
             service (e.g. Billing) additionally requires its own audience
      tid    the one tenant the token acts for (blumax_auth maps it to AuthContext.tenant_id)
      scope  the granted actions, space-separated (RFC 9068 section 2.2.3 / RFC 8693). NOT `act`: that is RFC 8693's
             actor claim, and blumax_auth refuses it on a service token.

    Unlike the plain service token, this one does carry authorization: every claim was checked against a
    ServiceAccountGrant row at issuance (decision of 29 Nov, note 44), and the token lives
    SERVICE_TOKEN_EXPIRE_MINUTES (10) -- revoking the grant stops new tokens at once, old ones die within minutes."""
    now = datetime.now(UTC)
    jti = str(uuid.uuid4())
    claims = ServiceTokenClaims(
        sub=str(service_account_id), name=name, jti=jti, iat=now,
        exp=now + timedelta(minutes=settings.SERVICE_TOKEN_EXPIRE_MINUTES),
    ).to_dict()
    claims["aud"] = [settings.JWT_AUDIENCE, audience]
    claims["tid"] = str(tenant_id)
    claims["scope"] = " ".join(sorted(set(actions)))
    keys = signing_keys()
    token = jwt.encode(claims, keys.signing_key, algorithm=ALGORITHM, headers={"kid": keys.kid})
    return token, jti


class InvalidToken(Exception):
    pass


def decode_token(token: str, *, expected_type: TokenType) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
    except JWTError as exc:
        raise InvalidToken("malformed token") from exc

    if header.get("alg") != ALGORITHM:
        raise InvalidToken(f"unsupported algorithm: {header.get('alg')!r}")

    kid = header.get("kid")
    if not kid:
        raise InvalidToken("missing kid")

    keys = signing_keys()
    public_key = keys.key_for_kid(kid)
    if public_key is None:
        raise InvalidToken(f"unknown kid: {kid!r}")

    try:
        claims = jwt.decode(
            token, public_key, algorithms=[ALGORITHM],
            audience=settings.JWT_AUDIENCE, issuer=settings.JWT_ISSUER,
            options={"leeway": 30},
        )
    except JWTError as exc:
        raise InvalidToken(str(exc)) from exc

    if claims.get("type") != expected_type:
        raise InvalidToken(f"expected token type {expected_type!r}, got {claims.get('type')!r}")

    return claims
