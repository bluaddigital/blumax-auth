"""OpenID Connect authorization-code sign-in with PKCE for the BluMax products.

The portal names itself (client_id) and where to return (redirect_uri, matched exactly against the registered list).
Auth identifies the account by its username, takes the organisation from the account, and returns a single-use code;
the code is exchanged for tokens at the token endpoint. The browser never carries a tenant, a role or a password to
the portal. Access tokens carry the product audience, `tid`, `sid`, `auth_time`, `amr` and no roles.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

import structlog
from jose import jwt as jose_jwt
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.keys import signing_keys
from app.core.session_revocation import is_session_revoked
from app.models.oauth_client import OAuthClient
from app.models.user import User
from app.services import auth_service, mfa_service

logger = structlog.get_logger(__name__)

_CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")           # base64url of a SHA-256
_VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")      # RFC 7636
_STATE_MAX = 512
_NONCE_MAX = 256


class OidcError(Exception):
    """`code` is the OAuth error code; `description` is safe to show."""

    def __init__(self, code: str, description: str) -> None:
        self.code, self.description = code, description
        super().__init__(f"{code}: {description}")


class UnsafeRequest(Exception):
    """The client or the return address cannot be trusted: nothing may be redirected, only shown."""


class OidcUnavailable(Exception):
    """Redis cannot hold or give the single-use state. Never treated as success."""


@dataclass(frozen=True)
class Transaction:
    id: str
    client_id: str
    redirect_uri: str
    state: str | None
    nonce: str | None
    code_challenge: str
    browser: str  # value the browser's cookie must match


# ── clients ───────────────────────────────────────────────────────────────────

async def get_client(db: AsyncSession, client_id: str) -> OAuthClient | None:
    client = await db.get(OAuthClient, client_id[:64]) if client_id else None
    return client if client is not None and client.status == "active" else None


def _origin(uri: str) -> str:
    parts = urlsplit(uri)
    return f"{parts.scheme}://{parts.netloc}"


def valid_registered_uri(uri: str) -> bool:
    """Registration rule: absolute, no fragment, https (http only for localhost), no user info."""
    parts = urlsplit(uri)
    if parts.fragment or parts.username or parts.password or not parts.netloc:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1")


# ── authorization request ─────────────────────────────────────────────────────

def _txn_key(txn_id: str) -> str:
    return f"oidc_txn:{txn_id}"


async def begin(
    db: AsyncSession, *, client_id: str, redirect_uri: str, response_type: str, scope: str,
    state: str | None, nonce: str | None, code_challenge: str, code_challenge_method: str,
) -> tuple[Transaction, OAuthClient]:
    """Checks the request. Nothing is stored: see store_transaction."""
    client = await get_client(db, client_id)
    if client is None:
        raise UnsafeRequest("unknown client")
    if redirect_uri not in client.redirect_uris:
        raise UnsafeRequest("the return address is not registered for this client")
    # From here the return address is trusted: errors go back to the client.
    if response_type != "code":
        raise OidcError("unsupported_response_type", "only response_type=code is supported")
    if "openid" not in scope.split():
        raise OidcError("invalid_scope", "scope must include openid")
    if code_challenge_method != "S256" or not _CHALLENGE.match(code_challenge or ""):
        raise OidcError("invalid_request", "PKCE with code_challenge_method=S256 is required")
    if (state is not None and len(state) > _STATE_MAX) or (nonce is not None and len(nonce) > _NONCE_MAX):
        raise OidcError("invalid_request", "state or nonce is too long")
    txn = Transaction(
        id=secrets.token_urlsafe(32), client_id=client.client_id, redirect_uri=redirect_uri, state=state,
        nonce=nonce, code_challenge=code_challenge, browser=secrets.token_urlsafe(32),
    )
    return txn, client


async def store_transaction(redis: Redis, txn: Transaction) -> None:
    """Kept only when a page is going to be shown; a request answered from the sign-in session never needs one."""
    try:
        await redis.set(_txn_key(txn.id), json.dumps(txn.__dict__), ex=settings.OIDC_TRANSACTION_TTL_SECONDS)
    except RedisError as exc:
        raise OidcUnavailable() from exc


async def load_transaction(redis: Redis, txn_id: str, browser: str | None) -> Transaction | None:
    """The page's own transaction, if the browser that opened it is the one asking."""
    if not txn_id or not browser:
        return None
    try:
        raw = await redis.get(_txn_key(txn_id))
    except RedisError as exc:
        raise OidcUnavailable() from exc
    if raw is None:
        return None
    txn = Transaction(**json.loads(raw))
    return txn if secrets.compare_digest(txn.browser, browser) else None


async def drop_transaction(redis: Redis, txn_id: str) -> None:
    try:
        await redis.delete(_txn_key(txn_id))
    except RedisError:
        pass  # expires by itself


# ── enrolment ticket (a required second factor set up during sign-in) ─────────

def _ticket_key(ticket: str) -> str:
    return f"oidc_enrol:{hashlib.sha256(ticket.encode()).hexdigest()}"


async def start_ticket(redis: Redis, txn: Transaction, user: User) -> str:
    """Proof that this browser's sign-in has just verified this account's password; lets it set up a second factor."""
    ticket = secrets.token_urlsafe(32)
    try:
        await redis.set(
            _ticket_key(ticket), json.dumps({"user": str(user.id), "txn": txn.id, "stage": "pending"}),
            ex=settings.OIDC_TRANSACTION_TTL_SECONDS,
        )
    except RedisError as exc:
        raise OidcUnavailable() from exc
    return ticket


async def load_ticket(redis: Redis, ticket: str, txn: Transaction, *, stage: str, count_try: bool) -> uuid.UUID | None:
    """The account of a ticket made for THIS transaction and at this stage. Wrong codes use up tries."""
    try:
        raw = await redis.get(_ticket_key(ticket)) if ticket else None
        if raw is None:
            return None
        state = json.loads(raw)
        if state["txn"] != txn.id or state["stage"] != stage:
            return None
        if count_try:
            tries = await redis.incr(_ticket_key(ticket) + ":tries")
            await redis.expire(_ticket_key(ticket) + ":tries", settings.OIDC_TRANSACTION_TTL_SECONDS)
            if tries > settings.MFA_CHALLENGE_MAX_ATTEMPTS:
                await redis.delete(_ticket_key(ticket))
                return None
    except RedisError as exc:
        raise OidcUnavailable() from exc
    return uuid.UUID(state["user"])


async def advance_ticket(redis: Redis, ticket: str) -> None:
    try:
        raw = await redis.get(_ticket_key(ticket))
        if raw is not None:
            state = json.loads(raw)
            state["stage"] = "confirmed"
            await redis.set(_ticket_key(ticket), json.dumps(state), ex=settings.OIDC_TRANSACTION_TTL_SECONDS)
    except RedisError as exc:
        raise OidcUnavailable() from exc


async def use_ticket(redis: Redis, ticket: str) -> None:
    try:
        await redis.delete(_ticket_key(ticket), _ticket_key(ticket) + ":tries")
    except RedisError:
        pass  # expires by itself


# ── single sign-on session ────────────────────────────────────────────────────

def _sso_key(token: str) -> str:
    return f"oidc_sso:{hashlib.sha256(token.encode()).hexdigest()}"


async def start_sso(
    redis: Redis, *, user: User, amr: list[str], auth_time: int, claims: dict | None, bound: uuid.UUID | None,
    replacing: str | None,
) -> str:
    """The browser's sign-in session. Holds who signed in, how and when (the answers a later code repeats), never a
    password, token or role. A new sign-in replaces the browser's earlier one."""
    token = secrets.token_urlsafe(32)
    payload = {
        "user": str(user.id), "amr": list(amr), "auth_time": auth_time, "created": time.time(),
        "tenant": str(claims["tenant_id"]) if claims and claims.get("tenant_id") else None,
        "bound": str(bound) if bound else None,
    }
    try:
        await redis.set(_sso_key(token), json.dumps(payload), ex=settings.OIDC_SSO_TTL_SECONDS)
        if replacing:
            await redis.delete(_sso_key(replacing))
    except RedisError as exc:
        raise OidcUnavailable() from exc
    return token


async def end_sso(redis: Redis, token: str) -> dict | None:
    """Ends the sign-in session; returns what it held (None if there was none)."""
    try:
        raw = await redis.getdel(_sso_key(token)) if token else None
    except RedisError:
        return None  # expires by itself; the caller still clears the cookie
    return json.loads(raw) if raw else None


async def peek_sso(redis: Redis, token: str | None) -> dict | None:
    if not token:
        return None
    try:
        raw = await redis.get(_sso_key(token))
    except RedisError:
        return None  # an unreadable session is never a reason to sign anyone in
    return json.loads(raw) if raw else None


async def continue_from_sso(
    db: AsyncSession, redis: Redis, txn: Transaction, client: OAuthClient, token: str | None,
) -> str | None:
    """A code for this request from the browser's sign-in session, or None when the person must sign in. Every check a
    sign-in makes is made again now: the account is active and may use this client, the second factor the account
    must have was given, nothing ended the account's sessions since, and the organisation is still in good standing."""
    held = await peek_sso(redis, token)
    if held is None:
        return None
    user = await db.get(User, uuid.UUID(held["user"]))
    if user is None or not user.is_active or not auth_service.client_accepts(client, user):
        return None
    if await is_session_revoked(redis, user_id=str(user.id), issued_at=held["created"]):
        await end_sso(redis, token or "")
        return None
    if await mfa_service.second_factor_required(db, user) and not {"otp", "rc"} & set(held["amr"]):
        return None
    try:
        claims = await auth_service.claims_for_sign_in(db, user=user)
    except auth_service.AuthenticationError:
        return None
    bound = uuid.UUID(held["bound"]) if held["bound"] else None
    # auth_time stays the time of the real sign-in, so a product can tell how old the password check is.
    return await issue_code(redis, txn, user=user, amr=held["amr"], claims=claims, bound=bound,
                            auth_time=held["auth_time"])


# ── code ──────────────────────────────────────────────────────────────────────

def _code_key(code: str) -> str:
    return f"oidc_code:{hashlib.sha256(code.encode()).hexdigest()}"


async def issue_code(
    redis: Redis, txn: Transaction, *, user: User, amr: list[str], claims: dict | None, bound: uuid.UUID | None,
    auth_time: int | None = None,
) -> str:
    """Single-use, 60 seconds, bound to the client, the return address and the PKCE challenge. Holds the account id
    and how it signed in, nothing else."""
    code = secrets.token_urlsafe(32)
    payload = {
        "user": str(user.id), "client": txn.client_id, "redirect_uri": txn.redirect_uri,
        "challenge": txn.code_challenge, "nonce": txn.nonce, "amr": amr,
        "auth_time": auth_time if auth_time is not None else int(datetime.now(UTC).timestamp()),
        "tenant": str(claims["tenant_id"]) if claims and claims.get("tenant_id") else None,
        "bound": str(bound) if bound else None,
    }
    try:
        await redis.set(_code_key(code), json.dumps(payload), ex=settings.OIDC_CODE_TTL_SECONDS)
    except RedisError as exc:
        raise OidcUnavailable() from exc
    await drop_transaction(redis, txn.id)
    return code


def _pkce_matches(verifier: str, challenge: str) -> bool:
    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return secrets.compare_digest(digest, challenge)


async def exchange_code(
    db: AsyncSession, redis: Redis, *, client: OAuthClient, code: str, redirect_uri: str, code_verifier: str,
    user_agent: str | None, ip_address: str | None,
) -> dict:
    """Tokens for a code. Every failure is `invalid_grant` (one answer for unknown, used, expired, mismatched)."""
    grant = OidcError("invalid_grant", "the code is invalid, used or expired")
    if not _VERIFIER.match(code_verifier or ""):
        raise grant
    try:
        raw = await redis.getdel(_code_key(code))
    except RedisError as exc:
        raise OidcUnavailable() from exc
    if raw is None:
        raise grant
    payload = json.loads(raw)
    if (
        payload["client"] != client.client_id or payload["redirect_uri"] != redirect_uri
        or not _pkce_matches(code_verifier, payload["challenge"])
    ):
        raise grant
    user = await db.get(User, uuid.UUID(payload["user"]))
    if user is None or not user.is_active or not auth_service.client_accepts(client, user):
        raise grant
    if await mfa_service.second_factor_required(db, user) and not {"otp", "rc"} & set(payload["amr"]):
        raise grant  # a code issued without the required second factor is never exchanged
    try:
        claims = await auth_service.claims_for_sign_in(db, user=user)
    except auth_service.AuthenticationError as exc:
        raise grant from exc

    bound = uuid.UUID(payload["bound"]) if payload["bound"] else None
    access_token, refresh_token, session = await auth_service.issue_session(
        db, user=user, claims=claims, amr=payload["amr"], user_agent=user_agent, ip_address=ip_address,
        bound_tenant_id=bound, client=client, auth_time=datetime.fromtimestamp(payload["auth_time"], UTC),
        with_session=True,
    )
    return {
        "token_type": "Bearer",
        "access_token": access_token,
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "refresh_token": refresh_token,
        "id_token": make_id_token(user, client, session_id=session.id, auth_time=session.auth_time,
                                  amr=session.amr, nonce=payload["nonce"], tenant_id=(claims or {}).get("tenant_id")),
    }


# ── tokens ────────────────────────────────────────────────────────────────────

def make_id_token(
    user: User, client: OAuthClient, *, session_id: uuid.UUID, auth_time: datetime, amr: list[str],
    nonce: str | None, tenant_id: uuid.UUID | None,
) -> str:
    now = int(datetime.now(UTC).timestamp())
    claims: dict = {
        "iss": settings.JWT_ISSUER, "sub": str(user.id), "aud": client.client_id,
        "iat": now, "exp": now + settings.OIDC_ID_TOKEN_TTL_SECONDS,
        "auth_time": int(auth_time.timestamp()), "amr": list(amr), "sid": str(session_id),
    }
    if user.username:
        claims["preferred_username"] = user.username
    if tenant_id is not None:
        claims["tid"] = str(tenant_id)
    if nonce:
        claims["nonce"] = nonce
    keys = signing_keys()
    return jose_jwt.encode(claims, keys.signing_key, algorithm="RS256", headers={"kid": keys.kid})


def read_id_token_hint(token: str) -> dict | None:
    """The claims of an id_token this service issued, signature and issuer checked, EXPIRY IGNORED (a person signing
    out later still holds their old id_token). Never used for anything but finding the session to end."""
    try:
        public_key = signing_keys().key_for_kid(jose_jwt.get_unverified_header(token).get("kid") or "")
        if public_key is None:
            return None
        claims = jose_jwt.decode(
            token, public_key, algorithms=["RS256"], issuer=settings.JWT_ISSUER,
            options={"verify_aud": False, "verify_exp": False},
        )
    except Exception:  # noqa: BLE001 -- any failure means "not ours"
        return None
    return claims if claims.get("sid") and claims.get("aud") else None


def discovery(base: str) -> dict:
    return {
        "issuer": settings.JWT_ISSUER,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "end_session_endpoint": f"{base}/oauth/logout",
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["openid", "profile"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "amr", "sid", "tid", "nonce",
                             "preferred_username"],
    }
