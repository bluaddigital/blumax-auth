"""OpenID Connect endpoints: discovery, authorize (with the sign-in pages), token and sign-out.

Forms are read with the standard library (no multipart dependency); bodies are capped. Every page answer carries
no-store and a locked-down Content-Security-Policy.
"""
from __future__ import annotations

import re
import time
import uuid
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import structlog
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import oauth_pages as pages
from app.api.deps import get_db, get_redis
from app.core.config import settings
from app.core.mfa_keys import SecondFactorUnavailable
from app.core.rate_limit import RateLimitExceeded, check_rate_limit
from app.core.security import verify_password_constant_time_async
from app.core.session_revocation import revoke_session
from app.models.oauth_client import OAuthClient
from app.models.session import AuthSession
from app.models.user import User
from app.services import auth_service, mfa_service, oidc_service, records, session_service

logger = structlog.get_logger(__name__)
oauth_router = APIRouter(tags=["oauth"])

_BROWSER_COOKIE = "oidc_browser"
_SSO_COOKIE = "oidc_sso"
_FORM_LIMIT = 8192
_DIGITS = re.compile(r"^\d{6}$")


def _headers(extra_form_target: str | None = None) -> dict[str, str]:
    form = "'self'" + (f" {extra_form_target}" if extra_form_target else "")  # a redirect after a post is checked too
    return {
        "Cache-Control": "no-store", "Pragma": "no-cache", "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
        "Content-Security-Policy": (
            f"default-src 'none'; style-src 'unsafe-inline'; form-action {form}; frame-ancestors 'none'; base-uri 'none'"
        ),
    }


def _page(html: str, status_code: int = 200, *, form_target: str | None = None) -> HTMLResponse:
    return HTMLResponse(html, status_code=status_code, headers=_headers(form_target))


def _origin(uri: str) -> str:
    parts = urlsplit(uri)
    return f"{parts.scheme}://{parts.netloc}"


def _with_query(uri: str, **params: str | None) -> str:
    parts = urlsplit(uri)
    query = parse_qsl(parts.query, keep_blank_values=True) + [(k, v) for k, v in params.items() if v is not None]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _back(uri: str, **params: str | None) -> RedirectResponse:
    return RedirectResponse(_with_query(uri, iss=settings.JWT_ISSUER, **params), status_code=303, headers=_headers())


async def _form(request: Request) -> dict[str, str]:
    body = await request.body()
    if len(body) > _FORM_LIMIT:
        return {}
    return {k: v[:2048] for k, v in parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)}


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def _throttle(redis: Redis, request: Request, what: str) -> bool:
    try:
        await check_rate_limit(redis, f"rate_limit:{what}:{_ip(request)}")
    except RateLimitExceeded:
        return False
    return True


def _set_browser(response: Response, value: str) -> None:
    response.set_cookie(
        _BROWSER_COOKIE, value, max_age=settings.OIDC_TRANSACTION_TTL_SECONDS, path="/oauth", httponly=True,
        secure=settings.environment_name != "development", samesite="lax",
    )


def _set_sso(response: Response, value: str) -> None:
    # Only the authorize/logout endpoints ever need it. HttpOnly, never readable by a page; Lax so it is sent when a
    # product sends the browser here, and not on a cross-site form post.
    response.set_cookie(
        _SSO_COOKIE, value, max_age=settings.OIDC_SSO_TTL_SECONDS, path="/oauth", httponly=True,
        secure=settings.environment_name != "development", samesite="lax",
    )


def _clear_sso(response: Response) -> Response:
    response.delete_cookie(
        _SSO_COOKIE, path="/oauth", httponly=True, secure=settings.environment_name != "development", samesite="lax",
    )
    return response


_EXPIRED = "This sign-in has expired. Go back to the application and start again."
_FAILED = "Sign-in failed. Check your username and password, or ask your organisation's administrator."


@oauth_router.get("/.well-known/openid-configuration")
async def discovery() -> JSONResponse:
    return JSONResponse(
        oidc_service.discovery(settings.JWT_ISSUER.rstrip("/")), headers={"Cache-Control": "public, max-age=300"},
    )


@oauth_router.get("/oauth/authorize")
async def authorize(
    request: Request,
    client_id: str = Query("", max_length=64), redirect_uri: str = Query("", max_length=2000),
    response_type: str = Query("", max_length=32), scope: str = Query("", max_length=200),
    state: str | None = Query(None), nonce: str | None = Query(None),
    code_challenge: str = Query("", max_length=128), code_challenge_method: str = Query("", max_length=16),
    prompt: str | None = Query(None, max_length=32),
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> Response:
    if not await _throttle(redis, request, "oauth-authorize"):
        return _page(pages.message("Try again later", "Too many requests."), 429)
    try:
        txn, client = await oidc_service.begin(
            db, client_id=client_id, redirect_uri=redirect_uri, response_type=response_type, scope=scope,
            state=state, nonce=nonce, code_challenge=code_challenge, code_challenge_method=code_challenge_method,
        )
    except oidc_service.UnsafeRequest:
        # Nothing is sent to an address that is not registered.
        return _page(pages.message("Cannot sign in", "This request is not valid."), 400)
    except oidc_service.OidcError as exc:
        return _back(redirect_uri, error=exc.code, error_description=exc.description, state=state)
    prompts = set((prompt or "").split())
    if "none" in prompts and len(prompts) > 1:
        return _back(redirect_uri, error="invalid_request", error_description="prompt=none stands alone", state=state)
    if settings.OIDC_SSO_ENABLED and "login" not in prompts:
        code = await oidc_service.continue_from_sso(db, redis, txn, client, request.cookies.get(_SSO_COOKIE))
        if code is not None:
            return _back(redirect_uri, code=code, state=state)
    if "none" in prompts:
        # No page may be shown and there is no sign-in session to continue: the product is told to ask the person
        # (OIDC Core 3.1.2.6). Nothing was stored.
        return _back(redirect_uri, error="login_required", error_description="sign in is needed", state=state)
    try:
        await oidc_service.store_transaction(redis, txn)
    except oidc_service.OidcUnavailable:
        return _page(pages.message("Try again later", "Sign-in is not available right now."), 503)
    response = _page(pages.sign_in(txn.id, client.name), form_target=_origin(redirect_uri))
    _set_browser(response, txn.browser)
    return response


async def _transaction(request: Request, redis: Redis, form: dict[str, str]):
    return await oidc_service.load_transaction(redis, form.get("txn", ""), request.cookies.get(_BROWSER_COOKIE))


async def _finish(request: Request, redis: Redis, db: AsyncSession, txn, *, user, amr, claims, bound) -> Response:
    auth_time = int(time.time())
    code = await oidc_service.issue_code(redis, txn, user=user, amr=amr, claims=claims, bound=bound, auth_time=auth_time)
    response = _back(txn.redirect_uri, code=code, state=txn.state)
    if settings.OIDC_SSO_ENABLED:
        try:
            token = await oidc_service.start_sso(
                redis, user=user, amr=amr, auth_time=auth_time, claims=claims, bound=bound,
                replacing=request.cookies.get(_SSO_COOKIE),
            )
            _set_sso(response, token)
        except oidc_service.OidcUnavailable:
            logger.warning("oidc.sso_not_started")  # this sign-in still works; the next page just asks again
    return response


@oauth_router.post("/oauth/authorize/signin")
async def sign_in(
    request: Request, db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> Response:
    form = await _form(request)
    try:
        txn = await _transaction(request, redis, form)
    except oidc_service.OidcUnavailable:
        return _page(pages.message("Try again later", "Sign-in is not available right now."), 503)
    if txn is None:
        return _page(pages.message("Sign-in expired", _EXPIRED), 400)
    client = await oidc_service.get_client(db, txn.client_id)
    if client is None:
        return _page(pages.message("Cannot sign in", "This request is not valid."), 400)
    target = _origin(txn.redirect_uri)
    username, password = form.get("username", ""), form.get("password", "")
    if not await _throttle(redis, request, "login"):
        return _page(pages.sign_in(txn.id, client.name, error="Too many attempts. Wait and try again.",
                                   username=username), 429, form_target=target)
    try:
        verified = await auth_service.verify_password(db, redis, identifier=username, password=password)
        if not auth_service.client_accepts(client, verified.user):
            raise auth_service.AuthenticationError("This account does not sign in here")
        await auth_service.stop_for_second_factor(db, redis, user=verified.user, requested_tenant_id=None)
        await db.commit()  # keeps a re-hashed password
        await auth_service.clear_failures(redis, verified.failure_key)
        return await _finish(request, redis, db, txn, user=verified.user, amr=["pwd"], claims=verified.claims, bound=None)
    except auth_service.SecondFactorRequired as exc:
        return _page(pages.second_factor(txn.id, exc.challenge, client.name), form_target=target)
    except auth_service.SecondFactorEnrolmentRequired:
        await auth_service.clear_failures(redis, verified.failure_key)
        enrolment = await mfa_service.begin_totp_signed_in(db, verified.user)
        ticket = await oidc_service.start_ticket(redis, txn, verified.user)
        return _page(pages.enrol(txn.id, ticket, client.name, enrolment.secret, enrolment.otpauth_uri),
                     form_target=target)
    except auth_service.AccountLoginThrottledError:
        return _page(pages.sign_in(txn.id, client.name, error="Too many attempts. Wait and try again.",
                                   username=username), 429, form_target=target)
    except (auth_service.AuthenticationError, auth_service.TenantSelectionRequiredError):
        return _page(pages.sign_in(txn.id, client.name, error=_FAILED, username=username), 401, form_target=target)
    except (auth_service.SecondFactorUnreachable, SecondFactorUnavailable, oidc_service.OidcUnavailable):
        return _page(pages.message("Try again later", "Sign-in is not available right now."), 503)


@oauth_router.post("/oauth/authorize/second-factor")
async def second_factor(
    request: Request, db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> Response:
    form = await _form(request)
    try:
        txn = await _transaction(request, redis, form)
    except oidc_service.OidcUnavailable:
        return _page(pages.message("Try again later", "Sign-in is not available right now."), 503)
    if txn is None:
        return _page(pages.message("Sign-in expired", _EXPIRED), 400)
    client = await oidc_service.get_client(db, txn.client_id)
    if client is None:
        return _page(pages.message("Cannot sign in", "This request is not valid."), 400)
    target, challenge = _origin(txn.redirect_uri), form.get("challenge", "")
    code = form.get("code", "").strip().replace(" ", "")
    if not await _throttle(redis, request, "login-factor"):
        return _page(pages.second_factor(txn.id, challenge, client.name, error="Too many attempts. Wait and try again."),
                     429, form_target=target)
    try:
        user, claims, amr, bound = await auth_service.verify_second_factor(
            db, redis, challenge=challenge,
            code=code if _DIGITS.match(code) else None, recovery_code=None if _DIGITS.match(code) else code,
        )
        # The code was just spent (authenticator step recorded, or recovery code marked used): keep that BEFORE a
        # sign-in code is issued, or the same code could be used again (found by the staging browser test, 6 Dec).
        await db.commit()
        return await _finish(request, redis, db, txn, user=user, amr=amr, claims=claims, bound=bound)
    except auth_service.AccountLoginThrottledError:
        return _page(pages.message("Too many attempts", "Sign in again after a few minutes."), 429)
    except auth_service.AuthenticationError as exc:
        if "expired" in str(exc):
            return _page(pages.sign_in(txn.id, client.name, error="Your sign-in expired. Enter your password again."),
                         401, form_target=target)
        return _page(pages.second_factor(txn.id, challenge, client.name, error="That code is not valid."),
                     401, form_target=target)
    except (auth_service.SecondFactorUnreachable, SecondFactorUnavailable, oidc_service.OidcUnavailable):
        return _page(pages.message("Try again later", "Sign-in is not available right now."), 503)


def _token_error(code: str, description: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        {"error": code, "error_description": description}, status_code=status_code,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


async def _authenticate_client(db: AsyncSession, client_id: str, secret: str) -> OAuthClient:
    """A confidential client (a portal's own server) must present its secret; a public one is held to PKCE alone.
    Returns the client so the rest of the request does not read it again."""
    client = await oidc_service.get_client(db, client_id)
    if client is None:
        raise oidc_service.OidcError("invalid_client", "unknown client")
    if client.secret_hash is not None and not await verify_password_constant_time_async(secret, client.secret_hash):
        raise oidc_service.OidcError("invalid_client", "client authentication failed")
    return client


@oauth_router.post("/oauth/token")
async def token(
    request: Request, db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> Response:
    if not await _throttle(redis, request, "oauth-token"):
        return _token_error("temporarily_unavailable", "too many requests", 429)
    form = await _form(request)
    grant, client_id = form.get("grant_type"), form.get("client_id", "")
    try:
        client = await _authenticate_client(db, client_id, form.get("client_secret", ""))
        if grant == "authorization_code":
            body = await oidc_service.exchange_code(
                db, redis, client=client, code=form.get("code", ""), redirect_uri=form.get("redirect_uri", ""),
                code_verifier=form.get("code_verifier", ""), user_agent=request.headers.get("user-agent"),
                ip_address=_ip(request),
            )
        elif grant == "refresh_token":
            try:
                access, refresh = await auth_service.refresh(
                    db, refresh_token=form.get("refresh_token", ""), redis=redis, client_id=client.client_id,
                )
            except auth_service.AuthenticationError as exc:
                raise oidc_service.OidcError("invalid_grant", "the refresh token is invalid or expired") from exc
            body = {
                "token_type": "Bearer", "access_token": access, "refresh_token": refresh,
                "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            }
        else:
            raise oidc_service.OidcError("unsupported_grant_type", "use authorization_code or refresh_token")
    except oidc_service.OidcError as exc:
        return _token_error(exc.code, exc.description, 401 if exc.code == "invalid_client" else 400)
    except oidc_service.OidcUnavailable:
        return _token_error("temporarily_unavailable", "try again", 503)
    return JSONResponse(body, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


@oauth_router.get("/oauth/logout")
async def logout(
    request: Request,
    id_token_hint: str = Query("", max_length=4000), post_logout_redirect_uri: str | None = Query(None, max_length=2000),
    state: str | None = Query(None, max_length=512),
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> Response:
    """Ends the session named by an id_token this service issued. Without a valid one nothing is ended and nobody is
    redirected: the page only says so."""
    hint = oidc_service.read_id_token_hint(id_token_hint) if id_token_hint else None
    client = await oidc_service.get_client(db, str(hint["aud"])) if hint else None
    if hint is None or client is None:
        return _page(pages.message("Sign-out", "You are signed out of this application."))
    response = await _end_session(db, redis, hint, client, post_logout_redirect_uri, state)
    # The browser's sign-in session ends with it, or the next silent sign-in would bring the person straight back.
    # Only when the id_token is for the same account: a link on another site cannot sign someone else out.
    held = await oidc_service.peek_sso(redis, request.cookies.get(_SSO_COOKIE))
    if held is not None and held["user"] == str(hint["sub"]):
        await oidc_service.end_sso(redis, request.cookies.get(_SSO_COOKIE, ""))
        _clear_sso(response)
    return response


async def _end_session(
    db: AsyncSession, redis: Redis, hint: dict, client: OAuthClient,
    post_logout_redirect_uri: str | None, state: str | None,
) -> Response:
    try:
        sid = uuid.UUID(str(hint["sid"]))
    except ValueError:
        return _page(pages.message("Sign-out", "You are signed out of this application."))
    session = await db.get(AuthSession, sid)
    if session is not None and session.client_id == client.client_id and str(session.user_id) == str(hint["sub"]):
        if await session_service.end(db, sid, "logout"):
            records.record(db, "sign_out", user_id=session.user_id, session_id=sid, via="oidc")
        await db.commit()
        await revoke_session(redis, str(sid))
    if post_logout_redirect_uri and post_logout_redirect_uri in client.post_logout_redirect_uris:
        return RedirectResponse(
            _with_query(post_logout_redirect_uri, state=state), status_code=303, headers=_headers(),
        )
    return _page(pages.message("Signed out", "You have been signed out."))


@oauth_router.post("/oauth/authorize/enrol")
async def enrol(
    request: Request, db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> Response:
    """Turns on the second factor an account must have, then shows its recovery codes once."""
    form = await _form(request)
    try:
        txn = await _transaction(request, redis, form)
        client = await oidc_service.get_client(db, txn.client_id) if txn is not None else None
        if txn is None or client is None:
            return _page(pages.message("Sign-in expired", _EXPIRED), 400)
        ticket, target = form.get("ticket", ""), _origin(txn.redirect_uri)
        if not await _throttle(redis, request, "login-factor"):
            return _page(pages.message("Try again later", "Too many attempts."), 429)
        user_id = await oidc_service.load_ticket(redis, ticket, txn, stage="pending", count_try=True)
        user = await db.get(User, user_id) if user_id is not None else None
        if user is None or not user.is_active:
            return _page(pages.message("Sign-in expired", _EXPIRED), 400)
        pending = await mfa_service.pending_enrolment(db, user)
        if pending is None:
            return _page(pages.message("Sign-in expired", _EXPIRED), 400)
        try:
            codes = await mfa_service.confirm_totp(db, user, factor_id=pending.factor_id, code=form.get("code", ""))
        except mfa_service.WrongCode:
            return _page(pages.enrol(txn.id, ticket, client.name, pending.secret, pending.otpauth_uri,
                                     error="That code is not valid."), 401, form_target=target)
        await oidc_service.advance_ticket(redis, ticket)
        return _page(pages.recovery_codes(txn.id, ticket, client.name, codes), form_target=target)
    except (SecondFactorUnavailable, oidc_service.OidcUnavailable):
        return _page(pages.message("Try again later", "Sign-in is not available right now."), 503)


@oauth_router.post("/oauth/authorize/enrolled")
async def enrolled(
    request: Request, db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> Response:
    """The person has saved the recovery codes: the sign-in continues, with the second factor on its record."""
    form = await _form(request)
    try:
        txn = await _transaction(request, redis, form)
        if txn is None:
            return _page(pages.message("Sign-in expired", _EXPIRED), 400)
        ticket = form.get("ticket", "")
        user_id = await oidc_service.load_ticket(redis, ticket, txn, stage="confirmed", count_try=False)
        user = await db.get(User, user_id) if user_id is not None else None
        if user is None or not user.is_active:
            return _page(pages.message("Sign-in expired", _EXPIRED), 400)
        claims = await auth_service.claims_for_sign_in(db, user=user)
        await oidc_service.use_ticket(redis, ticket)
        return await _finish(request, redis, db, txn, user=user, amr=["pwd", "otp"], claims=claims, bound=None)
    except auth_service.AuthenticationError:
        return _page(pages.message("Cannot sign in", _FAILED), 403)
    except oidc_service.OidcUnavailable:
        return _page(pages.message("Try again later", "Sign-in is not available right now."), 503)
