"""Settings for the standalone Blumax Auth service.

Phase 1 (see MIGRATION.md): this service issues THIN identity tokens only
-- sub/iss/aud/iat/exp/jti/type, never tenant_id/roles/facility_id/etc.
Those business claims stay Core's (or, later, something Core builds on
top of a Blumax Auth token) -- see MIGRATION.md's own "token scope"
decision for why, and ARCHITECTURE.md for the full identity-vs-
authorization boundary this service must never cross.

Deliberately mirrors blumax-backend's app/core/config.py field names
(JWT_PRIVATE_KEY, JWT_DEV_KEY_PATH, JWT_PREVIOUS_PUBLIC_KEY, JWT_ISSUER,
JWT_AUDIENCE) so a later side-by-side diff during the real cutover is
trivial, and so the signing-key rotation mechanism (see app/core/keys.py)
is byte-for-byte the same shape Core already uses in production -- not
reinvented.
"""
from __future__ import annotations

import json
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # hide_input_in_errors: a refused setting must never put the raw input (passwords in URLs, the signing key) into the
    # error text or the logs; pydantic otherwise appends a truncated `input_value={...}` of every setting.
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

    APP_NAME: str = "blumax-auth-backend"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False

    # Phase 4I-1 (Superadmin frontend integration): this service's first
    # browser-direct consumer. Every prior consumer (Labs, Pharmacy) only
    # ever called /auth/* server-to-server from its own backend, which
    # needs no CORS at all -- a browser calling this service's /auth/login
    # directly, the way Superadmin's console now does, is new. Mirrors
    # blumax-backend's own ALLOWED_ORIGINS field name/shape exactly (same
    # JSON-array-or-comma-list env parsing below) so a deployment already
    # configuring Core's CORS knows this one works the same way. Empty by
    # default: an operator must opt a browser origin in explicitly.
    ALLOWED_ORIGINS: list[str] = []

    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def _parse_origins(cls, v: object) -> object:
        if isinstance(v, str):
            v = v.strip()
            if v.startswith("["):
                return json.loads(v)
            return [item.strip() for item in v.split(",") if item.strip()]
        return v

    DATABASE_URL: str
    # Pool per web process (WEB_CONCURRENCY processes). Defaults = SQLAlchemy's own, so an unset value changes nothing.
    DATABASE_POOL_SIZE: int = 5
    DATABASE_MAX_OVERFLOW: int = 10
    DATABASE_POOL_TIMEOUT: int = 30
    REDIS_URL: str

    # --- JWT / signing keys -------------------------------------------------
    # Same env var names and same rotation shape as blumax-backend's
    # app/core/keys.py, deliberately -- see that module's own docstring for
    # the rotation sequence this mirrors.
    JWT_PRIVATE_KEY: str = ""
    # Production (owner decision 29 Nov, note 46): the PEM lives in a read-only secret file mounted into the container
    # (e.g. /run/secrets/auth_jwt_private_key), so it is not in the environment or `docker inspect`. Set this OR
    # JWT_PRIVATE_KEY, never both (refused at start: which one signs would be ambiguous).
    JWT_PRIVATE_KEY_FILE: str = ""
    JWT_DEV_KEY_PATH: str = ".dev-keys/auth-jwt-private.pem"
    JWT_PREVIOUS_PUBLIC_KEY: str = ""
    JWT_ISSUER: str = "https://auth.blumax.health"
    JWT_AUDIENCE: str = "blumax"

    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 14
    # A refresh token presented again within this many seconds of its own rotation gets the SAME new token pair back
    # (two tabs or two requests racing one session). After it, reuse follows the reuse-detection rules. 0 = off.
    REFRESH_REPLAY_GRACE_SECONDS: int = 30
    # Session clean-up (app/services/session_cleanup.py): how often it runs (0 = off) and how long an expired
    # refresh row is kept before it is deleted.
    SESSION_CLEANUP_INTERVAL_SECONDS: int = 300
    REFRESH_ROW_RETENTION_DAYS: int = 7
    # A session ends this long after sign-in however often it is refreshed.
    SESSION_ABSOLUTE_MAX_DAYS: int = 90
    # Finished sessions (they hold addresses) and finished invitations are deleted after this long.
    SESSION_RECORD_RETENTION_DAYS: int = 90
    # Outgoing events (sessions ended, accounts changed): the Redis stream they are sent to. Empty = not sent yet;
    # they wait in the database. Published rows are deleted after OUTBOX_RETENTION_DAYS.
    EVENT_STREAM_NAME: str = ""
    EVENT_PUBLISH_INTERVAL_SECONDS: float = 2.0
    EVENT_STREAM_MAXLEN: int = 100_000
    OUTBOX_RETENTION_DAYS: int = 30
    # How long an invitation or an administrator's reset link works.
    INVITATION_TTL_HOURS: int = 72

    # --- Rate limiting (login) ----------------------------------------------
    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = 10
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 60
    # Per-account failed-login limit for a login that names a hospital
    # (tenant-scoped mode only). Keyed by tenant + normalized identifier, so
    # it applies whether or not the account exists (no enumeration); only
    # failures count, and a successful login clears the counter.
    LOGIN_ACCOUNT_FAILURE_LIMIT: int = 10
    # Password hashing runs on worker threads, never on the event loop, so one slow check does not stall every other request.
    # At most this many run at once per process: a burst of logins queues here instead of starving refresh and key reads.
    PASSWORD_HASH_CONCURRENCY: int = 4
    LOGIN_ACCOUNT_FAILURE_WINDOW_SECONDS: int = 900

    # --- Session revocation fail-mode ---------------------------------------
    # The prior Core audit found session-revocation checks silently fail
    # OPEN if Redis is unreachable (a logged-out user's still-unexpired
    # access token would be honoured again). This service makes the choice
    # explicit and observable instead -- see app/core/session_revocation.py.
    # "closed" = treat "can't reach Redis" as "treat session as revoked"
    # (safer default); "open" exists only for an operator who has decided
    # availability matters more for a given deployment, logged loudly either
    # way.
    SESSION_REVOCATION_FAIL_MODE: str = "closed"  # "closed" | "open"
    # How long a revocation marker itself persists. Must outlive the longest
    # access token that could have been issued before the marker was
    # written, or a token minted just before revocation could start
    # verifying again once the marker expires. 26h mirrors Core's own
    # SESSION_REVOCATION_TTL_SECONDS margin above its ~24h access-token
    # lifetime; this service's own access tokens are far shorter-lived
    # (ACCESS_TOKEN_EXPIRE_MINUTES above), so this is a deliberately generous
    # upper bound, not a tight fit.
    SESSION_REVOCATION_TTL_SECONDS: int = 26 * 60 * 60

    # --- Service-to-service authentication (Phase 5) ------------------------
    # A service token is a DISTINCT claim type (type="service", never
    # "access"/"refresh") identifying an application, not a human -- see
    # app/core/security.py's ServiceTokenClaims and app/models/
    # service_account.py. Deliberately short-lived: a service re-requests one
    # whenever it needs it rather than holding a long-lived credential in
    # memory, bounding the blast radius of a leaked token. Matches Core's own
    # service-token TTL (10 minutes) -- not reinvented, just the one Core
    # parameter worth keeping as-is since nothing about Blumax Auth's design
    # argues for a different value.
    SERVICE_TOKEN_EXPIRE_MINUTES: int = 10

    # --- Organization-scoped service tokens (note 44, step S2) ---------------
    # Audiences a scoped token may be issued for. A grant row for any other audience is never honoured: a typo or a
    # stale grant cannot mint a token for a service nobody agreed to. Billing is the first relying service.
    SCOPED_TOKEN_AUDIENCES: list[str] = ["blumax-billing", "blumax-core"]

    # --- SSO code exchange (Phase 5) -----------------------------------------
    # Short-lived, single-use, Redis-backed authorization code -- see
    # app/core/sso_code.py. 60s mirrors Core's own SSO_CODE_TTL_SECONDS: long
    # enough for a browser redirect round-trip, short enough to bound replay
    # exposure if a code leaks (e.g. via a referrer header or browser
    # history) before it's consumed.
    SSO_CODE_TTL_SECONDS: int = 60
    # Destination apps a code may target via the PUBLIC, unauthenticated
    # consume endpoint (POST /auth/sso/code/consume) -- mirrors Core's
    # PUBLIC_CONSUME_DESTINATION_APPS. Every other destination may only be
    # redeemed by an authenticated service account via POST /auth/sso/
    # exchange. Empty by default: an operator must opt a destination into
    # the public, no-service-account path explicitly.
    SSO_PUBLIC_CONSUME_DESTINATION_APPS: list[str] = []

    # --- Password reset (Phase 5) --------------------------------------------
    # Same Redis-backed, single-use, GETDEL-consumed primitive as an SSO
    # code (see app/core/password_reset.py) -- reusing the mechanism rather
    # than inventing a second one. 15 minutes is long enough for someone to
    # receive and act on a reset link/code, short enough to bound exposure
    # if it leaks before use.
    PASSWORD_RESET_TTL_SECONDS: int = 15 * 60
    # The code that proves control of an account's e-mail address; longer than a reset code because the person may
    # open the message later, and it only turns on recovery for that address.
    EMAIL_VERIFICATION_TTL_SECONDS: int = 24 * 60 * 60
    # Where the message sends the person: "{code}" is replaced by the one-time code. Empty = the message carries the
    # code only. Never put a code in a URL that a proxy logs unless this page is served by Auth itself.
    PASSWORD_RESET_URL_TEMPLATE: str = ""
    EMAIL_VERIFICATION_URL_TEMPLATE: str = ""
    # --- Outgoing e-mail (recovery and verification messages) -------------------------------------------------
    # "none": nothing is sent (a code is then never minted, so nothing is left unusable); "smtp": a real server
    # (staging: a mail catcher; production: the provider chosen by the owner); "memory": tests only.
    MAIL_PROVIDER: Literal["none", "smtp", "memory"] = "none"
    MAIL_FROM: str = ""
    MAIL_SMTP_HOST: str = ""
    MAIL_SMTP_PORT: int = 587
    MAIL_SMTP_USERNAME: str = ""
    MAIL_SMTP_PASSWORD: str = ""
    MAIL_SMTP_PASSWORD_FILE: str = ""
    MAIL_SMTP_STARTTLS: bool = True
    MAIL_SMTP_SSL: bool = False
    MAIL_SMTP_TIMEOUT_SECONDS: float = 10.0
    PASSWORD_MIN_LENGTH: int = 8
    # New passwords of tenant accounts (and of older global ones once PASSWORD_STRICT_FOR_GLOBAL is on) need this
    # many characters unless the account has a second factor; see app/core/password_rules.py.
    PASSWORD_MIN_LENGTH_WITHOUT_SECOND_FACTOR: int = 15
    PASSWORD_MAX_LENGTH: int = 128
    PASSWORD_STRICT_FOR_GLOBAL: bool = False
    PASSWORD_BLOCKLIST_FILE: str = ""
    # How new password hashes are made. Both kinds are always verified. Switch to argon2id only once no release
    # that cannot read it will be rolled back to. Tenant accounts are then re-hashed when they next sign in; accounts
    # copied from Core keep Core's hash.
    PASSWORD_HASH_SCHEME: Literal["bcrypt", "argon2id"] = "bcrypt"
    # While two kinds of hash exist, a refused sign-in answers no faster than this, so its speed says nothing about
    # which kind (or whether) an account exists. Applies when the scheme is argon2id.
    LOGIN_FAILURE_MIN_SECONDS: float = 0.5
    # Second factor: file with the encryption key(s) for authenticator-app secrets. Empty = nobody can set one up.
    MFA_SECRET_KEY_FILE: str = ""
    MFA_CHALLENGE_TTL_SECONDS: int = 300
    # OpenID Connect sign-in for the products (the page a browser sits on, the code it returns, the id_token's life).
    OIDC_TRANSACTION_TTL_SECONDS: int = 600
    OIDC_CODE_TTL_SECONDS: int = 60
    OIDC_ID_TOKEN_TTL_SECONDS: int = 300
    # Single sign-on session: after a password (and second-factor) sign-in the browser holds one opaque cookie, so the
    # next product, or the same product after a reload, gets a code without asking again. Off by default: with it off,
    # every authorize request without a transaction answers prompt=none with login_required, as before. The lifetime is
    # absolute (not extended by use); ending sessions, a password change or a deactivation end it at once.
    OIDC_SSO_ENABLED: bool = False
    OIDC_SSO_TTL_SECONDS: int = 8 * 60 * 60
    MFA_CHALLENGE_MAX_ATTEMPTS: int = 5
    TOTP_ISSUER_NAME: str = "BluMax"
    # An administrator's deactivation and password reset (/admin/identities) end the user's access tokens through the Redis
    # marker AND, by default, revoke their refresh rows in the same transaction, as a user's own password change does
    # (security review SR-01: with the rows left alive, an unused refresh token worked again once the marker had expired,
    # or at once after the account was re-activated). Set False only to restore the old behaviour; it is not recommended.
    ADMIN_ACTIONS_END_REFRESH_SESSIONS: bool = True

    # --- Core user sync (2026-10-24) -----------------------------------------
    # This service's own `users` table is a one-way mirror of Core's --
    # seeded once by scripts/migrate_core_user.py, kept current afterward
    # only by Core's own blumax_auth_user_sync_relay.py calling POST
    # /internal/users/sync. Checked against a static shared-secret header
    # (X-Blumax-Auth-User-Sync-Key), the same one-key-per-consumer-direction
    # convention Core's own relays already use for calling OUT to Pharmacy/
    # Labs -- simpler than this service's own OAuth-style service-account
    # tokens (Phase 5) for a single internal, platform-fixed caller.
    CORE_USER_SYNC_SERVICE_KEY: str = "dev-blumax-auth-user-sync-key-change-me"

    # Core's own `ISSUE_VIA_BLUMAX_AUTH` migration flag (2026-10-25): once
    # Core has done ALL of its own login business-rule checks (password,
    # temp-password expiry, locked account, platform-admin tenant
    # resolution -- everything this service's own /auth/login does not yet
    # replicate, by design; see MIGRATION.md), it calls POST /internal/
    # tokens/mint-for-verified-identity to get a token for that already-
    # verified identity instead of minting one itself. A DIFFERENT,
    # dedicated key from CORE_USER_SYNC_SERVICE_KEY above -- that one only
    # ever lets Core push sync data in; this one lets Core obtain a real,
    # usable token pair, a materially more sensitive capability, so a leak
    # or rotation of one is never a leak or rotation of the other.
    CORE_TOKEN_MINT_SERVICE_KEY: str = "dev-blumax-auth-token-mint-key-change-me"

    # Fixes a real live gap, not a hypothetical (2026-10-26): POST
    # /auth/password-reset/request echoed the reset code (`dev_reset_code`)
    # to ANY caller, for ANY identifier, whenever ENVIRONMENT != production
    # -- no auth on the request, rate-limited by IP only. That was built
    # when "non-production" meant "no real users," which stopped being
    # true the moment Core's user-sync relay started mirroring real
    # hospital staff accounts here. An unauthenticated caller could reset
    # any real synced account's password and take it over. The echo now
    # additionally requires this header (X-Dev-Tooling-Reveal-Key) --
    # still no real SMS/email transport exists (see docs/PHASE5_
    # BLUMAX_AUTH_CAPABILITY_COMPLETION.md), so this is what lets an
    # authorized developer/QA script exercise the full reset flow without
    # one, while a public caller now gets only the generic 202 response,
    # same as production.
    DEV_TOOLING_RESET_CODE_REVEAL_KEY: str = "dev-tooling-reset-code-reveal-key-change-me"

    # --- Tenant-scoped staff identity (2026-11-28) ---------------------------
    # Owner decision 2026-11-28: "One tenant = one customer hospital
    # organization = its own staff identity namespace." Ravi at Apollo and
    # Ravi at Yashoda are two separate accounts (different ids, credentials,
    # roles), never linked automatically. "off" (default) keeps every
    # existing flow byte-for-byte: no tenant-scoped account can be created,
    # and the `tenant` field on login / password-reset is ignored. "on"
    # enables tenant-scoped creation (POST /admin/identities with tenant_id)
    # and tenant-aware login/reset. Global legacy rows (users.tenant_id IS
    # NULL) keep working in both modes. See app/models/user.py.
    TENANT_SCOPED_IDENTITY_MODE: str = "off"  # "off" | "on"

    @field_validator("TENANT_SCOPED_IDENTITY_MODE", mode="before")
    @classmethod
    def _parse_tenant_mode(cls, v: object) -> object:
        value = str(v).strip().lower() if v is not None else "off"
        if value not in ("off", "on"):
            raise ValueError("TENANT_SCOPED_IDENTITY_MODE must be 'off' or 'on'")
        return value

    @model_validator(mode="after")
    def _no_dev_service_keys_in_production(self) -> Settings:
        """Production refuses to start with a missing, short or development value for the keys Core uses to push users
        and to mint tokens (identity audit 28 Nov: staging ran with these defaults). The values are never echoed."""
        if self.environment_name != "production":
            return self
        weak = [name for name in ("CORE_USER_SYNC_SERVICE_KEY", "CORE_TOKEN_MINT_SERVICE_KEY")
                if len(getattr(self, name) or "") < 32 or getattr(self, name) == type(self).model_fields[name].default]
        if weak:
            raise ValueError(f"REFUSED in production: set real values (32+ characters) for {', '.join(weak)}")
        return self

    @property
    def tenant_scoped_identity_enabled(self) -> bool:
        return self.TENANT_SCOPED_IDENTITY_MODE == "on"

    @property
    def environment_name(self) -> str:
        """ENVIRONMENT normalised once (strip + lower-case), so "Production" and " production " are production
        everywhere: the start-up guard, the dev reset-code reveal, the signing-key rule and cookie flags all use this."""
        return str(self.ENVIRONMENT).strip().lower()

    @property
    def is_production(self) -> bool:
        return self.environment_name == "production"


settings = Settings()  # type: ignore[call-arg]
