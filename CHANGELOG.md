# Changelog

Started with 0.5.2; earlier releases are described in their tag commits (`git log v0.5.1`).

## blumax-auth library 0.9.0: calling side of service authentication (unreleased)

Additive. `AuthServiceTokenClient` asks BluMax Auth (`POST /auth/service-token/scoped`) for a short-lived token for one audience,
one organisation and named actions, keeps it until a minute before it expires, asks Auth once per key however many callers wait
(async `token()` and sync `token_sync()`), and separates `ServiceTokenRefused` (401/403, remembered for a few seconds) from
`ServiceTokenUnavailable` (transient). The secret may come from a file, is never logged and is not in repr(). It does not call
Core. The receiving side already exists (`TokenVerifier(profile="auth")`, `AuthContext.service_actions`).

## blumax-auth library 0.8.1: the module's own archetype (unreleased)

Additive. `ModuleAccess.archetype` (optional): the module decides the person's archetype from its own roles and
`with_module_access` applies it, so a module's existing `ctx.archetype == "TENANT_ADMIN"` / `require_archetype` checks keep
working for a BluMax Auth token without editing each site. Unknown values are refused (ValueError); None changes nothing.

## blumax-auth library 0.8.0: one-line wiring of module-owned authorisation (unreleased)

Additive; a service that does not call `configure_module_authorizer` behaves exactly as on 0.7.0.

- `blumax_auth.configure_module_authorizer(authorizer, source=<"core"|"compare"|"local" or a callable>)` registers a
  module's `LocalAuthorizer` once. Then, without touching any route: a BluMax Auth token is resolved against the module's own
  tables inside `require_auth` (no active membership -> 403; module DB down -> 503; the module's facility scope and
  provider link are attached), and `require_permission` / `check_permission` are answered from the module's tables for an
  Auth token always, and for a Core token by `source`: `core` (Core's answer, default), `compare` (Core's answer stands,
  differences counted/logged), `local` (the module's answer; Core is not asked). A service using only Auth tokens need not
  call `configure_permissions`.
- `ModuleAccess.provider_id` (optional): the clinician record the person is; `with_module_access` sets `AuthContext.provider_id`.
- Service tokens and platform administrators keep their existing paths.

## blumax-auth library 0.7.0: BluMax Auth tokens and module-owned authorisation (unreleased)

Additive. A service that changes nothing behaves exactly as on 0.6.5 (Core profile is the default; every new
`AuthContext` field has a neutral default). Not tagged yet.

- **Auth token profile.** `configure(..., profile="auth", product_audience="blumax-<service>")`, or
  `TrustAnchor(..., profile="auth", product_audience=...)` inside `also_trust` to accept Core's and Auth's tokens side by
  side. The product audience is required **and enforced** (a token for another product is refused). Human tokens need
  `sid` and exactly one of `tid` / `adm` (platform scope); service tokens need `tid` and a non-empty `scope`; `act` is
  refused. `rol`, `arc`, `fac`, `afc`, `tsl` are **ignored** even when present: the context is identity only,
  archetype `VIEWER`, `facility_ids` **empty** (not `None`, which would mean unrestricted).
- **New `AuthContext` fields:** `issuer_kind` ("core" / "auth"), `service_actions` (a service token's `scope`),
  `auth_time`, `amr`, `module_access`; `is_auth_issued`; `with_module_access(access, active_facility_id=)`.
- **Module-owned authorisation** (`blumax_auth.local_authz`): a module implements `AccessLoader.load(tenant_id, user_id)`
  over its own tables and returns `ModuleAccess(roles, permissions, facility_ids, version)`. `LocalAuthorizer` caches it
  per person (30 s default, negative answers 5 s, bounded, single-flight, `invalidate*`), denies by default, refuses with
  503 when the module's database cannot answer (never an allow; an optional `stale_ttl_seconds` bridges short outages).
  `require_local_permission(code, authorizer=, mode=, legacy=, allow_platform_admin=False, service_scope=None)` is the
  route dependency. Rollout switch per route group: `legacy` (old decision, default for the migration), `compare` (old
  decision stands, disagreements counted in `blumax_local_authz_total` and logged), `enforce` (the module decides).
- Does **not** need Core, Core's Redis or Core's catalogue. The older `require_permission` / `local_permissions` paths
  are untouched and still serve Core tokens.
- Tests: 54 new (`tests/test_auth_tokens_and_local_authz.py`); whole suite 844 passed, 28 skipped, 1 expected failure.

## auth-backend: password recovery by verified e-mail (unreleased)

Service only. Contains migration `015` (one nullable column `users.email_verified_at`; older code ignores it).
**Rolling back drops it: every account becomes unverified.** After this migration, recovery by e-mail reaches nobody
until accounts verify their address, so verify before relying on it.

- **Recovery is sent by e-mail, to a verified address only.** `POST /auth/password-reset/request` starts from the
  username, finds that one account, and (only if its address is verified and a mail provider is configured) mints a code and
  sends it. The answer is the same for every case, and the message is sent after the response, so neither the content
  nor the timing shows whether an account exists. Two accounts that share an address are separate: a code names one.
  An unverified account, or a server with no provider, gets **no code at all**.
- **Only a hash of the code is stored** (Redis key = SHA-256 of the code; single use; 15 minutes). The code is never in
  an API response in production; outside production it is returned only to a caller holding the developer-tooling key.
- **Proving control of the address:** `POST /auth/email/verification` (signed in) sends a one-time code (24 hours);
  `POST /auth/email/verification/confirm` takes it. Accepting an invitation also verifies the address it was sent to.
- **Mail provider is configuration:** `MAIL_PROVIDER` = `none` (default: nothing sent), `smtp` (`MAIL_FROM`,
  `MAIL_SMTP_HOST/PORT/USERNAME`, password in `MAIL_SMTP_PASSWORD_FILE`, STARTTLS or SSL) or `memory` (tests; refused in
  production). Staging uses a mail catcher; the production provider is the owner's choice. Message bodies are never logged.
- Existing accounts (e.g. the 444 copied from Core) are **unverified** until the person verifies or accepts an invitation.

## auth-backend: platform administrators, second-factor policy, server-side clients (unreleased)

Service only. Contains migration `014` (adds columns with defaults; older code runs unchanged). **Rolling back drops the
platform-administrator flag and every second-factor requirement.** Nothing changes until an account, an organisation or a
client is set up.

- **Platform administrators are a platform-level scope**, not tenant accounts: `users.is_platform_admin` (the database
  refuses one with a tenant), token carries `adm` and no `tid`, and they sign in only through a `platform` OpenID client
  (tenant clients refuse them and the reverse). Create one with `scripts/create_platform_admin.py` (password typed at the
  terminal). They always need a second factor.
- **Second-factor policy:** required of platform administrators, of any account flagged `second_factor_required`
  (first administrators are flagged at invitation; `PUT /admin/tenants/{id}/users/{id}/second-factor-required`), and of
  every account of an organisation with `require_second_factor` (set on `PUT /admin/tenants/{id}`; omitted = unchanged).
  The OpenID sign-in page makes the person **set up the authenticator app and shows the recovery codes once** before the
  sign-in finishes; a code issued without the required factor is never exchanged. The older `/auth/login` answers
  **403 `SECOND_FACTOR_ENROLMENT_REQUIRED`**; tokens minted on Core's or a service's word are refused for such an
  account. An owner cannot remove a required factor (an administrator's reset can; they set one up again at next sign-in).
- **Server-side (confidential) clients:** `--confidential` registers a client with a secret (hash kept, shown once) that
  the portal's own server presents at `/oauth/token`, so tokens need not live in the browser; `rotate-secret`.
- **Found and closed during the staging review (6 December):** (1) Core's user sync could rewrite a platform
  administrator's password and name; it is now refused. (2) The identity-administration API could read, disable, set
  the password of, or reset the second factor of a platform administrator; it now answers 404 for one. (3) A session
  that did not use a second factor kept refreshing after one became required; refresh now ends it and the person signs
  in again. (4) The browser-direct SSO redeem started a refreshable session for such an account; it is now refused.
- Not in this release: passkeys, a rollout schedule for other staff, back-channel logout delivery, single sign-on cookie.

## auth-backend: OpenID Connect sign-in for the products (unreleased)

Service only. Contains migration `013` (adds a table and one nullable column; older code runs unchanged). Nothing uses
it until a product is registered with `scripts/provision_oauth_client.py`.

- **Fixed product addresses, one central sign-in.** A product (doctor, admin, pharmacy, labs, ...) is an OpenID client.
  `GET /.well-known/openid-configuration`, `GET /oauth/authorize` (authorization code with **PKCE S256 required**,
  redirect address matched exactly, Auth's own username + password page and second-factor page), `POST /oauth/token`
  (`authorization_code`, `refresh_token`), `GET /oauth/logout` (needs an `id_token` issued here).
- **The browser never says which organisation.** Auth finds the account by username, the account carries its one
  organisation, and the token's `tid` comes from it. The e-mail is not a login name.
- **Tokens for a product:** access token `aud = [platform audience, the product's audience]`, claims `sub` (account
  id), `tid`, `sid`, `auth_time`, `amr`, 15 minutes; **no role, facility or tenant-name claims** (products own roles).
  An `id_token` (5 minutes, `aud` = the client, never accepted as an access token). The session belongs to its client:
  a refresh token works only for that client, a disabled client stops refreshing at once, and a refreshed token keeps
  its audience.
- Pages: no script, nothing from outside, `no-store`, `frame-ancestors 'none'`; the sign-in belongs to the browser that
  opened it (cookie) and is used up by a successful sign-in.
- `GET /auth/me` accepts a token whose audience is a list (it failed with one).
- Not in this release: single sign-on across products (each product asks for the password once), back-channel logout
  calls to products, passkeys, a "second factor required" policy, per-product consent screens.

## auth-backend: session id in tokens, outgoing events (unreleased)

Service only; no migration.

- Access tokens carry `sid`, `auth_time` and `amr`.
- **Signing out one device now ends that session's access token at once**, in Auth and in services that check the
  shared revocation markers (`session_revoked_sid:{sid}`, already read by `blumax_auth`). The same for ending a session
  in the list and for detected reuse of a refresh token. Other devices are unaffected.
- Outgoing events are sent to the Redis stream named in `EVENT_STREAM_NAME` (empty by default: they wait). At least
  once, oldest first; sent rows are deleted after `OUTBOX_RETENTION_DAYS` (30). **No service consumes them yet.**

## auth-backend: password rules, second factor, service secret rotation (unreleased)

Service only. Contains migration `012` (adds only). **Rolling the application back after people have set up a second
factor turns it off for them**, because older code does not ask for it.

- **Second factor: authenticator app (TOTP) with ten one-time recovery codes.** `GET /auth/mfa`, `POST /auth/mfa/totp`,
  `.../totp/confirm`, `.../recovery-codes`, `.../remove`; changes need the password again and are capped at 20 an hour. Sign-in of such an account
  answers **403 `SECOND_FACTOR_REQUIRED`** with a `challenge`, finished at `POST /auth/login/mfa`. No application has
  a screen for this yet. Secrets are encrypted with the key in `MFA_SECRET_KEY_FILE`; without the file nobody can set
  one up. Nobody is required to have one yet.
- A second factor belongs to **one account**, which belongs to one organisation: the same person's accounts in other
  organisations have their own (or none), and nothing links them.
- **No way round it:** tokens minted on Core's word and service-issued sign-in codes are refused for such an account.
  It protects only sign-ins made through Auth; Core's own sign-in is unaffected.
- **Lost device:** `DELETE /admin/tenants/{tenant_id}/users/{user_id}/second-factor` (control plane) or
  `DELETE /admin/identities/{id}/second-factor` (identity administrator). Ends every session.
- **New passwords of tenant accounts** need 15 characters (8 with a second factor), at most 128 (72 bytes while hashes
  are bcrypt), and may not be an obvious one. No list of leaked passwords is shipped (`PASSWORD_BLOCKLIST_FILE`).
  Older global accounts keep the 8-character rule until `PASSWORD_STRICT_FOR_GLOBAL` is on. A refused password does
  not use up a reset code or invitation.
- **Argon2id** can be switched on with `PASSWORD_HASH_SCHEME=argon2id` (default stays bcrypt). Both are verified;
  tenant accounts are re-hashed at their next sign-in. Switch only once no rollback target lacks this release.
- **Service accounts:** `rotate-secret --overlap-hours N --expires-days D` keeps the old secret working during a
  switch-over and can give the new one an end date.
- Not in this release: passkeys, a "second factor required" policy, e-mail delivery.

## auth-backend: sessions, security record, tenant provisioning (unreleased)

Service only. Contains migration `011` (adds only; older code runs on the new schema).

- **Sessions.** One per sign-in. A session ends on sign-out, password change or reuse of a rotated refresh token, and
  at `SESSION_ABSOLUTE_MAX_DAYS` (default 90) however often it is refreshed. **Reuse now ends that session only**, not
  every session of the account. A refresh token revoked by sign-out or a password change is simply refused. Tokens
  issued before the upgrade get a session when next refreshed. `GET /auth/sessions`, `DELETE /auth/sessions/{id}`.
- **Security record** (`security_events`): sign-ins and refusals, password and account changes, invitations, tenant and
  grant changes. Append only (a trigger refuses update, delete and truncate); written in the same transaction as the
  change. A name that matched no account is stored as a hash.
- **Provisioning without Core**, for a service account with `may_provision_tenants` (new,
  `provision_service_account.py create --may-provision-tenants`): `PUT/GET /admin/tenants/{id}`,
  `POST /admin/tenants/{id}/invitations` (idempotent by `request_id`; needs a username, unique across the platform,
  and an e-mail, unique inside the organisation), `POST .../users/{user_id}/invitation`
  (new link or administrator reset). The person sets the password with `POST /auth/invitations/accept`. Invitations
  need `TENANT_SCOPED_IDENTITY_MODE=on`. A suspended or closed tenant cannot sign in or refresh.
- **Outgoing events** are written to `outbox_events`. **Nothing publishes them yet.**
- No e-mail is sent: the caller receives the invitation token and delivers it.
- `scripts/migrate_core_user.py` refuses a row without a password hash itself (the column now allows null), and
  detects an existing identifier ignoring case.

## auth-backend: sign-in and session fixes (unreleased)

Service only; the `blumax_auth` package is unchanged. Contains migration `010`.

- **Usernames are unique across the whole platform**, ignoring case and outer spaces, whatever the organisation: one
  unique index on the normalised username alone (`username_normalized`, kept by a database trigger so no application
  version can leave it out of step). The per-organisation index on (organisation, username) is gone. The same e-mail
  (`identifier`) may belong to accounts of different organisations, not twice in one.
- **Sign-in and password recovery start from the username**, and the organisation comes from the account, never from
  the request. The e-mail of an account that has an organisation is not a login name. A hospital code, if still sent,
  is only a check: it must name the account's own organisation. Older global accounts may still sign in by their
  e-mail until each has a username (the data move). **On staging 210 of 444 accounts have no username yet.**
- A new account of an organisation needs a username (3 to 64 of letters, digits, dot, hyphen, underscore). Matching
  is case-insensitive; a global account may not take a username that exists in any organisation or one that is
  another global account's identifier. A clash from Core's user sync is a 409, as other conflicts are.
- **Failed sign-ins are counted per account**, whichever login name was typed, and a successful sign-in clears the count.
- **Session clean-up** runs in the service every `SESSION_CLEANUP_INTERVAL_SECONDS` (default 300, 0 = off): refresh rows
  expired for more than `REFRESH_ROW_RETENTION_DAYS` (default 7) are **deleted**, and expired replay copies are cleared.
  The first run after deploying removes the existing backlog.
- The private signing key is parsed once per process, not once per token.
- The image installs runtime packages only.
- **Migration `010`** adds the trigger and the platform-wide username index, replaces the global case-sensitive
  indexes by `lower(identifier)` for global accounts, drops the per-organisation username index, makes 9 timestamp
  columns NOT NULL and adds two indexes. It refuses to run, changing nothing, if two accounts share a username ignoring
  case, a username equals a global account's identifier, or a global identifier is used twice or has outer spaces.
  Older code runs on the new schema; the trigger fills `username_normalized` for it.

## blumax-auth library 0.6.5: permission catalogue shared between processes (2026-12-03)

- **Shared copy of the permission catalogue** (opt-in, `PERMISSION_CATALOGUE_CACHE_DIR`): found on staging 2 Dec 2026, a service with `PERMISSION_LOCAL_MODE=local`
  refused signed-in reads (503 `PERMISSION_CHECK_UNAVAILABLE`) with Core stopped, in every server process that had not yet fetched the catalogue itself
  (reproduced 3 Dec: 3 processes, 23 of 30 reads refused one second after Core stopped). With the directory set, one process's fetch serves them all and
  survives a process restart; the copy is ignored after 24 h or if another user could have written it. Off unless set.

## blumax-auth library 0.6.5: signing keys available to a cold process while Core is down (2026-12-03)

- **`blumax_auth.warm_jwks()`** (new, opt-in): call once from a service's startup after `configure()`. Every configured key cache loads its keys before the
  process serves; if Core is down at boot it keeps retrying in the background (1 s doubling to 30 s). Never raises. A service that does not call it behaves
  exactly as before. Found on dev 2 Dec 2026: with Core stopped, IPD (two server processes) answered 401 "signing keys unavailable" for about one request in
  three, because a process that had never fetched the keys had nothing to verify with.
- **Persisted last-good keys** (opt-in, `BLUMAX_AUTH_JWKS_CACHE_DIR` or `JwksCache(persist_dir=...)`): every successful fetch also writes the PUBLIC key set
  (atomic, mode 0600, with its fetch time); a cold process loads it. The hard stale bound (`BLUMAX_AUTH_JWKS_MAX_STALE_SECONDS`, 24 h) counts from the
  original fetch, so a withdrawn key is not trusted past it; rotation is unchanged. The directory must be writable only by the service. Off unless set.
- No change to issuer/audience/signature checks; an unknown key is still refused.

## auth-backend: signing key from a mounted file (note 46; unreleased)

- **`JWT_PRIVATE_KEY_FILE`**: path to a read-only secret file holding the RS256 PEM (production decision 29 Nov), so
  the key is not in the environment or `docker inspect`. Set it or `JWT_PRIVATE_KEY`, never both (refused at start).
  A missing, unreadable or empty file refuses to start; there is no fallback key, and the content is never logged.
- **Production refuses development service keys**: `CORE_USER_SYNC_SERVICE_KEY` / `CORE_TOKEN_MINT_SERVICE_KEY` left at
  their development defaults or shorter than 32 characters stop the service from starting (values never echoed).
- **`DATABASE_POOL_SIZE` / `DATABASE_MAX_OVERFLOW` / `DATABASE_POOL_TIMEOUT`**: the pool per web process, defaults =
  SQLAlchemy's own (5 / 10 / 30), so nothing changes unless set.

## auth-backend: grants pushed by the control plane (note 44, step S3; unreleased)

- **`service_accounts.may_manage_grants`** (migration `008`, default false): the capability the Superadmin job uses. An
  account holding it can never receive a grant (no self-escalation).
- **`PUT /admin/service-grants/tenants/{tenant_id}`** `{audience, grants: [{service, actions}]}`:
  - The caller authenticates with a plain service token that has `may_manage_grants`.
  - The body is the **complete** set for that tenant and audience: rows are created or updated, missing ones deleted.
  - Re-sending the same set is a no-op (the response counts created / updated / deleted / unchanged).
  - Refused as a whole with 422: an audience outside `SCOPED_TOKEN_AUDIENCES`, an unknown or inactive service, a
    grant manager as target, a duplicate service, or empty or space-containing actions.
- **`GET /admin/service-grants?tenant_id=&service=`** lists grants.
- **`provision_service_account.py create --may-manage-grants`.**

## auth-backend: organization-scoped service tokens (note 44, step S2; unreleased)

Service only (`auth-backend`); the `blumax_auth` package is unchanged. **No behaviour change for any existing token**:
the plain `POST /auth/service-token` still issues the thin token.

- **`POST /auth/service-token/scoped`** `{client_id, client_secret, audience, tenant_id, actions[]}`:
  - The client authenticates as on the plain endpoint (same constant-time check; 401 on bad credentials).
  - A token is issued only when a `service_account_grants` row for (account, audience, tenant) covers **every**
    requested action. Otherwise the answer is 403 "Not permitted" (refused, never trimmed); the precise reason is
    logged (`service_token.scoped_refused`).
- **Claims:** as the plain service token, plus:
  - `aud = [JWT_AUDIENCE, audience]`, so existing verifiers keep enforcing `blumax`;
  - `tid` (blumax_auth maps it to `AuthContext.tenant_id`);
  - `scope`, space-separated per RFC 9068 §2.2.3. Not `act`: that is RFC 8693's actor claim, which blumax_auth
    refuses on a service token.
- **Lifetime:** `SERVICE_TOKEN_EXPIRE_MINUTES` (10).
- **`SCOPED_TOKEN_AUDIENCES`** (default `["blumax-billing"]`): a grant for any other audience is never honoured.
- **Migration `007_service_account_grants`:** new table only. Unique (account, audience, tenant); no "any tenant" row;
  actions not empty.
- **`scripts/grant_service_access.py grant|revoke|list`:** the operator path until S3 pushes grants from Superadmin.

## 0.6.4 (unreleased: no tag yet, the owner tags it)

G8: scoped service tokens + delegated identity. **No behaviour change for any token Core issues today**: both need Core
switches that default off (`SERVICE_TOKEN_SCOPES`, `TOKEN_EXCHANGE_ENABLED`). 0.6.3 is taken by the scoped authz
versions PR (#24); this release is built on 0.6.2 and rebases onto it (the only overlap is the version number and
`_evaluate`'s first lines vs #24's freshness block -- different hunks).

- **Local evaluation of scoped service tokens** (`local_mode` shadow/local only): a service token with `ver: 2` and a
  `perm` claim (Core `SERVICE_TOKEN_SCOPES=enforce`: the role's codes INTERSECT the account's scopes) is answered from
  the token exactly like a staff v2 token (same freshness and catalogue rules). A service token without `perm` (every
  token today, and any unscoped account) still falls back with reason `service_token` and asks Core.
- **`AuthContext.actor`** (`blumax_auth.Actor`: `service_account_id`, `service_name`) from the RFC 8693 `act` claim of
  a delegated token (Core `POST /auth/token-exchange`), and `AuthContext.is_delegated`. None for a user's own token
  and for service tokens. A malformed `act`, or `act` on a service token, is refused (InvalidToken).

## 0.6.3 (unreleased: no tag yet, the owner tags it)

Scoped "permissions changed" versions (on top of 0.6.2; 0.6.4 is taken by the G8 service-token PR #25).

**A token without the new claims is checked exactly as in 0.6.1** (one GET of the global `authctx:authz_ver`, same
cache, same reasons). `local_mode="off"` (the default) is unchanged: nothing is read.

- Core with `AUTHZ_VER_SCOPE=scoped` adds `authz_tv` (the tenant's version) and `authz_uv` (the user-in-tenant version)
  to access token v2. When a token carries them, local evaluation reads `authctx:authz_ver`,
  `authctx:authz_ver:t:{tid}` and `authctx:authz_ver:u:{tid}:{sub}` in ONE `MGET` and needs all three to equal the
  token's values. Cached per (tenant, user) for the same `authz_ver_cache_seconds` window (<= 5 s), one in-flight read
  per (tenant, user), at most 10 000 cached callers (expired first, then oldest).
- An ABSENT tenant / user key never matches (Core creates both before minting, so absent = evicted / flushed). The
  values are opaque non-repeating strings, compared with `!=`.
- Reasons unchanged: mismatch at any level -> `authz_ver_stale`, now with `authz_stale_scope` = `global` | `tenant` |
  `user` in the log line (text and `extra`) and on `LocalDecision`; global key absent -> `authz_ver_unset`; Redis
  error / timeout / short reply -> `authz_ver_unavailable`; only one of the two claims, or a non-string / empty one ->
  `no_authz_ver`. Never a local grant on doubt.
- The Redis user needs `MGET` on `authctx:authz_ver:*` (the same key family as before).
- **Rollout: every service on >= 0.6.3 BEFORE Core switches to `scoped`.** An older library ignores the new claims and
  compares the global key alone, which Core no longer bumps for tenant / user changes in scoped mode.
## 0.6.2 (unreleased: no tag yet, the owner tags it)

Phase 5b: per-session access revocation. **No behaviour change unless Core writes the new marker** (Core switch
`SSO_SID_REVOCATION=on`, default off): the extra key is simply absent.

- `AuthContext.session_id`: the v2 `sid` claim (None for v1/service tokens; a malformed value reads as None and never
  fails verification).
- `check_session_revocation` / `session_revocation_check`: a token that carries a `sid` also reads
  `session_revoked_sid:{sid}` (ISO timestamp, written by Core when ONE session -- a refresh family -- is logged out;
  SSO child sessions share their source's sid) in the SAME `MGET` as the per-user keys: one round trip, one timeout.
  `iat <= marker` = revoked (401 in enforce, `would_reject` in warn). It is checked before the jti exemption (an
  exemption only spares force_login's new token from the per-USER marker, and that token has a different sid). A
  malformed sid marker and an unavailable store follow the existing fail modes exactly; a revoked answer is remembered
  like any other. A token without a `sid` reads exactly the keys it read before.

## 0.6.1 (unreleased: no tag yet, the owner tags it)

G6 preparation: local evaluation is usable by every service and never slows a request. **local_mode="off" (the
default) is unchanged**: no catalogue fetch, no Redis read, no new setting read, no new log line.

- **Catalogue fetch has its own timeout**: `configure_permissions(catalogue_timeout_seconds=...)`, env
  `PERMISSION_CATALOGUE_TIMEOUT_SECONDS`, default 10 s, must be > 0, clamped to 30 s (with a
  `permission_catalogue_timeout_clamped` warning). Independent of `timeout_seconds` (the per-check timeout). Before,
  the fetch reused the check timeout, so a 5.4 s catalogue answer on a busy dev host failed every time
  (`permission_catalogue_fetch_failed`, fallback, 10 s back-off, repeat).
- **Background preload, never awaited**: the first staff v2 token a process sees (or the first naming a newer `cv`)
  starts ONE background catalogue fetch (single-flight; a failure is logged and backs off 10 s exactly as before).
  No request waits for it -- in local mode it asks Core, in shadow mode it is counted
  `fallback:catalogue_loading` -- until the catalogue has landed. The preload starts before the freshness check, so
  a stale / unset `authz_ver` no longer keeps the catalogue from loading. (There is no preload at configure time:
  Core's catalogue endpoint needs an authenticated caller and the library has no token of its own until the first
  request.) In 0.6.0 a shadow-mode request awaited the fetch after Core had answered; it no longer does.
  New fallback reason `catalogue_loading`; `catalogue_unavailable` now means "no catalogue, last fetch failed".
- **Reasons in the message text**: `permission_local_shadow`, `permission_local_fallback`,
  `permission_catalogue_fetch_failed`, `permission_catalogue_loaded`, `permission_local_authz_ver_unavailable` and
  `permission_local_mode` now carry their fields in the message as well as in `extra`, e.g.
  `permission_local_shadow outcome=fallback reason=catalogue_loading code=opd.visit.read route=/opd/visits/{visit_id}`
  (formatters that drop `extra` showed only the event name).
- **Services that wrap `_Checker.granted`** (IPD/OPD `app/core/permission_resilience.py`): the 0.6.0 note saying
  they "keep asking Core" was wrong. The local decision is taken in `permissions._decide()`, above `granted`, so those
  services get local evaluation in shadow and local mode; their wrapper applies to the Core path only. Now covered by
  `tests/test_local_with_resilience_wrapper.py`, which runs OPD's `install()` verbatim in off / shadow / local mode.

## 0.6.0 (unreleased: no tag yet, the owner tags it)

Authorization modernisation G5: access token v2 is verified, and permissions can be evaluated LOCALLY from the token,
starting in shadow mode. **With default settings nothing changes** (every BluMax service builds blumax-auth from the dev
tip): the same Core calls, the same cache, the same decisions, the same log lines. Everything below is opt-in.

- **Dual-profile verify.** v1 tokens verify exactly as before. v2 tokens (`ver: 2`, header `typ: at+jwt`) verify the
  same way: `aud` is a list that always contains "blumax", which python-jose accepts against the configured audience;
  `nbf` is enforced (with the existing 30 s leeway). New optional `configure(..., service_audience="blumax-opd")`
  (default None = no check): OBSERVE ONLY in 0.6.0 -- a v2 token whose aud list lacks it is still accepted, counted
  (`blumax_token_service_audience_missing_total`) and logged (`token_service_audience_missing`, at most once a minute).
  Refusing it is G6. `typ` is not checked yet (G6).
- **Local evaluator** (`blumax_auth/local_permissions.py`): the token's `perm = {cv, b}` bitset decoded against Core's
  catalogue (`GET /api/v1/authz/catalogue`, fetched lazily with the caller's own token, cached per version, refetched
  when a token names a newer cv, single-flight, 10 s back-off after a failure). Bitset format mirrors Core's
  `permission_index.pack_indexes` byte for byte (tested against a verbatim copy of Core's encoder).
- **Freshness**: Core's global `authctx:authz_ver` is read from Redis (≤ 5 s per-process cache, default 2 s) and must
  EQUAL the token's `authz_ver` (`!=`, not `<`: a flushed Redis restarts at 0). Missing claim, Redis unavailable, key
  absent, or a different value -> the local answer is not used.
- **Modes**: `configure_permissions(..., local_mode="off"|"shadow"|"local")`, or env `PERMISSION_LOCAL_MODE` when the
  argument is omitted; default **off** (the evaluator is not even built). shadow = Core still decides, the token's
  answer is compared, counted `blumax_permission_local_total{outcome="match"|"mismatch"|"fallback:<reason>"}` and
  logged `permission_local_shadow` on mismatch (WARNING) or fallback (INFO; v1/service tokens counted only),
  rate-limited per (outcome, reason, permission) to one line a minute. local = the token decides when usable
  (`local_allow`/`local_deny`), any fallback asks Core exactly as before, and routes marked `admin=True` always ask
  Core; never a grant or a denial on doubt;
  warn/enforce unchanged (a warn line for a local decision carries `source="local"`).
- Fallback reasons: `v1_token`, `service_token`, `admin_route` (local mode), `token_unreadable`, `no_perm`, `no_authz_ver`,
  `authz_ver_not_configured`, `authz_ver_unavailable`, `authz_ver_unset`, `authz_ver_stale`, `catalogue_unavailable`,
  `catalogue_behind`, `invalid_bitset`, `unknown_code`, `error`.
- New configure_permissions arguments: `local_mode`, `authz_ver_redis_url` (env `PERMISSION_AUTHZ_VER_REDIS_URL`;
  default: reuse the client `configure_session_revocation()` built), `authz_ver_cache_seconds` (env
  `PERMISSION_AUTHZ_VER_CACHE_SECONDS`, clamped to 5), `shadow_log_interval_seconds` (60), `authz_ver_redis` (test seam).
- Platform admins pass first in every mode (unchanged); service tokens always use the Core path until service tokens v2
  (G8). (Corrected in 0.6.1: services that wrap `_Checker.granted` themselves DO get local evaluation.)
- New counters: `blumax_permission_local_total{outcome}`, `blumax_token_service_audience_missing_total`;
  `metrics.local_snapshot()`, `metrics.audience_snapshot()`.

Also in 0.6.0 (merged to dev after 0.5.2, before G5):

Phase 0 security (JWT/SSO audit D-1, B2). Additive; every default is unchanged.

- **`fail_mode="split"` for session revocation** (env `SESSION_REVOCATION_FAIL_MODE=split`; the library default stays
  `"open"`, `"open"`/`"closed"` behave exactly as before). When the revocation store is unavailable in enforce mode:
  writes (anything but GET/HEAD/OPTIONS), routes marked sensitive and exports/credential changes FAIL CLOSED with
  `SessionRevocationUnavailable` (503 + `Retry-After`); safe reads keep using the last known status for at most
  `SESSION_REVOCATION_STALE_READ_SECONDS` (default 300, clamped to 3600) counted from this process's last SUCCESSFUL
  store check, then fail closed too. A session this process already saw revoked stays revoked. The 10 s breaker keeps
  its job but no longer lets writes through in split mode. Mark a route sensitive with
  `Depends(session_revocation_check(sensitive=True))` (order-independent) or by `require_permission(code, admin=True)`
  running earlier in the request (it sets `request.state.blumax_sensitive_route`).
- **Optional per-process session-status cache** `SESSION_STATUS_CACHE_SECONDS` (default 0 = off, exact old behaviour;
  2-5 recommended), `SESSION_STATUS_CACHE_MAX_ENTRIES` (10000): keyed by (user, iat, jti), bounded LRU, single-flight,
  expiry jittered 0-20 % short; "revoked" answers are kept 26 h; unavailable answers are never cached; sensitive routes
  bypass it. A revocation is visible within the TTL.
- **Counters** `blumax_session_revocation_total{outcome}` (Prometheus only when `BLUMAX_METRICS_ENABLED=true`) and
  `blumax_auth.metrics.session_snapshot()`: `cache_hit`, `cache_miss`, `store_reads`, `store_unavailable`,
  `stale_read_served`, `rejected_unavailable`, `revoked`. Rate-limited WARNING `revocation_store_unavailable` with
  outcome, fail_mode, method, sensitive, stale_age_seconds.
- `AuthError.headers` (optional response headers) and `install_error_handler` sends them; **a service with its own
  AuthError renderer must pass `exc.headers` through or the 503 loses `Retry-After`** (status and body are unaffected).
- New exports: `SessionRevocationUnavailable`, `session_revocation_check`. `check_session_revocation` gained an
  optional `request` parameter (injected by FastAPI; a direct call without it is treated as a write under split).

Wave 2 (authorization migration plan, owner decisions). Additive.

- **Status-cache freshness ceiling**: `SESSION_STATUS_CACHE_SECONDS` is clamped to 5 s (a larger value logs
  `session_status_cache_seconds_clamped` and 5 is used); 3 is the recommended value when enabled; default stays 0 (off).
  A session already seen revoked is refused (401) during any store outage or breaker window, in every `fail_mode`
  (previously only split's stale-read path did this); sensitive routes never use the cache and, under `split`, fail
  closed when a fresh status cannot be established. New helper `clamp_cache_seconds`.
- **auth-backend (standalone Blumax Auth, dormant)**: `/auth/refresh` also consults the Redis session marker
  (refresh row created at or before it is refused; follows `SESSION_REVOCATION_FAIL_MODE`); a `user.password_changed`
  sync event (bare user_id + hashed_password, or any event with a changed hash) revokes the user's refresh rows and
  writes the marker; `revoke_user_sessions` now logs `session_revocation.marker_write_failed` and returns False on a
  Redis failure after the DB commit instead of raising a 500 (DB rows are authoritative).

## 0.5.2 (unreleased: no tag yet, the owner tags it)

Permission client (`require_permission`, `check_permission`), containment layers C1-C4 of
blumax-platform `docs/architecture/service-dependency-map.md`:

- **C2 circuit breaker** (APP-007, PR #12): after 5 consecutive Core failures (no answer, 5xx,
  malformed) lookups are refused at once for 10 s, same fail-closed 503. `breaker_failures=0`
  turns it off. HTTP keep-alive 3 s, below uvicorn's 5 s (APP-006).
- **C3 retry once on no answer** (IMP-DEP-4): `retry_on_no_answer=True` (default),
  `retry_pause_seconds=0.15`. Only after a timeout or connection error; never after Core answered
  (401/403/404/5xx/malformed), never while the breaker is open. Shared by concurrent waiters
  (inside the single-flight fetch). Worst case for one check: 2 x timeout + pause.
  Same rules as IPD's / OPD's local `app/core/permission_resilience.py`.
  **If a service still installs that local wrapper, set its `PERMISSION_CHECK_RETRY=false` (or
  drop the wrapper) when it moves to 0.5.2, otherwise a no-answer lookup is asked up to 4 times.**
- **C4 bounded stale-on-error** (IMP-DEP-5): `stale_grace_seconds=0` (default, OFF), clamped to
  120. When on: during an outage (no answer, 5xx, breaker open) this process's last successful
  answer for the same tenant + user + token hash is reused up to the grace past its TTL. Never
  without a prior success, never after Core answered 401/403/404 for that key, never on a
  malformed answer, never on routes marked `require_permission(code, admin=True)` /
  `check_permission(..., admin=True)`. Every serve logs `permission_check_served_stale` (WARNING)
  and counts `stale_served`. Session revocation and token expiry still apply. Enabling it is an
  owner decision per service (OD-DEP-1); services pass `PERMISSION_CHECK_STALE_GRACE_SECONDS`.
- **O9 counter** `blumax_core_permission_calls_total{outcome}` (outcomes: ok, unauthorized,
  forbidden, server_error, malformed, timeout, unreachable, breaker_open, retried, stale_served).
  Registered in prometheus_client's default registry only when `BLUMAX_METRICS_ENABLED=true`;
  prometheus_client is optional (`pip install blumax-auth[metrics]`), missing -> one warning.
- `blumax_auth.__version__`.

Tests only (SEC-09 / SEC-10, no library change): `tests/test_revocation_matrix.py`, the executable expiry / revocation matrix run once per
consuming service's real wiring (15 profiles), with the Redis down / hung / flushed / evicted / restarted rows and their documented
expectations; opt-in real-Redis container tests (`BLUMAX_AUTH_TEST_REDIS_CONTAINER=1`) and a wiring check against the sibling repositories
(`BLUMAX_CONSUMERS_ROOT`). It pins the residual window (a flushed or evicted marker re-validates a revoked session in `open` AND `closed`)
and the services that verify tokens but never check revocation (DIS, CDSS, WA service, Composer).

JWKS (APP-005, PR #12): after the TTL with Core unreachable a held key is served at once inside
the unchanged 24 h stale bound; one caller refreshes; a failed refresh backs off 10 s.
