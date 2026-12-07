"""The verified identity a request carries."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, replace
from datetime import datetime


@dataclass(frozen=True)
class Actor:
    """The party acting FOR the token's subject (0.6.4, G8): RFC 8693's `act` claim on a delegated token minted by
    Core's POST /auth/token-exchange. `user_id` (sub) is then the human; the actor is the service account that called.
    For audit only -- the delegated token's permissions are already the human's INTERSECT the service's scopes."""

    #: act.sub -- the Core service account id.
    service_account_id: uuid.UUID
    #: act.svc -- the service account's name ("platform-labs-lab-order-consumer"); None if Core did not say.
    service_name: str | None = None


@dataclass(frozen=True)
class ModuleAccess:
    """What ONE module's own tables say a person may do in that module (0.7.0).

    Built by the module (through an `AccessLoader`, see local_authz.py), never read from a token: BluMax Auth proves who
    the person is and which organisation they belong to; the module decides what they may do. `facility_ids` None means
    every facility of the organisation (the module's own decision); an empty set means none -- same rule as
    AuthContext.facility_ids. `version` is the module's own counter for the person's access, for audit and compare logs.
    """

    roles: frozenset[str] = frozenset()
    permissions: frozenset[str] = frozenset()
    facility_ids: frozenset[uuid.UUID] | None = frozenset()
    version: str | int | None = None
    #: 0.8.0: the clinician record this person is (module's own link), so own-patient rules work for Auth tokens.
    provider_id: uuid.UUID | None = None
    #: 0.8.1: the module's OWN archetype for this person ("TENANT_ADMIN" | "CLINICIAN" | "VIEWER"), decided from the module's roles
    #: (e.g. a role holding the module's admin code -> "TENANT_ADMIN"). Lets a module's existing archetype checks keep working for a
    #: BluMax Auth token, whose own claim is ignored. None = leave the context's archetype (VIEWER for an Auth token) as it is.
    archetype: str | None = None


@dataclass(frozen=True)
class AuthContext:
    """Everything a service knows about the caller, taken from signed claims.

    Frozen: this is the authorization decision for the request, and a handler
    that could mutate it could quietly widen its own scope.

    No permission list. Core signs the ROLE and its ARCHETYPE; each service
    maps archetype to its own permissions, because `opd.consult` and
    `ipd.admit` are domain vocabulary Core has no reason to know. See each
    service's own permission map.

    Map `archetype`, never `role`. Hospitals name their own roles — "Senior
    Registrar", "Duty MO" — and a service that has never heard of a name must
    not lock its holder out of a module the hospital pays for. `role` is for
    logs, audit records and anything a human reads.
    """

    user_id: uuid.UUID
    tenant_id: uuid.UUID | None
    tenant_slug: str | None
    role: str | None
    # TENANT_ADMIN | CLINICIAN | VIEWER. Defaults to the most restrictive when
    # a token predates the claim: an unknown caller should get less, not more.
    archetype: str
    # None means unrestricted (a platform admin, or a role with no facility
    # scoping). An empty set means scoped to no facilities at all. Opposite
    # meanings, so they must never share a representation — conflating them is
    # the bug this package exists partly to avoid repeating.
    facility_ids: frozenset[uuid.UUID] | None
    person_id: uuid.UUID | None
    provider_id: uuid.UUID | None
    is_platform_admin: bool
    jti: str | None
    # Core mints two token shapes off the same claim set: "access" for a
    # human session, "service" for a service-account (client-credentials)
    # caller acting on a tenant's behalf — e.g. pharmacy's cross-service
    # calls into IPD/OPD. Both verify identically otherwise (same iss/aud/
    # tid/rol/arc shape), so a route that has no reason to distinguish them
    # (most don't) needs no change. One that does — anything that should be
    # human-only — can check this flag; nothing else in this package does
    # today. Defaults True for any AuthContext built by hand (e.g. test
    # fixtures written before this field existed) rather than silently
    # becoming ambiguous.
    is_service: bool = False
    # The token's own "iat" (issue time), decoded from the JWT's NumericDate
    # (RFC 7519 §2 — whole seconds since the epoch, sub-second precision
    # truncated away) as an aware UTC datetime. None only for a token that
    # somehow carries no iat at all (never true for anything Core mints).
    # Exists so an opt-in caller (see session_revocation.py) can compare a
    # token's own age against a per-user revocation marker without a second
    # trip through the raw claims — mirrors blumax-backend's own
    # AccessTokenClaims.issued_at (app/core/security.py) exactly, so both
    # sides decode "iat" the identical way.
    issued_at: datetime | None = None
    # The ONE facility the session works in (the token's "afc"), or None for a token that names none (admin portal,
    # direct API use, service tokens). When set, `facility_ids` is narrowed to {active_facility_id}, so every guard
    # that already reads `facility_ids` / `may_access_facility` enforces the single facility with no per-route change.
    active_facility_id: uuid.UUID | None = None
    # The full grant the token carried in "fac" before it was narrowed (None = unrestricted). Only for code that must
    # know what the user MAY switch to; never use it to authorize data access.
    assigned_facility_ids: frozenset[uuid.UUID] | None = None
    # The v2 `sid` claim: the Core refresh-token family (login session) this token belongs to; SSO child sessions share
    # their source session's sid. None for v1 tokens, service tokens and a malformed claim. Used only by
    # session_revocation.py to honour Core's per-session marker (Phase 5b); never an authorization input.
    session_id: uuid.UUID | None = None
    # 0.6.4 (G8): who is acting for `user_id` when the token is a delegated one (Core token exchange, `act` claim); None
    # for a user's own token and for a service token. Record it in audit rows ("via service X on behalf of user Y").
    actor: Actor | None = None

    # 0.7.0: who signed the token. "core" = Core's own tokens (role, archetype and facility claims are Core's and are
    # trusted as before). "auth" = a BluMax Auth token: identity only. For such a token the role, archetype and facility
    # claims are IGNORED even if present (a module's own tables decide), `archetype` is the most restrictive value and
    # `facility_ids` is EMPTY (no facility) until a module attaches its own `ModuleAccess` with `with_module_access`.
    issuer_kind: str = "core"
    # RFC 9068 `scope` of a service token (the actions Auth checked against the service account's grant), else empty.
    service_actions: frozenset[str] = frozenset()
    # Auth tokens: when and how the person proved who they are (OpenID `auth_time`, RFC 8176 `amr`).
    auth_time: datetime | None = None
    amr: tuple[str, ...] = ()
    # The module's own decision about this person, once resolved (see LocalAuthorizer.resolve). None until then.
    module_access: ModuleAccess | None = None

    @property
    def is_auth_issued(self) -> bool:
        """True for a token signed by BluMax Auth (identity only; the module decides what the person may do)."""
        return self.issuer_kind == "auth"

    def with_module_access(self, access: ModuleAccess, *, active_facility_id: uuid.UUID | None = None) -> AuthContext:
        """A copy of this context carrying the module's own decision. The facility scope becomes the module's
        (`access.facility_ids`), narrowed to `active_facility_id` when given -- which must lie inside that scope, else
        the narrowing is refused with ValueError (never silently widened)."""
        facilities = access.facility_ids
        extra: dict = {}
        if access.provider_id is not None:
            extra["provider_id"] = access.provider_id
        if access.archetype is not None:
            if access.archetype not in ("TENANT_ADMIN", "CLINICIAN", "VIEWER"):
                raise ValueError(f"unknown archetype {access.archetype!r}")
            extra["archetype"] = access.archetype
        if active_facility_id is not None:
            if facilities is not None and active_facility_id not in facilities:
                raise ValueError("active facility is outside the module's facility grant")
            return replace(
                self, module_access=access, facility_ids=frozenset({active_facility_id}),
                assigned_facility_ids=facilities, active_facility_id=active_facility_id, **extra,
            )
        return replace(self, module_access=access, facility_ids=facilities, assigned_facility_ids=facilities, **extra)

    @property
    def is_delegated(self) -> bool:
        """True for a token a service obtained by exchanging a user's token (the `act` claim)."""
        return self.actor is not None

    @property
    def is_facility_bound(self) -> bool:
        """True when the token names the one facility the session works in."""
        return self.active_facility_id is not None

    def may_access_facility(self, facility_id: uuid.UUID) -> bool:
        """Whether this caller's scope covers a facility.

        Provided so services share one interpretation of the None/empty
        distinction rather than each re-deriving it. Nothing calls this yet —
        facility-level gating is a later decision — but the semantics belong
        with the claim, not scattered across whichever service enforces first.
        """
        if self.facility_ids is None:
            return True
        return facility_id in self.facility_ids
