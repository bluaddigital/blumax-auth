"""0.7.0: verification of BluMax Auth tokens (identity only) and module-owned (local) authorisation.

Covers: the "auth" token profile (what is accepted, what is refused, what is ignored), fail-closed context defaults,
LocalAuthorizer (deny by default, tenant isolation, cache, outage = refusal), and require_local_permission with the
legacy / compare / enforce rollout switch. Core-token behaviour is untouched (the existing suites cover it).
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import Depends, FastAPI
from jose import jwt
from test_verification import AUDIENCE, ISSUER, Signer

import blumax_auth
from blumax_auth import (
    AuthContext,
    InvalidToken,
    LocalAuthorizer,
    ModuleAccess,
    PermissionCheckUnavailable,
    TokenVerifier,
    TrustAnchor,
    decide_local,
    require_local_permission,
)
from blumax_auth.jwks import JwksCache
from blumax_auth.metrics import local_authz_snapshot, reset_metrics

PRODUCT = "blumax-billing"
AUTH_ISSUER = "https://auth.example.test"


@pytest.fixture
def signer() -> Signer:
    return Signer(kid="auth-key-1")


def _token(signer: Signer, *, drop: tuple[str, ...] = (), **over) -> str:
    now = datetime.now(UTC)
    claims = {
        "iss": AUTH_ISSUER, "aud": [AUDIENCE, PRODUCT], "sub": str(uuid.uuid4()), "type": "access",
        "jti": str(uuid.uuid4()), "iat": now, "exp": now + timedelta(minutes=10),
        "tid": str(uuid.uuid4()), "sid": str(uuid.uuid4()), "auth_time": int(now.timestamp()), "amr": ["pwd"],
    }
    claims.update(over)
    for k in drop:
        claims.pop(k, None)
    return jwt.encode(claims, signer.pem, algorithm="RS256", headers={"kid": signer.kid})


def _verifier(signer: Signer, **kw) -> TokenVerifier:
    cache = JwksCache("http://unused.invalid/jwks.json")
    cache.seed(signer.jwks())
    return TokenVerifier(cache, issuer=AUTH_ISSUER, audience=AUDIENCE, profile="auth", product_audience=PRODUCT, **kw)


# --- the "auth" profile ------------------------------------------------------------------------------------------

class TestAuthProfileAccepts:
    async def test_a_thin_product_token_gives_identity_only_and_a_closed_scope(self, signer):
        uid, tid, sid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        ctx = await _verifier(signer).verify(_token(signer, sub=str(uid), tid=str(tid), sid=str(sid)))
        assert (ctx.user_id, ctx.tenant_id, ctx.session_id) == (uid, tid, sid)
        assert ctx.is_auth_issued and ctx.issuer_kind == "auth"
        assert ctx.is_platform_admin is False and ctx.is_service is False
        # fail-closed: most restrictive archetype, EMPTY facility scope (None would mean unrestricted), no role
        assert ctx.archetype == "VIEWER" and ctx.role is None
        assert ctx.facility_ids == frozenset() and ctx.may_access_facility(uuid.uuid4()) is False
        assert ctx.module_access is None
        assert ctx.amr == ("pwd",) and ctx.auth_time is not None

    async def test_role_archetype_and_facility_claims_are_ignored_even_when_present(self, signer):
        fac = uuid.uuid4()
        ctx = await _verifier(signer).verify(_token(
            signer, rol="TENANT_ADMIN", arc="TENANT_ADMIN", fac=[str(fac)], afc=str(fac), tsl="apollo",
        ))
        assert ctx.archetype == "VIEWER" and ctx.role is None and ctx.tenant_slug is None
        assert ctx.facility_ids == frozenset() and ctx.active_facility_id is None
        assert ctx.assigned_facility_ids == frozenset()

    async def test_platform_admin_scope_has_no_tenant_and_no_automatic_facility_scope(self, signer):
        ctx = await _verifier(signer).verify(_token(signer, drop=("tid",), adm=True))
        assert ctx.is_platform_admin and ctx.tenant_id is None and ctx.facility_ids == frozenset()

    async def test_a_scoped_service_token_carries_its_scopes(self, signer):
        tid = uuid.uuid4()
        ctx = await _verifier(signer).verify(_token(
            signer, type="service", drop=("sid", "auth_time", "amr"), tid=str(tid), snm="blumax-opd",
            scope="billing.invoice.create billing.invoice.read",
        ))
        assert ctx.is_service and ctx.tenant_id == tid
        assert ctx.service_actions == frozenset({"billing.invoice.create", "billing.invoice.read"})


class TestAuthProfileRefuses:
    async def test_a_token_for_another_product(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, aud=[AUDIENCE, "blumax-pharmacy"]))

    async def test_the_platform_wide_audience_alone_is_not_enough(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, aud=AUDIENCE))

    async def test_a_human_token_without_a_session_id(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, drop=("sid",)))

    async def test_neither_tenant_nor_platform_scope(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, drop=("tid",)))

    async def test_both_tenant_and_platform_scope(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, adm=True))

    async def test_a_malformed_admin_flag(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, drop=("tid",), adm="yes"))

    async def test_a_service_token_without_tenant_or_scope(self, signer):
        base = {"type": "service", "drop": ("sid", "auth_time", "amr")}
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, scope="a.b", **{**base, "drop": base["drop"] + ("tid",)}))
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, **base))
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, scope="   ", **base))

    async def test_a_service_token_with_the_platform_scope(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(
                signer, type="service", drop=("sid", "auth_time", "amr"), scope="a.b", adm=True,
            ))

    async def test_an_actor_claim(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, act={"sub": str(uuid.uuid4())}))

    async def test_a_refresh_type(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, type="refresh"))

    async def test_the_wrong_issuer_and_hs256(self, signer):
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(_token(signer, iss="https://other.example.test"))
        hs = jwt.encode({"iss": AUTH_ISSUER, "aud": [AUDIENCE, PRODUCT], "sub": str(uuid.uuid4())}, "k", algorithm="HS256")
        with pytest.raises(InvalidToken):
            await _verifier(signer).verify(hs)


class TestProfileSetup:
    def test_auth_profile_needs_a_product_audience(self, signer):
        cache = JwksCache("http://unused.invalid/jwks.json")
        with pytest.raises(ValueError):
            TokenVerifier(cache, issuer=AUTH_ISSUER, audience=AUDIENCE, profile="auth")

    def test_unknown_profile(self, signer):
        cache = JwksCache("http://unused.invalid/jwks.json")
        with pytest.raises(ValueError):
            TokenVerifier(cache, issuer=AUTH_ISSUER, audience=AUDIENCE, profile="oidc")

    async def test_core_profile_is_unchanged_and_ignores_the_product_audience_setting(self, signer):
        cache = JwksCache("http://unused.invalid/jwks.json")
        cache.seed(signer.jwks())
        v = TokenVerifier(cache, issuer=ISSUER, audience=AUDIENCE)
        now = datetime.now(UTC)
        tok = jwt.encode(
            {"iss": ISSUER, "aud": AUDIENCE, "sub": str(uuid.uuid4()), "type": "access", "iat": now,
             "exp": now + timedelta(minutes=5), "tid": str(uuid.uuid4()), "arc": "CLINICIAN", "rol": "Doctor-OPD",
             "fac": None},
            signer.pem, algorithm="RS256", headers={"kid": signer.kid},
        )
        ctx = await v.verify(tok)
        assert ctx.issuer_kind == "core" and ctx.archetype == "CLINICIAN" and ctx.facility_ids is None

    async def test_both_issuers_side_by_side_through_configure(self, signer):
        core_signer = Signer(kid="core-key-1")
        blumax_auth.reset()
        blumax_auth.configure(
            jwks_url="http://unused.invalid/core.json", issuer=ISSUER, audience=AUDIENCE,
            also_trust=[TrustAnchor(
                jwks_url="http://unused.invalid/auth.json", issuer=AUTH_ISSUER, audience=AUDIENCE,
                profile="auth", product_audience=PRODUCT,
            )],
        )
        try:
            blumax_auth.jwks_cache().seed(core_signer.jwks())
            from blumax_auth import fastapi as _fa
            _fa._caches[1].seed(signer.jwks())  # noqa: SLF001
            v = blumax_auth.verifier()
            assert (await v.verify(core_signer.token())).issuer_kind == "core"
            assert (await v.verify(_token(signer))).issuer_kind == "auth"
        finally:
            blumax_auth.reset()


# --- ModuleAccess on the context ---------------------------------------------------------------------------------

class TestWithModuleAccess:
    async def test_the_modules_facility_scope_replaces_the_closed_one(self, signer):
        ctx = await _verifier(signer).verify(_token(signer))
        f1, f2 = uuid.uuid4(), uuid.uuid4()
        out = ctx.with_module_access(ModuleAccess(permissions=frozenset({"a.b"}), facility_ids=frozenset({f1, f2})))
        assert out.facility_ids == {f1, f2} and out.may_access_facility(f1) and not out.may_access_facility(uuid.uuid4())
        assert ctx.facility_ids == frozenset()  # the original is frozen/unchanged

    async def test_narrowing_to_an_active_facility_inside_the_grant(self, signer):
        ctx = await _verifier(signer).verify(_token(signer))
        f1, f2 = uuid.uuid4(), uuid.uuid4()
        out = ctx.with_module_access(ModuleAccess(facility_ids=frozenset({f1, f2})), active_facility_id=f1)
        assert out.facility_ids == {f1} and out.active_facility_id == f1 and out.assigned_facility_ids == {f1, f2}

    async def test_an_active_facility_outside_the_grant_is_refused(self, signer):
        ctx = await _verifier(signer).verify(_token(signer))
        with pytest.raises(ValueError):
            ctx.with_module_access(ModuleAccess(facility_ids=frozenset({uuid.uuid4()})), active_facility_id=uuid.uuid4())

    async def test_none_means_every_facility_only_when_the_module_says_so(self, signer):
        ctx = await _verifier(signer).verify(_token(signer))
        out = ctx.with_module_access(ModuleAccess(facility_ids=None))
        assert out.facility_ids is None and out.may_access_facility(uuid.uuid4())


# --- LocalAuthorizer ---------------------------------------------------------------------------------------------

class FakeLoader:
    def __init__(self, table=None):
        self.table: dict = table or {}
        self.calls = 0
        self.fail = False
        self.delay = 0.0

    async def load(self, tenant_id, user_id):
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fail:
            raise RuntimeError("module database down")
        return self.table.get((tenant_id, user_id))


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _ctx(**over) -> AuthContext:
    base = dict(
        user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), tenant_slug=None, role=None, archetype="VIEWER",
        facility_ids=frozenset(), person_id=None, provider_id=None, is_platform_admin=False, jti=None,
        issuer_kind="auth", assigned_facility_ids=frozenset(),
    )
    base.update(over)
    return AuthContext(**base)


class TestLocalAuthorizer:
    async def test_unknown_person_has_no_access(self):
        az = LocalAuthorizer(FakeLoader())
        assert await decide_local(_ctx(), "billing.invoice.read", az) is False

    async def test_a_person_holds_only_what_the_module_gave(self):
        ctx = _ctx()
        ld = FakeLoader({(ctx.tenant_id, ctx.user_id): ModuleAccess(permissions=frozenset({"billing.invoice.read"}))})
        az = LocalAuthorizer(ld)
        assert await decide_local(ctx, "billing.invoice.read", az) is True
        assert await decide_local(ctx, "billing.invoice.void", az) is False

    async def test_the_same_person_id_in_another_tenant_gets_nothing(self):
        ctx = _ctx()
        ld = FakeLoader({(ctx.tenant_id, ctx.user_id): ModuleAccess(permissions=frozenset({"x.y"}))})
        other = _ctx(user_id=ctx.user_id, tenant_id=uuid.uuid4())
        assert await decide_local(other, "x.y", LocalAuthorizer(ld)) is False

    async def test_cache_hits_then_expires(self):
        clock, ctx = Clock(), _ctx()
        ld = FakeLoader({(ctx.tenant_id, ctx.user_id): ModuleAccess(permissions=frozenset({"x.y"}))})
        az = LocalAuthorizer(ld, ttl_seconds=30, clock=clock)
        await decide_local(ctx, "x.y", az)
        await decide_local(ctx, "x.y", az)
        assert ld.calls == 1
        clock.t += 31
        await decide_local(ctx, "x.y", az)
        assert ld.calls == 2

    async def test_invalidate_applies_a_change_at_once(self):
        ctx = _ctx()
        key = (ctx.tenant_id, ctx.user_id)
        ld = FakeLoader({key: ModuleAccess(permissions=frozenset({"x.y"}))})
        az = LocalAuthorizer(ld, ttl_seconds=300)
        assert await decide_local(ctx, "x.y", az) is True
        ld.table[key] = ModuleAccess(permissions=frozenset())
        assert await decide_local(ctx, "x.y", az) is True  # still cached
        az.invalidate(ctx.tenant_id, ctx.user_id)
        assert await decide_local(ctx, "x.y", az) is False

    async def test_invalidate_tenant_and_all(self):
        a, b = _ctx(), _ctx()
        ld = FakeLoader({k: ModuleAccess(permissions=frozenset({"x.y"})) for k in [(a.tenant_id, a.user_id), (b.tenant_id, b.user_id)]})
        az = LocalAuthorizer(ld, ttl_seconds=300)
        await decide_local(a, "x.y", az)
        await decide_local(b, "x.y", az)
        az.invalidate_tenant(a.tenant_id)
        await decide_local(a, "x.y", az)
        await decide_local(b, "x.y", az)
        assert ld.calls == 3
        az.invalidate_all()
        await decide_local(b, "x.y", az)
        assert ld.calls == 4

    async def test_a_database_outage_refuses_and_never_allows(self):
        ld = FakeLoader()
        ld.fail = True
        with pytest.raises(PermissionCheckUnavailable):
            await decide_local(_ctx(), "x.y", LocalAuthorizer(ld))

    async def test_a_short_outage_can_be_bridged_by_a_stale_answer_only_when_asked(self):
        clock, ctx = Clock(), _ctx()
        key = (ctx.tenant_id, ctx.user_id)
        ld = FakeLoader({key: ModuleAccess(permissions=frozenset({"x.y"}))})
        strict = LocalAuthorizer(ld, ttl_seconds=10, clock=clock)
        bridging = LocalAuthorizer(ld, ttl_seconds=10, stale_ttl_seconds=60, clock=clock)
        await decide_local(ctx, "x.y", strict)
        await decide_local(ctx, "x.y", bridging)
        clock.t += 20
        ld.fail = True
        with pytest.raises(PermissionCheckUnavailable):
            await decide_local(ctx, "x.y", strict)
        assert await decide_local(ctx, "x.y", bridging) is True
        clock.t += 100
        with pytest.raises(PermissionCheckUnavailable):
            await decide_local(ctx, "x.y", bridging)

    async def test_concurrent_first_requests_load_once(self):
        ctx = _ctx()
        ld = FakeLoader({(ctx.tenant_id, ctx.user_id): ModuleAccess(permissions=frozenset({"x.y"}))})
        ld.delay = 0.05
        az = LocalAuthorizer(ld)
        results = await asyncio.gather(*(decide_local(ctx, "x.y", az) for _ in range(10)))
        assert all(results) and ld.calls == 1

    async def test_a_missing_person_is_cached_briefly(self):
        clock, ctx = Clock(), _ctx()
        ld = FakeLoader()
        az = LocalAuthorizer(ld, negative_ttl_seconds=5, clock=clock)
        await decide_local(ctx, "x.y", az)
        await decide_local(ctx, "x.y", az)
        assert ld.calls == 1
        clock.t += 6
        await decide_local(ctx, "x.y", az)
        assert ld.calls == 2

    async def test_the_cache_is_bounded(self):
        ld = FakeLoader()
        az = LocalAuthorizer(ld, max_entries=10)
        for _ in range(50):
            await decide_local(_ctx(), "x.y", az)
        assert len(az._cache) <= 10  # noqa: SLF001

    async def test_platform_admin_has_no_automatic_access(self):
        admin = _ctx(tenant_id=None, is_platform_admin=True)
        az = LocalAuthorizer(FakeLoader())
        assert await decide_local(admin, "x.y", az) is False
        assert await decide_local(admin, "x.y", az, allow_platform_admin=True) is True

    async def test_service_tokens_use_scope_not_person_roles(self):
        svc = _ctx(is_service=True, service_actions=frozenset({"billing.invoice.create"}))
        az = LocalAuthorizer(FakeLoader())
        assert await decide_local(svc, "billing.invoice.create", az, service_scope="billing.invoice.create") is True
        assert await decide_local(svc, "billing.invoice.create", az) is False  # route names no service scope
        assert await decide_local(svc, "billing.invoice.void", az, service_scope="billing.invoice.void") is False

    async def test_resolve_attaches_the_modules_facilities_or_keeps_the_closed_scope(self):
        ctx = _ctx()
        f = uuid.uuid4()
        az = LocalAuthorizer(FakeLoader({(ctx.tenant_id, ctx.user_id): ModuleAccess(facility_ids=frozenset({f}))}))
        assert (await az.resolve(ctx)).facility_ids == {f}
        stranger = await az.resolve(_ctx())
        assert stranger.facility_ids == frozenset() and stranger.module_access is None


# --- the dependency and the rollout switch -----------------------------------------------------------------------

class Harness:
    def __init__(self, signer: Signer, *, mode="enforce", legacy=None, **route_kw):
        self.signer = signer
        self.user, self.tenant = uuid.uuid4(), uuid.uuid4()
        self.loader = FakeLoader({(self.tenant, self.user): ModuleAccess(
            permissions=frozenset({"billing.invoice.read"}), roles=frozenset({"billing_clerk"}),
        )})
        self.az = LocalAuthorizer(self.loader, ttl_seconds=0.0, negative_ttl_seconds=0.0)
        self.mode = mode
        self.app = FastAPI()
        blumax_auth.install_error_handler(self.app)
        dep = require_local_permission(
            "billing.invoice.read", authorizer=self.az, mode=lambda: self.mode, legacy=legacy, **route_kw,
        )

        @self.app.get("/invoices")
        async def read(ctx: AuthContext = Depends(dep)) -> dict:  # noqa: B008 - `dep` is local; a string annotation cannot see it
            return {"roles": sorted(ctx.module_access.roles) if ctx.module_access else None}

    def headers(self, **over) -> dict:
        over.setdefault("sub", str(self.user))
        over.setdefault("tid", str(self.tenant))
        return {"Authorization": f"Bearer {_token(self.signer, **over)}"}

    async def get(self, **over) -> httpx.Response:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="http://t") as c:
            return await c.get("/invoices", headers=self.headers(**over))


@pytest.fixture
def configured(signer):
    blumax_auth.reset()
    reset_metrics()
    blumax_auth.configure(
        jwks_url="http://unused.invalid/auth.json", issuer=AUTH_ISSUER, audience=AUDIENCE,
        profile="auth", product_audience=PRODUCT,
    )
    blumax_auth.jwks_cache().seed(signer.jwks())
    yield
    blumax_auth.reset()
    reset_metrics()


class TestEnforce:
    async def test_allowed_person(self, signer, configured):
        r = await Harness(signer).get()
        assert r.status_code == 200 and r.json() == {"roles": ["billing_clerk"]}
        assert local_authz_snapshot().get("allow") == 1

    async def test_person_without_the_code(self, signer, configured):
        h = Harness(signer)
        h.loader.table[(h.tenant, h.user)] = ModuleAccess(permissions=frozenset({"billing.invoice.void"}))
        r = await h.get()
        assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"

    async def test_unknown_person(self, signer, configured):
        assert (await Harness(signer).get(sub=str(uuid.uuid4()))).status_code == 403

    async def test_a_token_role_claim_does_not_grant_anything(self, signer, configured):
        r = await Harness(signer).get(sub=str(uuid.uuid4()), rol="TENANT_ADMIN", arc="TENANT_ADMIN")
        assert r.status_code == 403

    async def test_a_forged_tenant_header_cannot_select_another_tenant(self, signer, configured):
        h = Harness(signer)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=h.app), base_url="http://t") as c:
            r = await c.get("/invoices", headers={**h.headers(), "X-Tenant-ID": str(uuid.uuid4())})
        assert r.status_code == 403

    async def test_database_outage_is_503_not_an_allow(self, signer, configured):
        h = Harness(signer)
        h.loader.fail = True
        r = await h.get()
        assert r.status_code == 503 and r.json()["error"]["code"] == "PERMISSION_CHECK_UNAVAILABLE"
        assert local_authz_snapshot().get("unavailable") == 1

    async def test_platform_admin_refused_unless_the_route_opts_in(self, signer, configured):
        assert (await Harness(signer).get(drop=("tid",), adm=True)).status_code == 400  # no tenant in scope
        # even with a tenant-less admin the tenant dependency refuses first; opting in matters for tenant-bound admins
        h = Harness(signer, allow_platform_admin=True)
        assert (await h.get(drop=("tid",), adm=True)).status_code == 400

    async def test_no_token(self, signer, configured):
        h = Harness(signer)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=h.app), base_url="http://t") as c:
            assert (await c.get("/invoices")).status_code == 401


class TestRolloutSwitch:
    async def test_legacy_decides_and_local_is_not_consulted(self, signer, configured):
        async def legacy(ctx):
            return True
        h = Harness(signer, mode="legacy", legacy=legacy)
        r = await h.get(sub=str(uuid.uuid4()))  # unknown to the module, but legacy says yes
        assert r.status_code == 200 and h.loader.calls == 0

    async def test_legacy_denial_stands(self, signer, configured):
        async def legacy(ctx):
            return False
        assert (await Harness(signer, mode="legacy", legacy=legacy).get()).status_code == 403

    async def test_compare_counts_agreement_and_both_kinds_of_disagreement(self, signer, configured):
        verdict = {"v": True}

        async def legacy(ctx):
            return verdict["v"]
        h = Harness(signer, mode="compare", legacy=legacy)
        assert (await h.get()).status_code == 200                              # legacy yes, local yes
        assert (await h.get(sub=str(uuid.uuid4()))).status_code == 200         # legacy yes, local no -> legacy stands
        verdict["v"] = False
        assert (await h.get()).status_code == 403                              # legacy no, local yes -> legacy stands
        snap = local_authz_snapshot()
        assert snap["compare_match"] == 1
        assert snap["compare_mismatch_local_denies"] == 1
        assert snap["compare_mismatch_local_allows"] == 1

    async def test_compare_survives_a_local_outage_and_leaves_legacy_in_charge(self, signer, configured):
        async def legacy(ctx):
            return True
        h = Harness(signer, mode="compare", legacy=legacy)
        h.loader.fail = True
        assert (await h.get()).status_code == 200
        assert local_authz_snapshot()["compare_local_unavailable"] == 1

    async def test_switching_to_enforce_takes_effect_without_a_restart(self, signer, configured):
        async def legacy(ctx):
            return True
        h = Harness(signer, mode="legacy", legacy=legacy)
        stranger = str(uuid.uuid4())
        assert (await h.get(sub=stranger)).status_code == 200
        h.mode = "enforce"
        assert (await h.get(sub=stranger)).status_code == 403

    async def test_legacy_mode_without_a_legacy_decision_never_becomes_an_allow(self, signer, configured):
        h = Harness(signer, mode="legacy", legacy=None)
        with pytest.raises(RuntimeError):
            await h.get()

    async def test_unknown_mode_is_an_error_not_an_allow(self, signer, configured):
        h = Harness(signer, mode="warn")
        with pytest.raises(RuntimeError):
            await h.get()


class TestServiceTokensThroughTheDependency:
    async def test_scope_grants_the_route(self, signer, configured):
        h = Harness(signer, service_scope="billing.invoice.read")
        r = await h.get(type="service", drop=("sid", "auth_time", "amr"), scope="billing.invoice.read", sub=str(uuid.uuid4()))
        assert r.status_code == 200 and h.loader.calls == 0

    async def test_other_scope_or_no_service_scope_on_the_route_is_refused(self, signer, configured):
        h = Harness(signer, service_scope="billing.invoice.read")
        r = await h.get(type="service", drop=("sid", "auth_time", "amr"), scope="billing.invoice.create")
        assert r.status_code == 403
        h2 = Harness(signer)
        r = await h2.get(type="service", drop=("sid", "auth_time", "amr"), scope="billing.invoice.read")
        assert r.status_code == 403
