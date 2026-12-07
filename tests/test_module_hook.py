"""0.8.0: one registration wires module-owned authorisation into require_auth / require_permission / check_permission."""
from __future__ import annotations

import uuid

import httpx
import pytest
from fastapi import Depends, FastAPI
from test_auth_tokens_and_local_authz import AUDIENCE, AUTH_ISSUER, FakeLoader, _token  # noqa: F401
from test_verification import Signer

import blumax_auth
from blumax_auth import AuthContext, LocalAuthorizer, ModuleAccess, TenantAuth, check_permission, require_permission
from blumax_auth.metrics import local_authz_snapshot, reset_metrics
from blumax_auth.module_hook import reset_module_authorizer

PRODUCT = "blumax-billing"


@pytest.fixture
def signer() -> Signer:
    return Signer(kid="auth-key-1")


class Rig:
    def __init__(self, signer, source="core"):
        self.signer, self.source = signer, source
        self.tenant, self.user = uuid.uuid4(), uuid.uuid4()
        self.provider = uuid.uuid4()
        self.fac = uuid.uuid4()
        self.loader = FakeLoader({(self.tenant, self.user): ModuleAccess(
            permissions=frozenset({"x.read"}), roles=frozenset({"R"}), facility_ids=frozenset({self.fac}), provider_id=self.provider)})
        self.az = LocalAuthorizer(self.loader, ttl_seconds=0.0, negative_ttl_seconds=0.0)
        blumax_auth.configure_module_authorizer(self.az, source=lambda: self.source)
        self.app = FastAPI()
        blumax_auth.install_error_handler(self.app)

        @self.app.get("/who")
        async def who(ctx: TenantAuth) -> dict:
            return {"fac": sorted(map(str, ctx.facility_ids or [])), "prov": str(ctx.provider_id), "roles": sorted(ctx.module_access.roles) if ctx.module_access else None}

        @self.app.get("/read")
        async def read(ctx: AuthContext = Depends(require_permission("x.read", mode="enforce"))) -> dict:  # noqa: B008
            return {"ok": True}

        @self.app.get("/write")
        async def write(ctx: AuthContext = Depends(require_permission("x.write", mode="enforce"))) -> dict:  # noqa: B008
            return {"ok": True}

        @self.app.get("/check")
        async def check(ctx: TenantAuth) -> dict:
            return {"x.read": await check_permission(ctx, "tok", "x.read")}

    def h(self, **over):
        over.setdefault("sub", str(self.user))
        over.setdefault("tid", str(self.tenant))
        return {"Authorization": f"Bearer {_token(self.signer, **over)}"}

    async def get(self, path, **over):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="http://t") as c:
            return await c.get(path, headers=self.h(**over))


@pytest.fixture
def rig(signer):
    blumax_auth.reset()
    reset_metrics()
    reset_module_authorizer()
    blumax_auth.configure(jwks_url="http://unused.invalid/a.json", issuer=AUTH_ISSUER, audience=AUDIENCE, profile="auth", product_audience=PRODUCT)
    blumax_auth.jwks_cache().seed(signer.jwks())
    # no configure_permissions(): an Auth-token-only service never asks Core
    yield Rig(signer)
    reset_module_authorizer()
    blumax_auth.reset()
    reset_metrics()


async def test_auth_token_resolves_against_the_module_and_brings_scope_and_provider(rig):
    r = await rig.get("/who")
    assert r.status_code == 200, r.text
    assert r.json() == {"fac": [str(rig.fac)], "prov": str(rig.provider), "roles": ["R"]}


async def test_auth_token_of_a_stranger_is_refused_everywhere(rig):
    for path in ("/who", "/read", "/check"):
        assert (await rig.get(path, sub=str(uuid.uuid4()))).status_code == 403, path


async def test_permission_is_decided_from_the_module_tables_without_asking_core(rig):
    assert (await rig.get("/read")).status_code == 200
    assert (await rig.get("/write")).status_code == 403
    assert (await rig.get("/check")).json() == {"x.read": True}
    snap = local_authz_snapshot()
    assert snap.get("allow", 0) >= 2 and snap.get("deny", 0) >= 1


async def test_a_module_database_outage_is_a_503_never_an_allow(rig):
    rig.loader.fail = True
    for path in ("/who", "/read"):
        assert (await rig.get(path)).status_code == 503, path


async def test_a_token_from_another_tenant_has_no_membership(rig):
    assert (await rig.get("/read", tid=str(uuid.uuid4()))).status_code == 403


async def test_without_a_registration_nothing_changes(signer):
    blumax_auth.reset()
    reset_module_authorizer()
    blumax_auth.configure(jwks_url="http://unused.invalid/a.json", issuer=AUTH_ISSUER, audience=AUDIENCE, profile="auth", product_audience=PRODUCT)
    blumax_auth.jwks_cache().seed(signer.jwks())
    rig = Rig.__new__(Rig)
    rig.signer, rig.tenant, rig.user = signer, uuid.uuid4(), uuid.uuid4()
    app = FastAPI()
    blumax_auth.install_error_handler(app)

    @app.get("/who")
    async def who(ctx: TenantAuth) -> dict:
        return {"facilities": sorted(map(str, ctx.facility_ids or [])), "module_access": ctx.module_access is not None}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        r = await c.get("/who", headers=Rig.h(rig))
    assert r.json() == {"facilities": [], "module_access": False}   # identity only, empty scope, as in 0.7.0
    blumax_auth.reset()


def test_bad_source_is_refused_at_registration():
    with pytest.raises(ValueError):
        blumax_auth.configure_module_authorizer(object(), source="maybe")
    reset_module_authorizer()


async def test_the_modules_own_archetype_is_applied_and_validated(rig):
    rig.loader.table[(rig.tenant, rig.user)] = ModuleAccess(permissions=frozenset({"x.read"}), roles=frozenset({"A"}), archetype="TENANT_ADMIN")

    @rig.app.get("/arch")
    async def arch(ctx: TenantAuth) -> dict:
        return {"archetype": ctx.archetype}
    assert (await rig.get("/arch")).json() == {"archetype": "TENANT_ADMIN"}
    base = AuthContext(user_id=rig.user, tenant_id=rig.tenant, tenant_slug=None, role=None, archetype="VIEWER", facility_ids=frozenset(),
                       person_id=None, provider_id=None, is_platform_admin=False, jti=None)
    with pytest.raises(ValueError):
        base.with_module_access(ModuleAccess(archetype="GOD"))
