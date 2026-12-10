"""Seed BluMax Auth service accounts and their grants from a reviewed manifest (programme step 15).

One service account per identity (workload), one grant row per (identity, audience, tenant). Plan first, write only on apply:

  * `plan` reads the database and the manifest and returns what WOULD change; it writes nothing (this is the dry run).
  * `apply` performs exactly that plan. Re-running it is a no-op (accounts are never touched once they exist: no secret is
    rotated, no flag changed; a grant whose actions already equal the manifest is left alone).
  * A new account's client secret is written only to `<name>.secret` (mode 0600, never overwritten, the raw secret) in `secrets_dir`, its id to `<name>.client-id`; it is never returned
    or printed. No `secrets_dir` while accounts must be created = refused, so a secret can never be lost.
  * Grants are only ever created or updated for the tenants passed in; deleting grants that left the manifest needs `prune=True`
    and is limited to the manifest's own identities and audiences on those tenants.
  * Refused as a whole: an audience outside SCOPED_TOKEN_AUDIENCES, empty or space-containing actions, a duplicate identity,
    an existing account that is inactive or holds a management flag (these accounts only ask for tokens).
"""
from __future__ import annotations

import json
import os
import secrets
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import hash_password
from app.models.service_account import ServiceAccount
from app.models.service_account_grant import ServiceAccountGrant


class ManifestError(ValueError):
    pass


@dataclass
class Plan:
    create_accounts: list[str] = field(default_factory=list)
    grants_create: list[tuple[str, str, uuid.UUID, list[str]]] = field(default_factory=list)    # name, audience, tenant, actions
    grants_update: list[tuple[str, str, uuid.UUID, list[str]]] = field(default_factory=list)
    grants_unchanged: int = 0
    grants_delete: list[tuple[str, str, uuid.UUID]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        return {"accounts_to_create": len(self.create_accounts), "grants_to_create": len(self.grants_create),
                "grants_to_update": len(self.grants_update), "grants_unchanged": self.grants_unchanged,
                "grants_to_delete": len(self.grants_delete)}


def load_manifest(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text())
    validate_manifest(data)
    return data


def validate_manifest(data: dict) -> None:
    if not isinstance(data, dict) or not isinstance(data.get("identities"), list) or not data["identities"]:
        raise ManifestError("manifest needs a non-empty 'identities' list")
    seen: set[str] = set()
    for ident in data["identities"]:
        name = ident.get("name")
        if not isinstance(name, str) or not name or len(name) > 100 or " " in name:
            raise ManifestError(f"bad identity name {name!r}")
        if name in seen:
            raise ManifestError(f"identity {name!r} listed twice")
        seen.add(name)
        grants = ident.get("grants")
        if not isinstance(grants, list) or not grants:
            raise ManifestError(f"identity {name!r} has no grants")
        pairs: set[str] = set()
        for g in grants:
            aud, actions = g.get("audience"), g.get("actions")
            if aud not in settings.SCOPED_TOKEN_AUDIENCES:
                raise ManifestError(f"{name}: audience {aud!r} is not in SCOPED_TOKEN_AUDIENCES")
            if aud in pairs:
                raise ManifestError(f"{name}: audience {aud!r} listed twice")
            pairs.add(aud)
            if not isinstance(actions, list) or not actions or any((not isinstance(a, str)) or not a or " " in a for a in actions):
                raise ManifestError(f"{name}/{aud}: actions must be a non-empty list of names without spaces")


async def plan(db: AsyncSession, manifest: dict, tenants: list[uuid.UUID], *, prune: bool = False) -> Plan:
    validate_manifest(manifest)
    if not tenants:
        raise ManifestError("at least one tenant is required (there is no all-tenants grant)")
    p = Plan()
    names = [i["name"] for i in manifest["identities"]]
    accounts = {a.name: a for a in (await db.execute(select(ServiceAccount).where(ServiceAccount.name.in_(names)))).scalars()}
    for ident in manifest["identities"]:
        name = ident["name"]
        acc = accounts.get(name)
        if acc is None:
            p.create_accounts.append(name)
        elif not acc.is_active or acc.may_manage_grants or acc.may_manage_identities or acc.may_provision_tenants or acc.may_mint_on_behalf:
            p.problems.append(f"{name}: existing account is inactive or holds a management/minting flag; it will not be seeded")
    if p.problems:
        return p
    existing: dict[tuple[str, str, uuid.UUID], list[str]] = {}
    if accounts:
        rows = (await db.execute(
            select(ServiceAccount.name, ServiceAccountGrant)
            .join(ServiceAccount, ServiceAccount.id == ServiceAccountGrant.service_account_id)
            .where(ServiceAccount.name.in_(list(accounts)), ServiceAccountGrant.tenant_id.in_(tenants))
        )).all()
        existing = {(n, g.audience, g.tenant_id): sorted(g.actions or []) for n, g in rows}
    wanted: set[tuple[str, str, uuid.UUID]] = set()
    for ident in manifest["identities"]:
        for g in ident["grants"]:
            actions = sorted(set(g["actions"]))
            for t in tenants:
                key = (ident["name"], g["audience"], t)
                wanted.add(key)
                if key not in existing:
                    p.grants_create.append((*key, actions))
                elif existing[key] != actions:
                    p.grants_update.append((*key, actions))
                else:
                    p.grants_unchanged += 1
    if prune:
        manifest_audiences = {(i["name"], g["audience"]) for i in manifest["identities"] for g in i["grants"]}
        p.grants_delete = sorted(k for k in existing if k not in wanted and (k[0], k[1]) in manifest_audiences)
    return p


def _write_secret_file(secrets_dir: Path, name: str, client_id: str, client_secret: str) -> None:
    """<name>.secret holds ONLY the secret (what AuthServiceTokenClient(client_secret_file=...) reads); <name>.client-id holds the id
    (not a secret). Both mode 0600, never overwritten."""
    for suffix, content in ((".secret", client_secret), (".client-id", client_id)):
        fd = os.open(secrets_dir / f"{name}{suffix}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # never overwrite a secret that may be in use
        with os.fdopen(fd, "w") as fh:
            fh.write(content)


async def apply(db: AsyncSession, manifest: dict, tenants: list[uuid.UUID], *, secrets_dir: str | Path | None,
                granted_by: str, prune: bool = False) -> Plan:
    p = await plan(db, manifest, tenants, prune=prune)
    if p.problems:
        raise ManifestError("; ".join(p.problems))
    if p.create_accounts:
        if secrets_dir is None:
            raise ManifestError("accounts must be created but no secrets_dir was given: a new secret would be lost")
        sd = Path(secrets_dir)
        sd.mkdir(parents=True, exist_ok=True, mode=0o700)
        clash = [n for n in p.create_accounts if (sd / f"{n}.secret").exists() or (sd / f"{n}.client-id").exists()]
        if clash:
            raise ManifestError(f"secret file(s) already exist for {clash}; refusing to overwrite")
    new_secrets: list[tuple[str, str, str]] = []
    for name in p.create_accounts:
        secret = secrets.token_urlsafe(32)
        client_id = f"{name}-{uuid.uuid4().hex[:12]}"
        db.add(ServiceAccount(id=uuid.uuid4(), name=name, client_id=client_id, client_secret_hash=hash_password(secret), is_active=True))
        new_secrets.append((name, client_id, secret))
    await db.flush()
    ids = {a.name: a.id for a in (await db.execute(select(ServiceAccount).where(
        ServiceAccount.name.in_([i["name"] for i in manifest["identities"]])))).scalars()}
    for name, audience, tenant, actions in p.grants_create:
        db.add(ServiceAccountGrant(id=uuid.uuid4(), service_account_id=ids[name], audience=audience, tenant_id=tenant,
                                   actions=actions, granted_by=granted_by))
    for name, audience, tenant, actions in p.grants_update:
        row = (await db.execute(select(ServiceAccountGrant).where(
            ServiceAccountGrant.service_account_id == ids[name], ServiceAccountGrant.audience == audience,
            ServiceAccountGrant.tenant_id == tenant))).scalar_one()
        row.actions, row.granted_by = actions, granted_by
    for name, audience, tenant in p.grants_delete:
        await db.execute(delete(ServiceAccountGrant).where(
            ServiceAccountGrant.service_account_id == ids[name], ServiceAccountGrant.audience == audience,
            ServiceAccountGrant.tenant_id == tenant))
    # secrets hit disk only once the database work has succeeded up to the commit; a failed commit leaves files that are unused
    for name, client_id, secret in new_secrets:
        _write_secret_file(Path(secrets_dir), name, client_id, secret)   # type: ignore[arg-type]
    await db.commit()
    return p
