#!/usr/bin/env python3
"""Manage ServiceAccountGrant rows (note 44, S2) by hand -- the operator path until S3 pushes grants from the
Superadmin control plane. Prints names and ids only, never a secret.

Usage:
    python scripts/grant_service_access.py grant  --service blumax-ipd --audience blumax-billing \\
        --tenant <tenant uuid> --actions billing.charge.create,billing.ipd.final_invoice.create --by <operator>
    python scripts/grant_service_access.py revoke --service blumax-ipd --audience blumax-billing --tenant <tenant uuid>
    python scripts/grant_service_access.py list   [--service blumax-ipd] [--tenant <tenant uuid>]

`grant` replaces the action list of an existing (service, audience, tenant) row. There is no "all tenants" option on
purpose. DATABASE_URL (environment/.env) decides which database -- same as every other script here.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import uuid

from sqlalchemy import delete, select

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.models.service_account import ServiceAccount
from app.models.service_account_grant import ServiceAccountGrant


async def _account(db, name: str) -> ServiceAccount:
    account = (await db.execute(select(ServiceAccount).where(ServiceAccount.name == name))).scalar_one_or_none()
    if account is None:
        print(f"no service account named {name!r}", file=sys.stderr)
        raise SystemExit(1)
    return account


async def grant(args: argparse.Namespace) -> None:
    if args.audience not in settings.SCOPED_TOKEN_AUDIENCES:
        print(f"audience {args.audience!r} is not in SCOPED_TOKEN_AUDIENCES {settings.SCOPED_TOKEN_AUDIENCES}", file=sys.stderr)
        raise SystemExit(1)
    actions = sorted({a.strip() for a in args.actions.split(",") if a.strip()})
    if not actions or any(" " in a for a in actions):
        print("--actions: a comma-separated list of action names without spaces", file=sys.stderr)
        raise SystemExit(1)
    async with AsyncSessionLocal() as db:
        account = await _account(db, args.service)
        row = (await db.execute(select(ServiceAccountGrant).where(
            ServiceAccountGrant.service_account_id == account.id, ServiceAccountGrant.audience == args.audience,
            ServiceAccountGrant.tenant_id == args.tenant))).scalar_one_or_none()
        if row is None:
            row = ServiceAccountGrant(id=uuid.uuid4(), service_account_id=account.id, audience=args.audience,
                                      tenant_id=args.tenant, actions=actions, granted_by=args.by)
            db.add(row)
        else:
            row.actions, row.granted_by = actions, args.by
        await db.commit()
        print(f"granted {args.service} -> {args.audience} for tenant {args.tenant}: {' '.join(actions)}")


async def revoke(args: argparse.Namespace) -> None:
    async with AsyncSessionLocal() as db:
        account = await _account(db, args.service)
        n = (await db.execute(delete(ServiceAccountGrant).where(
            ServiceAccountGrant.service_account_id == account.id, ServiceAccountGrant.audience == args.audience,
            ServiceAccountGrant.tenant_id == args.tenant))).rowcount
        await db.commit()
        print(f"revoked {n} grant(s); tokens already issued expire within {settings.SERVICE_TOKEN_EXPIRE_MINUTES} minutes")


async def list_(args: argparse.Namespace) -> None:
    async with AsyncSessionLocal() as db:
        q = select(ServiceAccount.name, ServiceAccountGrant).join(ServiceAccount, ServiceAccount.id == ServiceAccountGrant.service_account_id)
        if args.service:
            q = q.where(ServiceAccount.name == args.service)
        if args.tenant:
            q = q.where(ServiceAccountGrant.tenant_id == args.tenant)
        for name, g in (await db.execute(q.order_by(ServiceAccount.name, ServiceAccountGrant.audience))).all():
            print(f"{name}\t{g.audience}\t{g.tenant_id}\t{' '.join(g.actions)}\t{g.granted_by or '-'}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("grant")
    g.add_argument("--service", required=True)
    g.add_argument("--audience", required=True)
    g.add_argument("--tenant", required=True, type=uuid.UUID)
    g.add_argument("--actions", required=True)
    g.add_argument("--by", required=True, help="who is granting (audit)")
    r = sub.add_parser("revoke")
    r.add_argument("--service", required=True)
    r.add_argument("--audience", required=True)
    r.add_argument("--tenant", required=True, type=uuid.UUID)
    ls = sub.add_parser("list")
    ls.add_argument("--service")
    ls.add_argument("--tenant", type=uuid.UUID)
    args = p.parse_args()
    asyncio.run({"grant": grant, "revoke": revoke, "list": list_}[args.cmd](args))


if __name__ == "__main__":
    main()
