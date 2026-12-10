#!/usr/bin/env python3
"""Seed service accounts and grants from a manifest. DRY RUN unless --apply. Never prints a secret.

    python scripts/seed_service_identities.py --manifest scripts/service_identities.wave1.json --tenants-file tenants.txt
    python scripts/seed_service_identities.py --manifest ... --tenants-file tenants.txt --apply --secrets-dir /secure/dir --by <operator>

New accounts' secrets go to <secrets-dir>/<name>.secret (raw secret) and <name>.client-id (mode 0600, never overwritten). Existing accounts are never changed.
`--prune` also deletes grants of the manifest's identities+audiences on the given tenants that the manifest no longer lists.
DATABASE_URL (environment/.env) decides which database, as for every script here.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import uuid
from pathlib import Path

from app.core.database import AsyncSessionLocal
from app.services import service_identity_seed as seed


def _tenants(args: argparse.Namespace) -> list[uuid.UUID]:
    out = list(args.tenant or [])
    if args.tenants_file:
        out += [uuid.UUID(line.strip()) for line in Path(args.tenants_file).read_text().splitlines() if line.strip() and not line.startswith("#")]
    return sorted(set(out))


async def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--manifest", required=True)
    p.add_argument("--tenant", action="append", type=uuid.UUID)
    p.add_argument("--tenants-file")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--secrets-dir")
    p.add_argument("--by", default="seed-script")
    p.add_argument("--prune", action="store_true")
    args = p.parse_args()
    manifest, tenants = seed.load_manifest(args.manifest), _tenants(args)
    async with AsyncSessionLocal() as db:
        try:
            if args.apply:
                result = await seed.apply(db, manifest, tenants, secrets_dir=args.secrets_dir, granted_by=args.by, prune=args.prune)
            else:
                result = await seed.plan(db, manifest, tenants, prune=args.prune)
        except seed.ManifestError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 1
    for name in result.create_accounts:
        print(f"{'created' if args.apply else 'would create'} account {name}")
    for label, rows in (("create", result.grants_create), ("update", result.grants_update)):
        for name, aud, tenant, actions in rows:
            print(f"{'did' if args.apply else 'would'} {label} grant {name} -> {aud} tenant {tenant}: {' '.join(actions)}")
    for name, aud, tenant in result.grants_delete:
        print(f"{'did' if args.apply else 'would'} delete grant {name} -> {aud} tenant {tenant}")
    for problem in result.problems:
        print(f"problem: {problem}", file=sys.stderr)
    print(("APPLIED " if args.apply else "DRY RUN (nothing written) ") + str(result.summary()))
    return 1 if result.problems else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
