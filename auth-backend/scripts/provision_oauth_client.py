#!/usr/bin/env python3
"""Register (or change) a product that signs in through Auth by OpenID Connect.

A client names a PRODUCT (its audience), never an organisation. All clients are public and use PKCE; redirect
addresses are matched exactly.

    python scripts/provision_oauth_client.py create --client-id doctor-portal --name "Doctor Portal" \\
        --audience blumax-hms --redirect-uri https://doctor.bluemaxhealth.com/auth/callback \\
        --post-logout-redirect-uri https://doctor.bluemaxhealth.com/

    # a portal whose own server holds the tokens (preferred): prints the client secret ONCE
    python scripts/provision_oauth_client.py create --client-id admin-portal --name "Admin Portal" \\
        --audience blumax-hms --redirect-uri https://admin.bluemaxhealth.com/auth/callback --confidential

    # the platform console: only platform administrators sign in here
    python scripts/provision_oauth_client.py create --client-id superadmin --name "Superadmin" \\
        --audience blumax-superadmin --kind platform --redirect-uri https://... --confidential

    python scripts/provision_oauth_client.py rotate-secret --client-id admin-portal
    python scripts/provision_oauth_client.py update --client-id doctor-portal --redirect-uri https://...
    python scripts/provision_oauth_client.py disable --client-id doctor-portal

DATABASE_URL (the environment) decides which database this changes; there is no environment guard of its own.
`update` REPLACES the lists it is given.
"""
from __future__ import annotations

import argparse
import asyncio
import re
import secrets
import sys

from app.core.database import AsyncSessionLocal
from app.core.security import hash_password
from app.models.oauth_client import OAuthClient
from app.services.oidc_service import valid_registered_uri

_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_AUDIENCE = re.compile(r"^blumax-[a-z0-9-]{2,50}$")


def _check(args: argparse.Namespace) -> None:
    if not _ID.match(args.client_id):
        raise SystemExit("client-id: lower-case letters, digits and hyphens, 3 to 64")
    # `disable` and `rotate-secret` take no addresses: the parser does not define them for those commands
    for uri in (getattr(args, "redirect_uri", None) or []) + (getattr(args, "post_logout_redirect_uri", None) or []):
        if not valid_registered_uri(uri):
            raise SystemExit(f"not an acceptable address (https, no fragment; http only for localhost): {uri}")
    if getattr(args, "audience", None) and not _AUDIENCE.match(args.audience):
        raise SystemExit("audience: blumax-<product>, e.g. blumax-hms")


async def run(args: argparse.Namespace) -> None:
    _check(args)
    secret = None
    async with AsyncSessionLocal() as db:
        client = await db.get(OAuthClient, args.client_id)
        if args.command == "create":
            if client is not None:
                raise SystemExit(f"{args.client_id!r} exists; use update")
            if not args.redirect_uri:
                raise SystemExit("at least one --redirect-uri is required")
            secret = secrets.token_urlsafe(32) if args.confidential else None
            db.add(OAuthClient(
                client_id=args.client_id, name=args.name, audience=args.audience, kind=args.kind,
                redirect_uris=args.redirect_uri, post_logout_redirect_uris=args.post_logout_redirect_uri or [],
                secret_hash=hash_password(secret) if secret else None,
            ))
        else:
            if client is None:
                raise SystemExit(f"no client {args.client_id!r}")
            if args.command == "disable":
                client.status = "disabled"
            elif args.command == "rotate-secret":
                if client.secret_hash is None:
                    raise SystemExit("a public client has no secret")
                secret = secrets.token_urlsafe(32)
                client.secret_hash = hash_password(secret)
            else:
                if args.name:
                    client.name = args.name
                if args.audience:
                    client.audience = args.audience
                if args.redirect_uri:
                    client.redirect_uris = args.redirect_uri
                if args.post_logout_redirect_uri:
                    client.post_logout_redirect_uris = args.post_logout_redirect_uri
        await db.commit()
    print(f"{args.command}: {args.client_id}")
    if secret:
        print(f"client secret (shown once, store it in the portal's server settings): {secret}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("create", "update", "disable", "rotate-secret"):
        p = sub.add_parser(name)
        p.add_argument("--client-id", required=True)
        if name == "create":
            p.add_argument("--kind", choices=("tenant", "platform"), default="tenant")
            p.add_argument("--confidential", action="store_true")
        if name not in ("disable", "rotate-secret"):
            p.add_argument("--name", required=(name == "create"))
            p.add_argument("--audience", required=(name == "create"))
            p.add_argument("--redirect-uri", action="append")
            p.add_argument("--post-logout-redirect-uri", action="append")
    args = parser.parse_args()
    asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())
