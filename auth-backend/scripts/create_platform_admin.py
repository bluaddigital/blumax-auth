#!/usr/bin/env python3
"""Create a platform administrator: a platform-level account (no organisation) that signs in only through a
`platform` OpenID client, always with a second factor, and whose token carries `adm`.

    python scripts/create_platform_admin.py --username jane.admin --email jane@example.com

The password is read from the terminal (never from the command line). The second factor is set up by the person at
the first sign-in. DATABASE_URL (the environment) decides which database this changes. Does not touch an existing
account: an existing username or e-mail is refused.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
import uuid

from sqlalchemy import select

from app.core.database import AsyncSessionLocal
from app.core.password_rules import PasswordRejected, check_new_password
from app.core.security import hash_password_async
from app.models.user import User, normalize_identifier
from app.services.identity_service import IdentityError, username_in_use, valid_new_username


async def run(username: str, email: str, password: str) -> None:
    try:
        short = valid_new_username(username)
        check_new_password(password, strict=True, context=(username, email))
    except (IdentityError, PasswordRejected) as exc:
        raise SystemExit(str(exc)) from exc
    address = normalize_identifier(email)
    async with AsyncSessionLocal() as db:
        if await username_in_use(db, short):
            raise SystemExit("username already exists")
        clash = (await db.execute(
            select(User.id).where(User.tenant_id.is_(None), User.identifier == address).limit(1)
        )).scalar_one_or_none()
        if clash is not None:
            raise SystemExit("a global account with this e-mail already exists")
        db.add(User(
            id=uuid.uuid4(), tenant_id=None, identifier=address, username=username.strip(), username_normalized=short,
            hashed_password=await hash_password_async(password), is_active=True,
            is_platform_admin=True, second_factor_required=True,
        ))
        await db.commit()
    print(f"created platform administrator {short}; the second factor is set up at the first sign-in")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--username", required=True)
    parser.add_argument("--email", required=True)
    args = parser.parse_args()
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat: "):
        raise SystemExit("passwords differ")
    asyncio.run(run(args.username, args.email, password))


if __name__ == "__main__":
    sys.exit(main())
