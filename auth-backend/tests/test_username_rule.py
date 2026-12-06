"""The username rule as the DATABASE enforces it (owner decision 2026-12-06): one login name per platform, ignoring
case and outer spaces, whatever the organisation; the e-mail may repeat across organisations but not inside one.
"""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.models.user import User

APOLLO = uuid.UUID("11111111-1111-4111-8111-111111111111")
YASHODA = uuid.UUID("22222222-2222-4222-8222-222222222222")


def _account(tenant, email, username, **extra) -> User:
    return User(id=uuid.uuid4(), tenant_id=tenant, identifier=email, username=username, hashed_password="x", **extra)


async def test_one_username_per_platform_whatever_the_organisation(db_session):
    db_session.add(_account(APOLLO, "a@example.test", "Ravi"))
    await db_session.commit()
    for tenant in (YASHODA, APOLLO, None):
        db_session.add(_account(tenant, f"{uuid.uuid4().hex}@example.test", "  RAVI "))
        with pytest.raises(IntegrityError, match="uq_users_username_normalized"):
            await db_session.commit()
        await db_session.rollback()


async def test_username_normalized_is_kept_by_the_database(db_session):
    # Whatever an application version supplies, the database decides: omitted, wrong, or changed later.
    forgot, wrong = _account(APOLLO, "a@example.test", " Ravi.One "), _account(
        YASHODA, "b@example.test", "ravi.two", username_normalized="something-else",
    )
    db_session.add_all([forgot, wrong])
    await db_session.commit()
    stored = await db_session.execute(text("SELECT identifier, username_normalized FROM users"))
    assert dict(stored.all()) == {"a@example.test": "ravi.one", "b@example.test": "ravi.two"}
    await db_session.execute(text("UPDATE users SET username = ' RAVI.THREE' WHERE identifier = 'a@example.test'"))
    await db_session.commit()
    again = (await db_session.execute(text("SELECT username_normalized FROM users WHERE identifier='a@example.test'")))
    assert again.scalar_one() == "ravi.three"
    # Removing the username frees the name and is not a clash between accounts without one.
    await db_session.execute(text("UPDATE users SET username = NULL"))
    await db_session.commit()
    db_session.add(_account(APOLLO, "c@example.test", None))
    await db_session.commit()


async def test_the_same_email_may_belong_to_accounts_of_different_organisations(db_session):
    db_session.add_all([_account(APOLLO, "ravi@example.test", "ravi.apollo"),
                        _account(YASHODA, "ravi@example.test", "ravi.yashoda")])
    await db_session.commit()
    db_session.add(_account(APOLLO, "ravi@example.test", "ravi.again"))
    with pytest.raises(IntegrityError, match="uq_users_tenant_identifier"):
        await db_session.commit()
