"""The tenant directory: the minimum Auth needs about an organisation to sign
its people in -- the code that names it at sign-in, its name, and whether it
is open (owner decision 2026-11-28).

Not the commercial tenant record: Superadmin owns that and writes this
through the provisioning API. The identity API can also register a code when
it creates a tenant-scoped account. Never written by Core's sync, so it adds
no Core dependency.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, String, func, text
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def normalize_slug(slug: str) -> str:
    return slug.strip().lower()


class TenantNamespace(Base):
    __tablename__ = "tenant_namespaces"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'suspended', 'closed')", name="ck_tenant_namespaces_status"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    # Stored normalized (normalize_slug); unique so a slug names one tenant.
    slug: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Only an `active` tenant's accounts can sign in or refresh.
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active", server_default="active")
    # Policy of the organisation: every account of it needs a second factor.
    require_second_factor: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false"),
    )
    # The writer's version; an older one never overwrites a newer one. 0 = never provisioned.
    source_version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default=text("0"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
