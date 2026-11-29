"""What a service account may ask for in an organization-scoped service token (note 44, step S2).

One row = "service account S may obtain a token for AUDIENCE, acting for TENANT, with any subset of ACTIONS".

  service_account_id   the ServiceAccount (its own id space, see service_account.py)
  audience             the relying service, e.g. "blumax-billing"; must also be in settings.SCOPED_TOKEN_AUDIENCES
  tenant_id            the ONE tenant (= customer) the token acts for. Never NULL: there is no "any tenant" grant.
                       A service working for many tenants holds one row per tenant (S3 pushes them from the control
                       plane's entitlements); a tenant without the row is refused.
  actions              the narrow actions it may request, e.g. ["billing.charge.create"]. A request naming an action
                       outside this list is refused as a whole, never trimmed.
  granted_by           free-text audit: who or what created the row ("superadmin-job", an operator name)

Revoking = deleting the row. Tokens already issued expire within SERVICE_TOKEN_EXPIRE_MINUTES.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ServiceAccountGrant(Base):
    __tablename__ = "service_account_grants"
    __table_args__ = (
        UniqueConstraint("service_account_id", "audience", "tenant_id", name="uq_service_account_grants_account_audience_tenant"),
        CheckConstraint("cardinality(actions) > 0", name="ck_service_account_grants_actions_not_empty"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    service_account_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("service_accounts.id", ondelete="CASCADE"), nullable=False, index=True,
    )
    audience: Mapped[str] = mapped_column(String(100), nullable=False)
    tenant_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False, index=True)
    actions: Mapped[list[str]] = mapped_column(ARRAY(String(100)), nullable=False)
    granted_by: Mapped[str | None] = mapped_column(String(100), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    def allows(self, actions: list[str]) -> bool:
        """Every requested action must be granted (refuse, never trim)."""
        return bool(actions) and set(actions) <= set(self.actions or [])
