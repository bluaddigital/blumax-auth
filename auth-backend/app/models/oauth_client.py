"""A product that signs people in through Auth by OpenID Connect (authorization code with PKCE). The client names the
PRODUCT (its `audience`), never the organisation: the organisation is the account's.

PKCE is required of every client; a confidential client (a portal's own server) also presents a secret. Redirect
addresses are matched exactly.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, String, Text, func, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class OAuthClient(Base):
    __tablename__ = "oauth_clients"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'disabled')", name="ck_oauth_clients_status"),
        CheckConstraint("kind IN ('tenant', 'platform')", name="ck_oauth_clients_kind"),
    )

    client_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    # The product audience written into the access token's `aud` (next to the platform-wide one while services still
    # require that): blumax-hms, blumax-pharmacy, blumax-diagnostics, blumax-accounts, blumax-superadmin.
    audience: Mapped[str] = mapped_column(String(64), nullable=False)
    redirect_uris: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    post_logout_redirect_uris: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=text("'{}'::text[]"),
    )
    # Who may sign in here: 'tenant' = accounts of an organisation; 'platform' = platform administrators only.
    kind: Mapped[str] = mapped_column(String(10), nullable=False, server_default="tenant")
    # Set for a confidential client (a portal's own server, the "BFF", which holds the tokens): it must present this
    # secret (hash kept) at the token endpoint. NULL = public client, PKCE only.
    secret_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(10), nullable=False, server_default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
