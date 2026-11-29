from __future__ import annotations

import uuid

from pydantic import BaseModel, Field


class ServiceTokenRequest(BaseModel):
    client_id: str
    client_secret: str


class ScopedServiceTokenRequest(BaseModel):
    client_id: str
    client_secret: str
    audience: str = Field(min_length=1, max_length=100)
    tenant_id: uuid.UUID
    actions: list[str] = Field(min_length=1, max_length=50)


class ServiceTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
