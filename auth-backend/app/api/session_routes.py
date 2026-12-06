"""A signed-in person's own sessions: see them, end one. Ending one also ends its access tokens, here and in every
service that checks the shared revocation markers.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, get_redis, require_human_user_id
from app.core.session_revocation import revoke_session
from app.models.session import AuthSession
from app.services import records, session_service

session_router = APIRouter(prefix="/auth/sessions", tags=["sessions"])


class SessionOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    last_seen_at: datetime
    ip_address: str | None
    user_agent: str | None


@session_router.get("", response_model=list[SessionOut])
async def list_sessions_route(
    user_id: str = Depends(require_human_user_id), db: AsyncSession = Depends(get_db),
) -> list[SessionOut]:
    rows = await session_service.list_open(db, uuid.UUID(user_id))
    return [
        SessionOut(
            id=r.id, created_at=r.created_at, last_seen_at=r.last_seen_at, ip_address=r.ip_address,
            user_agent=r.user_agent,
        )
        for r in rows
    ]


@session_router.delete("/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def end_session_route(
    session_id: uuid.UUID,
    user_id: str = Depends(require_human_user_id),
    db: AsyncSession = Depends(get_db), redis: Redis = Depends(get_redis),
) -> None:
    session = await db.get(AuthSession, session_id)
    # Someone else's session answers exactly as one that does not exist.
    if session is None or str(session.user_id) != user_id or session.ended_at is not None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Session not found")
    await session_service.end(db, session_id, "logout")
    records.record(db, "sign_out", user_id=session.user_id, session_id=session_id)
    await db.commit()
    await revoke_session(redis, str(session_id))
