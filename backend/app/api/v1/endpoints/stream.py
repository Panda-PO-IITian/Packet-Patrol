"""Server-Sent Events (SSE) streaming endpoint with token authentication and role filtering."""

import asyncio
import json
import logging
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import _validate_user_session_token, bearer_scheme, get_current_user
from app.db.session import async_session_maker, get_db_session
from app.models.user import User
from app.services.event_stream_service import EventStreamService

router = APIRouter()
logger = logging.getLogger(__name__)


async def event_generator(
    current_user: User | None = None, token: str | None = None
) -> AsyncGenerator[str, None]:
    """Yields events from subscriber queue and periodic heartbeats."""
    username = current_user.username if current_user else None
    role = current_user.role if current_user else None
    q = await EventStreamService.subscribe(username=username, role=role)
    try:
        # Initial connected event
        init_data = json.dumps(
            {
                "status": "connected",
                "timestamp": datetime.now(UTC).isoformat(),
                "message": "PacketPatrol live stream established",
                "operator": username,
                "role": role,
            }
        )
        yield f"event: connected\ndata: {init_data}\n\n"

        while True:
            try:
                # Wait for next event or send heartbeat every 15 seconds
                msg = await asyncio.wait_for(q.get(), timeout=15.0)

            except TimeoutError:
                # Send SSE comment heartbeat to prevent reverse-proxy timeout
                heartbeat = json.dumps({"timestamp": datetime.now(UTC).isoformat()})
                msg = f": heartbeat {heartbeat}\n\n"
            if token:
                async with async_session_maker() as db:
                    try:
                        operator = await _validate_user_session_token(token, db)
                    except HTTPException:
                        return
                    if (
                        operator.must_change_password
                        or operator.role != role
                        or operator.username != username
                    ):
                        return
            yield msg
    except asyncio.CancelledError:
        pass
    finally:
        await EventStreamService.unsubscribe(q)


@router.get("/events")
async def stream_events(
    current_user: User = Depends(get_current_user),
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    session: AsyncSession = Depends(get_db_session),
) -> StreamingResponse:
    """Stream real-time security events, hash chain updates, and AI alerts with role/workspace filtering."""
    # Release the request connection before waiting on a potentially long stream.
    session.expunge(current_user)
    await session.close()
    return StreamingResponse(
        event_generator(current_user, credentials.credentials.strip()),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
