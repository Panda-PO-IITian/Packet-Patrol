"""Real-time event streaming service supporting Server-Sent Events (SSE)."""

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

logger = logging.getLogger(__name__)


@dataclass
class StreamSubscriber:
    queue: asyncio.Queue
    username: str | None = None
    role: str | None = None


class EventStreamService:
    """Manages active subscriber queues and broadcasts events via SSE."""

    _subscribers: dict[asyncio.Queue, StreamSubscriber] = {}
    _incident_owner_cache: dict[str, str] = {}

    @classmethod
    async def subscribe(
        cls,
        username: str | None = None,
        role: str | None = None,
    ) -> asyncio.Queue:
        """Register a new subscriber queue."""
        q: asyncio.Queue = asyncio.Queue(maxsize=128)
        cls._subscribers[q] = StreamSubscriber(queue=q, username=username, role=role)
        return q

    @classmethod
    async def unsubscribe(cls, q: asyncio.Queue) -> None:
        """Unregister a subscriber queue."""
        cls._subscribers.pop(q, None)

    @classmethod
    def register_incident_owner(cls, incident_id: str | uuid.UUID, owner: str) -> None:
        """Caches owner identity for quick targeted dispatch."""
        if incident_id and owner:
            cls._incident_owner_cache[str(incident_id)] = owner

    @classmethod
    def format_event(cls, event_type: str, data: Any) -> str:
        """Formats data into standard SSE text wire format."""
        if isinstance(data, (dict, list)):
            data_str = json.dumps(data)
        else:
            data_str = str(data)
        return f"event: {event_type}\ndata: {data_str}\n\n"

    @classmethod
    async def resolve_incident_owner(cls, incident_id_str: str) -> str | None:
        """Resolves incident owner from cache or database lookup."""
        if not incident_id_str:
            return None
        cached = cls._incident_owner_cache.get(incident_id_str)
        if cached:
            return cached

        try:
            from app.db.session import async_session_maker
            from app.models.incident import Incident

            parsed_id = uuid.UUID(incident_id_str)
            async with async_session_maker() as session:
                res = await session.execute(
                    select(Incident.owner).where(Incident.id == parsed_id)
                )
                owner = res.scalar_one_or_none()
                if owner:
                    cls._incident_owner_cache[incident_id_str] = owner
                    return owner
        except Exception:
            pass
        return None

    @classmethod
    async def broadcast(cls, event_type: str, data: Any, owner: str | None = None) -> None:
        """
        Broadcasts an event with role and incident ownership filtering:
        - Leads receive all events (global visibility, approvals, and incident updates).
        - Analysts receive events for their own incidents and actions they requested.
        - Subscribers with unspecified role (e.g. tests) receive all events.
        """
        if not cls._subscribers:
            return

        # Determine target incident and incident owner
        incident_id_val: str | None = None
        event_owner = owner

        if isinstance(data, dict):
            incident_id_val = str(data.get("incident_id")) if data.get("incident_id") else None
            if not event_owner:
                event_owner = data.get("incident_owner") or data.get("owner")
            if not event_owner and incident_id_val:
                event_owner = await cls.resolve_incident_owner(incident_id_val)

        formatted = cls.format_event(event_type, data)


        for q, sub in list(cls._subscribers.items()):
            # Filtering rules:
            # 1. Unspecified role (tests / anonymous): allow
            if not sub.role:
                should_receive = True
            # 2. Leads: receive all org-wide, approval, and incident events
            elif sub.role == "LEAD":
                should_receive = True
            # 3. Analysts: only receive their own incident events or approvals they requested
            elif sub.role == "ANALYST":
                if event_owner:
                    should_receive = bool(sub.username and sub.username == event_owner)
                elif isinstance(data, dict) and data.get("requested_by"):
                    should_receive = bool(sub.username and sub.username == data.get("requested_by"))
                elif incident_id_val is None:
                    # Non-incident general events (e.g. system status)
                    should_receive = True
                else:
                    should_receive = False
            else:
                should_receive = False

            if should_receive:
                try:
                    q.put_nowait(formatted)
                except asyncio.QueueFull:
                    q.get_nowait()
                    q.put_nowait(formatted)
