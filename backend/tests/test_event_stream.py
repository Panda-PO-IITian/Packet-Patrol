"""Tests for Server-Sent Events (SSE) streaming service and generator."""

import asyncio

import pytest

from app.api.v1.endpoints.stream import event_generator
from app.services.event_stream_service import EventStreamService


@pytest.mark.asyncio
async def test_event_stream_service_subscription_and_broadcast():
    """Verify subscription queue receives broadcasted events."""
    q = await EventStreamService.subscribe()
    assert q in EventStreamService._subscribers

    test_payload = {"incident_id": "test-123", "message": "hello stream"}
    await EventStreamService.broadcast("incident_update", test_payload)

    # Queue should receive the message
    msg = await asyncio.wait_for(q.get(), timeout=2.0)
    assert "event: incident_update" in msg
    assert "test-123" in msg

    await EventStreamService.unsubscribe(q)
    assert q not in EventStreamService._subscribers


@pytest.mark.asyncio
async def test_event_stream_service_format_event():
    """Verify standard SSE format conforms to text/event-stream specification."""
    formatted = EventStreamService.format_event("chain_event", {"seq": 1, "hash": "abc"})
    assert formatted.startswith("event: chain_event\n")
    assert 'data: {"seq": 1, "hash": "abc"}\n\n' in formatted


@pytest.mark.asyncio
async def test_event_generator_initial_connection():
    """Verify event_generator yields initial connected handshake event."""
    gen = event_generator()
    first_chunk = await gen.__anext__()
    assert "event: connected" in first_chunk
    assert "PacketPatrol live stream established" in first_chunk

    # Broadcast an event and ensure generator yields it
    await EventStreamService.broadcast("chain_tampered", {"incident_id": "sim-1"})
    second_chunk = await asyncio.wait_for(gen.__anext__(), timeout=2.0)
    assert "event: chain_tampered" in second_chunk
    assert "sim-1" in second_chunk

    await gen.aclose()


@pytest.mark.asyncio
async def test_event_stream_role_and_ownership_filtering():
    """Verify that Analysts only receive events for their own incidents while Leads receive all."""
    q_claire = await EventStreamService.subscribe(username="claire.harris", role="ANALYST")
    q_daniel = await EventStreamService.subscribe(username="daniel.rao", role="ANALYST")
    q_lead = await EventStreamService.subscribe(username="marcus.vance", role="LEAD")

    try:
        # Broadcast event owned by Claire
        await EventStreamService.broadcast(
            "chain_event",
            {"incident_id": "inc-001", "owner": "claire.harris", "msg": "Event for Claire"},
        )

        # Claire should receive it
        claire_msg = await asyncio.wait_for(q_claire.get(), timeout=1.0)
        assert "Event for Claire" in claire_msg

        # Lead should receive it
        lead_msg = await asyncio.wait_for(q_lead.get(), timeout=1.0)
        assert "Event for Claire" in lead_msg

        # Daniel (different analyst) should NOT receive it
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(q_daniel.get(), timeout=0.2)

    finally:
        await EventStreamService.unsubscribe(q_claire)
        await EventStreamService.unsubscribe(q_daniel)
        await EventStreamService.unsubscribe(q_lead)


