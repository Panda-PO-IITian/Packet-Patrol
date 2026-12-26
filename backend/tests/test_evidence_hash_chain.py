"""Tests for Section 8: Forensic Evidence, SHA-256 Hashing, and Cryptographic Hash Chain."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.models.incident import Incident
from app.services.hash_chain_service import HashChainService

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest.fixture
async def test_session():
    engine = create_async_engine(
        TEST_DATABASE_URL,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    async with session_factory() as session:
        yield session

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.fixture
async def client(test_session: AsyncSession):
    async def override_get_db():
        yield test_session

    app.dependency_overrides[get_db_session] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_evidence_sha256_computation_and_storage(client: AsyncClient, test_session: AsyncSession):
    incident = Incident(
        id=uuid.uuid4(),
        title="Evidence Hash Test Incident",
        description="Testing SHA-256 computation",
        raw_input="alert",
        incident_type="UNAUTHORIZED_ACCESS",
        severity="HIGH",
        status="INVESTIGATING",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(incident)
    await test_session.commit()

    test_content = "RAW FORENSIC PCAP PAYLOAD: IP 198.51.100.45 -> PORT 5432 AUTH REPLICATION\n"
    expected_sha256 = hashlib.sha256(test_content.encode("utf-8")).hexdigest()

    resp = await client.post(
        f"/api/v1/incidents/{incident.id}/evidence",
        json={
            "filename": "capture_01.pcap",
            "type": "PCAP",
            "description": "Network packet capture of authentication traffic",
            "source": "Core Perimeter Tap",
            "collected_by": "c_harris",
            "raw_content": test_content,
        },
    )
    assert resp.status_code == 201
    data = resp.json()

    assert data["sha256"] == expected_sha256
    assert data["integrity_status"] == "VERIFIED"
    assert data["filename"] == "capture_01.pcap"
    assert os.path.exists(Path(settings.STORAGE_DIR) / data["storage_reference"].removeprefix("storage/"))

    with open(Path(settings.STORAGE_DIR) / data["storage_reference"].removeprefix("storage/"), "rb") as f:
        stored_bytes = f.read()
    assert hashlib.sha256(stored_bytes).hexdigest() == expected_sha256


@pytest.mark.asyncio
async def test_hash_chain_append_and_verify(test_session: AsyncSession):
    inc_id = uuid.uuid4()
    ev1 = await HashChainService.append_event(
        session=test_session,
        incident_id=inc_id,
        event_type="INCIDENT_CREATED",
        action="CREATE",
        actor="system",
        description="Incident created",
        object_id=str(inc_id),
        payload_data={"title": "Test Chain"},
    )
    assert ev1.sequence_number == 1
    assert ev1.previous_hash == HashChainService.GENESIS_PREV_HASH
    assert len(ev1.current_hash) == 64

    ev2 = await HashChainService.append_event(
        session=test_session,
        incident_id=inc_id,
        event_type="EVIDENCE",
        action="UPLOAD",
        actor="c_harris",
        description="Evidence acquired",
        object_id="ev-101",
        payload_data={"filename": "auth.log", "sha256": "abcdef"},
    )
    assert ev2.sequence_number == 2
    assert ev2.previous_hash == ev1.current_hash

    from app.repositories.incident_repository import IncidentRepository

    repo = IncidentRepository(test_session)
    events = await repo.get_events(inc_id)
    verification = HashChainService.verify_chain(events)
    assert verification["valid"] is True
    assert verification["total_events"] == 2
    assert "VALID" in verification["result"]


@pytest.mark.asyncio
async def test_tamper_detection(test_session: AsyncSession):
    inc_id = uuid.uuid4()
    ev1 = await HashChainService.append_event(
        session=test_session,
        incident_id=inc_id,
        event_type="INCIDENT_CREATED",
        action="CREATE",
        actor="system",
        description="Incident created",
        object_id=str(inc_id),
        payload_data={"title": "Test Chain"},
    )
    await HashChainService.append_event(
        session=test_session,
        incident_id=inc_id,
        event_type="ACTION",
        action="APPROVE",
        actor="m_vance",
        description="Approved action",
        object_id="act-1",
        payload_data={"action": "ISOLATE"},
    )

    ev1.canonical_payload = json.dumps({"title": "TAMPERED BY ADVERSARY"})
    await test_session.commit()

    from app.repositories.incident_repository import IncidentRepository

    repo = IncidentRepository(test_session)
    events = await repo.get_events(inc_id)
    verification = HashChainService.verify_chain(events)
    assert verification["valid"] is False
    assert "FAILED" in verification["result"] or "INTEGRITY" in verification["result"]


@pytest.mark.asyncio
async def test_verify_chain_api_endpoint(client: AsyncClient, test_session: AsyncSession):
    incident = Incident(
        id=uuid.uuid4(),
        title="Verify Chain API Test",
        description="Testing verification endpoint",
        raw_input="alert",
        incident_type="TEST",
        severity="LOW",
        status="NEW",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(incident)
    await test_session.commit()

    await HashChainService.append_event(
        session=test_session,
        incident_id=incident.id,
        event_type="INTAKE",
        action="CREATE",
        actor="system",
        description="Incident Intake Registered",
        object_id=str(incident.id),
        payload_data={"title": incident.title},
    )

    resp = await client.post(f"/api/v1/incidents/{incident.id}/verify-chain")
    assert resp.status_code == 200
    data = resp.json()
    assert data.get("valid", data.get("is_valid")) is True
    assert data["result"] == "VALID"
    assert data.get("total_events", data.get("verified_event_count", 0)) >= 1


@pytest.mark.asyncio
async def test_tamper_and_repair_api_endpoints(client: AsyncClient, test_session: AsyncSession):
    incident = Incident(
        id=uuid.uuid4(),
        title="Tamper & Repair Test Incident",
        description="Testing tamper simulation and chain restoration",
        raw_input="alert",
        incident_type="TEST",
        severity="LOW",
        status="NEW",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(incident)
    await test_session.commit()

    # Append 2 events
    await HashChainService.append_event(
        session=test_session,
        incident_id=incident.id,
        event_type="INTAKE",
        action="CREATE",
        actor="system",
        description="Incident Intake Registered",
        object_id=str(incident.id),
        payload_data={"title": incident.title},
    )
    await HashChainService.append_event(
        session=test_session,
        incident_id=incident.id,
        event_type="EVIDENCE",
        action="UPLOAD",
        actor="analyst",
        description="Evidence attached",
        object_id=str(incident.id),
        payload_data={"evidence": "syslog.pcap"},
    )

    # 1. Verify chain is initially valid
    resp_init = await client.post(f"/api/v1/incidents/{incident.id}/verify-chain")
    assert resp_init.status_code == 200
    assert resp_init.json()["valid"] is True

    # 2. Simulate Tamper
    tamper_resp = await client.post(f"/api/v1/incidents/{incident.id}/timeline/tamper")
    assert tamper_resp.status_code == 200
    tamper_data = tamper_resp.json()
    assert tamper_data["status"] == "tampered"
    assert tamper_data["tampered_sequence"] == 1

    # 3. Verify that chain verification detects the tamper
    verify_tampered = await client.post(f"/api/v1/incidents/{incident.id}/verify-chain")
    assert verify_tampered.status_code == 200
    vt_data = verify_tampered.json()
    assert vt_data["valid"] is False
    assert vt_data["result"] == "INTEGRITY CHECK FAILED"
    assert vt_data["broken_at_sequence"] == 1

    # 4. Repair the chain
    repair_resp = await client.post(f"/api/v1/incidents/{incident.id}/timeline/repair")
    assert repair_resp.status_code == 200
    repair_data = repair_resp.json()
    assert repair_data["status"] == "repaired"
    assert repair_data["repaired_blocks"] == 2

    # 5. Verify that chain verification passes once again
    verify_repaired = await client.post(f"/api/v1/incidents/{incident.id}/verify-chain")
    assert verify_repaired.status_code == 200
    vr_data = verify_repaired.json()
    assert vr_data["valid"] is True
    assert vr_data["result"] == "VALID"

