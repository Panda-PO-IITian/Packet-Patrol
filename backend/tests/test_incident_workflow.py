"""Integration tests for PacketPatrol Incident Lifecycle, Triage, Hash Chain, and Compliance."""

from datetime import UTC, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.models.incident import Incident
from app.services.compliance_service import ComplianceService
from app.services.hash_chain_service import HashChainService

# Test SQLite in-memory async engine
TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"

test_engine = create_async_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
    future=True,
)

TestingSessionLocal = async_sessionmaker(
    bind=test_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


@pytest.fixture(scope="function", autouse=True)
async def setup_test_db():
    app.dependency_overrides[get_db_session] = override_get_db
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with TestingSessionLocal() as session:
        from .operators import seed_test_accounts
        await seed_test_accounts(session)
    yield
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    app.dependency_overrides.pop(get_db_session, None)


async def override_get_db():
    async with TestingSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()


app.dependency_overrides[get_db_session] = override_get_db


@pytest.mark.asyncio
async def test_plain_text_incident_intake():
    """Verify plain-text incident ingestion, status=NEW, and genesis hash chain event."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        payload = {
            "title": "Suspicious Terminal Access on Core DB",
            "description": "Analyst observed unexpected connection attempt from unknown host.",
            "raw_input": "Multiple failed SSH authentications detected on db-node-01 from IP 198.51.100.99.",
            "incident_type": "UNAUTHORIZED_ACCESS",
            "severity": "HIGH",
            "owner": "c_harris",
        }
        res = await ac.post("/api/v1/incidents", json=payload)
        assert res.status_code == 201
        data = res.json()
        assert data["title"] == "Suspicious Terminal Access on Core DB"
        assert data["status"] == "NEW"
        assert data["severity"] == "HIGH"
        incident_id = data["id"]

        # Check genesis timeline event
        timeline_res = await ac.get(f"/api/v1/incidents/{incident_id}/timeline")
        assert timeline_res.status_code == 200
        events = timeline_res.json()
        assert len(events) == 1
        assert events[0]["sequence_number"] == 1
        assert events[0]["event_type"] == "INTAKE"
        assert events[0]["previous_hash"] == "0" * 64
        assert len(events[0]["current_hash"]) == 64

        # Verify chain
        verify_res = await ac.post(f"/api/v1/incidents/{incident_id}/verify-chain")
        assert verify_res.status_code == 200
        chain_data = verify_res.json()
        assert chain_data["valid"] is True
        assert chain_data["total_events"] == 1


@pytest.mark.asyncio
async def test_siem_json_and_event_array_intake():
    """Verify SIEM JSON object and SIEM event array ingestion formats."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # 1. Single SIEM JSON
        siem_json = {
            "event_type": "BRUTE_FORCE_ATTACK",
            "source_ip": "198.51.100.22",
            "target_resource": "auth.bank.internal",
            "details": "High volume of failed authentication requests",
            "severity": "CRITICAL",
        }
        res1 = await ac.post("/api/v1/incidents", json={"raw_input": siem_json})
        assert res1.status_code == 201
        data1 = res1.json()
        assert "auth.bank.internal" in data1["title"]
        assert data1["status"] == "NEW"

        # 2. SIEM Event Array
        event_array = [
            {"event_id": "1", "event_type": "LOGIN_FAILED", "source_ip": "198.51.100.30"},
            {"event_id": "2", "event_type": "LOGIN_FAILED", "source_ip": "198.51.100.30"},
            {"event_id": "3", "event_type": "LOGIN_SUCCESS", "source_ip": "198.51.100.30"},
        ]
        res2 = await ac.post("/api/v1/incidents", json={"raw_input": event_array})
        assert res2.status_code == 201
        data2 = res2.json()
        assert "SIEM Alert Batch: 3 events" in data2["title"]
        assert data2["status"] == "NEW"


@pytest.mark.asyncio
async def test_incident_update_and_audit_event():
    """Verify PATCH /incidents/{id} updates attributes and records an audit event in timeline."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        create_res = await ac.post(
            "/api/v1/incidents",
            json={"raw_input": "Initial incident notes", "title": "Test Incident"},
        )
        incident_id = create_res.json()["id"]

        patch_res = await ac.patch(
            f"/api/v1/incidents/{incident_id}",
            json={"severity": "CRITICAL", "owner": "c_harris"},
        )
        assert patch_res.status_code == 200
        updated = patch_res.json()
        assert updated["severity"] == "CRITICAL"
        assert updated["owner"] in ("c_harris", "claire.harris")

        # Check timeline event added
        tl_res = await ac.get(f"/api/v1/incidents/{incident_id}/timeline")
        events = tl_res.json()
        assert len(events) == 2
        assert events[1]["sequence_number"] == 2
        assert events[1]["event_type"] == "INCIDENT_UPDATED"
        assert events[1]["previous_hash"] == events[0]["current_hash"]


@pytest.mark.asyncio
async def test_analyze_and_investigate_workflow():
    """Verify end-to-end incident lifecycle: NEW -> ANALYZE -> INVESTIGATE -> RESPONSE_PLANNING."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Create incident
        raw = "Alert: 198.51.100.45 brute-forced user admin on internal account ACCT-9824-1102"
        create_res = await ac.post(
            "/api/v1/incidents",
            json={"title": "Account Compromise Test", "raw_input": raw, "incident_type": "CREDENTIAL_COMPROMISE"},
        )
        incident_id = create_res.json()["id"]
        assert create_res.json()["status"] == "NEW"

        # Run Analyze (Triage)
        analyze_res = await ac.post(f"/api/v1/incidents/{incident_id}/analyze")
        assert analyze_res.status_code == 200
        assert analyze_res.json()["status"] == "INVESTIGATING"

        # Check findings and IOCs extracted
        iocs_res = await ac.get(f"/api/v1/incidents/{incident_id}/iocs")
        assert len(iocs_res.json()) >= 1
        assert any(ioc["value"] == "198.51.100.45" for ioc in iocs_res.json())

        findings_res = await ac.get(f"/api/v1/incidents/{incident_id}/findings")
        assert len(findings_res.json()) >= 1

        # Run Investigate
        investigate_res = await ac.post(f"/api/v1/incidents/{incident_id}/investigate")
        assert investigate_res.status_code == 200
        assert investigate_res.json()["status"] == "RESPONSE_PLANNING"

        # Check evidence record
        evidence_res = await ac.get(f"/api/v1/incidents/{incident_id}/evidence")
        ev_items = evidence_res.json()
        assert len(ev_items) >= 1
        assert ev_items[0]["integrity_status"] == "VERIFIED"
        assert len(ev_items[0]["sha256"]) == 64

        # Check response actions and mandatory simulation disclaimer
        actions_res = await ac.get(f"/api/v1/incidents/{incident_id}/response-actions")
        actions = actions_res.json()
        assert len(actions) >= 1
        for act in actions:
            assert act["approval_required"] is True
            assert act["status"] == "PENDING_APPROVAL"
            assert "SIMULATED ACTION" in act["safety_disclaimer"] and "No production system was modified" in act["safety_disclaimer"]

        # Check compliance assessment
        comp_res = await ac.get(f"/api/v1/incidents/{incident_id}/compliance")
        assessments = comp_res.json()
        assert len(assessments) >= 1
        assert "GDPR" in assessments[0]["framework"]
        assert assessments[0]["requires_notification"] is True
        assert assessments[0]["clock_hours_remaining"] is not None

        # Verify hash chain integrity across all lifecycle events
        chain_res = await ac.post(f"/api/v1/incidents/{incident_id}/verify-chain")
        chain_data = chain_res.json()
        assert chain_data["valid"] is True
        assert chain_data["total_events"] >= 4


@pytest.mark.asyncio
async def test_hash_chain_tamper_detection():
    """Verify that tampering with an event's payload or hash is detected by verify-chain."""
    async with TestingSessionLocal() as session:
        # Create incident
        incident = Incident(
            title="Tamper Test Incident",
            description="Testing detection of unauthorized DB tampering",
            raw_input="test raw input",
            status="NEW",
        )
        session.add(incident)
        await session.commit()
        await session.refresh(incident)

        # Append 3 valid events
        e1 = await HashChainService.append_event(session, incident.id, "E1", "Desc 1", {"k": 1})
        e2 = await HashChainService.append_event(session, incident.id, "E2", "Desc 2", {"k": 2})
        e3 = await HashChainService.append_event(session, incident.id, "E3", "Desc 3", {"k": 3})

        events = [e1, e2, e3]
        valid_res = HashChainService.verify_chain(events)
        assert valid_res["valid"] is True

        # Tamper with event 2's payload without updating hash
        e2.canonical_payload = '{"tampered": true}'
        tampered_res = HashChainService.verify_chain(events)
        assert tampered_res["valid"] is False
        assert tampered_res["broken_at_sequence"] == 2
        assert "Tampered payload detected" in tampered_res["message"]


@pytest.mark.asyncio
async def test_compliance_gdpr_clock_calculations():
    """Verify deterministic GDPR 72-hour clock calculation and status boundaries."""
    now = datetime.now(UTC)

    # 1. 10 hours ago -> ~62 hours remaining -> ON_TRACK
    dl1, rem1, st1 = ComplianceService.calculate_gdpr_clock(now - timedelta(hours=10), True)
    assert st1 == "ON_TRACK"
    assert 61.5 <= rem1 <= 62.5

    # 2. 55 hours ago -> ~17 hours remaining -> WARNING (< 24h)
    dl2, rem2, st2 = ComplianceService.calculate_gdpr_clock(now - timedelta(hours=55), True)
    assert st2 == "WARNING"
    assert 16.5 <= rem2 <= 17.5

    # 3. 65 hours ago -> ~7 hours remaining -> CRITICAL (< 12h)
    dl3, rem3, st3 = ComplianceService.calculate_gdpr_clock(now - timedelta(hours=65), True)
    assert st3 == "CRITICAL"
    assert 6.5 <= rem3 <= 7.5

    # 4. 75 hours ago -> 0 remaining -> BREACHED
    dl4, rem4, st4 = ComplianceService.calculate_gdpr_clock(now - timedelta(hours=75), True)
    assert st4 == "BREACHED"
    assert rem4 == 0.0

    # 5. Not applicable -> None
    dl5, rem5, st5 = ComplianceService.calculate_gdpr_clock(now, False)
    assert st5 == "NOT_APPLICABLE"
    assert rem5 is None


@pytest.mark.asyncio
async def test_seed_scenarios_and_sub_resources():
    """Verify POST /api/v1/scenarios/seed is a deprecated stub that does not pollute the incident queue."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        seed_res = await ac.post("/api/v1/scenarios/seed")
        assert seed_res.status_code == 200
        data = seed_res.json()
        assert data["scenarios_seeded"] == 0
        assert data["status"] == "deprecated"



@pytest.mark.asyncio
async def test_reports_and_standards_endpoints():
    """Verify POST/GET /reports, GET /knowledge, and GET /attack/techniques."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Create incident for report
        inc_res = await ac.post("/api/v1/incidents", json={"raw_input": "Report test raw input"})
        inc_id = inc_res.json()["id"]

        # POST /reports
        rep_res = await ac.post(
            "/api/v1/reports",
            json={"incident_id": inc_id, "title": "Test Audit Report", "format": "PDF"},
        )
        assert rep_res.status_code == 201
        report_id = rep_res.json()["id"]

        # GET /reports/{id}
        get_rep = await ac.get(f"/api/v1/reports/{report_id}")
        assert get_rep.status_code == 200
        assert get_rep.json()["title"] == "Test Audit Report"

        # GET /knowledge
        kn_res = await ac.get("/api/v1/knowledge")
        assert kn_res.status_code == 200
        assert isinstance(kn_res.json(), list)

        # GET /attack/techniques
        att_res = await ac.get("/api/v1/attack/techniques")
        assert att_res.status_code == 200
        assert isinstance(att_res.json(), list)
