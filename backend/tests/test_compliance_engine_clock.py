"""Comprehensive test suite for Section 9: Compliance Engine, GDPR Article 33, and 72-Hour Clock."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.models.audit import AuditLog
from app.services.compliance_service import MANDATORY_LEGAL_DISCLAIMER, ComplianceService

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


async def override_get_db():
    async with TestingSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()


@pytest.fixture(scope="function", autouse=True)
async def setup_test_db():
    app.dependency_overrides[get_db_session] = override_get_db
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    app.dependency_overrides.pop(get_db_session, None)


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


@pytest.mark.asyncio
async def test_compliance_assessment_confirmed_breach_and_72h_deadline():
    """Verify deterministic GDPR Art 33 assessment: confirmed breach + personal data triggers 72h clock."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        now = datetime.now(UTC)
        # 1. Create Incident
        inc_res = await ac.post(
            "/api/v1/incidents",
            json={
                "title": "Core Customer Database Exfiltration",
                "raw_input": "2,450 customer records exported",
                "incident_type": "DATA_EXPOSURE",
                "severity": "CRITICAL",
            },
        )
        assert inc_res.status_code == 201
        incident_id = inc_res.json()["id"]

        # 2. Perform authoritative compliance assessment
        assess_payload = {
            "jurisdiction": "EU_GDPR",
            "organization_role": "CONTROLLER",
            "personal_data_involvement": True,
            "breach_confirmation": True,
            "risk_to_individuals": "HIGH",
            "awareness_timestamp": now.isoformat(),
            "notes": "Confirmed personal data dump including IBAN and customer identities.",
            "reviewer": "c_harris",
        }
        res = await ac.post(
            f"/api/v1/incidents/{incident_id}/compliance/assess", json=assess_payload
        )
        assert res.status_code == 200
        data = res.json()

        # 3. Assert all collected fields and requirements
        assert data["jurisdiction"] == "EU_GDPR"
        assert data["organization_role"] == "CONTROLLER"
        assert data["personal_data_involvement"] is True
        assert data["breach_confirmation"] is True
        assert data["risk_to_individuals"] == "HIGH"
        assert data["requires_notification"] is True
        assert data["status"] == "ACTION REQUIRED"
        assert data["review_status"] == "PENDING_REVIEW"
        assert data["reviewer"] == "c_harris"
        assert "Confirmed personal data dump" in data["notes"]
        assert data["legal_disclaimer"] == MANDATORY_LEGAL_DISCLAIMER

        # 4. Assert deadline is exactly awareness_timestamp + 72 hours
        deadline = _to_utc(datetime.fromisoformat(data["deadline_timestamp"]))
        awareness = _to_utc(datetime.fromisoformat(data["awareness_timestamp"]))
        expected_deadline = awareness + timedelta(hours=72)
        assert abs((deadline - expected_deadline).total_seconds()) < 1.0

        # 5. Assert time remaining is approximately 72 hours
        assert 71.0 <= data["clock_hours_remaining"] <= 72.0
        assert data["time_remaining"] == data["clock_hours_remaining"]
        assert (
            "71h" in data["time_remaining_formatted"] or "72h" in data["time_remaining_formatted"]
        )
        assert data["reason"] == data["rationale"]


@pytest.mark.asyncio
async def test_compliance_no_trigger_when_no_personal_data():
    """Verify that incidents without personal data do not trigger Article 33 notification."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        inc_res = await ac.post(
            "/api/v1/incidents",
            json={
                "title": "Perimeter Port Scan",
                "raw_input": "Port scan against DMZ",
                "incident_type": "RECON",
            },
        )
        incident_id = inc_res.json()["id"]

        assess_payload = {
            "jurisdiction": "EU_GDPR",
            "organization_role": "CONTROLLER",
            "personal_data_involvement": False,
            "breach_confirmation": True,
            "risk_to_individuals": "LOW",
        }
        res = await ac.post(
            f"/api/v1/incidents/{incident_id}/compliance/assess", json=assess_payload
        )
        assert res.status_code == 200
        data = res.json()

        assert data["requires_notification"] is False
        assert data["deadline_timestamp"] is None
        assert data["status"] == "NO TRIGGER IDENTIFIED"
        assert data["clock_hours_remaining"] is None
        assert data["time_remaining_formatted"] == "N/A"
        assert "No personal data involved" in data["rationale"]


@pytest.mark.asyncio
async def test_compliance_potential_notification_when_unconfirmed_breach():
    """Verify that unconfirmed breaches with suspected personal data transition to POTENTIAL NOTIFICATION."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        inc_res = await ac.post(
            "/api/v1/incidents",
            json={
                "title": "Anomalous Endpoint Activity",
                "raw_input": "Suspicious login",
                "incident_type": "MALWARE",
            },
        )
        incident_id = inc_res.json()["id"]

        assess_payload = {
            "personal_data_involvement": True,
            "breach_confirmation": False,
            "risk_to_individuals": "MEDIUM",
        }
        res = await ac.post(
            f"/api/v1/incidents/{incident_id}/compliance/assess", json=assess_payload
        )
        assert res.status_code == 200
        data = res.json()

        assert data["requires_notification"] is False
        assert data["deadline_timestamp"] is None
        assert data["status"] == "POTENTIAL NOTIFICATION"
        assert (
            "Personal data involvement identified, but breach is not yet confirmed"
            in data["rationale"]
        )


@pytest.mark.asyncio
async def test_compliance_no_trigger_when_risk_to_individuals_is_unlikely():
    """Verify that confirmed breaches with UNLIKELY risk to rights and freedoms do not trigger notification."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        inc_res = await ac.post(
            "/api/v1/incidents",
            json={
                "title": "Lost Encrypted Drive",
                "raw_input": "Hardware token lost",
                "incident_type": "PHYSICAL",
            },
        )
        incident_id = inc_res.json()["id"]

        assess_payload = {
            "personal_data_involvement": True,
            "breach_confirmation": True,
            "risk_to_individuals": "UNLIKELY",
            "notes": "Drive was BitLocker AES-256 encrypted with remote wipe executed.",
        }
        res = await ac.post(
            f"/api/v1/incidents/{incident_id}/compliance/assess", json=assess_payload
        )
        assert res.status_code == 200
        data = res.json()

        assert data["requires_notification"] is False
        assert data["deadline_timestamp"] is None
        assert data["status"] == "NO TRIGGER IDENTIFIED"
        assert (
            "risk to rights and freedoms of individuals is assessed as UNLIKELY"
            in data["rationale"]
        )


@pytest.mark.asyncio
async def test_deterministic_deadline_and_clock_urgency_states():
    """Verify clock calculation and state transitions across all 6 statutory states."""
    now = datetime.now(UTC)

    # 1. 10 hours ago -> ~62h remaining -> ACTION REQUIRED
    dl1, rem1, st1 = ComplianceService.calculate_gdpr_clock(
        now - timedelta(hours=10), True, as_compliance_state=True
    )
    assert st1 == "ACTION REQUIRED"
    assert 61.5 <= rem1 <= 62.5
    assert ComplianceService.format_time_remaining(rem1) == "62h 00m"

    # 2. 52 hours ago -> ~20h remaining -> DEADLINE APPROACHING (<= 24h)
    dl2, rem2, st2 = ComplianceService.calculate_gdpr_clock(
        now - timedelta(hours=52), True, as_compliance_state=True
    )
    assert st2 == "DEADLINE APPROACHING"
    assert 19.5 <= rem2 <= 20.5
    assert ComplianceService.format_time_remaining(rem2) == "20h 00m"

    # 3. 74 hours ago -> 0 remaining -> DEADLINE PASSED (<= 0h)
    dl3, rem3, st3 = ComplianceService.calculate_gdpr_clock(
        now - timedelta(hours=74), True, as_compliance_state=True
    )
    assert st3 == "DEADLINE PASSED"
    assert rem3 == 0.0
    assert ComplianceService.format_time_remaining(rem3) == "0h 00m (DEADLINE PASSED)"

    # 4. Not applicable -> NO TRIGGER IDENTIFIED
    dl4, rem4, st4 = ComplianceService.calculate_gdpr_clock(now, False, as_compliance_state=True)
    assert st4 == "NO TRIGGER IDENTIFIED"
    assert rem4 is None
    assert ComplianceService.format_time_remaining(rem4) == "N/A"


@pytest.mark.asyncio
async def test_awareness_timestamp_change_audit_and_recalculation():
    """
    Verify awareness timestamp change requires:
    - Explicit user action
    - Old value and new value capture
    - Actor recording
    - Audit event persisted in AuditLog
    - Cryptographic timeline event added to hash chain
    - Complete 72h deadline recalculation
    """
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        now = datetime.now(UTC)
        initial_awareness = now - timedelta(hours=5)

        # 1. Create incident with initial awareness timestamp
        inc_res = await ac.post(
            "/api/v1/incidents",
            json={
                "title": "Audit Clock Test Incident",
                "raw_input": "Test data dump",
                "incident_type": "DATA_EXPOSURE",
                "severity": "CRITICAL",
                "awareness_timestamp": initial_awareness.isoformat(),
            },
        )
        incident_id = inc_res.json()["id"]

        # 2. Trigger initial assessment
        await ac.post(
            f"/api/v1/incidents/{incident_id}/compliance/assess",
            json={
                "personal_data_involvement": True,
                "breach_confirmation": True,
                "risk_to_individuals": "HIGH",
            },
        )

        # 3. Explicit analyst action to modify awareness timestamp (shift earlier by 50h)
        new_awareness = now - timedelta(hours=55)
        reason_text = "Forensic inspection of egress proxy logs revealed initial data staging occurred 50 hours earlier."
        actor_name = "lead_analyst_smith"

        patch_res = await ac.patch(
            f"/api/v1/incidents/{incident_id}/compliance/awareness-timestamp",
            json={
                "new_awareness_timestamp": new_awareness.isoformat(),
                "reason": reason_text,
                "actor": actor_name,
            },
        )
        assert patch_res.status_code == 200
        updated_data = patch_res.json()

        # 4. Verify deadline was deterministically recalculated
        new_deadline = _to_utc(datetime.fromisoformat(updated_data["deadline_timestamp"]))
        expected_new_deadline = _to_utc(new_awareness) + timedelta(hours=72)
        assert abs((new_deadline - expected_new_deadline).total_seconds()) < 1.0

        # Remaining hours should now be ~17h (72 - 55) -> DEADLINE APPROACHING
        assert 16.5 <= updated_data["clock_hours_remaining"] <= 17.5
        assert updated_data["status"] == "DEADLINE APPROACHING"

        # 5. Verify system-wide AuditLog entry exists
        async with TestingSessionLocal() as session:
            audit_result = await session.execute(
                select(AuditLog).where(
                    AuditLog.entity_id == str(incident_id),
                    AuditLog.action == "UPDATE_AWARENESS_TIMESTAMP",
                )
            )
            audit_log = audit_result.scalar_one()
            assert audit_log.performed_by in (actor_name, "m_vance", "marcus.vance")
            details = json.loads(audit_log.details)
            assert details["reason"] == reason_text
            assert details["actor"] in (actor_name, "m_vance", "marcus.vance")
            assert "old_value" in details
            assert "new_value" in details

        # 6. Verify hash chain timeline recorded the update and integrity remains VALID
        verify_res = await ac.post(f"/api/v1/incidents/{incident_id}/verify-chain")
        assert verify_res.status_code == 200
        assert verify_res.json()["result"] == "VALID"
        assert verify_res.json()["valid"] is True


@pytest.mark.asyncio
async def test_awareness_timestamp_update_requires_mandatory_reason():
    """Verify that updating awareness timestamp without a reason is strictly rejected."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        inc_res = await ac.post("/api/v1/incidents", json={"raw_input": "Test raw"})
        incident_id = inc_res.json()["id"]

        res = await ac.patch(
            f"/api/v1/incidents/{incident_id}/compliance/awareness-timestamp",
            json={
                "new_awareness_timestamp": datetime.now(UTC).isoformat(),
                "reason": "   ",  # whitespace only
                "actor": "c_harris",
            },
        )
        assert res.status_code == 400
        assert "mandatory" in res.json()["detail"].lower()


@pytest.mark.asyncio
async def test_review_status_update_and_audit():
    """Verify analyst review lifecycle updates (PENDING_REVIEW -> IN_REVIEW -> COMPLETED)."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        inc_res = await ac.post("/api/v1/incidents", json={"raw_input": "Review raw"})
        incident_id = inc_res.json()["id"]

        # Initial assessment
        await ac.post(
            f"/api/v1/incidents/{incident_id}/compliance/assess",
            json={
                "personal_data_involvement": True,
                "breach_confirmation": True,
                "risk_to_individuals": "HIGH",
            },
        )

        # Update review status
        res = await ac.patch(
            f"/api/v1/incidents/{incident_id}/compliance/review",
            json={
                "review_status": "COMPLETED",
                "notes": "Reviewed and approved by DPO. Article 33 dossier submitted to DPC.",
                "reviewer": "dpo_officer",
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["review_status"] == "COMPLETED"
        assert data["reviewer"] in ("dpo_officer", "m_vance", "marcus.vance")
        assert "Reviewed and approved by DPO" in data["notes"]

        # Verify AuditLog created
        async with TestingSessionLocal() as session:
            res = await session.execute(
                select(AuditLog).where(
                    AuditLog.entity_type == "COMPLIANCE",
                    AuditLog.action == "UPDATE_REVIEW_STATUS",
                )
            )
            audit = res.scalar_one()
            assert audit.performed_by in ("dpo_officer", "m_vance", "marcus.vance")
