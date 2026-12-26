"""
Comprehensive integration test suite for Section 10: Incident Report Engine.
Verifies real ReportLab PDF generation from actual DB records, 21-section coverage,
truth/separation taxonomy, hash chain logging, and real file download.
"""

from __future__ import annotations

import base64
import hashlib
import os
import zlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.models.compliance import ComplianceAssessment, Notification
from app.models.incident import Incident
from app.models.investigation import IOC, Evidence, Finding
from app.models.response_action import ActionApproval, ResponseAction
from app.models.standards import AttackTechnique, IncidentTechnique
from app.services.compliance_service import MANDATORY_LEGAL_DISCLAIMER
from app.services.hash_chain_service import HashChainService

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


def extract_all_text_from_pdf(pdf_bytes: bytes) -> str:
    """Extract and decompress all ASCII85 + FlateDecode text streams from ReportLab PDF."""
    import re
    text_chunks: list[str] = []
    idx = 0
    while True:
        s_start = pdf_bytes.find(b"stream", idx)
        if s_start == -1:
            break
        s_data_start = pdf_bytes.find(b"\n", s_start) + 1
        s_end = pdf_bytes.find(b"endstream", s_data_start)
        if s_end == -1:
            break
        stream_data = pdf_bytes[s_data_start:s_end].strip()
        idx = s_end + len(b"endstream")
        try:
            raw = (
                base64.a85decode(stream_data, adobe=True)
                if stream_data.endswith(b"~>")
                else stream_data
            )
            decomp = zlib.decompress(raw)
            decomp_str = decomp.decode("latin1", "ignore")
            # Normalize ReportLab PDF stream fragments across line breaks and font switches
            norm = re.sub(r"\)\s*Tj\s*\(", "", decomp_str)
            norm = re.sub(r"\)\s*Tj\s*T\*\s*\(", " ", norm)
            norm = re.sub(r"\)\s*Tj\s*(?:/[A-Za-z0-9]+\s+[0-9.]+\s+Tf\s+)?(?:[0-9.]+\s+[0-9.]+\s+[0-9.]+\s+rg\s+)?\(", "", norm)
            tokens = re.findall(r"\((.*?)(?<!\\)\)", decomp_str)
            clean_tokens = [t.replace(r"\(", "(").replace(r"\)", ")") for t in tokens]
            text_chunks.append(norm)
            text_chunks.append("".join(clean_tokens))
            text_chunks.append(" ".join(clean_tokens))
            text_chunks.append(decomp_str)
        except Exception:
            pass
    return " ".join(text_chunks)


async def create_populated_incident_in_db() -> Incident:
    """Helper to seed a comprehensive, realistic banking SOC incident."""
    now = datetime.now(UTC)
    incident_id = None

    async with TestingSessionLocal() as session:
        # 1. Incident
        incident = Incident(
            title="Core Banking Database Unauthorized Bulk Export",
            description="Exfiltration of sensitive customer data detected via egress anomaly.",
            raw_input="Alert: 198.51.100.45 brute-forced user admin on internal account ACCT-9824-1102. 2,450 records staged.",
            incident_type="DATA_EXPOSURE",
            severity="CRITICAL",
            status="RESPONSE_PLANNING",
            challenge_nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
            awareness_timestamp=now - timedelta(hours=4),
            owner="c_harris",
        )
        session.add(incident)
        await session.flush()
        incident_id = incident.id

        # 2. Genesis and subsequent IncidentEvents
        await HashChainService.record_incident_created(
            session=session,
            incident_id=incident_id,
            title=incident.title,
            incident_type=incident.incident_type,
            severity=incident.severity,
            actor="SYSTEM_INGEST",
        )
        await HashChainService.record_analysis(
            session=session,
            incident_id=incident_id,
            summary="Automated triage identified high-confidence credential compromise and data staging.",
            confidence="HIGH",
            actor="AI_ORCHESTRATOR",
        )

        # 3. Findings (EVIDENCE and INFERENCE)
        f1 = Finding(
            incident_id=incident_id,
            finding_type="EVIDENCE",
            category="AUTHENTICATION",
            title="Brute Force Anomaly",
            description="14 failed logins followed by successful login from external IP 198.51.100.45.",
            confidence=1.0,
            source_reference="auth_audit.log:L421",
        )
        f2 = Finding(
            incident_id=incident_id,
            finding_type="INFERENCE",
            category="EXFILTRATION",
            title="Suspected Bulk Data Transfer",
            description="High volume SELECT query executed against core customer table.",
            confidence=0.88,
            source_reference="db_proxy.log:L1044",
        )
        session.add_all([f1, f2])

        # 4. Evidence with real byte SHA-256
        test_payload = b"Sample forensic log dump representing database queries"
        ev_sha = hashlib.sha256(test_payload).hexdigest()
        evidence = Evidence(
            incident_id=incident_id,
            filename="db_egress_forensic.log",
            type="LOG_FILE",
            description="Perimeter proxy and query logs captured during exfiltration window",
            source="Core DB Proxy Node 01",
            collected_by="c_harris",
            collected_at=now,
            size=len(test_payload),
            sha256=ev_sha,
            storage_reference=f"storage/evidence/{incident_id}/db_egress_forensic.log",
            integrity_status="VERIFIED",
        )
        session.add(evidence)

        # 5. IOCs
        ioc1 = IOC(
            incident_id=incident_id,
            ioc_type="IP",
            value="198.51.100.45",
            context="C2 and exfiltration staging endpoint",
            is_malicious=True,
        )
        ioc2 = IOC(
            incident_id=incident_id,
            ioc_type="USER_ACCOUNT",
            value="svc_db_replication",
            context="Compromised service account utilized for unauthorized SELECT queries",
            is_malicious=True,
        )
        session.add_all([ioc1, ioc2])

        # 6. ATT&CK Technique
        tech = AttackTechnique(
            id="T1078.004",
            name="Valid Accounts: Cloud Accounts",
            tactic="Initial Access",
            description="Adversaries may obtain credentials to access accounts.",
        )
        session.add(tech)
        await session.flush()

        it = IncidentTechnique(
            incident_id=incident_id,
            technique_id="T1078.004",
            confidence="CONFIRMED",
            rationale="Compromised credentials used from unauthorized external subnet 198.51.100.45.",
        )
        session.add(it)

        # 7. Response Action & Human Approval
        ra = ResponseAction(
            incident_id=incident_id,
            action="ISOLATE_HOST",
            why="Prevent further exfiltration and isolate database node from network.",
            risk="HIGH",
            priority=1,
            nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
            attack_technique="T1078.004",
            source="AI_ORCHESTRATOR",
            confidence=0.95,
            approval_required=True,
            status="APPROVED",
            safety_disclaimer="SIMULATED ACTION — No production system was modified.",
        )
        session.add(ra)
        await session.flush()

        approval = ActionApproval(
            action_id=ra.id,
            decision="APPROVED",
            approver="lead_commander_smith",
            comment="Approved immediate simulated host isolation per SOP Section 4.",
            decided_at=now - timedelta(hours=1),
        )
        session.add(approval)

        # 8. Compliance Assessment (GDPR Article 33)
        deadline = (now - timedelta(hours=4)) + timedelta(hours=72)
        comp = ComplianceAssessment(
            incident_id=incident_id,
            framework="GDPR_ARTICLE_33",
            jurisdiction="EU_GDPR",
            organization_role="CONTROLLER",
            personal_data_involvement=True,
            breach_confirmation=True,
            risk_to_individuals="HIGH",
            requires_notification=True,
            rationale="Breach involves 2,450 customer identities and financial balances posing severe risk.",
            awareness_timestamp=now - timedelta(hours=4),
            deadline_timestamp=deadline,
            regulatory_authority="Data Protection Commission (DPC)",
            status="ACTION REQUIRED",
            required_action="Submit initial Article 33 dossier to supervisory authority.",
            review_status="PENDING_REVIEW",
            notes="Initial assessment completed by DPO on-call.",
            reviewer="dpo_officer_watson",
            legal_disclaimer=MANDATORY_LEGAL_DISCLAIMER,
        )
        session.add(comp)

        # 9. Notification
        notif = Notification(
            incident_id=incident_id,
            recipient="dpo_escalations@bank.internal",
            channel="EMAIL",
            subject="CRITICAL: Article 33 GDPR Breach Clock Triggered",
            body="Authoritative 72-hour notification clock running for incident.",
            sent_at=now - timedelta(hours=3),
            status="SENT",
        )
        session.add(notif)

        await session.commit()

    # Query back to return populated incident
    async with TestingSessionLocal() as session:
        from app.repositories.incident_repository import IncidentRepository
        return await IncidentRepository(session).get_by_id(incident_id)


@pytest.mark.asyncio
async def test_generate_pdf_report_from_real_db_state():
    """Verify Section 10: Generate professional PDF report from actual DB records."""
    incident = await create_populated_incident_in_db()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Request report generation via POST /api/v1/reports
        res = await ac.post(
            "/api/v1/reports",
            json={
                "incident_id": str(incident.id),
                "title": "Comprehensive Regulatory Audit & Incident Report",
                "report_type": "FULL_AUDIT",
                "report_version": "1.0",
                "actor": "commander_harris",
            },
        )
        assert res.status_code == 201
        data = res.json()

        # 1. Assert Report Metadata
        assert data["incident_id"] == str(incident.id)
        assert data["title"] == "Comprehensive Regulatory Audit & Incident Report"
        assert data["report_type"] == "FULL_AUDIT"
        assert data["report_version"] == "1.0"
        assert data["verification_seal"] == "VALID"
        assert "storage/reports" in data["file_path"].replace("\\", "/")
        assert len(data["sha256"]) == 64
        assert data["download_url"] == f"/api/v1/reports/{data['id']}/download"

        # 2. Assert Real File on Disk
        file_path = Path(settings.STORAGE_DIR) / data["file_path"].removeprefix("storage/")
        assert os.path.exists(file_path)
        with open(file_path, "rb") as f:
            pdf_bytes = f.read()

        assert len(pdf_bytes) > 2000
        # Assert SHA-256 in DB matches real bytes
        assert hashlib.sha256(pdf_bytes).hexdigest() == data["sha256"]

        # 3. Assert PDF Magic Bytes and Trailer
        assert pdf_bytes.startswith(b"%PDF-")
        assert b"%%EOF" in pdf_bytes[-1024:]

        # 4. Verify report remains linked to incident
        inc_reports_res = await ac.get(f"/api/v1/incidents/{incident.id}/reports")
        assert inc_reports_res.status_code == 200
        inc_reports = inc_reports_res.json()
        assert len(inc_reports) >= 1
        assert inc_reports[0]["id"] == data["id"]


@pytest.mark.asyncio
async def test_pdf_structure_and_21_sections_coverage():
    """Verify Section 10: PDF renders all 21 required sections and truth taxonomy."""
    incident = await create_populated_incident_in_db()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        res = await ac.post(
            f"/api/v1/incidents/{incident.id}/reports",
            json={
                "title": "Full Incident & Compliance Dossier",
                "report_type": "FULL_AUDIT",
                "report_version": "1.0",
                "actor": "lead_auditor",
            },
        )
        assert res.status_code == 201
        data = res.json()

        with open(Path(settings.STORAGE_DIR) / data["file_path"].removeprefix("storage/"), "rb") as f:
            pdf_bytes = f.read()

        # Extract all text streams from PDF
        text = extract_all_text_from_pdf(pdf_bytes)

        # 1. Assert Key Inclusions
        assert str(incident.id) in text
        assert "v1.0" in text
        assert "MITRE Enterprise ATT&CK v19.2" in text
        assert "NIST SP 800-61 Rev. 3" in text
        assert "VALID" in text

        # 2. Assert Truth Taxonomy Separations
        assert "VERIFIED FACTS" in text
        assert "ANALYST INFORMATION" in text
        assert "AI INFERENCES" in text
        assert "RECOMMENDATIONS" in text

        # 3. Assert Disclaimers
        assert "SIMULATED ACTION" in text
        assert "No production system was modified" in text
        assert "operational compliance aid" in text or "legal advice" in text

        # 4. Assert All 21 Mandatory Sections are rendered
        sections = [
            "EXECUTIVE SUMMARY",
            "INCIDENT DETAILS",
            "DETECTION & AWARENESS",
            "SEVERITY & IMPACT ASSESSMENT",
            "AFFECTED ASSETS",
            "INDICATORS OF COMPROMISE",
            "FINDINGS & CATEGORIZED EVIDENCE",
            "EVIDENCE INVENTORY",
            "TIMELINE LEDGER",
            "NIST SP 800-61",
            "MITRE ATT&CK",
            "RESPONSE ACTIONS",
            "HUMAN APPROVAL HISTORY",
            "MOCK BANK SIMULATION",
            "COMPLIANCE ASSESSMENT",
            "NOTIFICATION STATUS & 72-HOUR CLOCK",
            "MISSING INFORMATION",
            "ANALYST & REVIEWER NOTES",
            "FINAL INCIDENT DISPOSITION",
            "EVIDENCE INTEGRITY VERIFICATION",
            "CRYPTOGRAPHIC AUDIT SUMMARY",
        ]
        for sec in sections:
            assert sec in text, f"Section missing from generated PDF: {sec}"


@pytest.mark.asyncio
async def test_report_download_endpoint():
    """Verify real PDF download via GET /api/v1/reports/{report_id}/download."""
    incident = await create_populated_incident_in_db()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Create report
        res = await ac.post("/api/v1/reports", json={"incident_id": str(incident.id)})
        report_id = res.json()["id"]
        expected_sha = res.json()["sha256"]

        # Download report
        dl_res = await ac.get(f"/api/v1/reports/{report_id}/download")
        assert dl_res.status_code == 200
        assert dl_res.headers["content-type"] == "application/pdf"
        assert "attachment" in dl_res.headers["content-disposition"]
        assert dl_res.headers["x-report-sha256"] == expected_sha
        assert dl_res.headers["x-verification-seal"] == "VALID"

        # Assert downloaded binary content matches SHA-256
        downloaded_bytes = dl_res.content
        assert len(downloaded_bytes) > 2000
        assert hashlib.sha256(downloaded_bytes).hexdigest() == expected_sha


@pytest.mark.asyncio
async def test_report_hash_chain_integration():
    """Verify report generation writes an event to the tamper-evident hash chain."""
    incident = await create_populated_incident_in_db()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Generate report
        rep_res = await ac.post("/api/v1/reports", json={"incident_id": str(incident.id)})
        assert rep_res.status_code == 201

        # Check timeline has REPORT event
        tl_res = await ac.get(f"/api/v1/incidents/{incident.id}/timeline")
        assert tl_res.status_code == 200
        events = tl_res.json()
        report_events = [e for e in events if e["event_type"] == "REPORT"]
        assert len(report_events) >= 1
        assert "report" in report_events[0]["description"].lower()

        # Cryptographically verify the hash chain
        verify_res = await ac.post(f"/api/v1/incidents/{incident.id}/verify-chain")
        assert verify_res.status_code == 200
        v_data = verify_res.json()
        assert v_data["result"] == "VALID"
        assert v_data["valid"] is True


@pytest.mark.asyncio
async def test_report_generation_for_empty_incident():
    """Verify report generation gracefully handles newly created incident with zero artifacts."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # 1. Create bare incident
        inc_res = await ac.post(
            "/api/v1/incidents",
            json={
                "title": "Minimal Ingested Alert",
                "raw_input": "Suspicious login attempt from internal subnet 10.0.0.1.",
                "incident_type": "SUSPICIOUS_LOGIN",
                "severity": "LOW",
            },
        )
        assert inc_res.status_code == 201
        incident_id = inc_res.json()["id"]

        # 2. Generate report
        res = await ac.post("/api/v1/reports", json={"incident_id": incident_id})
        assert res.status_code == 201
        data = res.json()
        assert data["verification_seal"] == "VALID"

        # 3. Assert PDF opens and contains fallback notices
        with open(Path(settings.STORAGE_DIR) / data["file_path"].removeprefix("storage/"), "rb") as f:
            pdf_bytes = f.read()

        text = extract_all_text_from_pdf(pdf_bytes)
        assert "Minimal Ingested Alert" in text
        assert "SUSPICIOUS_LOGIN" in text
        assert "VERIFIED FACTS" in text


@pytest.mark.asyncio
async def test_download_nonexistent_report_returns_404():
    """Verify downloading non-existent report ID returns 404."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        fake_uuid = "00000000-0000-0000-0000-000000000099"
        res = await ac.get(f"/api/v1/reports/{fake_uuid}/download")
        assert res.status_code == 404


@pytest.mark.asyncio
async def test_list_reports_pagination_and_filter():
    """Verify GET /api/v1/reports supports listing and filtering."""
    incident = await create_populated_incident_in_db()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Generate two reports
        await ac.post("/api/v1/reports", json={"incident_id": str(incident.id), "title": "Audit v1"})
        await ac.post("/api/v1/reports", json={"incident_id": str(incident.id), "title": "Audit v2"})

        # List all reports
        list_res = await ac.get("/api/v1/reports")
        assert list_res.status_code == 200
        reports = list_res.json()
        assert len(reports) >= 2
        for r in reports:
            assert "download_url" in r
            assert r["download_url"].startswith("/api/v1/reports/")

        # Filter by incident_id
        filter_res = await ac.get(f"/api/v1/reports?incident_id={incident.id}")
        assert filter_res.status_code == 200
        filtered = filter_res.json()
        assert len(filtered) >= 2
        for r in filtered:
            assert r["incident_id"] == str(incident.id)
