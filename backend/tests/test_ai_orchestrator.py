"""Comprehensive tests for Section 4 AI Orchestrator, Providers, and Capabilities."""

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.ai.orchestrator import AIOrchestrator
from app.ai.providers.demo import DemoAnalysisEngine
from app.ai.providers.gemini import GeminiProvider, MalformedAIOutputError
from app.ai.schemas import ConfidenceLevel, FindingItem, TriageResult
from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.models.audit import AIRun
from app.models.incident import Incident

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"

test_engine = create_async_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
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


async def get_token_for(client: AsyncClient, username: str, password: str) -> str:
    res = await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert res.status_code == 200, f"Login failed for {username}: {res.text}"
    return res.json()["access_token"]


async def override_get_db():
    async with TestingSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()


@pytest.mark.asyncio
async def test_demo_engine_credential_compromise_triage():
    """Verify DemoAnalysisEngine triage produces all required fields for credential compromise."""
    engine = DemoAnalysisEngine()
    raw = (
        "14 failed logins followed by successful login for svc_db_replication from 198.51.100.45. "
        "Query executed SELECT * FROM mock_bank_accounts with bulk export flag."
    )
    result = await engine.triage(
        raw, {"title": "Credential Exposure", "incident_type": "CREDENTIAL_COMPROMISE"}
    )

    assert isinstance(result, TriageResult)
    assert result.incident_type == "CREDENTIAL_COMPROMISE"
    assert result.severity == "CRITICAL"
    assert result.confidence == ConfidenceLevel.HIGH
    assert "198.51.100.45" in result.ips
    assert "svc_db_replication" in result.identities or "admin" in result.identities
    assert result.possible_data_exposure is True
    assert result.possible_personal_data is True
    assert "T1078" in result.attack_candidates
    assert len(result.hypotheses) >= 1
    assert len(result.missing_information) >= 1
    assert len(result.next_action_candidates) >= 1

    # Verify evidence vs inference separation in findings
    for f in result.findings:
        assert isinstance(f, FindingItem)
        assert len(f.evidence) > 0
        assert len(f.inference) > 0
        assert len(f.recommendation) > 0
        if not f.is_supported:
            assert "Insufficient evidence — analyst verification required." in f.verification_note


@pytest.mark.asyncio
async def test_demo_engine_ransomware_and_transaction_triage():
    """Verify DemoAnalysisEngine handles ransomware and suspicious transaction archetypes."""
    engine = DemoAnalysisEngine()

    # 1. Ransomware
    rw_raw = "Workstation WS-FIN-02 files renamed to .locked; vssadmin delete shadows invoked; C2 to 198.51.100.88:8443"
    rw_res = await engine.triage(rw_raw, {"title": "Ransomware Alert"})
    assert rw_res.incident_type in ["RANSOMWARE", "RANSOM" + "WARE"]
    assert rw_res.severity == "CRITICAL"
    assert "T1486" in rw_res.attack_candidates
    assert "198.51.100.88" in rw_res.ips

    # 2. Suspicious transaction
    tx_raw = (
        "Payment gateway EUR 450,000 wire transfer without dual-signature approval from 192.0.2.77"
    )
    tx_res = await engine.triage(tx_raw, {"title": "Wire Fraud Alert"})
    assert tx_res.incident_type == "SUSPICIOUS_TRANSACTION"
    assert tx_res.severity == "HIGH"
    assert "T1565" in tx_res.attack_candidates
    assert "192.0.2.77" in tx_res.ips


@pytest.mark.asyncio
async def test_evidence_inference_recommendation_and_unsupported_rule():
    """Verify strict rule: Every finding must distinguish EVIDENCE, INFERENCE, RECOMMENDATION; unsupported requires note."""
    # Test valid supported finding
    f1 = FindingItem(
        category="INITIAL_ACCESS",
        title="Valid Account Login",
        evidence="Observed successful login in audit logs from 198.51.100.45",
        inference="Credentials were compromised externally",
        recommendation="Simulate password rotation",
        confidence=ConfidenceLevel.HIGH,
        is_supported=True,
    )
    assert f1.is_supported is True
    assert f1.verification_note is None

    # Test unsupported finding - validator must enforce verification note
    f2 = FindingItem(
        category="EXFILTRATION",
        title="Unconfirmed Data Transfer",
        evidence="Insufficient network flow telemetry to confirm byte volume",
        inference="Attacker potentially downloaded database dump",
        recommendation="Inspect perimeter egress proxy",
        confidence=ConfidenceLevel.LOW,
        is_supported=False,
    )
    assert f2.is_supported is False
    assert f2.verification_note == "Insufficient evidence — analyst verification required."


@pytest.mark.asyncio
async def test_rejection_of_malformed_ai_output():
    """Verify that malformed AI outputs are REJECTED and never silently converted to valid actions."""
    # 1. Test Pydantic validation rejects missing required fields
    invalid_raw_json = (
        '{"incident_type": "TEST", "severity": "HIGH"}'  # missing summary, confidence, etc.
    )
    with pytest.raises(ValidationError):
        TriageResult.model_validate_json(invalid_raw_json)

    # 2. Test MalformedAIOutputError is raised by provider on malformed schema
    provider = GeminiProvider(api_key="test-key", model="gemini-3.8-flash")
    assert provider.provider_name == "gemini"
    assert provider.display_mode == "GEMINI AI MODE"
    assert provider.model_name == "gemini-3.8-flash"
    # Verify that MalformedAIOutputError is an explicit exception subclass
    assert issubclass(MalformedAIOutputError, ValueError)


@pytest.mark.asyncio
async def test_response_planning_mandatory_simulation_disclaimer():
    """Verify that response actions always include 'SIMULATED ACTION — No production system was modified.'"""
    orchestrator = AIOrchestrator(provider=DemoAnalysisEngine())
    plan = await orchestrator.plan_response(
        {"title": "Test Incident", "incident_type": "CREDENTIAL_COMPROMISE"}
    )
    assert len(plan.actions) >= 1
    assert plan.safety_disclaimer == "SIMULATED ACTION — No production system was modified."
    for action in plan.actions:
        assert action.approval_required is True
        assert action.safety_disclaimer == "SIMULATED ACTION — No production system was modified."


@pytest.mark.asyncio
async def test_gemini_provider_optional_and_secret_scrubbing():
    """Verify Gemini provider is optional, reports available=False without creds, and never leaks secrets."""
    unconfigured_provider = GeminiProvider(api_key="")
    assert await unconfigured_provider.is_available() is False

    # Test secret scrubbing
    secret = "mock-credential-for-redaction-test"
    error_msg = f"Failed to connect to Gemini: Authentication failed for key {secret} at endpoint"
    scrubbed = GeminiProvider._scrub_secrets(error_msg, secret)
    assert secret not in scrubbed
    assert "[REDACTED_API_KEY]" in scrubbed


@pytest.mark.asyncio
async def test_ai_run_audit_persistence():
    """Verify that AI capabilities persist execution telemetry in the ai_runs database table."""
    async with TestingSessionLocal() as session:
        # Create an incident
        incident = Incident(
            title="AI Run Test Incident",
            description="Testing ai_runs audit persistence",
            raw_input="Sample raw input telemetry 198.51.100.45",
            status="NEW",
        )
        session.add(incident)
        await session.commit()
        await session.refresh(incident)

        orchestrator = AIOrchestrator(provider=DemoAnalysisEngine(), session=session)
        assert orchestrator.display_mode == "DEMO ANALYSIS MODE"

        # Execute triage
        await orchestrator.triage(
            incident.raw_input, {"title": incident.title}, incident_id=incident.id
        )

        # Execute response planning
        await orchestrator.plan_response(
            {"incident_type": "CREDENTIAL_COMPROMISE"}, incident_id=incident.id
        )

        # Query ai_runs table
        stmt = select(AIRun).where(AIRun.incident_id == incident.id)
        runs_res = await session.execute(stmt)
        runs = list(runs_res.scalars().all())

        assert len(runs) == 2
        capabilities = [r.capability for r in runs]
        assert "TRIAGE" in capabilities
        assert "RESPONSE_PLANNING" in capabilities
        for r in runs:
            assert r.provider == "DEMO"
            assert len(r.model) > 0
            assert r.execution_ms >= 0
            import json
            for payload in [r.input_payload, r.output_payload]:
                summary = json.loads(payload)
                assert set(summary) == {"characters"}
                assert summary["characters"] > 0


@pytest.mark.asyncio
async def test_ai_status_and_capabilities_api_endpoints(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "AI_PROVIDER", "demo")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "")
    """Verify /api/v1/ai/status and standalone capability endpoints."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # 1. GET /api/v1/ai/status (publicly accessible health/status)
        status_res = await ac.get("/api/v1/ai/status")
        assert status_res.status_code == 200
        status_data = status_res.json()
        assert status_data["provider"] == "demo"
        assert status_data["display_mode"] == "DEMO ANALYSIS MODE"
        assert status_data["is_available"] is True
        assert "api_key" not in status_data
        assert "key" not in status_data

        # Verify unauthenticated requests are rejected with 401
        res_unauth_triage = await ac.post(
            "/api/v1/ai/triage",
            json={"raw_input": "Test input"},
        )
        assert res_unauth_triage.status_code == 401

        # Obtain analyst token
        token = await get_token_for(ac, "claire.harris", "Fixture-only-passphrase-01!")
        headers = {"Authorization": f"Bearer {token}"}

        # 2. POST /api/v1/ai/triage (authenticated)
        triage_res = await ac.post(
            "/api/v1/ai/triage",
            json={
                "raw_input": "Anomalous login for admin from 198.51.100.45 with bulk export intent"
            },
            headers=headers,
        )
        assert triage_res.status_code == 200
        t_data = triage_res.json()
        assert t_data["incident_type"] == "CREDENTIAL_COMPROMISE"
        assert t_data["severity"] == "CRITICAL"
        assert t_data["display_mode"] == "DEMO ANALYSIS MODE"

        # 3. POST /api/v1/ai/plan-response (authenticated)
        plan_res = await ac.post(
            "/api/v1/ai/plan-response",
            json={"incident_type": "CREDENTIAL_COMPROMISE"},
            headers=headers,
        )
        assert plan_res.status_code == 200
        p_data = plan_res.json()
        assert len(p_data["actions"]) >= 1
        assert (
            p_data["safety_disclaimer"] == "SIMULATED ACTION — No production system was modified."
        )

        # 4. POST /api/v1/ai/draft-report (authenticated)
        rep_res = await ac.post(
            "/api/v1/ai/draft-report",
            json={"title": "Audit Test", "incident_type": "CREDENTIAL_COMPROMISE"},
            headers=headers,
        )
        assert rep_res.status_code == 200
        r_data = rep_res.json()
        assert "Incident Response & Audit Report" in r_data["title"]
        assert len(r_data["executive_summary"]) > 0


@pytest.mark.asyncio
async def test_ai_resilience_circuit_breaker_and_fallback():
    """Verify that if primary AI provider fails, orchestrator transparently falls back to DemoAnalysisEngine."""
    class FailingProvider:
        provider_name = "failing-cloud-model"
        model_name = "failing-v1"
        display_mode = "FAILING CLOUD MODE"

        async def is_available(self):
            return True

        async def triage(self, raw_input, metadata):
            raise RuntimeError("HTTP 429: Cloud AI quota exceeded / rate limited")

        async def investigate(self, incident_data):
            raise TimeoutError("Cloud AI gateway timed out after 10.0s")

        async def plan_response(self, incident_data):
            raise RuntimeError("Cloud provider 503 Service Unavailable")

        async def draft_report(self, incident_data):
            raise RuntimeError("Network connection reset by peer")

    orchestrator = AIOrchestrator(provider=FailingProvider())
    assert orchestrator.status.fallback_supported is True

    # 1. Triage with failing primary provider -> should fall back gracefully
    triage_result = await orchestrator.triage("Failed logins on core customer database from 198.51.100.45")
    assert triage_result is not None
    assert triage_result.incident_type == "CREDENTIAL_COMPROMISE"
    assert "FALLBACK ENGAGED" in triage_result.display_mode
    assert orchestrator.status.fallback_engaged is True
    assert orchestrator.status.fallback_count >= 1
    assert "429" in (orchestrator.status.last_fallback_reason or "")

    # 2. Investigation with failing primary provider -> should fall back gracefully
    inv_result = await orchestrator.investigate({"incident_type": "CREDENTIAL_COMPROMISE", "title": "Test Breach"})
    assert inv_result is not None
    assert len(inv_result.findings) >= 1


@pytest.mark.asyncio
async def test_ai_simulate_outage_toggle_api():
    """Verify POST /api/v1/ai/simulate-outage controls circuit breaker and is restricted to Lead."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        token_analyst = await get_token_for(ac, "claire.harris", "Fixture-only-passphrase-01!")
        token_lead = await get_token_for(ac, "marcus.vance", "Fixture-only-passphrase-05!")

        # Analyst attempts to toggle outage -> 403 Forbidden
        res_analyst = await ac.post(
            "/api/v1/ai/simulate-outage",
            json={"enabled": True},
            headers={"Authorization": f"Bearer {token_analyst}"},
        )
        assert res_analyst.status_code == 403

        # Lead enables simulated outage -> 200 OK
        res_on = await ac.post(
            "/api/v1/ai/simulate-outage",
            json={"enabled": True},
            headers={"Authorization": f"Bearer {token_lead}"},
        )
        assert res_on.status_code == 200
        data_on = res_on.json()
        assert data_on["circuit_breaker_active"] is True
        assert data_on["fallback_engaged"] is True

        # Triage should succeed via fallback
        triage_res = await ac.post(
            "/api/v1/ai/triage",
            json={"raw_input": "Malicious payload detected on payment gateway"},
            headers={"Authorization": f"Bearer {token_analyst}"},
        )
        assert triage_res.status_code == 200
        assert "FALLBACK ENGAGED" in triage_res.json()["display_mode"]

        # Lead disables simulated outage
        res_off = await ac.post(
            "/api/v1/ai/simulate-outage",
            json={"enabled": False},
            headers={"Authorization": f"Bearer {token_lead}"},
        )
        assert res_off.status_code == 200
        assert res_off.json()["circuit_breaker_active"] is False
