"""Tests for OASIS STIX 2.1 Threat Intelligence Bundle Export."""

import uuid
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.models.incident import Incident
from app.models.investigation import IOC
from app.models.response_action import ResponseAction
from app.models.standards import AttackTechnique, IncidentTechnique
from app.services.stix_service import STIXExportService

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"

engine = create_async_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
)
SessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


@pytest.fixture
async def test_session():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with SessionLocal() as session:
        yield session
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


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
async def test_stix_bundle_structure_and_types(test_session: AsyncSession):
    """Verify STIX 2.1 bundle complies with OASIS specification."""
    inc = Incident(
        id=uuid.uuid4(),
        title="Ransomware Exfiltration Incident",
        description="Core banking customer database access detected",
        raw_input="alert text",
        incident_type="RANSOMWARE",
        severity="CRITICAL",
        status="INVESTIGATING",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)

    ioc1 = IOC(
        id=uuid.uuid4(),
        incident_id=inc.id,
        ioc_type="IP",
        value="198.51.100.45",
        context="Malicious C2 node",
        is_malicious=True,
    )
    ioc2 = IOC(
        id=uuid.uuid4(),
        incident_id=inc.id,
        ioc_type="SHA256",
        value="a" * 64,
        context="Malware dropper payload",
        is_malicious=True,
    )
    test_session.add_all([ioc1, ioc2])

    tech = AttackTechnique(
        id="T1078.002",
        name="Domain Accounts",
        tactic="Defense Evasion",
        description="Adversaries may compromise domain accounts.",
        url="https://attack.mitre.org/techniques/T1078/002/",
    )
    test_session.add(tech)

    inc_tech = IncidentTechnique(
        incident_id=inc.id,
        technique_id="T1078.002",
        confidence="HIGH",
        rationale="Compromised domain admin account used for lateral access.",
    )
    test_session.add(inc_tech)

    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=inc.id,
        action="ISOLATE_HOST",
        why="Isolate infected database server to stop exfiltration",
        risk="HIGH",
        status="PENDING_APPROVAL",
        approval_required=True,
    )
    test_session.add(action)
    await test_session.commit()

    # Generate bundle
    bundle = await STIXExportService.generate_stix_bundle(test_session, inc.id)
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert bundle["id"].startswith("bundle--")

    objs = bundle["objects"]
    types = {o["type"] for o in objs}
    assert "identity" in types
    assert "incident" in types
    assert "indicator" in types
    assert "attack-pattern" in types
    assert "course-of-action" in types
    assert "relationship" in types

    # Check indicators
    indicators = [o for o in objs if o["type"] == "indicator"]
    assert len(indicators) == 2
    ip_ind = next(i for i in indicators if "198.51.100.45" in i["pattern"])
    assert ip_ind["pattern"] == "[ipv4-addr:value = '198.51.100.45']"
    assert ip_ind["indicator_types"] == ["malicious-activity"]

    # Check attack pattern
    ap = next(o for o in objs if o["type"] == "attack-pattern")
    assert ap["external_references"][0]["external_id"] == "T1078.002"

    # Check relationships
    relationships = [o for o in objs if o["type"] == "relationship"]
    assert len(relationships) >= 3  # indicators + attack patterns linked to incident


@pytest.mark.asyncio
async def test_stix_export_api_endpoints(client: AsyncClient, test_session: AsyncSession):
    """Verify STIX export and summary API endpoints."""
    inc = Incident(
        id=uuid.uuid4(),
        title="Banking Wire Fraud Alert",
        description="Unauthorized wire transfer initiated",
        raw_input="wire alert",
        incident_type="FRAUD",
        severity="HIGH",
        status="NEW",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)
    await test_session.commit()

    # 1. Summary endpoint
    sum_resp = await client.get(f"/api/v1/incidents/{inc.id}/stix-summary")
    assert sum_resp.status_code == 200
    s_data = sum_resp.json()
    assert s_data["incident_id"] == str(inc.id)
    assert s_data["spec_version"] == "2.1"
    assert s_data["total_objects"] >= 2  # Identity + Incident

    # 2. File export endpoint
    exp_resp = await client.get(f"/api/v1/incidents/{inc.id}/export/stix")
    assert exp_resp.status_code == 200
    assert "attachment" in exp_resp.headers.get("content-disposition", "")
    assert f"incident-{inc.id}-stix2.1.json" in exp_resp.headers.get("content-disposition", "")
    bundle_data = exp_resp.json()
    assert bundle_data["type"] == "bundle"
    assert bundle_data["spec_version"] == "2.1"
