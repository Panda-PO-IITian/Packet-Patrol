from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.db.base_class import Base
from app.db.seed import validate_technique_structure
from app.db.session import get_db_session
from app.main import app
from app.models.incident import Incident
from app.models.standards import AttackTechnique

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
async def test_attack_version_and_nist_phases_metadata(client: AsyncClient):
    res = await client.get("/api/v1/attack/version")
    assert res.status_code == 200
    data = res.json()
    assert data["attack_version"] == "v19.2"
    assert "NIST SP 800-61 Rev. 3" in data["guidance_source"]
    assert len(data["nist_phases"]) == 4


@pytest.mark.asyncio
async def test_attack_technique_listing(client: AsyncClient, test_session: AsyncSession):
    tech = AttackTechnique(
        id="T1078",
        name="Valid Accounts",
        tactic="Defense Evasion",
        description="Abuse of credentials",
        url="https://attack.mitre.org/techniques/T1078/",
        is_active=True,
        created_at=datetime.now(UTC),
    )
    test_session.add(tech)
    await test_session.commit()

    res = await client.get("/api/v1/attack/techniques")
    assert res.status_code == 200
    data = res.json()
    assert len(data) >= 1
    assert any(t["id"] == "T1078" for t in data)


@pytest.mark.asyncio
async def test_valid_technique_mapping_to_incident(client: AsyncClient, test_session: AsyncSession):
    tech = AttackTechnique(
        id="T1110",
        name="Brute Force",
        tactic="Credential Access",
        description="Password spray and brute force attacks",
        url="https://attack.mitre.org/techniques/T1110/",
        is_active=True,
        created_at=datetime.now(UTC),
    )
    test_session.add(tech)

    inc = Incident(
        id=uuid.uuid4(),
        title="Brute Force Ingestion Test",
        description="Testing technique association",
        raw_input="alert",
        incident_type="CREDENTIAL_COMPROMISE",
        severity="HIGH",
        status="INVESTIGATING",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)
    await test_session.commit()

    res = await client.post(
        f"/api/v1/incidents/{inc.id}/techniques",
        json={
            "technique_id": "T1110",
            "confidence": "CONFIRMED",
            "rationale": "High volume of failed auth bursts observed from 198.51.100.45",
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["technique_id"] == "T1110"


@pytest.mark.asyncio
async def test_invalid_technique_mapping_rejected(client: AsyncClient, test_session: AsyncSession):
    inc = Incident(
        id=uuid.uuid4(),
        title="Invalid Mapping Test",
        description="Testing rejection of invented ATT&CK IDs",
        raw_input="alert",
        incident_type="UNKNOWN",
        severity="LOW",
        status="NEW",
        challenge_nist_phase="Detection & Analysis",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)
    await test_session.commit()

    res = await client.post(
        f"/api/v1/incidents/{inc.id}/techniques",
        json={
            "technique_id": "T9999_INVENTED",
            "confidence": "CONFIRMED",
            "rationale": "Fabricated technique ID from unverified source",
        },
    )
    assert res.status_code == 400
    assert "Unverified ATT&CK mapping — analyst review required" in res.json()["detail"]


def test_technique_structure_validation_function():
    valid_primary = {"id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion"}
    valid_sub = {"id": "T1078.004", "name": "Valid Accounts: Cloud", "tactic": "Defense Evasion"}
    invalid_format = {"id": "INVALID_ID", "name": "Fake", "tactic": "Initial Access"}
    missing_name = {"id": "T1059", "name": "", "tactic": "Execution"}

    assert validate_technique_structure(valid_primary) is True
    assert validate_technique_structure(valid_sub) is True
    assert validate_technique_structure(invalid_format) is False
    assert validate_technique_structure(missing_name) is False
