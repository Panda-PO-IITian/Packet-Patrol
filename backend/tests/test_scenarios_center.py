"""Tests for Scenario Center: 19 scenarios catalog, deduplication, and workspace isolation."""

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import app.models  # noqa: F401
from app.db.base_class import Base
from app.models.incident import Incident
from app.models.user import User
from app.services.scenarios_service import SCENARIOS_CATALOG, ScenariosService

from .operators import seed_test_accounts

EXPECTED_19_TITLES = [
    "Credential Compromise & Customer Data Exposure",
    "Phishing / Account Takeover",
    "Business Email Compromise",
    "Privileged Account Misuse",
    "Cloud Account Compromise",
    "OAuth / Application Access",
    "Ransomware",
    "Endpoint Malware",
    "Outbound Data Transfer",
    "Database Access",
    "Insider Data Theft",
    "Web/API Compromise",
    "Lateral Movement",
    "DDoS",
    "Third-Party Compromise",
    "Secret Exposure",
    "Suspicious Financial Transaction",
    "Lost/Stolen Device",
    "Benign / False Positive",
]

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"
engine = create_async_engine(TEST_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)


@pytest.fixture
async def test_session():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with SessionLocal() as session:
        await seed_test_accounts(session)
        yield session
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


def test_scenario_catalog_exact_19():
    """Verify catalog contains exactly the 19 canonical scenarios with unique keys."""
    catalog = ScenariosService.get_catalog()
    assert len(catalog) == 19
    assert len(SCENARIOS_CATALOG) == 19

    keys = [s["scenario_key"] for s in catalog]
    assert len(keys) == len(set(keys)), "Scenario keys must be unique"

    titles = [s["title"] for s in catalog]
    assert titles == EXPECTED_19_TITLES


@pytest.mark.asyncio
async def test_scenario_load_and_zero_db_pollution(test_session: AsyncSession):
    """Verify loading a scenario returns simulation data in memory without creating database incident records."""
    analyst_user = User(
        username="test_analyst_sc",
        email="test_analyst_sc@enterprise.corp",
        full_name="Test Analyst SC",
        role="ANALYST",
        password_hash="fakehash",
    )
    test_session.add(analyst_user)
    await test_session.commit()

    # Initial incident count
    stmt = select(Incident)
    initial_count = len((await test_session.execute(stmt)).scalars().all())

    # 1. First load: returns rich simulation snapshot
    res1 = await ScenariosService.load_scenario("ransomware", test_session, current_user=analyst_user)
    assert res1["status"] == "SIMULATION"
    assert res1["scenario_key"] == "ransomware"
    assert len(res1["findings"]) >= 3
    assert len(res1["iocs"]) >= 1
    assert len(res1["evidence"]) >= 1
    assert "SIMULATED ACTION" in res1["simulation_disclaimer"]


    # Verify DB count remained unchanged (0 new rows)
    post_count_1 = len((await test_session.execute(stmt)).scalars().all())
    assert post_count_1 == initial_count

    # 2. Second load: still stateless, 0 new rows
    res2 = await ScenariosService.load_scenario("ransomware", test_session, current_user=analyst_user)
    assert res2["status"] == "SIMULATION"
    post_count_2 = len((await test_session.execute(stmt)).scalars().all())
    assert post_count_2 == initial_count


@pytest.mark.asyncio
async def test_scenario_statelessness_across_users(test_session: AsyncSession):
    """Verify that multiple users loading scenarios receive independent snapshots with zero DB pollution."""
    analyst1 = (await test_session.execute(select(User).where(User.username == "claire.harris"))).scalar_one()
    analyst2 = (await test_session.execute(select(User).where(User.username == "daniel.rao"))).scalar_one()
    lead = (await test_session.execute(select(User).where(User.username == "marcus.vance"))).scalar_one()

    stmt = select(Incident)
    baseline_count = len((await test_session.execute(stmt)).scalars().all())

    # Analyst 1 loads scenario
    res1 = await ScenariosService.load_scenario("web_api_compromise", test_session, current_user=analyst1)
    assert res1["status"] == "SIMULATION"
    assert res1["scenario_key"] == "web_api_compromise"

    # Analyst 2 loads same scenario
    res2 = await ScenariosService.load_scenario("web_api_compromise", test_session, current_user=analyst2)
    assert res2["status"] == "SIMULATION"

    # Lead loads scenario
    res_lead = await ScenariosService.load_scenario("web_api_compromise", test_session, current_user=lead)
    assert res_lead["status"] == "SIMULATION"

    # Verify zero database incidents were created
    current_count = len((await test_session.execute(stmt)).scalars().all())
    assert current_count == baseline_count



def test_public_demo_snapshot_structure():
    """Verify get_public_demo_snapshot returns a valid, sanitized Scenario #1 snapshot."""
    snapshot = ScenariosService.get_public_demo_snapshot()
    assert snapshot["id"] == "demo-scenario-01"
    assert snapshot["title"] == "Credential Compromise & Customer Data Exposure"
    assert snapshot["is_demo"] is True
    assert snapshot["read_only"] is True
    assert "SIMULATED ACTION" in snapshot["simulation_disclaimer"]
    assert snapshot["severity"] == "CRITICAL"
    assert snapshot["severity_score"] == 9.5
    assert len(snapshot["findings"]) >= 3
    assert len(snapshot["iocs"]) >= 3
    assert len(snapshot["techniques"]) >= 4
    assert len(snapshot["timeline"]) >= 4
    assert len(snapshot["evidence"]) >= 1
    assert snapshot["compliance"]["personal_data_involvement"] is True
    assert snapshot["compliance"]["clock_hours_remaining"] > 0
    assert len(snapshot["response_actions"]) >= 3


def test_public_demo_endpoint_unauthenticated():
    """Verify /api/v1/scenarios/public-demo is accessible without authentication token."""
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    response = client.get("/api/v1/scenarios/public-demo")
    assert response.status_code == 200
    data = response.json()
    assert data["id"] == "demo-scenario-01"
    assert data["is_demo"] is True
    assert data["read_only"] is True


@pytest.mark.asyncio
async def test_invalid_scenario_id_returns_404(test_session: AsyncSession):
    """Verify invalid scenario IDs return 404 Not Found with no silent fallback."""
    from fastapi import HTTPException
    analyst = (await test_session.execute(select(User).where(User.username == "claire.harris"))).scalar_one()

    with pytest.raises(HTTPException) as exc_info:
        await ScenariosService.load_scenario("non_existent_fake_scenario_id", test_session, current_user=analyst)

    assert exc_info.value.status_code == 404
    assert "not found in simulation catalog" in exc_info.value.detail

