from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.models.incident import Incident
from app.models.mock_bank import MockBankAccount, MockBankAsset
from app.models.response_action import ResponseAction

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
async def test_response_action_required_fields(test_session: AsyncSession):
    inc = Incident(
        id=uuid.uuid4(),
        title="Playbook Testing Incident",
        description="Verifying response action attributes",
        raw_input="alert",
        incident_type="CREDENTIAL_COMPROMISE",
        severity="HIGH",
        status="RESPONSE_PLANNING",
        challenge_nist_phase="Containment, Eradication & Recovery",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)

    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=inc.id,
        action="ISOLATE_HOST",
        why="Contain unauthorized lateral movement and database access",
        evidence="Observed connection from 198.51.100.45",
        inference="Compromised replication account",
        risk="HIGH",
        nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
        attack_technique="T1530",
        source="AI_ORCHESTRATOR",
        confidence=0.95,
        priority=1,
        approval_required=True,
        status="PENDING",
        safety_disclaimer="SIMULATED ACTION — No production system was modified.",
    )
    test_session.add(action)
    await test_session.commit()
    await test_session.refresh(action)

    assert action.action == "ISOLATE_HOST"
    assert "Contain" in action.why
    assert action.approval_required is True
    assert "SIMULATED ACTION — No production system was modified." in action.safety_disclaimer


@pytest.mark.asyncio
async def test_approve_response_action_mutates_mock_bank_asset(
    client: AsyncClient, test_session: AsyncSession
):
    db_asset = MockBankAsset(
        id=uuid.uuid4(),
        asset_name="Core Customer DB",
        asset_type="DATABASE",
        ip_address="10.100.4.15",
        subnet="10.100.4.0/24",
        status="ONLINE",
        risk_level="HIGH",
        metadata_json='{"contains_iban": true}',
    )
    test_session.add(db_asset)

    inc = Incident(
        id=uuid.uuid4(),
        title="Asset Containment Test",
        description="Testing host isolation",
        raw_input="alert",
        incident_type="UNAUTHORIZED_ACCESS",
        severity="CRITICAL",
        status="RESPONSE_PLANNING",
        challenge_nist_phase="Containment, Eradication & Recovery",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)

    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=inc.id,
        action="Isolate Server: Core Customer DB",
        why="Isolate database to stop exfiltration",
        evidence="Exfiltration staging observed",
        inference="Database compromise in progress",
        risk="CRITICAL",
        nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
        attack_technique="T1530",
        source="PLAYBOOK_CREDENTIAL_COMPROMISE",
        confidence=1.0,
        priority=1,
        approval_required=True,
        status="PENDING",
    )
    test_session.add(action)
    await test_session.commit()

    resp = await client.post(
        f"/api/v1/incidents/{inc.id}/response-actions/{action.id}/approve",
        json={"approver": "m_vance", "comment": "Authorized containment procedure."},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "SIMULATED_EXECUTED"

    await test_session.refresh(db_asset)
    assert db_asset.status == "ISOLATED"


@pytest.mark.asyncio
async def test_approve_response_action_locks_mock_bank_account(
    client: AsyncClient, test_session: AsyncSession
):
    acct = MockBankAccount(
        id=uuid.uuid4(),
        account_number="ACCT-9824-1102",
        customer_name="Hans Gruber",
        email="h.gruber@example.com",
        balance=452300.50,
        currency="EUR",
        account_status="ACTIVE",
        mfa_enabled=True,
    )
    test_session.add(acct)

    inc = Incident(
        id=uuid.uuid4(),
        title="Account Lock Test",
        description="Testing account lockout",
        raw_input="alert",
        incident_type="CREDENTIAL_COMPROMISE",
        severity="HIGH",
        status="RESPONSE_PLANNING",
        challenge_nist_phase="Containment, Eradication & Recovery",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)

    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=inc.id,
        action="Lock Account: ACCT-9824-1102",
        why="Compromised user credential spray",
        evidence="Multiple failed attempts",
        inference="Password spray attack",
        risk="HIGH",
        nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
        attack_technique="T1078",
        source="PLAYBOOK_CREDENTIAL_COMPROMISE",
        confidence=0.98,
        priority=1,
        approval_required=True,
        status="PENDING",
    )
    test_session.add(action)
    await test_session.commit()

    resp = await client.post(
        f"/api/v1/incidents/{inc.id}/response-actions/{action.id}/approve",
        json={"approver": "c_harris", "comment": "Emergency account freeze."},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "SIMULATED_EXECUTED"

    await test_session.refresh(acct)
    assert acct.account_status == "LOCKED"


@pytest.mark.asyncio
async def test_reject_response_action_leaves_mock_bank_intact(
    client: AsyncClient, test_session: AsyncSession
):
    db_asset = MockBankAsset(
        id=uuid.uuid4(),
        asset_name="Authentication Server",
        asset_type="AUTH_SERVER",
        ip_address="10.100.4.10",
        subnet="10.100.4.0/24",
        status="ONLINE",
        risk_level="CRITICAL",
        metadata_json='{"mfa_enforced": true}',
    )
    test_session.add(db_asset)

    inc = Incident(
        id=uuid.uuid4(),
        title="Rejection Flow Test",
        description="Testing action rejection",
        raw_input="alert",
        incident_type="CREDENTIAL_COMPROMISE",
        severity="MEDIUM",
        status="RESPONSE_PLANNING",
        challenge_nist_phase="Containment, Eradication & Recovery",
        awareness_timestamp=datetime.now(UTC),
        owner="c_harris",
    )
    test_session.add(inc)

    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=inc.id,
        action="Isolate Server: Authentication Server",
        why="Potential token compromise",
        evidence="Unusual auth token request",
        inference="May be false positive",
        risk="CRITICAL",
        nist_phase="CONTAINMENT_ERADICATION_RECOVERY",
        attack_technique="T1078.004",
        source="AI_ORCHESTRATOR",
        confidence=0.45,
        priority=2,
        approval_required=True,
        status="PENDING",
    )
    test_session.add(action)
    await test_session.commit()

    resp = await client.post(
        f"/api/v1/incidents/{inc.id}/response-actions/{action.id}/reject",
        json={"approver": "m_vance", "comment": "High business impact; low confidence."},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "REJECTED"

    await test_session.refresh(db_asset)
    assert db_asset.status == "ONLINE"
