"""
Tests for Role Authorization, Workspace Isolation, and Dual-Control Approval Workflow.
"""

import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import app.models  # noqa: F401
from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.models.response_action import ResponseAction

from .operators import seed_test_accounts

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
        await seed_test_accounts(session)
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


async def get_token_for(client: AsyncClient, username: str, password: str) -> str:
    res = await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert res.status_code == 200, f"Login failed for {username}: {res.text}"
    return res.json()["access_token"]


@pytest.mark.asyncio
async def test_analyst_incident_creation_forces_ownership(client: AsyncClient):
    """
    When an authenticated Security Analyst creates an incident,
    ownership automatically becomes that analyst, ignoring client-supplied owner.
    """
    token_analyst = await get_token_for(client, "claire.harris", "Fixture-only-passphrase-01!")
    headers = {"Authorization": f"Bearer {token_analyst}"}

    # Attempt to spoof owner as daniel.rao
    res = await client.post(
        "/api/v1/incidents",
        json={
            "title": "Phishing Influx WS-01",
            "raw_input": "Multiple malicious phishing emails detected targeting workstation 01",
            "owner": "daniel.rao",
        },
        headers=headers,
    )
    assert res.status_code == 201
    data = res.json()
    assert data["owner"] == "claire.harris", "Analyst-created incident must be owned by the creating analyst"


@pytest.mark.asyncio
async def test_lead_incident_creation_and_reassignment(client: AsyncClient):
    """
    Authenticated Lead can create an incident with an assigned analyst,
    and can reassign the incident to another active analyst.
    """
    token_lead = await get_token_for(client, "marcus.vance", "Fixture-only-passphrase-05!")
    headers = {"Authorization": f"Bearer {token_lead}"}

    # Lead creates incident assigned to daniel.rao
    res = await client.post(
        "/api/v1/incidents",
        json={
            "title": "Lateral Movement DB-Cluster",
            "raw_input": "Anomalous SSH from staging to production DB cluster",
            "owner": "daniel.rao",
        },
        headers=headers,
    )
    assert res.status_code == 201
    inc_data = res.json()
    incident_id = inc_data["id"]
    assert inc_data["owner"] == "daniel.rao"

    # Lead reassigns incident to priya.sharma
    res_reassign = await client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"owner": "priya.sharma"},
        headers=headers,
    )
    assert res_reassign.status_code == 200
    assert res_reassign.json()["owner"] == "priya.sharma"

    # Lead attempts to assign to non-existent user -> 400 Bad Request
    res_invalid = await client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"owner": "non_existent_ghost"},
        headers=headers,
    )
    assert res_invalid.status_code == 400
    assert "not an active user" in res_invalid.json()["detail"]


@pytest.mark.asyncio
async def test_analyst_cannot_reassign_incident(client: AsyncClient):
    """
    Security Analyst cannot reassign incident ownership (403 Forbidden).
    """
    token_analyst = await get_token_for(client, "claire.harris", "Fixture-only-passphrase-01!")
    headers = {"Authorization": f"Bearer {token_analyst}"}

    res_create = await client.post(
        "/api/v1/incidents",
        json={"title": "Analyst Task", "raw_input": "Suspicious login attempt"},
        headers=headers,
    )
    assert res_create.status_code == 201
    incident_id = res_create.json()["id"]

    # Analyst tries to reassign
    res_patch = await client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"owner": "daniel.rao"},
        headers=headers,
    )
    assert res_patch.status_code == 403
    assert "Only SOC/IR Lead can assign or reassign" in res_patch.json()["detail"]


@pytest.mark.asyncio
async def test_analyst_workspace_isolation_listing(client: AsyncClient):
    """
    Analysts can only list their own assigned incidents.
    Lead can list all incidents.
    """
    tok_a1 = await get_token_for(client, "claire.harris", "Fixture-only-passphrase-01!")
    tok_a2 = await get_token_for(client, "daniel.rao", "Fixture-only-passphrase-02!")
    tok_lead = await get_token_for(client, "marcus.vance", "Fixture-only-passphrase-05!")

    # Analyst 1 creates an incident
    await client.post(
        "/api/v1/incidents",
        json={"title": "A1 Incident", "raw_input": "A1 private findings"},
        headers={"Authorization": f"Bearer {tok_a1}"},
    )

    # Analyst 2 creates an incident
    await client.post(
        "/api/v1/incidents",
        json={"title": "A2 Incident", "raw_input": "A2 private findings"},
        headers={"Authorization": f"Bearer {tok_a2}"},
    )

    # Analyst 1 lists incidents -> must ONLY see A1's incidents
    res_a1_list = await client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {tok_a1}"})
    assert res_a1_list.status_code == 200
    a1_items = res_a1_list.json()["items"]
    assert all(item["owner"] == "claire.harris" for item in a1_items)
    assert any(item["title"] == "A1 Incident" for item in a1_items)
    assert not any(item["title"] == "A2 Incident" for item in a1_items)

    # Analyst 2 lists incidents -> must ONLY see A2's incidents
    res_a2_list = await client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {tok_a2}"})
    assert res_a2_list.status_code == 200
    a2_items = res_a2_list.json()["items"]
    assert all(item["owner"] == "daniel.rao" for item in a2_items)
    assert any(item["title"] == "A2 Incident" for item in a2_items)
    assert not any(item["title"] == "A1 Incident" for item in a2_items)

    # Lead lists incidents -> sees both A1 and A2
    res_lead_list = await client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {tok_lead}"})
    assert res_lead_list.status_code == 200
    lead_items = res_lead_list.json()["items"]
    titles = [item["title"] for item in lead_items]
    assert "A1 Incident" in titles
    assert "A2 Incident" in titles


@pytest.mark.asyncio
async def test_analyst_cannot_access_other_analyst_incident_subresources(client: AsyncClient):
    """
    Analyst A attempting to access Analyst B's incident or any of its subresources
    receives 404 Not Found (preventing information leaks).
    Lead can access all subresources.
    """
    tok_a1 = await get_token_for(client, "claire.harris", "Fixture-only-passphrase-01!")
    tok_a2 = await get_token_for(client, "daniel.rao", "Fixture-only-passphrase-02!")
    tok_lead = await get_token_for(client, "marcus.vance", "Fixture-only-passphrase-05!")

    # Analyst 1 creates an incident
    res = await client.post(
        "/api/v1/incidents",
        json={"title": "Private Investigation", "raw_input": "Confidential incident details"},
        headers={"Authorization": f"Bearer {tok_a1}"},
    )
    inc_id = res.json()["id"]

    # Analyst 2 attempts direct access:
    # 1. Detail endpoint
    res_get = await client.get(f"/api/v1/incidents/{inc_id}", headers={"Authorization": f"Bearer {tok_a2}"})
    assert res_get.status_code == 404, "Must return 404 to avoid incident enumeration"

    # 2. Findings endpoint
    res_find = await client.get(f"/api/v1/incidents/{inc_id}/findings", headers={"Authorization": f"Bearer {tok_a2}"})
    assert res_find.status_code == 404

    # 3. IOCs endpoint
    res_iocs = await client.get(f"/api/v1/incidents/{inc_id}/iocs", headers={"Authorization": f"Bearer {tok_a2}"})
    assert res_iocs.status_code == 404

    # 4. Timeline endpoint
    res_time = await client.get(f"/api/v1/incidents/{inc_id}/timeline", headers={"Authorization": f"Bearer {tok_a2}"})
    assert res_time.status_code == 404

    # 5. Evidence endpoint
    res_ev = await client.get(f"/api/v1/incidents/{inc_id}/evidence", headers={"Authorization": f"Bearer {tok_a2}"})
    assert res_ev.status_code == 404

    # 6. Response actions endpoint
    res_resp = await client.get(f"/api/v1/incidents/{inc_id}/response-actions", headers={"Authorization": f"Bearer {tok_a2}"})
    assert res_resp.status_code == 404

    # 7. Upload evidence into another analyst's incident
    res_up = await client.post(
        f"/api/v1/incidents/{inc_id}/evidence",
        json={"filename": "artifact.log", "type": "LOG", "raw_content": "rogue evidence"},
        headers={"Authorization": f"Bearer {tok_a2}"},
    )
    assert res_up.status_code == 404

    # Lead accessing the same incident -> ALLOWED
    res_lead_get = await client.get(f"/api/v1/incidents/{inc_id}", headers={"Authorization": f"Bearer {tok_lead}"})
    assert res_lead_get.status_code == 200
    assert res_lead_get.json()["id"] == inc_id


@pytest.mark.asyncio
async def test_dual_control_approval_workflow(client: AsyncClient, test_session: AsyncSession):
    """
    Verify approval request by analyst, authorization boundary on approval,
    and lead-only approval execution.
    """
    tok_a1 = await get_token_for(client, "claire.harris", "Fixture-only-passphrase-01!")
    tok_a2 = await get_token_for(client, "daniel.rao", "Fixture-only-passphrase-02!")
    tok_lead = await get_token_for(client, "marcus.vance", "Fixture-only-passphrase-05!")

    # Analyst 1 creates incident
    res = await client.post(
        "/api/v1/incidents",
        json={"title": "Containment Target", "raw_input": "Ransomware outbreak on host WS-ADMIN-042"},
        headers={"Authorization": f"Bearer {tok_a1}"},
    )
    inc_id = uuid.UUID(res.json()["id"])

    # Create a consequential response action in the database
    action = ResponseAction(
        incident_id=inc_id,
        action="ISOLATE_HOST",
        why="Host WS-ADMIN-042 compromised by ransomware; immediate network isolation required.",
        evidence="Active C2 outbound beacons",
        inference="Contain lateral infection spread",
        risk="HIGH",
        priority=1,
        source="ANALYST",
        confidence=0.98,
        approval_required=True,
        status="PENDING",
    )
    test_session.add(action)
    await test_session.commit()
    await test_session.refresh(action)
    action_id = action.id

    # Analyst 1 requests approval from Lead marcus.vance
    res_req = await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/request-approval",
        headers={"Authorization": f"Bearer {tok_a1}"},
    )
    assert res_req.status_code == 200
    req_data = res_req.json()
    assert req_data["status"] == "PENDING_APPROVAL"
    assert req_data["requested_by"] == "claire.harris"
    assert req_data["requested_to"] == "marcus.vance"
    assert req_data["requested_at"] is not None

    # Analyst 1 attempts to approve own action -> 403 Forbidden
    res_self_appr = await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/approve",
        headers={"Authorization": f"Bearer {tok_a1}"},
    )
    assert res_self_appr.status_code == 403

    # Analyst 2 attempts to approve Analyst 1's action -> 403 Forbidden
    res_a2_appr = await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/approve",
        headers={"Authorization": f"Bearer {tok_a2}"},
    )
    assert res_a2_appr.status_code == 403

    # SOC/IR Lead marcus.vance approves the action
    res_lead_appr = await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/approve",
        json={"comment": "Approved host isolation in accordance with SOP-04."},
        headers={"Authorization": f"Bearer {tok_lead}"},
    )
    assert res_lead_appr.status_code == 200
    appr_data = res_lead_appr.json()
    assert appr_data["status"] == "SIMULATED_EXECUTED"

    # Verify incident state was transitioned to CONTAINED
    inc_check = await client.get(f"/api/v1/incidents/{inc_id}", headers={"Authorization": f"Bearer {tok_lead}"})
    assert inc_check.json()["status"] == "CONTAINED"


@pytest.mark.asyncio
async def test_dual_control_rejection_workflow(client: AsyncClient, test_session: AsyncSession):
    """
    Verify rejection of response action by Lead, and forbidden rejection by analyst.
    """
    tok_a1 = await get_token_for(client, "claire.harris", "Fixture-only-passphrase-01!")
    tok_lead = await get_token_for(client, "marcus.vance", "Fixture-only-passphrase-05!")

    res = await client.post(
        "/api/v1/incidents",
        json={"title": "Rejection Incident", "raw_input": "Suspicious activity"},
        headers={"Authorization": f"Bearer {tok_a1}"},
    )
    inc_id = uuid.UUID(res.json()["id"])

    action = ResponseAction(
        incident_id=inc_id,
        action="BLOCK_IP_ADDRESS",
        why="Block external IP",
        evidence="Multiple HTTP 404s",
        inference="Scanner",
        risk="LOW",
        priority=3,
        source="ANALYST",
        approval_required=True,
        status="PENDING",
    )
    test_session.add(action)
    await test_session.commit()
    await test_session.refresh(action)
    action_id = action.id

    # Analyst requests approval
    await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/request-approval",
        headers={"Authorization": f"Bearer {tok_a1}"},
    )

    # Analyst attempts to reject -> 403 Forbidden
    res_reject_analyst = await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/reject",
        headers={"Authorization": f"Bearer {tok_a1}"},
    )
    assert res_reject_analyst.status_code == 403

    # Lead rejects the action
    res_reject_lead = await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/reject",
        json={"comment": "Insufficient indicators; false positive traffic."},
        headers={"Authorization": f"Bearer {tok_lead}"},
    )
    assert res_reject_lead.status_code == 200
    assert res_reject_lead.json()["status"] == "REJECTED"


@pytest.mark.asyncio
async def test_pending_approvals_listing(client: AsyncClient, test_session: AsyncSession):
    """
    GET /api/v1/incidents/pending-approvals lists pending approvals
    scoped to analyst workspace or globally for lead.
    """
    tok_a1 = await get_token_for(client, "claire.harris", "Fixture-only-passphrase-01!")
    tok_a2 = await get_token_for(client, "daniel.rao", "Fixture-only-passphrase-02!")
    tok_lead = await get_token_for(client, "marcus.vance", "Fixture-only-passphrase-05!")

    # A1 creates Incident 1
    res1 = await client.post(
        "/api/v1/incidents",
        json={"title": "Pending Incident 1", "raw_input": "Telemetry 1"},
        headers={"Authorization": f"Bearer {tok_a1}"},
    )
    inc1_id = uuid.UUID(res1.json()["id"])

    # A2 creates Incident 2
    res2 = await client.post(
        "/api/v1/incidents",
        json={"title": "Pending Incident 2", "raw_input": "Telemetry 2"},
        headers={"Authorization": f"Bearer {tok_a2}"},
    )
    inc2_id = uuid.UUID(res2.json()["id"])

    # Add pending action to Incident 1
    act1 = ResponseAction(
        incident_id=inc1_id,
        action="ISOLATE_HOST",
        why="Action 1",
        risk="HIGH",
        status="PENDING_APPROVAL",
        requested_by="claire.harris",
        requested_to="marcus.vance",
    )
    # Add pending action to Incident 2
    act2 = ResponseAction(
        incident_id=inc2_id,
        action="LOCK_USER_ACCOUNT",
        why="Action 2",
        risk="HIGH",
        status="PENDING_APPROVAL",
        requested_by="daniel.rao",
        requested_to="marcus.vance",
    )
    test_session.add_all([act1, act2])
    await test_session.commit()

    # Analyst 1 retrieves pending approvals -> sees only Act 1
    res_a1 = await client.get("/api/v1/incidents/pending-approvals", headers={"Authorization": f"Bearer {tok_a1}"})
    assert res_a1.status_code == 200
    a1_pending = res_a1.json()
    assert len(a1_pending) == 1
    assert a1_pending[0]["action"] == "ISOLATE_HOST"
    assert a1_pending[0]["requested_by"] == "claire.harris"

    # Lead retrieves pending approvals -> sees both Act 1 and Act 2
    res_lead = await client.get("/api/v1/incidents/pending-approvals", headers={"Authorization": f"Bearer {tok_lead}"})
    assert res_lead.status_code == 200
    lead_pending = res_lead.json()
    actions = [p["action"] for p in lead_pending]
    assert "ISOLATE_HOST" in actions
    assert "LOCK_USER_ACCOUNT" in actions


@pytest.mark.asyncio
async def test_reports_workspace_isolation(client: AsyncClient, test_session: AsyncSession):
    """
    Verify report generation records real authenticated user, and reports
    cannot be accessed or downloaded by another analyst.
    """
    tok_a1 = await get_token_for(client, "claire.harris", "Fixture-only-passphrase-01!")
    tok_a2 = await get_token_for(client, "daniel.rao", "Fixture-only-passphrase-02!")
    tok_lead = await get_token_for(client, "marcus.vance", "Fixture-only-passphrase-05!")

    # Analyst 1 creates incident
    res = await client.post(
        "/api/v1/incidents",
        json={"title": "Report Incident", "raw_input": "Full incident for reporting"},
        headers={"Authorization": f"Bearer {tok_a1}"},
    )
    inc_id = res.json()["id"]

    # Analyst 1 generates report
    res_rep = await client.post(
        "/api/v1/reports",
        json={"incident_id": inc_id, "title": "A1 Audit Report", "report_type": "FULL_AUDIT"},
        headers={"Authorization": f"Bearer {tok_a1}"},
    )
    assert res_rep.status_code == 201
    rep_data = res_rep.json()
    assert "claire.harris" in rep_data["generated_by"]
    rep_id = rep_data["id"]

    # Analyst 2 attempts to get report metadata -> 404
    res_a2_get = await client.get(f"/api/v1/reports/{rep_id}", headers={"Authorization": f"Bearer {tok_a2}"})
    assert res_a2_get.status_code == 404

    # Analyst 2 attempts to download report PDF -> 404
    res_a2_dl = await client.get(f"/api/v1/reports/{rep_id}/download", headers={"Authorization": f"Bearer {tok_a2}"})
    assert res_a2_dl.status_code == 404

    # Lead retrieves report metadata -> 200
    res_lead_get = await client.get(f"/api/v1/reports/{rep_id}", headers={"Authorization": f"Bearer {tok_lead}"})
    assert res_lead_get.status_code == 200
    assert res_lead_get.json()["id"] == rep_id
