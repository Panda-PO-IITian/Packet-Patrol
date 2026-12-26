"""Tests for Authentication, Session Management, and RBAC endpoints."""

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import app.models  # noqa: F401
from app.core.security import session_digest
from app.db.base_class import Base
from app.db.bootstrap import create_first_lead
from app.db.seed import seed_database
from app.db.session import get_db_session
from app.main import app
from app.models.user import User, UserSession
from app.schemas.auth import UserCreate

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
async def test_session(request):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with SessionLocal() as session:
        await seed_test_accounts(
            session,
            first_login=request.node.name
            in {
                "test_valid_login_analyst_and_lead",
                "test_change_password_workflow",
                "test_user_persistence_across_seed_database",
                "test_first_login_restrictions",
            },
        )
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
async def test_valid_login_analyst_and_lead(client: AsyncClient):
    """Verify valid login returns bearer tokens, must_change_password=True for initial accounts, never exposing passwords."""
    # 1. Login as Analyst Claire Harris
    res_analyst = await client.post(
        "/api/v1/auth/login",
        json={"username": "claire.harris", "password": "Fixture-only-passphrase-01!"},
    )
    assert res_analyst.status_code == 200
    analyst_data = res_analyst.json()
    assert analyst_data["token_type"] == "bearer"
    assert analyst_data["access_token"].startswith("pp_tok_")
    assert analyst_data["user"]["username"] == "claire.harris"
    assert analyst_data["user"]["full_name"] == "Claire Harris"
    assert analyst_data["user"]["role"] == "ANALYST"
    assert analyst_data["user"]["must_change_password"] is True
    assert "password" not in analyst_data["user"]
    assert "password_hash" not in analyst_data["user"]

    # 2. Login as SOC Lead Marcus Vance
    res_lead = await client.post(
        "/api/v1/auth/login",
        json={"username": "marcus.vance", "password": "Fixture-only-passphrase-05!"},
    )
    assert res_lead.status_code == 200
    lead_data = res_lead.json()
    assert lead_data["token_type"] == "bearer"
    assert lead_data["access_token"].startswith("pp_tok_")
    assert lead_data["user"]["username"] == "marcus.vance"
    assert lead_data["user"]["full_name"] == "Marcus Vance"
    assert lead_data["user"]["role"] == "LEAD"
    assert lead_data["user"]["must_change_password"] is True
    assert "password" not in lead_data["user"]
    assert "password_hash" not in lead_data["user"]


@pytest.mark.asyncio
async def test_login_invalid_password(client: AsyncClient):
    """Verify invalid password returns 401 Unauthorized."""
    res = await client.post(
        "/api/v1/auth/login",
        json={"username": "claire.harris", "password": "WrongPassword#2026"},
    )
    assert res.status_code == 401
    assert "Invalid username or password" in res.json()["detail"]


@pytest.mark.asyncio
async def test_login_unknown_user(client: AsyncClient):
    """Verify unknown username returns 401 Unauthorized."""
    res = await client.post(
        "/api/v1/auth/login",
        json={"username": "non_existent_operator", "password": "AnyPassword#2026"},
    )
    assert res.status_code == 401
    assert "Invalid username or password" in res.json()["detail"]


@pytest.mark.asyncio
async def test_protected_endpoints_require_authentication(client: AsyncClient):
    """Verify accessing /me and /users without Bearer token returns 401."""
    # No header
    res_no_auth = await client.get("/api/v1/auth/me")
    assert res_no_auth.status_code == 401

    # Bogus token
    res_bad_tok = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer bogus_token_12345"},
    )
    assert res_bad_tok.status_code == 401


@pytest.mark.asyncio
async def test_authenticated_me_identity(client: AsyncClient):
    """Verify /me returns the identity of the authenticated token bearer."""
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"username": "claire.harris", "password": "Fixture-only-passphrase-01!"},
    )
    token = login_res.json()["access_token"]

    res_me = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res_me.status_code == 200
    me = res_me.json()
    assert me["username"] == "claire.harris"
    assert me["role"] == "ANALYST"
    assert "password" not in me
    assert "password_hash" not in me


@pytest.mark.asyncio
async def test_change_password_workflow(client: AsyncClient):
    """Verify password change enforces current password, updates hash, clears must_change_password, and enables login with new password."""
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"username": "claire.harris", "password": "Fixture-only-passphrase-01!"},
    )
    token = login_res.json()["access_token"]

    # 1. Invalid current password -> 400 Bad Request
    res_bad_curr = await client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {token}"},
        json={"current_password": "WrongCurrentPassword", "new_password": "NewSecureClaire#2026"},
    )
    assert res_bad_curr.status_code == 400
    assert "Current password is incorrect" in res_bad_curr.json()["detail"]

    # 2. Too short new password -> 400 Bad Request
    res_short = await client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {token}"},
        json={"current_password": "Fixture-only-passphrase-01!", "new_password": "short"},
    )
    assert res_short.status_code == 400
    assert "at least 12 characters" in res_short.json()["detail"]

    # 3. Successful password change
    res_success = await client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "current_password": "Fixture-only-passphrase-01!",
            "new_password": "NewPermanentClaire#2026",
        },
    )
    assert res_success.status_code == 200
    updated_user = res_success.json()
    assert updated_user["must_change_password"] is False

    # 4. Old password fails
    res_old_fail = await client.post(
        "/api/v1/auth/login",
        json={"username": "claire.harris", "password": "Fixture-only-passphrase-01!"},
    )
    assert res_old_fail.status_code == 401

    # 5. New password succeeds and reflects must_change_password=False
    res_new_login = await client.post(
        "/api/v1/auth/login",
        json={"username": "claire.harris", "password": "NewPermanentClaire#2026"},
    )
    assert res_new_login.status_code == 200
    assert res_new_login.json()["user"]["must_change_password"] is False


@pytest.mark.asyncio
async def test_analyst_cannot_perform_lead_actions(client: AsyncClient):
    """Verify an Analyst cannot provision operators (403 Forbidden)."""
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"username": "claire.harris", "password": "Fixture-only-passphrase-01!"},
    )
    analyst_token = login_res.json()["access_token"]

    res_provision = await client.post(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "username": "r_torres",
            "full_name": "Rachel Torres",
            "email": "r_torres@corp.internal",
            "role": "ANALYST",
        },
    )
    assert res_provision.status_code == 403
    assert "SOC/IR Lead authority required" in res_provision.json()["detail"]


@pytest.mark.asyncio
async def test_logout_invalidates_session(client: AsyncClient):
    """Verify logout destroys server-side session and prevents further requests."""
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"username": "marcus.vance", "password": "Fixture-only-passphrase-05!"},
    )
    lead_token = login_res.json()["access_token"]

    # Verify active access before logout
    res_before = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {lead_token}"},
    )
    assert res_before.status_code == 200

    # Logout
    res_logout = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {lead_token}"},
    )
    assert res_logout.status_code == 200

    # Subsequent access with logged-out token must fail with 401
    res_after = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {lead_token}"},
    )
    assert res_after.status_code == 401


@pytest.mark.asyncio
async def test_lead_provisioning_and_deactivation(client: AsyncClient):
    """Verify Lead can provision a new operator or another Lead, and cannot deactivate themselves."""
    # 1. Login as Lead
    login_lead = await client.post(
        "/api/v1/auth/login",
        json={"username": "marcus.vance", "password": "Fixture-only-passphrase-05!"},
    )
    lead_token = login_lead.json()["access_token"]
    lead_id = login_lead.json()["user"]["id"]

    # 2. Lead cannot deactivate themselves -> 400 Bad Request
    res_self_deact = await client.delete(
        f"/api/v1/auth/users/{lead_id}",
        headers={"Authorization": f"Bearer {lead_token}"},
    )
    assert res_self_deact.status_code == 400
    assert "Leads cannot deactivate or delete their own account" in res_self_deact.json()["detail"]

    # 3. Lead provisions new second Lead (multiple leads allowed!)
    second_lead_pwd = "SecondLead@2026!"
    res_second_lead = await client.post(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {lead_token}"},
        json={
            "username": "sarah.lead",
            "full_name": "Sarah Connor Lead",
            "email": "sarah.lead@corp.internal",
            "role": "LEAD",
            "password": second_lead_pwd,
        },
    )
    assert res_second_lead.status_code == 201
    second_lead_data = res_second_lead.json()
    assert second_lead_data["role"] == "LEAD"
    second_lead_id = second_lead_data["id"]

    # 4. Lead provisions new Analyst
    new_user_pwd = "PP@Torres01#2026"
    res_prov = await client.post(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {lead_token}"},
        json={
            "username": "r_torres",
            "full_name": "Rachel Torres",
            "email": "r_torres@corp.internal",
            "role": "ANALYST",
            "password": new_user_pwd,
        },
    )
    assert res_prov.status_code == 201
    prov_data = res_prov.json()
    assert prov_data["username"] == "r_torres"
    user_id = prov_data["id"]

    # 5. Newly provisioned user logs in
    res_new_login = await client.post(
        "/api/v1/auth/login",
        json={"username": "r_torres", "password": new_user_pwd},
    )
    assert res_new_login.status_code == 200
    new_token = res_new_login.json()["access_token"]

    # 6. First Lead deactivates the second Lead (allowed!)
    res_deact_lead2 = await client.delete(
        f"/api/v1/auth/users/{second_lead_id}",
        headers={"Authorization": f"Bearer {lead_token}"},
    )
    assert res_deact_lead2.status_code == 200

    # 7. Lead deactivates the analyst
    res_deact = await client.delete(
        f"/api/v1/auth/users/{user_id}",
        headers={"Authorization": f"Bearer {lead_token}"},
    )
    assert res_deact.status_code == 200

    # 8. Deactivated analyst token is revoked
    res_revoked = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {new_token}"},
    )
    assert res_revoked.status_code == 401

    # 9. Deactivated analyst cannot log in again
    res_relogin = await client.post(
        "/api/v1/auth/login",
        json={"username": "r_torres", "password": new_user_pwd},
    )
    assert res_relogin.status_code == 401


@pytest.mark.asyncio
async def test_user_management_lead_only_authorization(client: AsyncClient):
    """
    Verify that all User Management endpoints (GET /users, POST /users, DELETE /users)
    are strictly protected by Lead-only authorization, while Analyst retains normal
    account management (GET /me, POST /change-password).
    """
    # 1. Login as Analyst
    login_analyst = await client.post(
        "/api/v1/auth/login",
        json={"username": "claire.harris", "password": "Fixture-only-passphrase-01!"},
    )
    assert login_analyst.status_code == 200
    analyst_token = login_analyst.json()["access_token"]
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    # 2. Analyst attempts GET /api/v1/auth/users -> 403 Forbidden
    res_get_users = await client.get("/api/v1/auth/users", headers=analyst_headers)
    assert res_get_users.status_code == 403
    assert "SOC/IR Lead authority required" in res_get_users.json()["detail"]

    # 3. Analyst attempts POST /api/v1/auth/users -> 403 Forbidden
    res_post_users = await client.post(
        "/api/v1/auth/users",
        headers=analyst_headers,
        json={
            "username": "hacker.analyst",
            "full_name": "Unauthorized Analyst",
            "email": "unauth@corp.internal",
            "role": "ANALYST",
        },
    )
    assert res_post_users.status_code == 403
    assert "SOC/IR Lead authority required" in res_post_users.json()["detail"]

    # 4. Analyst attempts DELETE /api/v1/auth/users/{user_id} -> 403 Forbidden
    dummy_uuid = "00000000-0000-0000-0000-000000000001"
    res_del_users = await client.delete(f"/api/v1/auth/users/{dummy_uuid}", headers=analyst_headers)
    assert res_del_users.status_code == 403
    assert "SOC/IR Lead authority required" in res_del_users.json()["detail"]

    # 5. Analyst can still access own profile (GET /api/v1/auth/me)
    res_me = await client.get("/api/v1/auth/me", headers=analyst_headers)
    assert res_me.status_code == 200
    assert res_me.json()["username"] == "claire.harris"

    # 6. Analyst can still change own password (POST /api/v1/auth/change-password)
    res_pwd = await client.post(
        "/api/v1/auth/change-password",
        headers=analyst_headers,
        json={
            "current_password": "Fixture-only-passphrase-01!",
            "new_password": "NewFixture-only-passphrase-01!",
        },
    )
    assert res_pwd.status_code == 200
    assert res_pwd.json()["must_change_password"] is False

    # 7. Lead can access GET /api/v1/auth/users successfully -> 200 OK
    login_lead = await client.post(
        "/api/v1/auth/login",
        json={"username": "marcus.vance", "password": "Fixture-only-passphrase-05!"},
    )
    assert login_lead.status_code == 200
    lead_token = login_lead.json()["access_token"]
    lead_headers = {"Authorization": f"Bearer {lead_token}"}

    res_lead_get_users = await client.get("/api/v1/auth/users", headers=lead_headers)
    assert res_lead_get_users.status_code == 200
    users_list = res_lead_get_users.json()
    assert len(users_list) >= 5


@pytest.mark.asyncio
async def test_user_persistence_across_seed_database(
    client: AsyncClient, test_session: AsyncSession
):
    """Verify changed passwords and must_change_password flags persist across re-seeding/restarts."""
    # 1. Login with default password
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"username": "daniel.rao", "password": "Fixture-only-passphrase-02!"},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]
    assert login_res.json()["user"]["must_change_password"] is True

    # 2. Change password
    change_res = await client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "current_password": "Fixture-only-passphrase-02!",
            "new_password": "NewDanielSecret@2026!",
        },
    )
    assert change_res.status_code == 200
    assert change_res.json()["must_change_password"] is False

    # 3. Simulate application restart by running seed_database again
    await seed_database(test_session)

    # 4. Old default password must NOT work
    old_login = await client.post(
        "/api/v1/auth/login",
        json={"username": "daniel.rao", "password": "Fixture-only-passphrase-02!"},
    )
    assert old_login.status_code == 401

    # 5. New password must work and retain must_change_password=False
    new_login = await client.post(
        "/api/v1/auth/login",
        json={"username": "daniel.rao", "password": "NewDanielSecret@2026!"},
    )
    assert new_login.status_code == 200
    assert new_login.json()["user"]["must_change_password"] is False


@pytest.mark.asyncio
async def test_provisioned_user_persistence_across_seed_database(
    client: AsyncClient, test_session: AsyncSession
):
    """Verify newly provisioned users (Analysts and Leads) remain active across restarts."""
    login_lead = await client.post(
        "/api/v1/auth/login",
        json={"username": "marcus.vance", "password": "Fixture-only-passphrase-05!"},
    )
    lead_token = login_lead.json()["access_token"]
    lead_headers = {"Authorization": f"Bearer {lead_token}"}

    # 1. Provision new Lead
    prov_lead = await client.post(
        "/api/v1/auth/users",
        headers=lead_headers,
        json={
            "username": "elena.rostova",
            "full_name": "Elena Rostova",
            "email": "elena.rostova@corp.internal",
            "role": "LEAD",
            "password": "Elena@Lead2026!",
            "must_change_password": False,
        },
    )
    assert prov_lead.status_code == 201

    # 2. Verify new Lead can authenticate
    login_elena = await client.post(
        "/api/v1/auth/login",
        json={"username": "elena.rostova", "password": "Elena@Lead2026!"},
    )
    assert login_elena.status_code == 200
    assert login_elena.json()["user"]["role"] == "LEAD"

    # 3. Re-run seed_database
    await seed_database(test_session)

    # 4. Elena must still be active and able to authenticate
    login_elena_after_seed = await client.post(
        "/api/v1/auth/login",
        json={"username": "elena.rostova", "password": "Elena@Lead2026!"},
    )
    assert login_elena_after_seed.status_code == 200
    assert login_elena_after_seed.json()["user"]["is_active"] is True


@pytest.mark.asyncio
async def test_get_active_leads_endpoint(client: AsyncClient):
    """Verify GET /api/v1/auth/leads returns active Security Leads for dual-control targeting."""
    # Unauthenticated should fail
    unauth_res = await client.get("/api/v1/auth/leads")
    assert unauth_res.status_code == 401

    # Authenticated Analyst should succeed
    login_analyst = await client.post(
        "/api/v1/auth/login",
        json={"username": "claire.harris", "password": "Fixture-only-passphrase-01!"},
    )
    analyst_token = login_analyst.json()["access_token"]
    res = await client.get(
        "/api/v1/auth/leads",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert res.status_code == 200
    leads = res.json()
    assert len(leads) >= 1
    marcus = next((lead for lead in leads if lead["username"] == "marcus.vance"), None)
    assert marcus is not None
    assert marcus["role"] == "LEAD"
    assert marcus["is_active"] is True


@pytest.mark.asyncio
async def test_lead_cannot_deactivate_self(client: AsyncClient):
    """Verify Leads cannot deactivate their own account."""
    login_lead = await client.post(
        "/api/v1/auth/login",
        json={"username": "marcus.vance", "password": "Fixture-only-passphrase-05!"},
    )
    lead_id = login_lead.json()["user"]["id"]
    lead_token = login_lead.json()["access_token"]

    deact_res = await client.delete(
        f"/api/v1/auth/users/{lead_id}",
        headers={"Authorization": f"Bearer {lead_token}"},
    )
    assert deact_res.status_code == 400
    assert "Leads cannot deactivate or delete their own account" in deact_res.json()["detail"]


@pytest.mark.asyncio
async def test_lead_self_approval_prevention_and_dual_control(client: AsyncClient):
    """Verify that a Lead who requests a response action cannot approve it themselves."""
    # 1. Login as primary Lead Marcus
    login_lead1 = await client.post(
        "/api/v1/auth/login",
        json={"username": "marcus.vance", "password": "Fixture-only-passphrase-05!"},
    )
    lead1_token = login_lead1.json()["access_token"]
    lead1_headers = {"Authorization": f"Bearer {lead1_token}"}

    # 2. Provision second Lead Sarah Connor
    prov_lead2 = await client.post(
        "/api/v1/auth/users",
        headers=lead1_headers,
        json={
            "username": "sarah.connor",
            "full_name": "Sarah Connor",
            "email": "sarah.connor@corp.internal",
            "role": "LEAD",
            "password": "Sarah@Lead2026!",
            "must_change_password": False,
        },
    )
    assert prov_lead2.status_code == 201

    # 3. Create incident
    inc_res = await client.post(
        "/api/v1/incidents",
        headers=lead1_headers,
        json={
            "title": "Dual Control Validation Incident",
            "description": "Testing response action dual-control",
            "raw_input": "Suspicious login attempt",
            "incident_type": "ACCOUNT_TAKEOVER",
            "severity": "HIGH",
        },
    )
    assert inc_res.status_code == 201
    inc_id = inc_res.json()["id"]

    # 4. Trigger AI investigation to generate response actions
    inv_res = await client.post(
        f"/api/v1/incidents/{inc_id}/investigate",
        headers=lead1_headers,
    )
    assert inv_res.status_code == 200

    # 5. Fetch response actions
    actions_res = await client.get(
        f"/api/v1/incidents/{inc_id}/response-actions",
        headers=lead1_headers,
    )
    actions = actions_res.json()
    assert len(actions) > 0
    action_id = actions[0]["id"]

    # 6. Marcus requests approval targeting Sarah
    req_res = await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/request-approval",
        headers=lead1_headers,
        json={"requested_to": "sarah.connor"},
    )
    assert req_res.status_code == 200
    assert req_res.json()["requested_by"] == "marcus.vance"
    assert req_res.json()["requested_to"] == "sarah.connor"

    # 7. Marcus attempts to approve his own requested action -> 400 Bad Request
    self_appr_res = await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/approve",
        headers=lead1_headers,
        json={"comment": "Self authorization attempt"},
    )
    assert self_appr_res.status_code == 400
    assert (
        "Leads cannot approve their own requested response actions"
        in self_appr_res.json()["detail"]
    )

    # 8. Sarah logs in and approves -> 200 OK
    login_lead2 = await client.post(
        "/api/v1/auth/login",
        json={"username": "sarah.connor", "password": "Sarah@Lead2026!"},
    )
    lead2_token = login_lead2.json()["access_token"]
    lead2_headers = {"Authorization": f"Bearer {lead2_token}"}

    changed = await client.post(
        "/api/v1/auth/change-password",
        headers=lead2_headers,
        json={"current_password": "Sarah@Lead2026!", "new_password": "Personal-test-password-42"},
    )
    assert changed.status_code == 200
    dual_appr_res = await client.post(
        f"/api/v1/incidents/{inc_id}/response-actions/{action_id}/approve",
        headers=lead2_headers,
        json={"comment": "Authorized by secondary Lead Sarah Connor under dual-control SOP."},
    )
    assert dual_appr_res.status_code == 200
    assert dual_appr_res.json()["status"] == "SIMULATED_EXECUTED"


async def lead_login(client):
    res = await client.post(
        "/api/v1/auth/login",
        json={"username": "marcus.vance", "password": "Fixture-only-passphrase-05!"},
    )
    assert res.status_code == 200
    return {"Authorization": "Bearer " + res.json()["access_token"]}


@pytest.mark.asyncio
async def test_first_login_restrictions(client):
    headers = await lead_login(client)
    assert (await client.get("/api/v1/auth/me", headers=headers)).json()["must_change_password"]
    for path in ("incidents", "knowledge", "auth/users", "stream/events"):
        assert (await client.get("/api/v1/" + path, headers=headers)).status_code == 403
    assert (await client.post("/api/v1/auth/logout", headers=headers)).status_code == 200


@pytest.mark.asyncio
async def test_password_revokes_other_sessions(client, test_session):
    one = await lead_login(client)
    two = await lead_login(client)
    stored = set((await test_session.scalars(select(UserSession.token))).all())
    assert stored == {
        session_digest(h["Authorization"].removeprefix("Bearer ")) for h in (one, two)
    }
    change = await client.post(
        "/api/v1/auth/change-password",
        headers=one,
        json={
            "current_password": "Fixture-only-passphrase-05!",
            "new_password": "Changed-test-only-42!",
        },
    )
    assert change.status_code == 200
    assert (await client.get("/api/v1/auth/me", headers=two)).status_code == 401
    assert (await client.get("/api/v1/auth/me", headers=one)).status_code == 200


@pytest.mark.asyncio
async def test_new_operator_requires_private_password_and_reset(client):
    headers = await lead_login(client)
    data = {"username": "new.operator", "email": "new@example.org", "full_name": "New Operator"}
    url = "/api/v1/auth/users"
    assert (await client.post(url, headers=headers, json=data)).status_code == 422
    data["password"] = "private"
    invalid = await client.post(url, headers=headers, json=data)
    assert invalid.status_code == 422 and "private" not in invalid.text
    created = await client.post(
        url,
        headers=headers,
        json={**data, "password": "Example-test-operator-10", "must_change_password": False},
    )
    assert created.status_code == 201 and created.json()["must_change_password"] is True


@pytest.mark.asyncio
async def test_no_anonymous_operator_data(client):
    for path in ("knowledge", "stream/events", "incidents", "audit/logs", "reports"):
        result = await client.get("/api/v1/" + path)
        assert result.status_code == 401
        assert result.headers["Cache-Control"] == "no-store"
    demo = await client.get("/api/v1/scenarios/public-demo")
    assert demo.status_code == 200


@pytest.mark.asyncio
async def test_local_bootstrap_once():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with SessionLocal() as db:
        await seed_database(db)
        assert (await db.scalar(select(User.id))) is None
        data = UserCreate(
            username="initial",
            full_name="First Operator",
            email="first@example.org",
            password="local-fixture-password",
        )
        await create_first_lead(db, data)
        await seed_database(db)
        assert (await db.scalar(select(User.role))) == "LEAD"
        with pytest.raises(ValueError, match="Accounts already exist"):
            await create_first_lead(db, data)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


def test_login_throttle_window():
    from fastapi import HTTPException

    from app.core.throttle import login_guard

    for _ in range(8):
        login_guard.check("local-test", "test-operator")
    with pytest.raises(HTTPException) as err:
        login_guard.check("local-test", "test-operator")
    assert err.value.status_code == 429


def test_environment_guards():
    from pydantic import ValidationError

    from app.core.config import Settings

    with pytest.raises(ValidationError):
        Settings(_env_file=None, ENVIRONMENT="production", DEBUG=True)
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            DATABASE_URL="postgresql://db/app",
            BACKEND_CORS_ORIGINS=["*"],
        )
    with pytest.raises(ValidationError):
        Settings(_env_file=None, AI_PROVIDER="gemini", GEMINI_API_KEY="")
    valid = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        DEBUG=False,
        DATABASE_URL="postgresql://db/app",
        BACKEND_CORS_ORIGINS=["https://demo.example.org"],
    )
    assert not valid.DEBUG
