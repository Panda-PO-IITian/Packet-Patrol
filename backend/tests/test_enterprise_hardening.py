"""
Comprehensive test suite for PacketPatrol Enterprise Hardening:
- Server-enforced Incident Metrics (Global Lead vs Isolated Analyst)
- Lead Analyst Workload Directory (/incidents/analysts)
- Incident Archive & Unarchive Lifecycle with Hash-Chain Auditing
- Automated SOC Severity Assessment Engine (SeverityEngine)
- Assigned User ID Filtering
- Database Health Readiness Probe
"""

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.db.base_class import Base
from app.db.session import get_db_session
from app.main import app
from app.services.severity_engine import SeverityEngine

from .operators import seed_test_accounts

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
    async with TestingSessionLocal() as session:
        await seed_test_accounts(session)
    yield
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    app.dependency_overrides.pop(get_db_session, None)


@pytest.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


async def get_token(client: AsyncClient, username: str, password: str) -> str:
    res = await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert res.status_code == 200, f"Login failed: {res.text}"
    return res.json()["access_token"]


# =========================================================================
# 1. SEVERITY ENGINE UNIT TESTS
# =========================================================================

def test_severity_engine_ransomware():
    """Ransomware indicators must escalate to CRITICAL with high score."""
    res = SeverityEngine.assess(
        raw_input="Adversary deployed ransomware encrypting .vmdk storage volumes with .locked extension and left ransom note.",
        title="Production Storage Ransomware",
        incident_type="RANSOMWARE",
    )
    assert res.severity == "CRITICAL"
    assert res.score >= 9.0
    assert res.confidence in ("HIGH", "MEDIUM", "LOW")
    assert any(f["factor_id"] == "RANSOMWARE_ENCRYPTION_ACTIVE" for f in res.factors)
    assert "CRITICAL" in res.rationale


def test_severity_engine_false_positive():
    """Benign/testing/scanner indicators must resolve to LOW or INFORMATIONAL."""
    res = SeverityEngine.assess(
        raw_input="Routine vulnerability scan by internal security team. Confirmed benign false positive from test runner.",
        title="Qualys Routine Internal Scan",
        incident_type="BENIGN_OR_FALSE_POSITIVE",
    )
    assert res.severity in ("LOW", "INFORMATIONAL")
    assert res.score <= 3.5
    assert any(f["factor_id"] == "BENIGN_OR_FALSE_POSITIVE" for f in res.factors)


def test_severity_engine_data_exfiltration():
    """Customer data exfiltration must trigger HIGH/CRITICAL severity."""
    res = SeverityEngine.assess(
        raw_input="Unauthorized exfiltration of 500,000 sensitive customer records and pii staged to external sftp endpoint.",
        title="Customer Database Exfiltration",
        incident_type="DATA_EXPOSURE",
    )
    assert res.severity in ("HIGH", "CRITICAL")
    assert res.score >= 7.5
    assert any(f["factor_id"] == "CUSTOMER_DATA_EXFILTRATION" for f in res.factors)


# =========================================================================
# 2. INCIDENT METRICS & WORKLOAD DIRECTORY
# =========================================================================

@pytest.mark.asyncio
async def test_incident_metrics_role_isolation(client: AsyncClient):
    """
    Lead user sees global aggregate metrics across all non-archived incidents.
    Analyst user sees metrics isolated strictly to their assigned incidents.
    """
    token_lead = await get_token(client, "marcus.vance", "Fixture-only-passphrase-05!")
    token_claire = await get_token(client, "claire.harris", "Fixture-only-passphrase-01!")
    token_daniel = await get_token(client, "daniel.rao", "Fixture-only-passphrase-02!")

    headers_lead = {"Authorization": f"Bearer {token_lead}"}
    headers_claire = {"Authorization": f"Bearer {token_claire}"}
    headers_daniel = {"Authorization": f"Bearer {token_daniel}"}

    # Claire creates a critical ransomware incident
    res_c = await client.post(
        "/api/v1/incidents",
        json={
            "title": "Claire Ransomware Outbreak",
            "raw_input": "Ransomware detected encrypting files on server cluster",
        },
        headers=headers_claire,
    )
    assert res_c.status_code == 201

    # Daniel creates an exfiltration incident
    res_d = await client.post(
        "/api/v1/incidents",
        json={
            "title": "Daniel Data Exfil",
            "raw_input": "Mass exfiltration of corporate database detected",
        },
        headers=headers_daniel,
    )
    assert res_d.status_code == 201

    # Claire checks metrics: must see only her incident
    res_m_claire = await client.get("/api/v1/incidents/metrics", headers=headers_claire)
    assert res_m_claire.status_code == 200
    metrics_claire = res_m_claire.json()
    assert metrics_claire["total"] == 1
    assert metrics_claire["active"] == 1

    # Daniel checks metrics: must see only his incident
    res_m_daniel = await client.get("/api/v1/incidents/metrics", headers=headers_daniel)
    assert res_m_daniel.status_code == 200
    metrics_daniel = res_m_daniel.json()
    assert metrics_daniel["total"] == 1
    assert metrics_daniel["active"] == 1

    # Lead checks metrics: must see both incidents in aggregate totals
    res_m_lead = await client.get("/api/v1/incidents/metrics", headers=headers_lead)
    assert res_m_lead.status_code == 200
    metrics_lead = res_m_lead.json()
    assert metrics_lead["total"] >= 2
    assert metrics_lead["active"] >= 2


@pytest.mark.asyncio
async def test_analysts_workload_directory(client: AsyncClient):
    """Lead can query /incidents/analysts to see active analysts and current workloads."""
    token_lead = await get_token(client, "marcus.vance", "Fixture-only-passphrase-05!")
    token_claire = await get_token(client, "claire.harris", "Fixture-only-passphrase-01!")

    # Create an incident for Claire
    res_inc = await client.post(
        "/api/v1/incidents",
        json={
            "title": "Analyst Workload Test Inc",
            "raw_input": "Unauthorized API token usage detected in cloud tenant",
        },
        headers={"Authorization": f"Bearer {token_claire}"},
    )
    assert res_inc.status_code == 201

    res = await client.get(
        "/api/v1/incidents/analysts",
        headers={"Authorization": f"Bearer {token_lead}"},
    )
    assert res.status_code == 200
    analysts = res.json()
    assert isinstance(analysts, list)
    claire_entry = next((a for a in analysts if a["username"] == "claire.harris"), None)
    assert claire_entry is not None
    assert claire_entry["incident_count"] >= 1
    assert claire_entry["role"] == "ANALYST"


# =========================================================================
# 3. INCIDENT ARCHIVE & UNARCHIVE LIFECYCLE
# =========================================================================

@pytest.mark.asyncio
async def test_incident_archive_and_unarchive(client: AsyncClient):
    """
    Test that an incident can be archived and unarchived.
    Archived incidents are excluded from default listings and included when archived=true.
    """
    token_lead = await get_token(client, "marcus.vance", "Fixture-only-passphrase-05!")
    token_claire = await get_token(client, "claire.harris", "Fixture-only-passphrase-01!")
    headers_lead = {"Authorization": f"Bearer {token_lead}"}
    headers_claire = {"Authorization": f"Bearer {token_claire}"}

    # Claire creates an incident
    res_create = await client.post(
        "/api/v1/incidents",
        json={
            "title": "Incident to be Archived",
            "raw_input": "Malicious payload detected and sanitized",
        },
        headers=headers_claire,
    )
    assert res_create.status_code == 201
    inc_id = res_create.json()["id"]

    # Verify initial state: is_archived is False
    assert res_create.json()["is_archived"] is False

    # Lead archives the incident with mandatory reason
    res_archive = await client.post(
        f"/api/v1/incidents/{inc_id}/archive",
        json={
            "reason_category": "ADMINISTRATIVE_CLEANUP",
            "reason_detail": "Testing archive lifecycle",
        },
        headers=headers_lead,
    )
    assert res_archive.status_code == 200
    archived_data = res_archive.json()
    assert archived_data["is_archived"] is True
    assert archived_data["archived_by"] == "marcus.vance"
    assert archived_data["archived_at"] is not None
    assert archived_data["archive_reason"] == "ADMINISTRATIVE_CLEANUP"
    assert archived_data["archive_reason_detail"] == "Testing archive lifecycle"

    # Default listing (archived=false) must NOT contain this incident
    res_list_active = await client.get("/api/v1/incidents", headers=headers_lead)
    assert res_list_active.status_code == 200
    active_ids = [inc["id"] for inc in res_list_active.json()["items"]]
    assert inc_id not in active_ids

    # Listing with archived=true MUST contain this incident
    res_list_archived = await client.get("/api/v1/incidents?archived=true", headers=headers_lead)
    assert res_list_archived.status_code == 200
    archived_ids = [inc["id"] for inc in res_list_archived.json()["items"]]
    assert inc_id in archived_ids

    # Unarchive the incident
    res_unarchive = await client.post(
        f"/api/v1/incidents/{inc_id}/unarchive",
        headers=headers_lead,
    )
    assert res_unarchive.status_code == 200
    unarchived_data = res_unarchive.json()
    assert unarchived_data["is_archived"] is False
    assert unarchived_data["archived_by"] is None
    assert unarchived_data["archive_reason"] is None
    assert unarchived_data["archive_reason_detail"] is None

    # Verify incident is back in the active listing
    res_list_active2 = await client.get("/api/v1/incidents", headers=headers_lead)
    assert res_list_active2.status_code == 200
    assert inc_id in [inc["id"] for inc in res_list_active2.json()["items"]]

    # Verify cryptographic timeline recorded ARCHIVE and UNARCHIVE events with reason
    res_timeline = await client.get(f"/api/v1/incidents/{inc_id}/timeline", headers=headers_lead)
    assert res_timeline.status_code == 200
    events = res_timeline.json()
    actions = [e.get("action") for e in events]
    assert "ARCHIVE" in actions
    assert "UNARCHIVE" in actions
    archive_ev = next(e for e in events if e.get("action") == "ARCHIVE")
    assert "ADMINISTRATIVE_CLEANUP" in archive_ev.get("description", "")


@pytest.mark.asyncio
async def test_analyst_cannot_archive_foreign_incident(client: AsyncClient):
    """An analyst cannot archive incidents (own or foreign); Lead authority is strictly required."""
    token_claire = await get_token(client, "claire.harris", "Fixture-only-passphrase-01!")
    token_daniel = await get_token(client, "daniel.rao", "Fixture-only-passphrase-02!")

    # Daniel creates an incident
    res_create = await client.post(
        "/api/v1/incidents",
        json={
            "title": "Daniel Private Incident",
            "raw_input": "Anomalous lateral movement detected on workstation",
        },
        headers={"Authorization": f"Bearer {token_daniel}"},
    )
    assert res_create.status_code == 201
    inc_id = res_create.json()["id"]

    # Claire attempts to archive Daniel's incident -> 403 Forbidden
    res_archive_foreign = await client.post(
        f"/api/v1/incidents/{inc_id}/archive",
        json={"reason_category": "DUPLICATE"},
        headers={"Authorization": f"Bearer {token_claire}"},
    )
    assert res_archive_foreign.status_code == 403

    # Daniel attempts to archive his OWN incident -> 403 Forbidden (Analyst rejected from archive)
    res_archive_own = await client.post(
        f"/api/v1/incidents/{inc_id}/archive",
        json={"reason_category": "DUPLICATE"},
        headers={"Authorization": f"Bearer {token_daniel}"},
    )
    assert res_archive_own.status_code == 403


@pytest.mark.asyncio
async def test_archive_reason_validation(client: AsyncClient):
    """Verify archive reason categorization and mandatory detail validation for OTHER."""
    token_lead = await get_token(client, "marcus.vance", "Fixture-only-passphrase-05!")
    headers_lead = {"Authorization": f"Bearer {token_lead}"}

    res_create = await client.post(
        "/api/v1/incidents",
        json={"title": "Validation Target", "raw_input": "Phishing campaign sample"},
        headers=headers_lead,
    )
    inc_id = res_create.json()["id"]

    # 1. Missing reason body -> 422
    res_missing = await client.post(f"/api/v1/incidents/{inc_id}/archive", headers=headers_lead)
    assert res_missing.status_code == 422

    # 2. Invalid category -> 422
    res_invalid = await client.post(
        f"/api/v1/incidents/{inc_id}/archive",
        json={"reason_category": "INVALID_CAT"},
        headers=headers_lead,
    )
    assert res_invalid.status_code == 422

    # 3. Category OTHER without detail -> 422
    res_other_empty = await client.post(
        f"/api/v1/incidents/{inc_id}/archive",
        json={"reason_category": "OTHER", "reason_detail": ""},
        headers=headers_lead,
    )
    assert res_other_empty.status_code == 422

    # 4. Category OTHER with detail -> 200 OK
    res_other_ok = await client.post(
        f"/api/v1/incidents/{inc_id}/archive",
        json={"reason_category": "OTHER", "reason_detail": "Custom operational reason explained"},
        headers=headers_lead,
    )
    assert res_other_ok.status_code == 200
    assert res_other_ok.json()["archive_reason"] == "OTHER"
    assert res_other_ok.json()["archive_reason_detail"] == "Custom operational reason explained"


# =========================================================================
# 4. ASSIGNED USER ID FILTERING
# =========================================================================

@pytest.mark.asyncio
async def test_lead_filter_by_assigned_user_id(client: AsyncClient):
    """Lead can drill down into incidents assigned to a specific analyst via assigned_user_id."""
    token_lead = await get_token(client, "marcus.vance", "Fixture-only-passphrase-05!")
    token_claire = await get_token(client, "claire.harris", "Fixture-only-passphrase-01!")
    token_daniel = await get_token(client, "daniel.rao", "Fixture-only-passphrase-02!")

    # Claire creates incident
    await client.post(
        "/api/v1/incidents",
        json={"title": "Claire Task", "raw_input": "Phishing email detected"},
        headers={"Authorization": f"Bearer {token_claire}"},
    )

    # Daniel creates incident
    res_d = await client.post(
        "/api/v1/incidents",
        json={"title": "Daniel Task", "raw_input": "Database access attempt"},
        headers={"Authorization": f"Bearer {token_daniel}"},
    )
    assert res_d.status_code == 201
    daniel_inc = res_d.json()
    daniel_inc_id = daniel_inc["id"]
    daniel_user_id = daniel_inc["assigned_user_id"]

    # Lead queries with assigned_user_id filter
    res_filtered = await client.get(
        f"/api/v1/incidents?assigned_user_id={daniel_user_id}",
        headers={"Authorization": f"Bearer {token_lead}"},
    )
    assert res_filtered.status_code == 200
    incidents = res_filtered.json()["items"]
    assert len(incidents) >= 1
    assert all(inc["owner"] == "daniel.rao" for inc in incidents)
    assert daniel_inc_id in [inc["id"] for inc in incidents]


# =========================================================================
# 5. HEALTH READINESS PROBE
# =========================================================================

@pytest.mark.asyncio
async def test_health_readiness_probe(client: AsyncClient):
    """Readiness probe verifies live database connectivity."""
    res = await client.get("/api/v1/ready")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] in ("ready", "degraded")
    assert "database" in data
    assert "storage" in data
