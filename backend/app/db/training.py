"""Create a single new synthetic workspace on an empty training database."""
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.db.session import async_session_maker
from app.models.user import User
from app.schemas.incident import IncidentCreate
from app.services.incident_service import IncidentService
from app.services.investigation_service import InvestigationService
from app.services.scenarios_service import SCENARIOS_CATALOG
from app.services.triage_service import TriageService

# Minutes since intake and the number of completed analysis stages.
CASES = [
    ("benign_false_positive", 5270, 0),
    ("lost_stolen_device", 4000, 0),
    ("suspicious_financial_transaction", 2920, 2),
    ("ransomware", 1685, 1),
    ("cloud_account_compromise", 935, 0),
    ("phishing_account_takeover", 327, 0),
    ("ddos", 86, 0),
    ("credential_compromise_data_exposure", 14, 2),
]


async def populate(username: str, full_name: str, password_hash: str):
    if not password_hash.startswith("pbkdf2_sha256$") or not username.strip():
        raise ValueError("Missing training account settings")
    owner = username.strip().lower()
    async with async_session_maker() as db:
        if await db.scalar(select(User.id).limit(1)):
            raise RuntimeError("Workspace already initialized")
        db.add(User(username=owner, full_name=full_name, role="LEAD",
                    email=f"{owner}@example.org", password_hash=password_hash,
                    is_active=True, must_change_password=True))
        await db.commit()
    now = datetime.now(UTC)
    catalog = {row["id"]: row for row in SCENARIOS_CATALOG}
    for key, minutes, stage in CASES:
        row = catalog[key]
        intake = now - timedelta(minutes=minutes)
        payload = IncidentCreate(
            title=row["title"], description=row["description"], raw_input=row["raw_input"],
            severity=row["severity"], incident_type=row["incident_type"],
            owner=owner, awareness_timestamp=intake, scenario_key=key,
        )
        async with async_session_maker() as db:
            case = await IncidentService(db).create_incident(payload, owner, recorded_at=intake)
            await db.commit()
            case_id = case.id
        if stage >= 1:
            async with async_session_maker() as db:
                await TriageService(db).analyze_incident(case_id)
                await db.commit()
        if stage >= 2:
            async with async_session_maker() as db:
                await InvestigationService(db).investigate_incident(case_id)
                await db.commit()
