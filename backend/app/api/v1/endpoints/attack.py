"""MITRE ATT&CK techniques endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db_session
from app.repositories.standards_repository import StandardsRepository
from app.schemas.standards import AttackTechniqueResponse

router = APIRouter()


@router.get("/techniques", response_model=list[AttackTechniqueResponse])
async def list_attack_techniques(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    tactic: str | None = Query(None, description="Filter by MITRE tactic"),
    search: str | None = Query(None, description="Search technique ID or name"),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    repo = StandardsRepository(session)
    return await repo.list_techniques(skip=skip, limit=limit, tactic=tactic, search=search)


@router.get("/version")
async def get_attack_version() -> dict[str, Any]:
    """Returns official ATT&CK dataset version and regulatory guidance metadata."""
    return {
        "dataset": "Enterprise ATT&CK",
        "attack_version": "v19.2",
        "stix_version": "2.1",
        "source": "MITRE Corporation Official STIX Repository",
        "source_url": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
        "guidance_source": "NIST SP 800-61 Rev. 3",
        "nist_phases": [
            "Preparation",
            "Detection & Analysis",
            "Containment, Eradication & Recovery",
            "Post-Incident Activity",
        ],
    }
