"""AI Orchestrator endpoints providing transparent provider status and modular capabilities."""

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.orchestrator import AIOrchestrator
from app.ai.providers.gemini import MalformedAIOutputError
from app.ai.schemas import (
    AIStatusResponse,
    ReportDraftingResult,
    ResponsePlanningResult,
    TriageResult,
)
from app.api.deps import get_current_user, require_lead
from app.core.config import settings
from app.db.session import get_db_session
from app.models.user import User

router = APIRouter()


@router.get("/status", response_model=AIStatusResponse)
async def get_ai_status() -> Any:
    """Returns transparent AI provider status and active display mode without exposing secrets."""
    orchestrator = AIOrchestrator()
    return orchestrator.status


@router.post("/triage", response_model=TriageResult)
async def run_standalone_triage(
    payload: dict[str, Any] = Body(
        ..., examples=[{"raw_input": "Failed logins on DB from 198.51.100.45"}]
    ),
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Executes AI Triage capability directly against raw telemetry."""
    orchestrator = AIOrchestrator(session=session)
    raw_input = str(payload.get("raw_input", ""))
    metadata = payload.get("metadata", {})
    try:
        return await orchestrator.triage(raw_input, metadata)
    except MalformedAIOutputError as e:
        raise HTTPException(status_code=422, detail="Analysis output could not be validated.") from e


@router.post("/plan-response", response_model=ResponsePlanningResult)
async def run_standalone_response_planning(
    incident_data: dict[str, Any] = Body(...),
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Generates response action plan with mandatory simulation safety disclaimers."""
    orchestrator = AIOrchestrator(session=session)
    try:
        return await orchestrator.plan_response(incident_data)
    except MalformedAIOutputError as e:
        raise HTTPException(status_code=422, detail="Analysis output could not be validated.") from e


@router.post("/draft-report", response_model=ReportDraftingResult)
async def run_standalone_report_drafting(
    incident_data: dict[str, Any] = Body(...),
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Drafts formal incident audit report grounded on verified records."""
    orchestrator = AIOrchestrator(session=session)
    try:
        return await orchestrator.draft_report(incident_data)
    except MalformedAIOutputError as e:
        raise HTTPException(status_code=422, detail="Analysis output could not be validated.") from e


@router.post("/simulate-outage", response_model=AIStatusResponse)
async def toggle_simulate_cloud_outage(
    enabled: bool = Body(..., embed=True),
    current_user: User = Depends(require_lead),
) -> Any:
    """Toggles simulated cloud AI outage to demonstrate circuit breaker and deterministic fallback. Restricted to SOC/IR Lead."""
    if settings.ENVIRONMENT == "production":
        raise HTTPException(403, "Outage simulation is disabled in production.")
    AIOrchestrator.set_outage_simulation(enabled)
    orchestrator = AIOrchestrator()
    return orchestrator.status
