"""Stateless simulation endpoints for enterprise incident scenarios and public live demo."""

from typing import Any

from fastapi import APIRouter, Depends, status

from app.api.deps import get_current_user
from app.models.user import User
from app.services.scenarios_service import ScenariosService

router = APIRouter()


@router.get("", status_code=status.HTTP_200_OK)
async def get_scenarios() -> Any:
    """Retrieve full catalog of 19 enterprise incident simulation scenarios."""
    return ScenariosService.get_catalog()


@router.get("/{scenario_id}/preview", status_code=status.HTTP_200_OK)
async def get_scenario_preview(
    scenario_id: str,
    current_user: User = Depends(get_current_user),
) -> Any:
    """Retrieve stateless Scenario Workbench preview snapshot for authenticated simulation."""
    return ScenariosService.get_scenario_workbench_snapshot(scenario_id, is_public=False)


@router.post("/{scenario_id}/load", status_code=status.HTTP_200_OK)
async def load_scenario(
    scenario_id: str,
    current_user: User = Depends(get_current_user),
) -> Any:
    """Stateless compatibility endpoint returning scenario simulation snapshot without creating an incident."""
    return ScenariosService.get_scenario_workbench_snapshot(scenario_id, is_public=False)


@router.post("/demo", status_code=status.HTTP_200_OK)
@router.post("/flagship-demo", status_code=status.HTTP_200_OK)
async def load_demo_incident(
    current_user: User = Depends(get_current_user),
) -> Any:
    """Stateless compatibility endpoint returning Scenario #01 without creating an incident."""
    return ScenariosService.get_scenario_workbench_snapshot("credential_compromise_data_exposure", is_public=False)


@router.get("/public-demo", status_code=status.HTTP_200_OK)
@router.post("/public-demo", status_code=status.HTTP_200_OK)
async def get_public_demo() -> Any:
    """Retrieve sanitized read-only live demo snapshot of Flagship Scenario #1 without authentication."""
    return ScenariosService.get_public_demo_snapshot()


@router.post("/{scenario_id}/triage", status_code=status.HTTP_200_OK)
async def simulate_scenario_triage(
    scenario_id: str,
    current_user: User = Depends(get_current_user),
) -> Any:
    """Run stateless AI triage simulation against scenario raw input without DB persistence."""
    return await ScenariosService.simulate_triage(scenario_id)


@router.post("/{scenario_id}/investigate", status_code=status.HTTP_200_OK)
async def simulate_scenario_investigate(
    scenario_id: str,
    current_user: User = Depends(get_current_user),
) -> Any:
    """Run stateless AI investigation simulation against scenario data without DB persistence."""
    return await ScenariosService.simulate_investigate(scenario_id)


@router.post("/seed", status_code=status.HTTP_200_OK)
async def seed_scenarios(
    current_user: User = Depends(get_current_user),
) -> Any:
    """Deprecated: Scenarios are now purely stateless templates and do not populate the live database."""
    return {
        "status": "deprecated",
        "message": "Scenarios are stateless simulation templates and do not populate the production incident queue.",
        "scenarios_seeded": 0,
    }
