"""Abstract Base Class for AI Providers."""

from abc import ABC, abstractmethod
from typing import Any

from app.ai.schemas import (
    InvestigationResult,
    ReportDraftingResult,
    ResponsePlanningResult,
    TriageResult,
)


class AIProvider(ABC):
    """Abstract interface defining the 4 core AI incident response capabilities."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Identifier of the AI provider (e.g. 'demo', 'gemini')."""
        pass

    @property
    @abstractmethod
    def display_mode(self) -> str:
        """Display badge for UI/reports: 'DEMO ANALYSIS MODE' or 'AZURE AI MODE'."""
        pass

    @property
    @abstractmethod
    def model_name(self) -> str:
        """Active model identifier."""
        pass

    @abstractmethod
    async def is_available(self) -> bool:
        """Check if provider is operational and credentials are valid."""
        pass

    @abstractmethod
    async def triage(self, raw_input: str, metadata: dict[str, Any]) -> TriageResult:
        """Produce structured triage output from untrusted incident input."""
        pass

    @abstractmethod
    async def investigate(self, incident_data: dict[str, Any]) -> InvestigationResult:
        """Perform deep forensic investigation and MITRE ATT&CK correlation."""
        pass

    @abstractmethod
    async def plan_response(self, incident_data: dict[str, Any]) -> ResponsePlanningResult:
        """Formulate recommended response actions with safety disclaimers."""
        pass

    @abstractmethod
    async def draft_report(self, incident_data: dict[str, Any]) -> ReportDraftingResult:
        """Draft formal incident response audit report."""
        pass
