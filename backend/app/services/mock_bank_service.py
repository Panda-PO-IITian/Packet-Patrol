"""Legacy alias module for mock_bank service. Re-exports general-purpose MockInfrastructureService."""

from __future__ import annotations

from app.services.mock_infrastructure_service import MockBankService, MockInfrastructureService

__all__ = ["MockInfrastructureService", "MockBankService"]

