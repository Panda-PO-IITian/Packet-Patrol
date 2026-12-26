"""Legacy alias module for mock_bank repository. Re-exports general-purpose MockInfrastructureRepository."""

from __future__ import annotations

from app.repositories.mock_infrastructure_repository import (
    MockBankRepository,
    MockInfrastructureRepository,
)

__all__ = ["MockInfrastructureRepository", "MockBankRepository"]

