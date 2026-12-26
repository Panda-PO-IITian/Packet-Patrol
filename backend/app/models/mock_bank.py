from __future__ import annotations

"""Legacy alias module for mock_bank models. Re-exports general-purpose MockInfrastructure models."""

from app.models.mock_infrastructure import (
    MockAccount,
    MockAsset,
    MockBankAccount,
    MockBankAsset,
    MockBankEvent,
    MockEvent,
    MockInfrastructureAccount,
    MockInfrastructureAsset,
    MockInfrastructureEvent,
)

__all__ = [
    "MockInfrastructureAsset",
    "MockInfrastructureAccount",
    "MockInfrastructureEvent",
    "MockAsset",
    "MockAccount",
    "MockEvent",
    "MockBankAsset",
    "MockBankAccount",
    "MockBankEvent",
]

