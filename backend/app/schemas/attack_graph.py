"""Pydantic schemas for ATT&CK graph visualization and attack path modeling."""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AttackGraphNodePosition(BaseModel):
    x: float
    y: float


class AttackGraphNode(BaseModel):
    id: str
    type: str = "custom"
    position: AttackGraphNodePosition
    data: dict[str, Any] = Field(default_factory=dict)


class AttackGraphEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str | None = None
    animated: bool = True
    style: dict[str, Any] | None = Field(default_factory=dict)


class AttackGraphResponse(BaseModel):
    incident_id: uuid.UUID
    nodes: list[AttackGraphNode]
    edges: list[AttackGraphEdge]
    attack_path_summary: str
    kill_chain_stages: list[str] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)
