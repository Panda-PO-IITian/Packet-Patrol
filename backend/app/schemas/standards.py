"""MITRE ATT&CK standards and incident mappings schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AttackTechniqueResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    tactic: str
    description: str
    url: str | None = None
    is_active: bool = True
    created_at: datetime


class IncidentTechniqueCreate(BaseModel):
    technique_id: str
    confidence: str = "CONFIRMED"
    rationale: str = ""


class IncidentTechniqueResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    technique_id: str
    confidence: str
    rationale: str
    created_at: datetime
    technique: AttackTechniqueResponse | None = None
