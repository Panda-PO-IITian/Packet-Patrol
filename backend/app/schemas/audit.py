"""Pydantic schemas for audit logs and AI execution runs."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    entity_type: str
    entity_id: str
    action: str
    performed_by: str
    details: str
    timestamp: datetime
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AIRunResponse(BaseModel):
    id: uuid.UUID
    incident_id: uuid.UUID
    capability: str
    provider: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    input_payload: str
    output_payload: str
    execution_ms: int = 0
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
