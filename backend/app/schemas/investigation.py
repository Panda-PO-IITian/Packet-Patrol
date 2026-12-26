"""Investigation schemas: findings, evidence, IOCs, and timeline events."""

import uuid
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, computed_field, field_serializer


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    finding_type: str
    category: str
    title: str
    description: str
    confidence: float
    source_reference: str | None = None
    created_at: datetime


class EvidenceCreate(BaseModel):
    filename: str
    type: str
    description: str = ""
    source: str = "SIEM"
    collected_by: str = "analyst"
    raw_content: str | None = None


class EvidenceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    filename: str
    type: str
    description: str
    source: str
    collected_by: str
    collected_at: datetime
    size: int
    sha256: str
    @field_serializer("storage_reference")
    def public_reference(self, value: str) -> str:
        return f"storage/evidence/{self.incident_id}/{Path(value).name}"

    storage_reference: str
    integrity_status: str
    created_at: datetime
    updated_at: datetime

    @computed_field
    @property
    def file_type(self) -> str:
        return self.type

    @computed_field
    @property
    def file_size(self) -> int:
        return self.size

    @computed_field
    @property
    def collector(self) -> str:
        return self.collected_by


class IOCResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    ioc_type: str
    value: str
    context: str = ""
    is_malicious: bool = True
    enrichment: str | None = None
    created_at: datetime


class TimelineEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    sequence_number: int
    event_timestamp: datetime
    actor: str = "SYSTEM"
    event_type: str
    action: str = ""
    object_id: str | None = None
    description: str
    canonical_payload: str
    previous_hash: str
    current_hash: str
    created_at: datetime

    @computed_field
    @property
    def timestamp(self) -> str:
        return self.event_timestamp.isoformat()
