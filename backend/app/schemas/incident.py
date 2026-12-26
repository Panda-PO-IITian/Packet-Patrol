"""Incident schemas for request validation and response serialization."""

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_serializer, model_validator


class ArchiveReasonCategory(StrEnum):
    DUPLICATE = "DUPLICATE"
    CREATED_BY_MISTAKE = "CREATED_BY_MISTAKE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    MERGED_INTO_ANOTHER_CASE = "MERGED_INTO_ANOTHER_CASE"
    ADMINISTRATIVE_CLEANUP = "ADMINISTRATIVE_CLEANUP"
    OTHER = "OTHER"


class ArchiveIncidentRequest(BaseModel):
    """Schema for archiving an incident requiring a mandatory structured reason."""

    reason_category: ArchiveReasonCategory = Field(
        ..., description="Standardized categorization for archiving the incident"
    )
    reason_detail: str | None = Field(
        None, description="Mandatory narrative explanation when reason_category is OTHER"
    )

    @model_validator(mode="after")
    def validate_other_detail(self) -> "ArchiveIncidentRequest":
        if self.reason_category == ArchiveReasonCategory.OTHER:
            if not self.reason_detail or not self.reason_detail.strip():
                raise ValueError("reason_detail is required when reason_category is OTHER")
        return self


class IncidentStatus(StrEnum):
    NEW = "NEW"
    ANALYZING = "ANALYZING"
    INVESTIGATING = "INVESTIGATING"
    RESPONSE_PLANNING = "RESPONSE_PLANNING"
    CONTAINMENT = "CONTAINMENT"
    CONTAINED = "CONTAINED"
    RECOVERY = "RECOVERY"
    POST_INCIDENT = "POST_INCIDENT"
    CLOSED = "CLOSED"


class IncidentSeverity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class NISTPhase(StrEnum):
    PREPARATION = "PREPARATION"
    DETECTION_AND_ANALYSIS = "DETECTION_AND_ANALYSIS"
    CONTAINMENT_ERADICATION_RECOVERY = "CONTAINMENT_ERADICATION_RECOVERY"
    POST_INCIDENT_ACTIVITY = "POST_INCIDENT_ACTIVITY"


class IncidentCreate(BaseModel):
    """Schema for incident ingestion supporting plain-text or SIEM JSON."""

    title: str | None = Field(None, description="Incident title; auto-generated if omitted")
    description: str | None = Field(None, description="Analyst or SIEM description")
    raw_input: str | dict[str, Any] | list[Any] = Field(
        ...,
        description="Raw incident intake payload: plain-text string, SIEM JSON object, or event array",
    )
    incident_type: str | None = Field("SECURITY_EVENT", description="Classification of incident")
    severity: IncidentSeverity | None = Field(
        IncidentSeverity.MEDIUM, description="Initial severity estimate"
    )
    owner: str | None = Field(None, description="Assigned SOC analyst")
    scenario_key: str | None = Field(None, description="Stable scenario catalog key")
    awareness_timestamp: datetime | None = Field(
        None, description="Awareness timestamp starting the GDPR 72-hour regulatory clock"
    )


class IncidentUpdate(BaseModel):
    """Schema for updating incident status, phase, severity or owner."""

    title: str | None = None
    description: str | None = None
    status: IncidentStatus | None = None
    severity: IncidentSeverity | None = None
    challenge_nist_phase: NISTPhase | None = None
    owner: str | None = None
    assigned_user_id: uuid.UUID | None = None
    is_archived: bool | None = None
    scenario_key: str | None = None


class IncidentListItem(BaseModel):
    """Compact summary of an incident for list views."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    incident_type: str
    severity: str
    status: str
    challenge_nist_phase: str
    awareness_timestamp: datetime
    owner: str | None
    assigned_user_id: uuid.UUID | None = None
    is_archived: bool = False
    archived_at: datetime | None = None
    archived_by: str | None = None
    archive_reason: str | None = None
    archive_reason_detail: str | None = None
    severity_score: float | None = None
    severity_confidence: str | None = None
    severity_rationale: str | None = None
    scenario_key: str | None = None
    created_at: datetime
    updated_at: datetime

    @field_serializer("awareness_timestamp", "created_at", "updated_at", "archived_at", check_fields=False)
    def serialize_utc_datetimes(self, dt: datetime | None, _info: Any) -> str | None:
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.isoformat()


class IncidentResponse(BaseModel):
    """Detailed incident response representation."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    description: str
    raw_input: str
    incident_type: str
    severity: str
    status: str
    challenge_nist_phase: str
    awareness_timestamp: datetime
    owner: str | None
    assigned_user_id: uuid.UUID | None = None
    is_archived: bool = False
    archived_at: datetime | None = None
    archived_by: str | None = None
    archive_reason: str | None = None
    archive_reason_detail: str | None = None
    severity_score: float | None = None
    severity_confidence: str | None = None
    severity_factors: Any | None = None
    severity_rationale: str | None = None
    severity_assessed_at: datetime | None = None
    severity_assessment_version: str | None = None
    scenario_key: str | None = None
    created_at: datetime
    updated_at: datetime

    @field_serializer("awareness_timestamp", "created_at", "updated_at", "archived_at", "severity_assessed_at", check_fields=False)
    def serialize_utc_datetimes(self, dt: datetime | None, _info: Any) -> str | None:
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.isoformat()


class IncidentListResponse(BaseModel):
    """Paginated list of incidents."""

    items: list[IncidentListItem]
    total: int
    skip: int
    limit: int


class IncidentMetricsResponse(BaseModel):
    """Aggregate dashboard metrics across accessible incidents."""

    total: int
    active: int
    critical: int
    high: int
    medium: int
    low: int
    contained: int
    closed: int
    archived: int


class VerifyChainResponse(BaseModel):
    """Result of cryptographic tamper-evident timeline verification."""

    incident_id: uuid.UUID
    result: str = "VALID"
    valid: bool
    total_events: int
    broken_at_sequence: int | None = None
    algorithm: str = "SHA-256"
    message: str

    @computed_field
    @property
    def is_valid(self) -> bool:
        return self.valid

    @computed_field
    @property
    def verified_event_count(self) -> int:
        return self.total_events
