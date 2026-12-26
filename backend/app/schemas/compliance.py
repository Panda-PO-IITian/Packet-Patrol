"""Compliance assessment and audit reporting schemas."""

import uuid
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, computed_field, field_serializer


class ComplianceAssessmentRequest(BaseModel):
    """Payload to trigger or update an authoritative GDPR Article 33 compliance assessment."""

    jurisdiction: str = "EU_GDPR"
    organization_role: str = "CONTROLLER"  # CONTROLLER, PROCESSOR
    personal_data_involvement: bool = False
    breach_confirmation: bool = False
    risk_to_individuals: str = "LOW"  # HIGH, MEDIUM, LOW, UNLIKELY
    awareness_timestamp: datetime | None = None
    notes: str | None = None
    reviewer: str = "c_harris"


class UpdateAwarenessTimestampRequest(BaseModel):
    """Explicit analyst action to modify the incident awareness timestamp."""

    new_awareness_timestamp: datetime
    reason: str
    actor: str = "c_harris"


class UpdateReviewStatusRequest(BaseModel):
    """Update analyst review lifecycle status on compliance assessment."""

    review_status: str  # PENDING_REVIEW, IN_REVIEW, COMPLETED
    notes: str | None = None
    reviewer: str | None = None


class ComplianceResponse(BaseModel):
    """Authoritative response representing compliance status and 72-hour countdown."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    framework: str
    jurisdiction: str = "EU_GDPR"
    organization_role: str = "CONTROLLER"
    personal_data_involvement: bool = False
    breach_confirmation: bool = False
    risk_to_individuals: str = "LOW"
    requires_notification: bool
    rationale: str
    awareness_timestamp: datetime
    deadline_timestamp: datetime | None = None
    regulatory_authority: str
    status: str  # NOT ASSESSED, NO TRIGGER IDENTIFIED, POTENTIAL NOTIFICATION, ACTION REQUIRED, DEADLINE APPROACHING, DEADLINE PASSED
    clock_status: str | None = None
    clock_hours_remaining: float | None = None
    time_remaining_formatted: str | None = None
    required_action: str | None = None
    review_status: str = "PENDING_REVIEW"
    notes: str | None = None
    reviewer: str | None = None
    legal_disclaimer: str
    created_at: datetime
    updated_at: datetime

    @computed_field
    @property
    def reason(self) -> str:
        return self.rationale

    @computed_field
    @property
    def time_remaining(self) -> float | None:
        return self.clock_hours_remaining


class ReportCreate(BaseModel):
    incident_id: uuid.UUID | None = None
    title: str = "Incident Response & Regulatory Audit Report"
    report_type: str = "EXECUTIVE_AUDIT"
    format: str = "PDF"
    report_version: str = "1.0"
    actor: str = "c_harris"


class ReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    title: str
    report_type: str
    report_version: str = "1.0"
    @field_serializer("file_path")
    def public_reference(self, value: str) -> str:
        return f"storage/reports/{self.incident_id}/{Path(value).name}"

    file_path: str
    sha256: str
    generated_by: str
    generated_at: datetime
    verification_seal: str
    download_url: str | None = None
    created_at: datetime
