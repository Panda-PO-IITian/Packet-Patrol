"""Response action and human approval schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, computed_field


class ActionApprovalResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    action_id: uuid.UUID
    decision: str
    approver: str
    comment: str
    decided_at: datetime
    executed_at: datetime | None = None
    execution_output: str | None = None
    created_at: datetime


class ResponseActionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    action: str
    why: str
    evidence: str
    inference: str
    risk: str
    priority: int
    nist_phase: str
    attack_technique: str | None = None
    source: str
    confidence: float
    approval_required: bool
    status: str
    safety_disclaimer: str = "SIMULATED ACTION — No production system was modified."
    requested_by: str | None = None
    requested_to: str | None = None
    requested_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    @computed_field
    @property
    def description(self) -> str:
        return self.why

    @computed_field
    @property
    def action_type(self) -> str:
        return self.action

    @computed_field
    @property
    def target_resource(self) -> str:
        # Check for known resources in action text
        text = self.action
        for token in ["WS-ADMIN-042", "admin@acme-corp.com", "185.220.101.42", "customer_records", "mock_bank_accounts", "auth-core-01", "corp.internal"]:
            if token in text:
                return token
        return "Internal Asset"

    @computed_field
    @property
    def confidence_score(self) -> float:
        return self.confidence

    @computed_field
    @property
    def source_reference(self) -> str:
        return self.source


class ActionDecisionRequest(BaseModel):
    comment: str = "Authorized in accordance with incident response SOP."


class RequestApprovalRequest(BaseModel):
    requested_to: str | None = None


class PendingApprovalSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    action_id: uuid.UUID
    incident_id: uuid.UUID
    incident_title: str
    incident_severity: str
    incident_owner: str | None = None
    action: str
    why: str
    risk: str
    priority: int
    requested_by: str | None = None
    requested_to: str | None = None
    requested_at: datetime | None = None

