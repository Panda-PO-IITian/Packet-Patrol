"""Pydantic schemas for AI Orchestrator capabilities with strict evidence verification."""

from enum import StrEnum

from pydantic import BaseModel, Field, model_validator


class ConfidenceLevel(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingItem(BaseModel):
    """
    Every finding must explicitly separate confirmed ground-truth EVIDENCE
    from probabilistic INFERENCE and recommended action RECOMMENDATION.
    """

    category: str = Field(
        ..., description="Classification category (e.g. INITIAL_ACCESS, DATA_EXPOSURE)"
    )
    title: str = Field(..., description="Concise finding headline")
    evidence: str = Field(
        ..., description="Confirmed ground truth from ingested logs and raw telemetry"
    )
    inference: str = Field(
        ..., description="Analytical deduction, attribution hypothesis, or assessment"
    )
    recommendation: str = Field(..., description="Actionable response or verification step")
    confidence: ConfidenceLevel = Field(
        default=ConfidenceLevel.MEDIUM, description="Confidence in this finding"
    )
    is_supported: bool = Field(
        default=True, description="Whether sufficient evidence supports this finding"
    )
    verification_note: str | None = Field(
        default=None,
        description="Required when evidence is insufficient: 'Insufficient evidence — analyst verification required.'",
    )

    @model_validator(mode="after")
    def validate_evidence_support(self) -> "FindingItem":
        # Rule: When unsupported or evidence is sparse, must flag verification required
        if not self.is_supported or "insufficient" in self.evidence.lower():
            if not self.verification_note:
                self.verification_note = "Insufficient evidence — analyst verification required."
        return self


class TriageResult(BaseModel):
    """Structured Pydantic output for AI Incident Triage capability."""

    incident_type: str = Field(
        ..., description="Classified incident type (e.g. CREDENTIAL_COMPROMISE, RANSOMWARE)"
    )
    severity: str = Field(..., description="Estimated severity: LOW, MEDIUM, HIGH, CRITICAL")
    confidence: ConfidenceLevel = Field(
        ..., description="Overall triage confidence: HIGH, MEDIUM, LOW"
    )
    summary: str = Field(..., description="Executive triage summary")
    affected_assets: list[str] = Field(
        default_factory=list, description="Hostnames, IP ranges, or core enterprise systems"
    )
    identities: list[str] = Field(
        default_factory=list, description="Usernames, service accounts, or customer IDs"
    )
    ips: list[str] = Field(default_factory=list, description="Extracted IPv4/IPv6 addresses")
    domains: list[str] = Field(default_factory=list, description="Extracted domain names / FQDNs")
    hashes: list[str] = Field(
        default_factory=list, description="Cryptographic file hashes observed"
    )
    suspicious_behavior: list[str] = Field(
        default_factory=list, description="Observed behavioral red flags"
    )
    possible_data_exposure: bool = Field(
        default=False, description="Whether sensitive data exposure is suspected"
    )
    data_exposure_details: str | None = Field(None, description="Details of potential data exposed")
    possible_personal_data: bool = Field(
        default=False, description="Whether personal customer data / PII is involved"
    )
    personal_data_details: str | None = Field(
        None, description="Details regarding personal customer data"
    )
    hypotheses: list[str] = Field(
        default_factory=list, description="Plausible attack vectors and threat actor goals"
    )
    missing_information: list[str] = Field(
        default_factory=list, description="Gaps in telemetry requiring analyst query"
    )
    next_action_candidates: list[str] = Field(
        default_factory=list, description="Immediate responder actions recommended"
    )
    attack_candidates: list[str] = Field(
        default_factory=list, description="Candidate MITRE ATT&CK technique IDs"
    )
    findings: list[FindingItem] = Field(
        default_factory=list, description="Structured findings distinguishing evidence vs inference"
    )
    display_mode: str = Field(
        default="DEMO ANALYSIS MODE", description="DEMO ANALYSIS MODE or GEMINI AI MODE"
    )


class TechniqueMappingItem(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    confidence: ConfidenceLevel
    evidence: str
    rationale: str


class InvestigationResult(BaseModel):
    """Structured Pydantic output for AI Deep Investigation capability."""

    summary: str
    attack_mappings: list[TechniqueMappingItem] = Field(default_factory=list)
    findings: list[FindingItem] = Field(default_factory=list)
    blast_radius_assets: list[str] = Field(default_factory=list)
    timeline_summary: str = Field(default="")
    display_mode: str = Field(default="DEMO ANALYSIS MODE")


class ResponseActionItem(BaseModel):
    action: str
    why: str
    evidence: str
    inference: str
    risk: str
    priority: int = Field(default=2, ge=1, le=4)
    nist_phase: str
    attack_technique: str | None = None
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    approval_required: bool = True
    safety_disclaimer: str = "SIMULATED ACTION — No production system was modified."


class ResponsePlanningResult(BaseModel):
    """Structured Pydantic output for AI Response Planning capability."""

    summary: str
    actions: list[ResponseActionItem] = Field(default_factory=list)
    safety_disclaimer: str = "SIMULATED ACTION — No production system was modified."
    display_mode: str = Field(default="DEMO ANALYSIS MODE")


class ReportDraftingResult(BaseModel):
    """Structured Pydantic output for AI Report Drafting capability."""

    title: str
    executive_summary: str
    technical_analysis: str
    nist_phase_summary: str
    compliance_statement: str
    timeline_summary: str
    lessons_learned: str
    display_mode: str = Field(default="DEMO ANALYSIS MODE")


class AIStatusResponse(BaseModel):
    """AI Provider runtime status response."""

    provider: str
    model: str
    display_mode: str  # "DEMO ANALYSIS MODE" or "GEMINI AI MODE"
    gemini_configured: bool = False
    azure_configured: bool = False
    is_available: bool = True
    fallback_supported: bool = True
    fallback_engaged: bool = False
    fallback_count: int = 0
    last_fallback_reason: str | None = None
    circuit_breaker_active: bool = False
