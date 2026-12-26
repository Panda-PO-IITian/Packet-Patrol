"""Pydantic schemas for stateless scenario simulations and workbench previews."""

from typing import Any

from pydantic import BaseModel, Field


class ScenarioMetadata(BaseModel):
    id: str
    scenario_key: str
    title: str
    category: str
    severity: str
    incident_type: str
    elapsed_minutes: int = 15
    threat_vector: str
    description: str
    mitre_techniques: list[str] = Field(default_factory=list)
    triggers_gdpr: bool = False
    recommended_action: str
    evidence_filename: str = "capture.log"
    evidence_type: str = "LOG"
    evidence_description: str = "Synthetic log capture"
    raw_input: str = ""


class SimulatedTriage(BaseModel):
    executive_summary: str
    threat_vector: str
    recommended_strategy: str
    confidence: float = 0.95
    evidence: list[str] = Field(default_factory=list)
    inferences: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)


class SimulatedFinding(BaseModel):
    id: str
    title: str
    description: str
    severity: str
    confidence: str = "HIGH"
    category: str
    source_reference: str = "Synthetic Scenario Ingestion"


class SimulatedIOC(BaseModel):
    id: str
    ioc_type: str
    value: str
    confidence: str = "HIGH"
    context: str


class SimulatedTechnique(BaseModel):
    technique_id: str
    name: str
    tactic: str
    confidence: str = "HIGH"
    rationale: str


class SimulatedAttackGraphNode(BaseModel):
    id: str
    type: str
    label: str


class SimulatedAttackGraphEdge(BaseModel):
    source: str
    target: str
    label: str


class SimulatedAttackGraph(BaseModel):
    nodes: list[SimulatedAttackGraphNode] = Field(default_factory=list)
    edges: list[SimulatedAttackGraphEdge] = Field(default_factory=list)


class SimulatedEvidence(BaseModel):
    id: str
    filename: str
    file_type: str
    size_bytes: int
    sha256: str
    description: str
    collector: str = "SOC_SENSOR_SIMULATOR"
    collected_at: str
    excerpt: str = ""
    is_simulated: bool = True
    storage_status: str = "IN_MEMORY_ONLY"


class SimulatedTimelineItem(BaseModel):
    sequence_number: int
    event_type: str
    action: str
    actor: str
    timestamp: str
    block_hash: str
    description: str
    is_simulated: bool = True


class SimulatedCompliance(BaseModel):
    framework: str = "EU_GDPR"
    jurisdiction: str = "EU_GDPR"
    organization_role: str = "CONTROLLER"
    personal_data_involvement: bool = False
    breach_confirmation: bool = False
    risk_to_individuals: str = "LOW"
    requires_notification: bool = False
    awareness_timestamp: str
    deadline_timestamp: str
    regulatory_authority: str = "Data Protection Commission (DPC)"
    status: str = "INTERNAL RESOLUTION"
    clock_hours_remaining: float = 72.0
    required_action: str = ""
    legal_disclaimer: str = (
        "This is an operational compliance aid, not legal advice. "
        "Final legal and regulatory determinations require authorized organizational/legal review."
    )


class SimulatedResponseAction(BaseModel):
    id: str
    action: str
    action_type: str
    target: str
    why: str
    evidence: str
    inference: str
    risk: str = "MEDIUM"
    priority: str = "HIGH"
    nist_phase: str = "CONTAINMENT"
    attack_technique: str = ""
    confidence: str = "HIGH"
    approval_required: bool = True
    safety_disclaimer: str = "SIMULATED ACTION — No production system was modified."
    status: str = "PENDING_APPROVAL"
    is_simulated: bool = True


class ScenarioWorkbenchResponse(BaseModel):
    id: str
    scenario_key: str
    title: str
    category: str
    severity: str
    severity_score: float = 9.0
    severity_confidence: str = "HIGH"
    severity_rationale: str = ""
    severity_factors: list[dict[str, Any]] = Field(default_factory=list)
    incident_type: str
    threat_vector: str
    description: str
    raw_input: str
    recommended_action: str
    triggers_gdpr: bool = False
    status: str = "SIMULATION"
    challenge_nist_phase: str = "DETECTION_AND_ANALYSIS"
    owner: str = "Simulation Workspace"
    awareness_timestamp: str
    deadline_timestamp: str
    is_archived: bool = False
    is_demo: bool = False
    read_only: bool = False
    simulation_disclaimer: str = "SIMULATED ACTION — No production system was modified."
    triage: SimulatedTriage
    findings: list[SimulatedFinding] = Field(default_factory=list)
    iocs: list[SimulatedIOC] = Field(default_factory=list)
    techniques: list[SimulatedTechnique] = Field(default_factory=list)
    attack_graph: SimulatedAttackGraph = Field(default_factory=SimulatedAttackGraph)
    evidence: list[SimulatedEvidence] = Field(default_factory=list)
    timeline: list[SimulatedTimelineItem] = Field(default_factory=list)
    compliance: SimulatedCompliance
    response_actions: list[SimulatedResponseAction] = Field(default_factory=list)
    report_available: bool = True
