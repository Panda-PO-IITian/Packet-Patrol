export interface HealthStatus {
  status: string;
  service: string;
  version: string;
  environment: string;
  timestamp: string;
  ai_provider: string;
  ai_model?: string;
}

export interface ReadyStatus {
  status: string;
  service: string;
  database: string;
  storage: string;
  timestamp: string;
}

export type IncidentSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type IncidentStatus =
  | 'NEW'
  | 'ANALYZING'
  | 'INVESTIGATING'
  | 'RESPONSE_PLANNING'
  | 'CONTAINMENT'
  | 'CONTAINED'
  | 'RECOVERY'
  | 'POST_INCIDENT'
  | 'CLOSED';

export type ArchiveReasonCategory =
  | 'DUPLICATE'
  | 'CREATED_BY_MISTAKE'
  | 'FALSE_POSITIVE'
  | 'MERGED_INTO_ANOTHER_CASE'
  | 'ADMINISTRATIVE_CLEANUP'
  | 'OTHER';

export interface ArchiveIncidentPayload {
  reason_category: ArchiveReasonCategory;
  reason_detail?: string;
}

export type NISTPhase = 'PREPARATION' | 'DETECTION_AND_ANALYSIS' | 'CONTAINMENT_ERADICATION_RECOVERY' | 'POST_INCIDENT_ACTIVITY';

export interface IncidentMetrics {
  total: number;
  active: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  contained: number;
  closed: number;
  archived: number;
}

export interface IncidentListItem {
  id: string;
  title: string;
  incident_type: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  challenge_nist_phase: NISTPhase;
  awareness_timestamp: string;
  owner?: string | null;
  assigned_user_id?: string | null;
  is_archived?: boolean;
  archived_at?: string | null;
  archived_by?: string | null;
  archive_reason?: string | null;
  archive_reason_detail?: string | null;
  severity_score?: number | null;
  severity_confidence?: string | null;
  severity_rationale?: string | null;
  scenario_key?: string | null;
  created_at: string;
  updated_at: string;
}

export interface IncidentListResponse {
  items: IncidentListItem[];
  total: number;
  skip: number;
  limit: number;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  raw_input: string;
  incident_type: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  challenge_nist_phase: NISTPhase;
  awareness_timestamp: string;
  owner?: string | null;
  assigned_user_id?: string | null;
  is_archived?: boolean;
  archived_at?: string | null;
  archived_by?: string | null;
  archive_reason?: string | null;
  archive_reason_detail?: string | null;
  severity_score?: number | null;
  severity_confidence?: string | null;
  severity_factors?: any;
  severity_rationale?: string | null;
  severity_assessed_at?: string | null;
  severity_assessment_version?: string | null;
  scenario_key?: string | null;
  created_at: string;
  updated_at: string;
}

export interface Finding {
  id: string;
  incident_id: string;
  finding_type: string;
  category: string;
  title: string;
  description: string;
  confidence: number;
  source_reference: string;
  created_at: string;
}

export interface IOC {
  id: string;
  incident_id: string;
  ioc_type: string;
  value: string;
  context: string;
  is_malicious: boolean;
  created_at: string;
}

export interface Evidence {
  id: string;
  incident_id: string;
  filename: string;
  file_type?: string;
  type?: string;
  description: string;
  source: string;
  collector?: string;
  collected_by?: string;
  file_size?: number;
  size?: number;
  sha256: string;
  storage_reference: string;
  integrity_status: string;
  created_at: string;
}

export interface AttackTechnique {
  id: string;
  technique_id: string;
  name: string;
  tactic: string;
  subtechnique_of?: string | null;
  url: string;
  version: string;
  source: string;
  created_at: string;
}

export interface IncidentTechnique {
  id: string;
  incident_id: string;
  technique_id: string;
  confidence: string;
  rationale: string;
  technique?: AttackTechnique;
  created_at: string;
}

export interface AttackGraphNodePosition {
  x: number;
  y: number;
}

export interface AttackGraphNodeData {
  label: string;
  sublabel?: string;
  badge?: string;
  step_type?: string;
  technique_id?: string;
  technique?: string;
  tactic?: string;
  evidence_ref?: string;
  asset?: string;
  timestamp?: string;
  status?: string;
  is_direct_evidence?: boolean;
  evidence_type?: string;
  details?: string;
}

export interface AttackGraphNode {
  id: string;
  type: string;
  position: AttackGraphNodePosition;
  data: AttackGraphNodeData;
}

export interface AttackGraphEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  animated?: boolean;
  style?: Record<string, any>;
  data?: {
    relationship_type: 'DIRECT_EVIDENCE' | 'DERIVED_RELATIONSHIP';
  };
}

export interface AttackGraphResponse {
  incident_id: string;
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  attack_path_summary: string;
}

export interface ResponseAction {
  id: string;
  incident_id: string;
  action?: string;
  action_type?: string;
  target_resource?: string;
  description?: string;
  status: 'PENDING' | 'PENDING_APPROVAL' | 'APPROVED' | 'REJECTED' | 'SIMULATED_EXECUTED';
  approval_required: boolean;
  approved_by?: string | null;
  approved_at?: string | null;
  requested_by?: string | null;
  requested_to?: string | null;
  requested_at?: string | null;
  execution_result?: string | null;
  risk_level?: string;
  confidence_score?: number;
  confidence?: number;
  safety_disclaimer: string;
  why?: string;
  evidence?: string;
  inference?: string;
  risk?: string;
  nist_phase?: string;
  attack_technique?: string;
  source?: string;
  source_reference?: string;
  priority?: string | number;
  created_at: string;
}

export interface PendingApprovalSummary {
  action_id: string;
  incident_id: string;
  incident_title: string;
  incident_severity: string;
  incident_owner?: string | null;
  action: string;
  why?: string;
  risk?: string;
  priority?: string | number;
  requested_by?: string | null;
  requested_to?: string | null;
  requested_at?: string | null;
}

export interface ComplianceAssessment {
  id: string;
  incident_id: string;
  framework: string;
  jurisdiction: string;
  organization_role: string;
  personal_data_involvement: boolean;
  breach_confirmation: boolean;
  risk_to_individuals: string;
  requires_notification: boolean;
  rationale: string;
  reason: string;
  awareness_timestamp: string;
  deadline_timestamp: string;
  regulatory_authority: string;
  status: string;
  clock_status?: string | null;
  clock_hours_remaining?: number | null;
  time_remaining?: number | null;
  time_remaining_formatted?: string | null;
  required_action?: string | null;
  review_status: 'PENDING_REVIEW' | 'IN_REVIEW' | 'COMPLETED';
  notes?: string | null;
  reviewer?: string | null;
  legal_disclaimer: string;
  created_at: string;
  updated_at: string;
}

export interface Report {
  id: string;
  incident_id: string;
  title: string;
  report_type: string;
  report_version: string;
  file_path: string;
  sha256: string;
  generated_by: string;
  generated_at: string;
  verification_seal: string;
  download_url?: string;
  created_at: string;
}

export interface TimelineEvent {
  id: string;
  incident_id?: string;
  sequence_number: number;
  timestamp?: string;
  event_timestamp?: string;
  event_type: string;
  action?: string;
  actor?: string;
  description: string;
  object_id?: string | null;
  canonical_payload: string;
  previous_hash: string;
  current_hash: string;
  created_at?: string;
}

export interface VerifyChainResponse {
  incident_id: string;
  result: 'VALID' | 'INTEGRITY CHECK FAILED';
  valid: boolean;
  is_valid: boolean;
  total_events: number;
  verified_event_count: number;
  broken_at_sequence?: number | null;
  algorithm: string;
  message: string;
}

export interface AuditLog {
  id: string;
  entity_type: string;
  entity_id: string;
  action: string;
  performed_by: string;
  details: string;
  timestamp: string;
}

export interface KnowledgeItem {
  id: string;
  title: string;
  framework: string;
  category: string;
  content: string;
  source_id?: string;
  document_id?: string;
  chunk_id?: string;
  version?: string;
  section?: string;
  score?: number;
}

export interface ScenarioMetadata {
  id: string;
  scenario_key?: string;
  title: string;
  category: string;
  severity: string;
  incident_type: string;
  threat_vector: string;
  description: string;
  mitre_techniques: string[];
  triggers_gdpr: boolean;
  recommended_action: string;
}

export interface STIXSummaryResponse {
  incident_id: string;
  bundle_id: string;
  spec_version: string;
  total_objects: number;
  indicator_count: number;
  attack_pattern_count: number;
  observed_data_count: number;
  action_count: number;
  relationship_count: number;
}

export interface AIStatusResponse {
  provider: string;
  model: string;
  display_mode: string;
  gemini_configured: boolean;
  azure_configured: boolean;
  is_available: boolean;
  fallback_supported: boolean;
  fallback_engaged: boolean;
  fallback_count: number;
  last_fallback_reason?: string | null;
  circuit_breaker_active: boolean;
}

export type UserRole = 'ANALYST' | 'LEAD';

export interface User {
  id: string;
  username: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  must_change_password?: boolean;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  user: User;
}

export interface PublicDemoSnapshot {
  id: string;
  scenario_key?: string;
  title: string;
  category?: string;
  description: string;
  raw_input: string;
  incident_type: string;
  threat_vector?: string;
  recommended_action?: string;
  triggers_gdpr?: boolean;
  severity: IncidentSeverity;
  severity_score: number;
  severity_confidence: string;
  severity_rationale: string;
  severity_factors: Array<{
    factor_id: string;
    name: string;
    weight: number;
    matched_keywords: string[];
    description: string;
  }>;
  status: IncidentStatus | 'SIMULATION';
  challenge_nist_phase: NISTPhase | string;
  owner: string;
  awareness_timestamp: string;
  deadline_timestamp: string;
  is_archived: boolean;
  is_demo: boolean;
  read_only: boolean;
  simulation_disclaimer: string;
  triage: {
    executive_summary: string;
    threat_vector: string;
    recommended_strategy: string;
    confidence?: number;
    evidence?: string[];
    inferences?: string[];
    recommendations?: string[];
  };
  findings: Array<{
    id: string;
    title: string;
    description: string;
    severity: string;
    confidence: string;
    category: string;
    source_reference?: string;
  }>;
  iocs: Array<{
    id: string;
    ioc_type: string;
    value: string;
    confidence: string;
    context: string;
  }>;
  techniques: Array<{
    technique_id: string;
    name: string;
    tactic: string;
    confidence: string;
    rationale: string;
  }>;
  attack_graph: {
    nodes: Array<{ id: string; type: string; label: string }>;
    edges: Array<{ source: string; target: string; label: string }>;
  };
  timeline: Array<{
    sequence_number: number;
    event_type: string;
    action: string;
    actor: string;
    timestamp: string;
    block_hash: string;
    description: string;
    is_simulated?: boolean;
  }>;
  evidence: Array<{
    id: string;
    filename: string;
    file_type: string;
    size_bytes: number;
    sha256: string;
    description: string;
    collector: string;
    collected_at: string;
    excerpt?: string;
    is_simulated?: boolean;
    storage_status?: string;
  }>;
  compliance: {
    framework: string;
    jurisdiction: string;
    organization_role: string;
    personal_data_involvement: boolean;
    breach_confirmation: boolean;
    risk_to_individuals: string;
    requires_notification: boolean;
    awareness_timestamp: string;
    deadline_timestamp: string;
    regulatory_authority: string;
    status: string;
    clock_hours_remaining: number;
    required_action: string;
    legal_disclaimer: string;
  };
  response_actions: Array<{
    id: string;
    action?: string;
    action_type: string;
    target: string;
    status: string;
    description?: string;
    why?: string;
    evidence?: string;
    inference?: string;
    risk?: string;
    priority?: string;
    nist_phase?: string;
    attack_technique?: string;
    confidence?: string;
    approval_required?: boolean;
    safety_disclaimer?: string;
    is_simulated: boolean;
  }>;
  report_available: boolean;
}

export type ScenarioWorkbenchResponse = PublicDemoSnapshot;


