import { portfolio } from './portfolio';
import {
  HealthStatus,
  ReadyStatus,
  Incident,
  IncidentListResponse,
  IncidentMetrics,
  Finding,
  IOC,
  Evidence,
  IncidentTechnique,
  AttackGraphResponse,
  ResponseAction,
  ComplianceAssessment,
  Report,
  TimelineEvent,
  VerifyChainResponse,
  AuditLog,
  KnowledgeItem,
  ScenarioMetadata,
  STIXSummaryResponse,
  AIStatusResponse,
  User,
  LoginResponse,
  PendingApprovalSummary,
  PublicDemoSnapshot,
  ScenarioWorkbenchResponse,
  ArchiveIncidentPayload,
} from '../types';

export type {
  ScenarioMetadata,
  STIXSummaryResponse,
  AIStatusResponse,
  User,
  LoginResponse,
  PendingApprovalSummary,
  IncidentMetrics,
  PublicDemoSnapshot,
  ScenarioWorkbenchResponse,
  ArchiveIncidentPayload,
};


const rawApiUrl = (import.meta.env.VITE_API_URL as string | undefined)?.trim();
export const API_BASE = rawApiUrl
  ? (rawApiUrl.endsWith('/api/v1') ? rawApiUrl : `${rawApiUrl.replace(/\/$/, '')}/api/v1`)
  : '/api/v1';

export function getAuthHeaders(): Record<string, string> {
  const token = sessionStorage.getItem('packetpatrol_token');
  if (token) {
    return { Authorization: `Bearer ${token}` };
  }
  return {};
}

async function handleResponse<T>(res: Response): Promise<T> {
  if (res.status === 401) {
    sessionStorage.removeItem('packetpatrol_token');
    sessionStorage.removeItem('packetpatrol_user');
    localStorage.removeItem('packetpatrol_token');
    localStorage.removeItem('packetpatrol_user');
    if (window.location.pathname !== '/login' && window.location.pathname !== '/' && window.location.pathname !== '/demo') {
      window.location.href = '/login?expired=true';
    }
    throw new Error('Session expired or unauthorized. Please sign in again.');
  }
  if (!res.ok) {
    let errorDetail = `${res.status} ${res.statusText}`;
    try {
      const errJson = await res.json();
      errorDetail = errJson.detail || errorDetail;
    } catch {
      // fallback
    }
    throw new Error(errorDetail);
  }
  return res.json();
}

// Health & System
export async function fetchHealth(): Promise<HealthStatus> {
  const res = await fetch(`${API_BASE}/health`);
  return handleResponse<HealthStatus>(res);
}

export async function fetchReady(): Promise<ReadyStatus> {
  const res = await fetch(`${API_BASE}/ready`);
  return handleResponse<ReadyStatus>(res);
}

// Incidents
export async function fetchIncidents(params?: {
  skip?: number;
  limit?: number;
  status?: string;
  severity?: string;
  owner?: string;
  assigned_user_id?: string;
  archived?: boolean;
  case_view?: string;
}): Promise<IncidentListResponse> {
  const searchParams = new URLSearchParams();
  if (params?.skip !== undefined) searchParams.set('skip', String(params.skip));
  if (params?.limit !== undefined) searchParams.set('limit', String(params.limit));
  if (params?.status) searchParams.set('status', params.status);
  if (params?.severity) searchParams.set('severity', params.severity);
  if (params?.owner) searchParams.set('owner', params.owner);
  if (params?.assigned_user_id) searchParams.set('assigned_user_id', params.assigned_user_id);
  if (params?.archived !== undefined) searchParams.set('archived', String(params.archived));
  if (params?.case_view) searchParams.set('case_view', params.case_view);

  const query = searchParams.toString() ? `?${searchParams.toString()}` : '';
  const res = await fetch(`${API_BASE}/incidents${query}`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<IncidentListResponse>(res);
}

export async function fetchIncidentMetrics(params?: {
  owner?: string;
  assigned_user_id?: string;
}): Promise<IncidentMetrics> {
  const searchParams = new URLSearchParams();
  if (params?.owner) searchParams.set('owner', params.owner);
  if (params?.assigned_user_id) searchParams.set('assigned_user_id', params.assigned_user_id);
  const query = searchParams.toString() ? `?${searchParams.toString()}` : '';
  const res = await fetch(`${API_BASE}/incidents/metrics${query}`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<IncidentMetrics>(res);
}

export async function archiveIncident(incidentId: string, payload: ArchiveIncidentPayload): Promise<Incident> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/archive`, {
    method: 'POST',
    headers: {
      ...getAuthHeaders(),
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });
  return handleResponse<Incident>(res);
}

export async function unarchiveIncident(incidentId: string): Promise<Incident> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/unarchive`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<Incident>(res);
}

export async function downloadReportPdf(reportId: string, filename = `report-${reportId}.pdf`): Promise<void> {
  const res = await fetch(`${API_BASE}/reports/${reportId}/download`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) {
    let errorDetail = `${res.status} ${res.statusText}`;
    try {
      const errJson = await res.json();
      errorDetail = errJson.detail || errorDetail;
    } catch {}
    throw new Error(errorDetail);
  }
  const blob = await res.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.URL.revokeObjectURL(url);
}

export async function downloadSTIXBundle(incidentId: string, filename = `incident-${incidentId}-stix2.1.json`): Promise<void> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/export/stix`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) {
    let errorDetail = `${res.status} ${res.statusText}`;
    try {
      const errJson = await res.json();
      errorDetail = errJson.detail || errorDetail;
    } catch {}
    throw new Error(errorDetail);
  }
  const blob = await res.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.URL.revokeObjectURL(url);
}

export async function fetchAnalystsWorkload(): Promise<Array<{
  id: string;
  username: string;
  full_name: string;
  email: string;
  role: string;
  incident_count: number;
  active_incident_count: number;
}>> {
  const res = await fetch(`${API_BASE}/incidents/analysts`, {
    headers: getAuthHeaders(),
  });
  return handleResponse(res);
}

export async function fetchIncident(id: string): Promise<Incident> {
  const res = await fetch(`${API_BASE}/incidents/${id}`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<Incident>(res);
}

export async function createIncident(data: {
  title?: string;
  description?: string;
  raw_input: string | Record<string, any>;
  incident_type?: string;
  severity?: string;
  owner?: string;
  awareness_timestamp?: string;
}): Promise<Incident> {
  const res = await fetch(`${API_BASE}/incidents`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(data),
  });
  return handleResponse<Incident>(res);
}

export async function updateIncident(
  id: string,
  data: {
    title?: string;
    description?: string;
    status?: string;
    severity?: string;
    challenge_nist_phase?: string;
    owner?: string;
  }
): Promise<Incident> {
  const res = await fetch(`${API_BASE}/incidents/${id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(data),
  });
  return handleResponse<Incident>(res);
}

export async function reassignIncident(incidentId: string, owner: string): Promise<Incident> {
  return updateIncident(incidentId, { owner });
}

// Triage & Investigation Workflows
export async function analyzeIncident(id: string): Promise<Incident> {
  const res = await fetch(`${API_BASE}/incidents/${id}/analyze`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<Incident>(res);
}

export async function investigateIncident(id: string): Promise<Incident> {
  const res = await fetch(`${API_BASE}/incidents/${id}/investigate`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<Incident>(res);
}

// Sub-resources
export async function fetchFindings(incidentId: string): Promise<Finding[]> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/findings`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<Finding[]>(res);
}

export async function fetchIOCs(incidentId: string): Promise<IOC[]> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/iocs`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<IOC[]>(res);
}

export async function fetchIncidentTechniques(incidentId: string): Promise<IncidentTechnique[]> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/techniques`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<IncidentTechnique[]>(res);
}

export async function mapIncidentTechnique(
  incidentId: string,
  data: { technique_id: string; confidence?: string; rationale?: string }
): Promise<IncidentTechnique> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/techniques`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(data),
  });
  return handleResponse<IncidentTechnique>(res);
}

export async function fetchAttackGraph(incidentId: string): Promise<AttackGraphResponse> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/attack-graph`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<AttackGraphResponse>(res);
}

// Timeline & Hash Chain
export async function fetchTimeline(incidentId: string): Promise<TimelineEvent[]> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/timeline`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<TimelineEvent[]>(res);
}

export async function verifyHashChain(incidentId: string): Promise<VerifyChainResponse> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/verify-chain`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<VerifyChainResponse>(res);
}

export async function tamperHashChain(incidentId: string): Promise<{
  status: string;
  incident_id: string;
  tampered_sequence: number;
  message: string;
}> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/timeline/tamper`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<{
    status: string;
    incident_id: string;
    tampered_sequence: number;
    message: string;
  }>(res);
}

export async function repairHashChain(incidentId: string): Promise<{
  status: string;
  incident_id: string;
  repaired_blocks: number;
  message: string;
}> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/timeline/repair`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<{
    status: string;
    incident_id: string;
    repaired_blocks: number;
    message: string;
  }>(res);
}

// Forensic Evidence
export async function fetchEvidence(incidentId: string): Promise<Evidence[]> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/evidence`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<Evidence[]>(res);
}

export async function uploadEvidence(
  incidentId: string,
  file: File,
  metadata?: {
    file_type?: string;
    description?: string;
    source?: string;
    collector?: string;
  }
): Promise<Evidence> {
  const formData = new FormData();
  formData.append('file', file);
  if (metadata?.file_type) formData.append('file_type', metadata.file_type);
  if (metadata?.description) formData.append('description', metadata.description);
  if (metadata?.source) formData.append('source', metadata.source);
  if (metadata?.collector) formData.append('collector', metadata.collector);

  const res = await fetch(`${API_BASE}/incidents/${incidentId}/evidence`, {
    method: 'POST',
    headers: getAuthHeaders(),
    body: formData,
  });
  return handleResponse<Evidence>(res);
}

// Response Actions & Simulated Infrastructure Containment
export async function fetchResponseActions(incidentId: string): Promise<ResponseAction[]> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/response-actions`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<ResponseAction[]>(res);
}

export async function requestActionApproval(
  incidentId: string,
  actionId: string,
  requestedTo?: string
): Promise<ResponseAction> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/response-actions/${actionId}/request-approval`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: requestedTo ? JSON.stringify({ requested_to: requestedTo }) : undefined,
  });
  return handleResponse<ResponseAction>(res);
}

export async function approveResponseAction(
  incidentId: string,
  actionId: string,
  decision?: { comment?: string }
): Promise<ResponseAction> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/response-actions/${actionId}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(decision || { comment: 'Authorized in accordance with incident response SOP.' }),
  });
  return handleResponse<ResponseAction>(res);
}

export async function rejectResponseAction(
  incidentId: string,
  actionId: string,
  decision?: { comment?: string }
): Promise<ResponseAction> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/response-actions/${actionId}/reject`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(decision || { comment: 'Rejected containment action.' }),
  });
  return handleResponse<ResponseAction>(res);
}

export async function fetchPendingApprovals(): Promise<PendingApprovalSummary[]> {
  const res = await fetch(`${API_BASE}/incidents/pending-approvals`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<PendingApprovalSummary[]>(res);
}

// Compliance & 72-Hour Clock
export async function fetchCompliance(incidentId: string): Promise<ComplianceAssessment[]> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/compliance`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<ComplianceAssessment[]>(res);
}

export async function assessCompliance(
  incidentId: string,
  data: {
    jurisdiction?: string;
    organization_role?: string;
    personal_data_involvement: boolean;
    breach_confirmation: boolean;
    risk_to_individuals: string;
    awareness_timestamp?: string;
    notes?: string;
    reviewer?: string;
  }
): Promise<ComplianceAssessment> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/compliance/assess`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(data),
  });
  return handleResponse<ComplianceAssessment>(res);
}

export async function updateAwarenessTimestamp(
  incidentId: string,
  data: {
    new_awareness_timestamp: string;
    reason: string;
    actor?: string;
  }
): Promise<ComplianceAssessment> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/compliance/awareness-timestamp`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(data),
  });
  return handleResponse<ComplianceAssessment>(res);
}

export async function updateReviewStatus(
  incidentId: string,
  data: {
    review_status: string;
    notes?: string;
    reviewer?: string;
  }
): Promise<ComplianceAssessment> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/compliance/review`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(data),
  });
  return handleResponse<ComplianceAssessment>(res);
}

// Reports & PDF
export async function generateReport(
  incidentId: string,
  data?: {
    title?: string;
    report_type?: string;
    report_version?: string;
    actor?: string;
  }
): Promise<Report> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/reports`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(data || {}),
  });
  return handleResponse<Report>(res);
}

export async function fetchReports(incidentId: string): Promise<Report[]> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/reports`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<Report[]>(res);
}

export function getReportDownloadUrl(reportId: string): string {
  return `${API_BASE}/reports/${reportId}/download`;
}

// Knowledge & Audit
export async function fetchKnowledge(query?: string): Promise<KnowledgeItem[]> {
  const searchParams = new URLSearchParams();
  if (query) searchParams.set('q', query);
  const qStr = searchParams.toString() ? `?${searchParams.toString()}` : '';
  const res = await fetch(`${API_BASE}/knowledge${qStr}`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<KnowledgeItem[]>(res);
}

export async function fetchAuditLogs(limit: number = 50): Promise<AuditLog[]> {
  const res = await fetch(`${API_BASE}/audit/logs?limit=${limit}`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<AuditLog[]>(res);
}

// Scenarios & Demo
export async function fetchScenarios(): Promise<ScenarioMetadata[]> {
  const res = await fetch(`${API_BASE}/scenarios`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<ScenarioMetadata[]>(res);
}

export async function fetchScenarioPreview(scenarioId: string): Promise<ScenarioWorkbenchResponse> {
  const res = await fetch(`${API_BASE}/scenarios/${scenarioId}/preview`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<ScenarioWorkbenchResponse>(res);
}

export async function simulateScenarioTriage(scenarioId: string): Promise<any> {
  const res = await fetch(`${API_BASE}/scenarios/${scenarioId}/triage`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<any>(res);
}

export async function simulateScenarioInvestigate(scenarioId: string): Promise<any> {
  const res = await fetch(`${API_BASE}/scenarios/${scenarioId}/investigate`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<any>(res);
}

export async function loadScenario(scenarioId: string): Promise<ScenarioWorkbenchResponse> {
  const res = await fetch(`${API_BASE}/scenarios/${scenarioId}/load`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<ScenarioWorkbenchResponse>(res);
}

export async function loadFlagshipDemo(): Promise<ScenarioWorkbenchResponse> {
  const res = await fetch(`${API_BASE}/scenarios/demo`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  return handleResponse<ScenarioWorkbenchResponse>(res);
}

export async function fetchPublicDemo(): Promise<PublicDemoSnapshot> {
  if (portfolio) {
    const { default: snapshot } = await import('./public-demo.json');
    return snapshot as unknown as PublicDemoSnapshot;
  }
  const res = await fetch(`${API_BASE}/scenarios/public-demo`);
  return handleResponse<PublicDemoSnapshot>(res);
}


// OASIS STIX 2.1 Threat Intel
export function getSTIXExportUrl(incidentId: string): string {
  return `${API_BASE}/incidents/${incidentId}/export/stix`;
}

export async function fetchSTIXBundle(incidentId: string): Promise<any> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/export/stix`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<any>(res);
}

export async function fetchSTIXSummary(incidentId: string): Promise<STIXSummaryResponse> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/stix-summary`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<STIXSummaryResponse>(res);
}

// AI Status & Resilience Outage Simulation
export async function fetchAIStatus(): Promise<AIStatusResponse> {
  const res = await fetch(`${API_BASE}/ai/status`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<AIStatusResponse>(res);
}

export async function simulateAIOutage(enabled: boolean): Promise<AIStatusResponse> {
  const res = await fetch(`${API_BASE}/ai/simulate-outage`, {
    method: 'POST',
    headers: {
      ...getAuthHeaders(),
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ enabled }),
  });
  return handleResponse<AIStatusResponse>(res);
}

// Authentication & Universal 2-Role RBAC
export async function fetchUsers(): Promise<User[]> {
  const res = await fetch(`${API_BASE}/auth/users`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<User[]>(res);
}

export async function loginUser(username: string, password: string): Promise<LoginResponse> {
  const res = await fetch(`${API_BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  if (res.status === 401) throw new Error('Invalid username or password.');
  return handleResponse<LoginResponse>(res);
}

export async function logoutUser(): Promise<{ status: string; message: string }> {
  try {
    const res = await fetch(`${API_BASE}/auth/logout`, {
      method: 'POST',
      headers: getAuthHeaders(),
    });
    return await handleResponse<{ status: string; message: string }>(res);
  } catch {
    return { status: 'success', message: 'Logged out' };
  }
}


export async function fetchCurrentUser(): Promise<User> {
  const res = await fetch(`${API_BASE}/auth/me`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<User>(res);
}

export async function changePassword(currentPassword: string, newPassword: string): Promise<User> {
  const res = await fetch(`${API_BASE}/auth/change-password`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...getAuthHeaders(),
    },
    body: JSON.stringify({
      current_password: currentPassword,
      new_password: newPassword,
    }),
  });
  return handleResponse<User>(res);
}

export async function provisionOperator(data: {
  username: string;
  full_name: string;
  email: string;
  role: 'ANALYST' | 'LEAD';
  password: string;
}): Promise<User> {
  const res = await fetch(`${API_BASE}/auth/users`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...getAuthHeaders(),
    },
    body: JSON.stringify(data),
  });
  return handleResponse<User>(res);
}

export async function deactivateOperator(userId: string): Promise<{ status: string; message: string }> {
  const res = await fetch(`${API_BASE}/auth/users/${userId}`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
  });
  return handleResponse<{ status: string; message: string }>(res);
}

export async function fetchLeads(): Promise<User[]> {
  const res = await fetch(`${API_BASE}/auth/leads`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<User[]>(res);
}

