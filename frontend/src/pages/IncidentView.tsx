import React, { useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Shield,
  AlertTriangle,
  CheckCircle2,
  FileText,
  Upload,
  Layers,
  HelpCircle,
  Download,
  Terminal,
  Zap,
  Info,
  Wrench,
  Copy,
  Check,
  ChevronDown,
  ChevronUp,
  Lock,
  Activity,
  X,
  Cpu,
  Share2,
  Code2,
  ShieldCheck,
  Clock,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import {
  fetchIncident,
  fetchFindings,
  fetchIOCs,
  fetchIncidentTechniques,
  fetchAttackGraph,
  fetchTimeline,
  verifyHashChain,
  tamperHashChain,
  repairHashChain,
  fetchEvidence,
  uploadEvidence,
  fetchResponseActions,
  approveResponseAction,
  rejectResponseAction,
  requestActionApproval,
  reassignIncident,
  fetchUsers,
  fetchLeads,
  fetchCompliance,
  updateAwarenessTimestamp,
  updateReviewStatus,
  generateReport,
  fetchReports,
  downloadReportPdf,
  downloadSTIXBundle,
  fetchSTIXBundle,
  analyzeIncident,
  investigateIncident,
  updateIncident,
  mapIncidentTechnique,
  fetchSTIXSummary,
  fetchAIStatus,
  archiveIncident,
  unarchiveIncident,
} from '../lib/api';
import { IncidentHeader } from '../components/IncidentHeader';
import { WhyAmISeeingThisModal } from '../components/WhyAmISeeingThisModal';
import { AttackGraph } from '../components/AttackGraph';
import { ArchiveIncidentModal } from '../components/ArchiveIncidentModal';
import { ResponseAction, User, ArchiveIncidentPayload } from '../types';

export const IncidentView: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { user, isLead } = useAuth();
  const toast = useToast();

  const [activeTab, setActiveTab] = useState<
    'overview' | 'analysis' | 'nist' | 'attack' | 'graph' | 'timeline' | 'evidence' | 'response' | 'compliance' | 'report'
  >('overview');

  const [modalAction, setModalAction] = useState<ResponseAction | null>(null);
  const [isWhyModalOpen, setIsWhyModalOpen] = useState(false);
  const [selectedLeadForAction, setSelectedLeadForAction] = useState<Record<string, string>>({});

  // Upload state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileType, setFileType] = useState('LOG');
  const [fileDesc, setFileDesc] = useState('');

  // Awareness timestamp state
  const [newAwarenessTime, setNewAwarenessTime] = useState('');
  const [awarenessReason, setAwarenessReason] = useState('');
  const [isAwarenessModalOpen, setIsAwarenessModalOpen] = useState(false);

  // Manual technique map state
  const [manualTechId, setManualTechId] = useState('');
  const [manualTechRationale, setManualTechRationale] = useState('');

  // Hash chain & Block Explorer state
  const [timelineViewMode, setTimelineViewMode] = useState<'blocks' | 'table'>('blocks');
  const [expandedBlocks, setExpandedBlocks] = useState<Record<number, boolean>>({});
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [tamperMessage, setTamperMessage] = useState<string | null>(null);

  // OASIS STIX 2.1 Preview state
  const [showStixPreview, setShowStixPreview] = useState(false);
  const [stixPreviewJson, setStixPreviewJson] = useState<string | null>(null);
  const [loadingStixPreview, setLoadingStixPreview] = useState(false);

  // Archive Modal & Authenticated Downloads
  const [isArchiveModalOpen, setIsArchiveModalOpen] = useState(false);
  const [downloadingReportId, setDownloadingReportId] = useState<string | null>(null);
  const [downloadingStix, setDownloadingStix] = useState(false);

  // Query incident
  const { data: incident, isLoading: loadingIncident } = useQuery({
    queryKey: ['incident', id],
    queryFn: () => fetchIncident(id!),
    enabled: !!id,
  });

  // Query sub-resources
  const { data: findings } = useQuery({
    queryKey: ['findings', id],
    queryFn: () => fetchFindings(id!),
    enabled: !!id,
  });

  const { data: iocs } = useQuery({
    queryKey: ['iocs', id],
    queryFn: () => fetchIOCs(id!),
    enabled: !!id,
  });

  const { data: techniques } = useQuery({
    queryKey: ['techniques', id],
    queryFn: () => fetchIncidentTechniques(id!),
    enabled: !!id,
  });

  const { data: attackGraph } = useQuery({
    queryKey: ['attack-graph', id],
    queryFn: () => fetchAttackGraph(id!),
    enabled: !!id,
  });

  const { data: timeline } = useQuery({
    queryKey: ['timeline', id],
    queryFn: () => fetchTimeline(id!),
    enabled: !!id,
  });

  const { data: chainVerification, refetch: recheckChain } = useQuery({
    queryKey: ['chain-verification', id],
    queryFn: () => verifyHashChain(id!),
    enabled: !!id,
  });

  const { data: evidenceList, refetch: refetchEvidence } = useQuery({
    queryKey: ['evidence', id],
    queryFn: () => fetchEvidence(id!),
    enabled: !!id,
  });

  const { data: responseActions, refetch: refetchActions } = useQuery({
    queryKey: ['response-actions', id],
    queryFn: () => fetchResponseActions(id!),
    enabled: !!id,
  });

  const { data: complianceList, refetch: refetchCompliance } = useQuery({
    queryKey: ['compliance', id],
    queryFn: () => fetchCompliance(id!),
    enabled: !!id,
    refetchInterval: 15000,
  });

  const { data: reportsList, refetch: refetchReports } = useQuery({
    queryKey: ['reports', id],
    queryFn: () => fetchReports(id!),
    enabled: !!id,
  });

  // Query OASIS STIX 2.1 Threat Intel Bundle Summary
  const { data: stixSummary } = useQuery({
    queryKey: ['stix-summary', id],
    queryFn: () => fetchSTIXSummary(id!),
    enabled: !!id,
  });

  // Query AI Engine Status (AI vs Local)
  const { data: aiStatus } = useQuery({
    queryKey: ['ai-status'],
    queryFn: () => fetchAIStatus(),
    refetchInterval: 5000,
  });

  // Query Active Security Leads for Approval Routing
  const { data: leads = [] } = useQuery<User[]>({
    queryKey: ['leads'],
    queryFn: fetchLeads,
    enabled: !!user,
  });

  const latestCompliance = complianceList && complianceList.length > 0 ? complianceList[complianceList.length - 1] : null;

  // Mutations
  const analyzeMutation = useMutation({
    mutationFn: () => analyzeIncident(id!),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incident', id] });
      queryClient.invalidateQueries({ queryKey: ['findings', id] });
      queryClient.invalidateQueries({ queryKey: ['iocs', id] });
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      queryClient.invalidateQueries({ queryKey: ['stix-summary', id] });
      queryClient.invalidateQueries({ queryKey: ['ai-status'] });
    },
  });

  const investigateMutation = useMutation({
    mutationFn: () => investigateIncident(id!),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incident', id] });
      queryClient.invalidateQueries({ queryKey: ['techniques', id] });
      queryClient.invalidateQueries({ queryKey: ['attack-graph', id] });
      queryClient.invalidateQueries({ queryKey: ['response-actions', id] });
      queryClient.invalidateQueries({ queryKey: ['compliance', id] });
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      queryClient.invalidateQueries({ queryKey: ['stix-summary', id] });
      queryClient.invalidateQueries({ queryKey: ['ai-status'] });
    },
  });

  const approveMutation = useMutation({
    mutationFn: (actionId: string) => approveResponseAction(id!, actionId),
    onSuccess: () => {
      refetchActions();
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      recheckChain();
    },
  });

  const requestApprovalMutation = useMutation({
    mutationFn: ({ actionId, requestedTo }: { actionId: string; requestedTo?: string }) =>
      requestActionApproval(id!, actionId, requestedTo),
    onSuccess: () => {
      refetchActions();
      queryClient.invalidateQueries({ queryKey: ['pending-approvals'] });
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      recheckChain();
    },
    onError: (err: any) => {
      toast.error('Approval Request Failed', err.message || 'Failed to request approval.');
    },
  });

  const reassignMutation = useMutation({
    mutationFn: (newOwner: string) => reassignIncident(id!, newOwner),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incident', id] });
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
    },
    onError: (err: any) => {
      toast.error('Reassignment Failed', err.message || 'Failed to reassign incident.');
    },
  });

  const archiveMutation = useMutation({
    mutationFn: (payload: ArchiveIncidentPayload) => archiveIncident(id!, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incident', id] });
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      queryClient.invalidateQueries({ queryKey: ['incident-metrics'] });
    },
    onError: (err: any) => {
      toast.error('Archive Failed', err.message || 'Failed to archive incident.');
    },
  });

  const unarchiveMutation = useMutation({
    mutationFn: () => unarchiveIncident(id!),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incident', id] });
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      queryClient.invalidateQueries({ queryKey: ['incident-metrics'] });
    },
    onError: (err: any) => {
      toast.error('Unarchive Failed', err.message || 'Failed to unarchive incident.');
    },
  });

  const { data: usersList } = useQuery({
    queryKey: ['users'],
    queryFn: fetchUsers,
    enabled: isLead,
  });
  const activeAnalysts = usersList?.filter((u) => u.role === 'ANALYST' && u.is_active) || [];

  const rejectMutation = useMutation({
    mutationFn: (actionId: string) => rejectResponseAction(id!, actionId),
    onSuccess: () => {
      refetchActions();
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      recheckChain();
    },
  });

  const uploadMutation = useMutation({
    mutationFn: () => {
      if (!selectedFile) throw new Error('No file selected');
      return uploadEvidence(id!, selectedFile, {
        file_type: fileType,
        description: fileDesc || 'Forensic artifact uploaded by SOC analyst',
        collector: user?.username || 'analyst',
      });
    },
    onSuccess: () => {
      setSelectedFile(null);
      setFileDesc('');
      refetchEvidence();
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      recheckChain();
    },
    onError: (err: any) => {
      toast.error('Upload Failed', err.message || 'Evidence upload failed.');
    },
  });

  const reportMutation = useMutation({
    mutationFn: () =>
      generateReport(id!, {
        title: `Incident Response Audit Dossier: ${incident?.title}`,
        report_type: 'FULL_AUDIT',
        report_version: '1.0',
        actor: user?.username || 'analyst',
      }),
    onSuccess: () => {
      refetchReports();
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      recheckChain();
    },
    onError: (err: any) => {
      toast.error('Report Generation Failed', err.message || 'Report generation failed.');
    },
  });

  const awarenessMutation = useMutation({
    mutationFn: () => {
      if (!awarenessReason.trim()) throw new Error('Reason is mandatory for modifying awareness timestamp');
      return updateAwarenessTimestamp(id!, {
        new_awareness_timestamp: newAwarenessTime,
        reason: awarenessReason,
        actor: user?.username || 'analyst',
      });
    },
    onSuccess: () => {
      setIsAwarenessModalOpen(false);
      setAwarenessReason('');
      queryClient.invalidateQueries({ queryKey: ['incident', id] });
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      refetchCompliance();
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      recheckChain();
    },
    onError: (err: any) => {
      toast.error('Timestamp Update Failed', err.message || 'Awareness timestamp update failed.');
    },
  });

  const reviewStatusMutation = useMutation({
    mutationFn: (statusVal: string) =>
      updateReviewStatus(id!, {
        review_status: statusVal,
        reviewer: user?.username || 'analyst',
        notes: `Review status transitioned to ${statusVal} by lead analyst.`,
      }),
    onSuccess: () => {
      refetchCompliance();
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
    },
  });

  const phaseMutation = useMutation({
    mutationFn: (newPhase: string) =>
      updateIncident(id!, { challenge_nist_phase: newPhase }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incident', id] });
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
    },
  });

  const statusMutation = useMutation({
    mutationFn: (newStatus: string) =>
      updateIncident(id!, { status: newStatus as any }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incident', id] });
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      queryClient.invalidateQueries({ queryKey: ['compliance', id] });
      refetchCompliance();
      recheckChain();
    },
  });

  const addTechniqueMutation = useMutation({
    mutationFn: () => {
      if (!manualTechId.trim()) throw new Error('Technique ID required');
      return mapIncidentTechnique(id!, {
        technique_id: manualTechId.trim(),
        confidence: 'HIGH',
        rationale: manualTechRationale || 'Manual analyst attribution',
      });
    },
    onSuccess: () => {
      setManualTechId('');
      setManualTechRationale('');
      queryClient.invalidateQueries({ queryKey: ['techniques', id] });
    },
    onError: (err: any) => {
      toast.error('Mapping Rejected', err.message || 'Invalid technique ID');
    },
  });

  const tamperMutation = useMutation({
    mutationFn: () => tamperHashChain(id!),
    onSuccess: (data) => {
      setTamperMessage(data.message);
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      queryClient.invalidateQueries({ queryKey: ['chain-verification', id] });
      recheckChain();
    },
    onError: (err: any) => {
      toast.error('Tamper Simulation Failed', err.message || 'Tamper simulation failed.');
    },
  });

  const repairMutation = useMutation({
    mutationFn: () => repairHashChain(id!),
    onSuccess: (data) => {
      setTamperMessage(data.message);
      queryClient.invalidateQueries({ queryKey: ['timeline', id] });
      queryClient.invalidateQueries({ queryKey: ['chain-verification', id] });
      recheckChain();
    },
    onError: (err: any) => {
      toast.error('Chain Repair Failed', err.message || 'Chain repair failed.');
    },
  });

  const copyHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedHash(hash);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const toggleBlockExpand = (seq: number) => {
    setExpandedBlocks((prev) => ({ ...prev, [seq]: !prev[seq] }));
  };

  const handleToggleStixPreview = async () => {
    if (showStixPreview) {
      setShowStixPreview(false);
      return;
    }
    if (!stixPreviewJson && id) {
      setLoadingStixPreview(true);
      try {
        const data = await fetchSTIXBundle(id);
        setStixPreviewJson(JSON.stringify(data, null, 2));
      } catch (e: any) {
        setStixPreviewJson(`Failed to load STIX preview: ${e.message}`);
      } finally {
        setLoadingStixPreview(false);
      }
    }
    setShowStixPreview(true);
  };

  if (loadingIncident) {
    return (
      <div className="p-12 text-center text-xs text-gray-500 font-mono">
        LOADING INCIDENT COMMAND DOSSIER...
      </div>
    );
  }

  if (!incident) {
    return (
      <div className="p-12 text-center space-y-3">
        <AlertTriangle className="w-8 h-8 text-amber-500 mx-auto" />
        <div className="text-white font-semibold">Incident Not Found</div>
        <button onClick={() => navigate('/incidents')} className="text-xs text-cyan-400 hover:underline">
          Return to queue
        </button>
      </div>
    );
  }

  const tabs = [
    { key: 'overview', label: 'Overview' },
    { key: 'analysis', label: 'Analysis' },
    { key: 'nist', label: 'NIST' },
    { key: 'attack', label: 'ATT&CK' },
    { key: 'graph', label: 'Attack Path' },
    { key: 'timeline', label: 'Timeline' },
    { key: 'evidence', label: 'Evidence' },
    { key: 'response', label: 'Response' },
    { key: 'compliance', label: 'Compliance' },
    { key: 'report', label: 'Report' },
  ] as const;

  return (
    <div className="space-y-6">
      {/* Global Incident Status Header */}
      <IncidentHeader
        incident={incident}
        compliance={latestCompliance}
        chainVerification={chainVerification}
        aiStatus={aiStatus}
        onAnalyze={() => analyzeMutation.mutate()}
        onInvestigate={() => investigateMutation.mutate()}
        onUpdateStatus={(newStatus) => statusMutation.mutateAsync(newStatus)}
        isAnalyzing={analyzeMutation.isPending}
        isInvestigating={investigateMutation.isPending}
        isUpdatingStatus={statusMutation.isPending}
        isUnarchiving={unarchiveMutation.isPending}
        isLead={isLead}
        activeAnalysts={activeAnalysts}
        onReassign={(newOwner) => reassignMutation.mutate(newOwner)}
        onArchive={() => setIsArchiveModalOpen(true)}
        onUnarchive={() => unarchiveMutation.mutateAsync()}
      />

      {/* Tabs Bar */}
      <div className="border-b border-slate-200 flex overflow-x-auto gap-1 bg-white px-2 py-1 rounded-xl shadow-xs">
        {tabs.map((tab) => (
          <button
            key={tab.key}
            onClick={() => setActiveTab(tab.key)}
            className={`px-3.5 py-2 text-xs font-medium rounded-lg whitespace-nowrap transition-colors ${
              activeTab === tab.key
                ? 'bg-blue-50 text-blue-700 font-semibold border border-blue-200/80 shadow-xs'
                : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50 border border-transparent'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Tab 1: OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* What Happened */}
            <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-3">
              <div className="flex items-center space-x-2 text-blue-600">
                <Shield className="w-4 h-4" />
                <h3 className="font-bold text-sm text-slate-900 tracking-wide uppercase">What Happened</h3>
              </div>
              <div className="text-xs text-slate-700 leading-relaxed font-mono whitespace-pre-wrap max-h-60 overflow-y-auto bg-slate-50 p-3 rounded-lg border border-slate-200">
                {incident.description || 'Automated detection sequence alerted on credential abuse and unauthorized internal resource access.'}
              </div>
              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-xs font-mono text-slate-600 space-y-1">
                <div>AWARENESS TIME: {new Date(incident.awareness_timestamp).toUTCString()}</div>
                <div>CLASSIFICATION: {incident.incident_type}</div>
                <div>INITIAL SEVERITY: {incident.severity}</div>
              </div>
            </div>

            {/* What We Know (Direct Evidence) */}
            <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-3">
              <div className="flex items-center space-x-2 text-emerald-600">
                <CheckCircle2 className="w-4 h-4" />
                <h3 className="font-bold text-sm text-slate-900 tracking-wide uppercase">What We Know (Direct Evidence)</h3>
              </div>
              {findings && findings.length > 0 ? (
                <ul className="text-xs text-slate-700 space-y-2 list-disc list-inside">
                  {findings.slice(0, 3).map((f) => (
                    <li key={f.id} className="leading-relaxed">
                      <span className="font-semibold text-slate-900">{f.title}:</span>{' '}
                      <span className="text-emerald-700 font-semibold">[EVIDENCE]</span>{' '}
                      {f.description.startsWith('EVIDENCE: ')
                        ? f.description.replace(/^EVIDENCE:\s*/, '').split(' INFERENCE:')[0]
                        : f.description.slice(0, 160)}
                    </li>
                  ))}
                  {evidenceList && evidenceList.length > 0 && (
                    <li className="leading-relaxed text-emerald-800 font-mono text-[11px]">
                      Forensic log {evidenceList[0].filename} hashed ({evidenceList[0].sha256.slice(0, 16)}...) and committed to chain.
                    </li>
                  )}
                </ul>
              ) : (
                <div className="space-y-2 p-3 bg-slate-50 rounded-lg border border-slate-200 text-xs">
                  <div className="font-semibold text-amber-800 font-mono">
                    Insufficient evidence — analyst verification required.
                  </div>
                  <p className="text-slate-600 leading-relaxed">
                    Intake payload received and sealed into SHA-256 tamper-evident chain. Click 'Analyze (Triage)' in the header to extract verified direct evidence.
                  </p>
                </div>
              )}
            </div>

            {/* What We Don't Know (Missing Info) */}
            <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-3">
              <div className="flex items-center space-x-2 text-amber-600">
                <HelpCircle className="w-4 h-4" />
                <h3 className="font-bold text-sm text-slate-900 tracking-wide uppercase">What We Don't Know (Missing Info)</h3>
              </div>
              <ul className="text-xs text-slate-700 space-y-2 list-disc list-inside">
                {findings && findings.some((f) => f.description.includes('INFERENCE:')) ? (
                  findings
                    .filter((f) => f.description.includes('INFERENCE:'))
                    .slice(0, 2)
                    .map((f, i) => (
                      <li key={i} className="leading-relaxed">
                        <span className="font-semibold text-purple-700">[INFERENCE]:</span>{' '}
                        {f.description.split('INFERENCE:')[1]?.split('RECOMMENDATION:')[0]?.trim()}
                      </li>
                    ))
                ) : (
                  <>
                    <li>Root cause attribution and lateral movement pathways.</li>
                    <li>Full reach of the threat actor's proxy infrastructure and external egress destinations.</li>
                  </>
                )}
                <li>Scope of lateral movement beyond initially flagged hosts and accounts.</li>
              </ul>
            </div>

            {/* What To Do Next */}
            <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-3">
              <div className="flex items-center space-x-2 text-purple-600">
                <Zap className="w-4 h-4" />
                <h3 className="font-bold text-sm text-slate-900 tracking-wide uppercase">What To Do Next (Recommendations)</h3>
              </div>
              {responseActions && responseActions.length > 0 ? (
                <ul className="text-xs text-slate-700 space-y-2 list-disc list-inside">
                  {responseActions.slice(0, 2).map((a) => (
                    <li key={a.id} className="leading-relaxed">
                      <span className="font-semibold text-blue-700">
                        {a.status === 'PENDING_APPROVAL' ? '[RECOMMENDATION - PENDING APPROVAL]:' : '[RECOMMENDATION]:'}
                      </span>{' '}
                      {a.action || a.action_type}
                    </li>
                  ))}
                  <li>Review statutory filing obligations in Compliance tab.</li>
                  <li>Compile defensible 21-section audit dossier in Report tab.</li>
                </ul>
              ) : (
                <ul className="text-xs text-slate-700 space-y-2 list-disc list-inside">
                  <li>Click 'Investigate' in header to generate AI response actions.</li>
                  <li>Review regulatory reporting obligations in Compliance tab.</li>
                  <li>Generate comprehensive audit dossier in Report tab.</li>
                </ul>
              )}
            </div>
          </div>

          {/* Pending Response Actions Quick Card */}
          {responseActions && responseActions.filter((a) => a.status === 'PENDING_APPROVAL').length > 0 && (
            <div className="p-4 bg-purple-50 border border-purple-200 rounded-xl flex items-center justify-between">
              <div className="flex items-center space-x-3">
                <AlertTriangle className="w-5 h-5 text-purple-600" />
                <div>
                  <div className="text-xs font-bold text-purple-900 uppercase">Containment Actions Awaiting Authorization</div>
                  <div className="text-xs text-purple-700">
                    {responseActions.filter((a) => a.status === 'PENDING_APPROVAL').length} actions recommended by AI Orchestrator require analyst sign-off.
                  </div>
                </div>
              </div>
              <button
                onClick={() => setActiveTab('response')}
                className="px-3.5 py-1.5 bg-purple-600 hover:bg-purple-700 text-white rounded-lg text-xs font-semibold shadow-xs"
              >
                Review in Response Tab &rarr;
              </button>
            </div>
          )}
        </div>
      )}

      {/* Tab 2: ANALYSIS */}
      {activeTab === 'analysis' && (
        <div className="space-y-6">
          {/* Analysis Engine Indicator: Clearly tells user whether it's Live AI or Local */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-4 py-3 bg-white rounded-xl border border-slate-200/80 text-xs font-mono shadow-xs">
            <div className="flex items-center space-x-2.5">
              <Cpu className="w-4 h-4 text-blue-600 shrink-0" />
              <span className="text-slate-500 font-semibold">ANALYSIS ENGINE:</span>
              {aiStatus?.circuit_breaker_active || aiStatus?.fallback_engaged || aiStatus?.provider === 'demo' ? (
                <span className="px-2.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-800 font-bold">
                  LOCAL ENGINE (OFFLINE FALLBACK)
                </span>
              ) : (
                <span className="px-2.5 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-800 font-bold">
                  AI (LIVE CLOUD MODEL)
                </span>
              )}
            </div>
            <div className="text-[11px] text-slate-500">
              {aiStatus?.circuit_breaker_active || aiStatus?.fallback_engaged || aiStatus?.provider === 'demo'
                ? 'Offline rule-based fallback active'
                : `Provider: ${aiStatus?.provider?.toUpperCase() || 'GEMINI'}`}
            </div>
          </div>

          {/* Findings */}
          <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-4">
            <h3 className="text-sm font-bold text-slate-900 tracking-wide uppercase flex items-center space-x-2">
              <Layers className="w-4 h-4 text-blue-600" />
              <span>Extracted Investigation Findings (Truth Taxonomy)</span>
            </h3>

            {findings && findings.length > 0 ? (
              <div className="space-y-3">
                {findings.map((f) => (
                  <div key={f.id} className="p-4 bg-slate-50 rounded-lg border border-slate-200 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900 text-sm">{f.title}</span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-blue-50 border border-blue-200 text-blue-700">
                        CONFIDENCE: {Math.round((f.confidence || 0.9) * 100)}%
                      </span>
                    </div>
                    <p className="text-slate-700 leading-relaxed font-mono whitespace-pre-wrap">{f.description}</p>
                    <div className="text-[10px] font-mono text-slate-400">SOURCE: {f.source_reference}</div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="p-8 text-center text-xs text-slate-400 font-mono">
                NO FINDINGS GENERATED. CLICK 'ANALYZE (TRIAGE)' IN HEADER TO RUN AI ORCHESTRATOR.
              </div>
            )}
          </div>

          {/* IOCs Table */}
          <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-4">
            <h3 className="text-sm font-bold text-slate-900 tracking-wide uppercase flex items-center space-x-2">
              <Terminal className="w-4 h-4 text-orange-600" />
              <span>Indicators of Compromise (IOCs)</span>
            </h3>

            {iocs && iocs.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                    <tr>
                      <th className="py-2.5 px-4 font-semibold">TYPE</th>
                      <th className="py-2.5 px-4 font-semibold">VALUE</th>
                      <th className="py-2.5 px-4 font-semibold">CONTEXT</th>
                      <th className="py-2.5 px-4 font-semibold">MALICIOUS</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {iocs.map((ioc) => (
                      <tr key={ioc.id} className="hover:bg-slate-50/70">
                        <td className="py-2.5 px-4 text-blue-700 font-bold">{ioc.ioc_type}</td>
                        <td className="py-2.5 px-4 text-slate-900 font-bold">{ioc.value}</td>
                        <td className="py-2.5 px-4 text-slate-600">{ioc.context}</td>
                        <td className="py-2.5 px-4">
                          <span className={`px-2 py-0.5 rounded text-[10px] border ${ioc.is_malicious ? 'bg-red-50 text-red-700 border-red-200' : 'bg-slate-100 text-slate-700 border-slate-200'}`}>
                            {ioc.is_malicious ? 'MALICIOUS' : 'SUSPICIOUS'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-8 text-center text-xs text-slate-400 font-mono">NO IOCS EXTRACTED.</div>
            )}
          </div>

          {/* Raw Intake Payload Inspection */}
          <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-3">
            <h3 className="text-sm font-bold text-slate-900 tracking-wide uppercase">Ingested Raw Input Payload</h3>
            <pre className="p-4 bg-slate-50 rounded-lg border border-slate-200 text-xs font-mono text-slate-800 whitespace-pre-wrap overflow-x-auto">
              {incident.raw_input}
            </pre>
          </div>
        </div>
      )}

      {/* Tab 3: NIST */}
      {activeTab === 'nist' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200">
              <div>
                <div className="text-xs font-mono text-blue-600 font-semibold">GUIDANCE SOURCE: NIST SP 800-61 Rev. 3</div>
                <h3 className="text-lg font-bold text-slate-900">CHALLENGE IR PHASE</h3>
              </div>
              <div className="flex items-center space-x-2">
                <span className="text-xs text-slate-500">Transition Phase:</span>
                <select
                  value={incident.challenge_nist_phase}
                  onChange={(e) => phaseMutation.mutate(e.target.value)}
                  className="bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-xs text-slate-800 font-mono focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                >
                  <option value="PREPARATION">1. Preparation</option>
                  <option value="DETECTION_AND_ANALYSIS">2. Detection & Analysis</option>
                  <option value="CONTAINMENT_ERADICATION_RECOVERY">3. Containment, Eradication & Recovery</option>
                  <option value="POST_INCIDENT_ACTIVITY">4. Post-Incident Activity</option>
                </select>
              </div>
            </div>

            {/* Current NIST Guidance Banner */}
            <div className="p-4 bg-indigo-50/50 rounded-xl border border-indigo-200 space-y-2">
              <div className="text-xs font-bold text-indigo-800 uppercase tracking-wider font-mono">
                CURRENT NIST GUIDANCE ({incident.challenge_nist_phase})
              </div>
              <p className="text-xs text-slate-700 leading-relaxed font-sans">
                {incident.challenge_nist_phase === 'DETECTION_AND_ANALYSIS' &&
                  'NIST SP 800-61 Rev. 3 mandates immediate triage and verification of precursors and indicators. Correlate authentication failures against anomalous geolocations, prioritize perimeter host isolation, and establish baseline audit logging.'}
                {incident.challenge_nist_phase === 'CONTAINMENT_ERADICATION_RECOVERY' &&
                  'NIST SP 800-61 Rev. 3 requires containment strategies tailored to credential abuse: isolate affected backend database hosts, revoke active session tokens, reset compromised service credentials, and verify lateral movement indicators.'}
                {incident.challenge_nist_phase === 'PREPARATION' &&
                  'Establish baseline monitoring telemetry, configure enterprise SIEM alerting thresholds, and verify synthetic mock infrastructure containment playbooks.'}
                {incident.challenge_nist_phase === 'POST_INCIDENT_ACTIVITY' &&
                  'Conduct post-mortem review, preserve tamper-evident cryptographic hash chains for external regulatory auditors, and issue comprehensive ReportLab PDF dossier.'}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Tab 4: ATT&CK */}
      {activeTab === 'attack' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200">
              <div>
                <h3 className="text-base font-bold text-slate-900">MITRE ATT&CK Enterprise Catalog (v19.2)</h3>
                <p className="text-xs text-slate-500">Every technique is strictly validated against backend STIX repository.</p>
              </div>

              {/* Manual Mapping Form */}
              <div className="flex items-center space-x-2">
                <input
                  type="text"
                  value={manualTechId}
                  onChange={(e) => setManualTechId(e.target.value)}
                  placeholder="Technique ID (e.g. T1110)"
                  className="bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 w-36 font-mono focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                />
                <button
                  onClick={() => addTechniqueMutation.mutate()}
                  disabled={addTechniqueMutation.isPending || !manualTechId}
                  className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-xs disabled:opacity-50 transition-colors"
                >
                  Map Technique
                </button>
              </div>
            </div>

            {techniques && techniques.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {techniques.map((t) => (
                  <div key={t.id} className="p-4 bg-slate-50 rounded-lg border border-slate-200 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-blue-700 font-bold">{t.technique_id}</span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-purple-50 text-purple-700 border border-purple-200">
                        {t.technique?.tactic || 'CREDENTIAL ACCESS'}
                      </span>
                    </div>
                    <div className="font-semibold text-slate-900">{t.technique?.name || 'Technique Name'}</div>
                    <p className="text-slate-600 text-[11px] leading-relaxed">{t.rationale}</p>
                    <div className="text-[10px] font-mono text-slate-400">
                      VERSION: {t.technique?.version || 'v19.2'} • SOURCE: {t.technique?.source || 'MITRE ATT&CK Enterprise'}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="p-8 text-center text-xs text-slate-400 font-mono">
                NO ATT&CK TECHNIQUES MAPPED YET. CLICK 'INVESTIGATE' IN HEADER TO CORRELATE.
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 5: ATTACK GRAPH */}
      {activeTab === 'graph' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-900 tracking-wide uppercase">
              Observed & Derived Attack Path Flow (@xyflow/react)
            </h3>
            <span className="text-xs text-slate-500 font-mono">INTERACTIVE ATTACK CORRELATION GRAPH</span>
          </div>
          <AttackGraph graphData={attackGraph} />
        </div>
      )}

      {/* Tab 6: TIMELINE & CRYPTOGRAPHIC CHAIN */}
      {activeTab === 'timeline' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-5">
            {/* Header with Title and Simulation Actions */}
            <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-200">
              <div>
                <h3 className="text-base font-bold text-slate-900 flex items-center space-x-2">
                  <Shield className="w-5 h-5 text-emerald-600" />
                  <span>Tamper-Evident SHA-256 Hash Chain & Block Explorer</span>
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Deterministic cryptographic ledger: <code className="text-emerald-800 font-mono bg-emerald-50 px-1.5 py-0.5 rounded border border-emerald-200">current_hash = SHA-256(previous_hash + canonical_json)</code>
                </p>
              </div>

              {/* Action Buttons: Verify, Tamper Simulation, Repair */}
              <div className="flex flex-wrap items-center gap-2">
                {/* View Switcher */}
                <div className="flex items-center bg-slate-100 p-1 rounded-lg border border-slate-200 mr-2">
                  <button
                    onClick={() => setTimelineViewMode('blocks')}
                    className={`flex items-center space-x-1 px-3 py-1.5 rounded-md text-xs font-semibold transition-colors ${
                      timelineViewMode === 'blocks'
                        ? 'bg-white text-blue-700 border border-slate-200 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <Layers className="w-3.5 h-3.5" />
                    <span>BLOCK EXPLORER</span>
                  </button>
                  <button
                    onClick={() => setTimelineViewMode('table')}
                    className={`flex items-center space-x-1 px-3 py-1.5 rounded-md text-xs font-semibold transition-colors ${
                      timelineViewMode === 'table'
                        ? 'bg-white text-blue-700 border border-slate-200 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <FileText className="w-3.5 h-3.5" />
                    <span>AUDIT TABLE</span>
                  </button>
                </div>

                {/* Verify Button */}
                <button
                  onClick={() => recheckChain()}
                  className="inline-flex items-center space-x-2 px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-colors"
                  title="Verify all SHA-256 block hashes and sequential links"
                >
                  <CheckCircle2 className="w-4 h-4" />
                  <span>VERIFY CHAIN</span>
                </button>

                {isLead && import.meta.env.DEV && <>
                <button
                  onClick={() => tamperMutation.mutate()}
                  disabled={tamperMutation.isPending || !timeline || timeline.length === 0}
                  className="inline-flex items-center space-x-2 px-3.5 py-1.5 bg-amber-50 hover:bg-amber-100 border border-amber-300 text-amber-800 rounded-lg text-xs font-semibold transition-colors disabled:opacity-40 shadow-xs"
                  title="Deliberately modifies Block #1 payload in database to demonstrate cryptographic tamper detection"
                >
                  <AlertTriangle className="w-4 h-4 text-amber-600" />
                  <span>{tamperMutation.isPending ? 'TAMPERING...' : 'SIMULATE TAMPER'}</span>
                </button>

                {/* Repair & Re-Sign Button */}
                <button
                  onClick={() => repairMutation.mutate()}
                  disabled={repairMutation.isPending || !timeline || timeline.length === 0}
                  className="inline-flex items-center space-x-2 px-3.5 py-1.5 bg-blue-50 hover:bg-blue-100 border border-blue-200 text-blue-700 rounded-lg text-xs font-semibold transition-colors disabled:opacity-40 shadow-xs"
                  title="Restores chain integrity by re-signing and recalculating valid SHA-256 hashes"
                >
                  <Wrench className="w-4 h-4 text-blue-600" />
                  <span>{repairMutation.isPending ? 'REPAIRING...' : 'REPAIR & RE-SIGN'}</span>
                </button>
                </>}
              </div>
            </div>

            {/* Tamper Feedback Alert */}
            {tamperMessage && (
              <div className="p-3 bg-blue-50 border border-blue-200 rounded-xl flex items-center justify-between text-xs text-blue-900 font-mono">
                <div className="flex items-center space-x-2">
                  <Activity className="w-4 h-4 text-blue-600" />
                  <span>{tamperMessage}</span>
                </div>
                <button
                  onClick={() => setTamperMessage(null)}
                  className="text-slate-400 hover:text-slate-700"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            )}

            {/* Chain Status Result Banner */}
            {chainVerification && (
              <div
                className={`p-4 rounded-xl border flex flex-col md:flex-row md:items-center justify-between gap-4 ${
                  chainVerification.valid
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                    : 'bg-red-50 border-red-300 text-red-900 shadow-xs'
                }`}
              >
                <div className="flex items-start space-x-3">
                  {chainVerification.valid ? (
                    <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                  ) : (
                    <AlertTriangle className="w-5 h-5 text-red-600 shrink-0 mt-0.5 animate-pulse" />
                  )}
                  <div className="space-y-1">
                    <div className="text-xs font-bold font-mono tracking-wide">
                      CHAIN INTEGRITY STATUS: {chainVerification.result}
                    </div>
                    <div className="text-xs text-slate-700">{chainVerification.message}</div>
                    {!chainVerification.valid && (
                      <div className="text-[11px] text-red-800 font-mono pt-1">
                        &bull; Tamper detected at Sequence #{chainVerification.broken_at_sequence}. The canonical SHA-256 payload does not match the stored cryptographic hash.
                      </div>
                    )}
                  </div>
                </div>

                <div className="flex items-center space-x-3 shrink-0">
                  <div className="text-right text-xs font-mono space-y-0.5">
                    <div className="text-slate-500">TOTAL BLOCKS: <span className="text-slate-900 font-bold">{chainVerification.total_events}</span></div>
                    <div className="text-slate-500">ALGORITHM: <span className="text-blue-700 font-bold">SHA-256</span></div>
                  </div>
                  {isLead && import.meta.env.DEV && !chainVerification.valid && (
                    <button
                      onClick={() => repairMutation.mutate()}
                      disabled={repairMutation.isPending}
                      className="px-3.5 py-1.5 bg-red-600 hover:bg-red-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-colors"
                    >
                      {repairMutation.isPending ? 'Repairing...' : 'Repair Now'}
                    </button>
                  )}
                </div>
              </div>
            )}

            {/* Quick Chain Telemetry Strip */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Chain Length</div>
                <div className="text-slate-900 text-base font-bold mt-0.5">{timeline?.length || 0} Blocks</div>
                <div className="text-[10px] text-slate-400">Sequenced from #1</div>
              </div>

              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Genesis Hash</div>
                <div className="text-emerald-700 text-xs font-bold mt-1 truncate" title="0000000000000000000000000000000000000000000000000000000000000000">
                  0000000000...
                </div>
                <div className="text-[10px] text-slate-400">Root Link Constant</div>
              </div>

              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Latest Head Hash</div>
                <div className="text-blue-700 text-xs font-bold mt-1 truncate" title={timeline && timeline.length > 0 ? timeline[timeline.length - 1].current_hash : 'None'}>
                  {timeline && timeline.length > 0 ? timeline[timeline.length - 1].current_hash.slice(0, 14) + '...' : 'NONE'}
                </div>
                <div className="text-[10px] text-slate-400">Current Ledger Tip</div>
              </div>

              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Chain Health</div>
                <div className={`text-xs font-bold mt-1 flex items-center space-x-1.5 ${
                  chainVerification?.valid ? 'text-emerald-700' : 'text-red-700'
                }`}>
                  {chainVerification?.valid ? (
                    <>
                      <Lock className="w-3.5 h-3.5 text-emerald-600" />
                      <span>SEALED & VALID</span>
                    </>
                  ) : (
                    <>
                      <AlertTriangle className="w-3.5 h-3.5 text-red-600" />
                      <span>TAMPER DETECTED</span>
                    </>
                  )}
                </div>
                <div className="text-[10px] text-slate-400">
                  {chainVerification?.valid ? '100% Invariant Match' : `Broken at #${chainVerification?.broken_at_sequence || '?'}`}
                </div>
              </div>
            </div>

            {/* Mode 1: Cryptographic Block Explorer */}
            {timelineViewMode === 'blocks' && (
              <div className="space-y-4 pt-2">
                {timeline && timeline.length > 0 ? (
                  <div className="space-y-6">
                    {timeline.map((ev, idx) => {
                      const isTamperedBlock = !chainVerification?.valid && chainVerification?.broken_at_sequence === ev.sequence_number;
                      const isSubsequentBroken = !chainVerification?.valid && (chainVerification?.broken_at_sequence ?? 999999) < ev.sequence_number;
                      const isExpanded = !!expandedBlocks[ev.sequence_number];

                      return (
                        <div key={ev.id || ev.sequence_number} className="relative">
                          {/* Block Card */}
                          <div
                            className={`rounded-xl p-5 border transition-all ${
                              isTamperedBlock
                                ? 'bg-red-50/40 border-red-300 shadow-md'
                                : isSubsequentBroken
                                ? 'bg-slate-50/80 border-amber-200 opacity-90'
                                : 'bg-slate-50/60 border-slate-200 hover:border-slate-300'
                            }`}
                          >
                            {/* Top Row: Sequence Badge, Event Type, Timestamp, Actor, Status Badge */}
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-200">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className={`px-2.5 py-1 rounded-md text-xs font-mono font-bold ${
                                  isTamperedBlock
                                    ? 'bg-red-100 text-red-800 border border-red-300'
                                    : 'bg-blue-50 text-blue-700 border border-blue-200'
                                }`}>
                                  BLOCK #{ev.sequence_number.toString().padStart(2, '0')}
                                </span>

                                {ev.sequence_number === 1 && (
                                  <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-purple-50 text-purple-700 border border-purple-200">
                                    GENESIS BLOCK
                                  </span>
                                )}

                                <span className="px-2.5 py-0.5 rounded text-xs font-mono bg-white text-slate-700 border border-slate-200 shadow-xs">
                                  {ev.event_type}
                                </span>

                                <span className="text-[11px] font-mono text-slate-500">
                                  ACTOR: <span className="text-slate-800 font-semibold">{ev.actor || 'SYSTEM'}</span>
                                </span>
                              </div>

                              <div className="flex items-center space-x-2">
                                <span className="text-[11px] font-mono text-slate-500">
                                  {new Date(ev.timestamp || ev.event_timestamp || ev.created_at || Date.now()).toUTCString()}
                                </span>

                                {isTamperedBlock ? (
                                  <span className="px-2.5 py-0.5 rounded-full bg-red-100 text-red-800 border border-red-300 text-[10px] font-mono font-bold flex items-center space-x-1 animate-pulse">
                                    <AlertTriangle className="w-3 h-3 text-red-600" />
                                    <span>TAMPER DETECTED</span>
                                  </span>
                                ) : chainVerification?.valid ? (
                                  <span className="px-2.5 py-0.5 rounded-full bg-emerald-50 text-emerald-800 border border-emerald-200 text-[10px] font-mono font-bold flex items-center space-x-1">
                                    <CheckCircle2 className="w-3 h-3 text-emerald-600" />
                                    <span>SEALED</span>
                                  </span>
                                ) : (
                                  <span className="px-2.5 py-0.5 rounded-full bg-slate-100 text-slate-600 text-[10px] font-mono">
                                    UNVERIFIED
                                  </span>
                                )}
                              </div>
                            </div>

                            {/* Middle Row: Description */}
                            <div className="py-3">
                              <p className="text-xs text-slate-700 font-mono leading-relaxed">
                                {ev.description.includes('[UNAUTHORIZED_DATABASE_EDIT]') ? (
                                  <span>
                                    {ev.description.replace(' [UNAUTHORIZED_DATABASE_EDIT]', '')}{' '}
                                    <span className="inline-block px-2 py-0.5 rounded bg-red-100 border border-red-300 text-red-800 font-bold text-[11px] animate-pulse">
                                      [UNAUTHORIZED DATABASE TAMPERING INJECTED]
                                    </span>
                                  </span>
                                ) : (
                                  ev.description
                                )}
                              </p>
                            </div>

                            {/* Hashes Section */}
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2">
                              {/* Previous Hash Box */}
                              <div className="p-3 bg-white rounded-lg border border-slate-200 space-y-1">
                                <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 uppercase">
                                  <span>PREVIOUS HASH (INPUT POINTER)</span>
                                  <button
                                    onClick={() => copyHash(ev.previous_hash)}
                                    className="text-slate-400 hover:text-blue-600 flex items-center space-x-1"
                                    title="Copy Previous Hash"
                                  >
                                    {copiedHash === ev.previous_hash ? (
                                      <Check className="w-3 h-3 text-emerald-600" />
                                    ) : (
                                      <Copy className="w-3 h-3" />
                                    )}
                                  </button>
                                </div>
                                <div className="text-[11px] font-mono text-slate-600 break-all select-all">
                                  {ev.sequence_number === 1 ? (
                                    <span className="text-slate-500">
                                      {ev.previous_hash}{' '}
                                      <span className="text-[10px] text-purple-700 font-semibold">(GENESIS ROOT)</span>
                                    </span>
                                  ) : (
                                    ev.previous_hash
                                  )}
                                </div>
                              </div>

                              {/* Current Hash Box */}
                              <div className={`p-3 bg-white rounded-lg border space-y-1 ${
                                isTamperedBlock
                                  ? 'border-red-300 bg-red-50/50'
                                  : 'border-slate-200'
                              }`}>
                                <div className="flex items-center justify-between text-[10px] font-mono uppercase">
                                  <span className={isTamperedBlock ? 'text-red-700 font-bold' : 'text-slate-500'}>
                                    CURRENT HASH (SHA-256 DIGEST)
                                  </span>
                                  <button
                                    onClick={() => copyHash(ev.current_hash)}
                                    className="text-slate-400 hover:text-blue-600 flex items-center space-x-1"
                                    title="Copy Current Hash"
                                  >
                                    {copiedHash === ev.current_hash ? (
                                      <Check className="w-3 h-3 text-emerald-600" />
                                    ) : (
                                      <Copy className="w-3 h-3" />
                                    )}
                                  </button>
                                </div>
                                <div className={`text-[11px] font-mono break-all select-all font-bold ${
                                  isTamperedBlock ? 'text-red-700' : 'text-emerald-700'
                                }`}>
                                  {ev.current_hash}
                                </div>
                              </div>
                            </div>

                            {/* Canonical Payload Expander */}
                            <div className="mt-3 pt-3 border-t border-slate-200">
                              <button
                                onClick={() => toggleBlockExpand(ev.sequence_number)}
                                className="inline-flex items-center space-x-2 text-xs font-mono text-blue-600 hover:text-blue-800 transition-colors font-medium"
                              >
                                {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                                <span>
                                  {isExpanded ? 'Hide' : 'Inspect'} Canonical Payload (Pre-Image Canonical JSON)
                                </span>
                              </button>

                              {isExpanded && (
                                <div className="mt-3 p-3 bg-slate-900 rounded-lg border border-slate-800 space-y-2">
                                  <div className="text-[10px] font-mono text-slate-400 uppercase flex items-center justify-between">
                                    <span>CANONICAL PAYLOAD PRE-IMAGE (UTF-8 BYTES HASHED)</span>
                                    <span className="text-blue-400 font-semibold">FORMAT: RFC-8785 CANONICAL JSON</span>
                                  </div>
                                  <pre className="text-[11px] font-mono text-emerald-400 whitespace-pre-wrap break-all overflow-x-auto max-h-48 overflow-y-auto bg-black/40 p-2.5 rounded border border-slate-800">
                                    {ev.canonical_payload}
                                  </pre>
                                  {isTamperedBlock && (
                                    <div className="p-2.5 bg-red-950/80 border border-red-500 rounded text-[11px] font-mono text-red-200">
                                      &Delta; INCONSISTENCY PROOF: Hash over (Previous Hash + this tampered canonical_payload) does NOT equal the stored current_hash. Mathematical tamper proof verified!
                                    </div>
                                  )}
                                </div>
                              )}
                            </div>
                          </div>

                          {/* Cryptographic Connecting Link to Next Block */}
                          {idx < timeline.length - 1 && (
                            <div className="py-2 flex flex-col items-center">
                              <div className={`w-0.5 h-5 ${
                                isTamperedBlock || isSubsequentBroken
                                  ? 'bg-red-500 border-dashed animate-pulse'
                                  : 'bg-emerald-500'
                              }`} />
                              <div className={`px-3 py-1 rounded-full text-[10px] font-mono border flex items-center space-x-1.5 shadow-xs ${
                                isTamperedBlock || isSubsequentBroken
                                  ? 'bg-red-50 text-red-700 border-red-300'
                                  : 'bg-white text-slate-600 border-slate-200'
                              }`}>
                                {isTamperedBlock || isSubsequentBroken ? (
                                  <>
                                    <AlertTriangle className="w-3 h-3 text-red-600" />
                                    <span>BROKEN LINK &mdash; Invariant Violation</span>
                                  </>
                                ) : (
                                  <>
                                    <Lock className="w-3 h-3 text-emerald-600" />
                                    <span>Block #{ev.sequence_number}.current_hash &rarr; feeds into Block #{ev.sequence_number + 1}.previous_hash</span>
                                  </>
                                )}
                              </div>
                              <div className={`w-0.5 h-5 ${
                                isTamperedBlock || isSubsequentBroken
                                  ? 'bg-red-500 border-dashed animate-pulse'
                                  : 'bg-emerald-500'
                              }`} />
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="p-12 text-center text-xs text-slate-400 font-mono">
                    NO TIMELINE EVENTS RECORDED YET. RUN TRIAGE OR INVESTIGATION TO GENERATE AUDIT EVENTS.
                  </div>
                )}
              </div>
            )}

            {/* Mode 2: Tabular Audit Trail */}
            {timelineViewMode === 'table' && (
              <div>
                {timeline && timeline.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                        <tr>
                          <th className="py-2.5 px-3 font-semibold">SEQ</th>
                          <th className="py-2.5 px-3 font-semibold">EVENT TYPE</th>
                          <th className="py-2.5 px-3 font-semibold">TIMESTAMP</th>
                          <th className="py-2.5 px-3 font-semibold">ACTOR</th>
                          <th className="py-2.5 px-3 font-semibold">DESCRIPTION</th>
                          <th className="py-2.5 px-3 font-semibold">PREVIOUS HASH</th>
                          <th className="py-2.5 px-3 font-semibold">CURRENT HASH</th>
                          <th className="py-2.5 px-3 font-semibold">STATUS</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {timeline.map((ev) => {
                          const isTampered = !chainVerification?.valid && chainVerification?.broken_at_sequence === ev.sequence_number;
                          return (
                            <tr
                              key={ev.id}
                              className={`hover:bg-slate-50/70 transition-colors ${
                                isTampered ? 'bg-red-50/60' : ''
                              }`}
                            >
                              <td className="py-2.5 px-3 text-blue-700 font-bold">
                                #{ev.sequence_number}
                              </td>
                              <td className="py-2.5 px-3 text-slate-900">
                                <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] border border-slate-200">
                                  {ev.event_type}
                                </span>
                              </td>
                              <td className="py-2.5 px-3 text-slate-500 text-[11px] whitespace-nowrap">
                                {new Date(ev.timestamp || ev.event_timestamp || ev.created_at || Date.now()).toISOString().slice(11, 19)}
                              </td>
                              <td className="py-2.5 px-3 text-slate-700 font-mono text-[11px]">
                                {ev.actor || 'SYSTEM'}
                              </td>
                              <td className="py-2.5 px-3 text-slate-700 font-sans max-w-xs truncate" title={ev.description}>
                                {ev.description}
                              </td>
                              <td className="py-2.5 px-3 text-slate-500 text-[11px] font-mono">
                                <span className="cursor-pointer hover:text-blue-600" onClick={() => copyHash(ev.previous_hash)} title={ev.previous_hash}>
                                  {ev.previous_hash.slice(0, 10)}...
                                </span>
                              </td>
                              <td className={`py-2.5 px-3 text-[11px] font-mono font-bold ${
                                isTampered ? 'text-red-700' : 'text-emerald-700'
                              }`}>
                                <span className="cursor-pointer hover:text-blue-600" onClick={() => copyHash(ev.current_hash)} title={ev.current_hash}>
                                  {ev.current_hash.slice(0, 10)}...
                                </span>
                              </td>
                              <td className="py-2.5 px-3">
                                {isTampered ? (
                                  <span className="px-2 py-0.5 rounded text-[10px] bg-red-100 text-red-800 border border-red-300 font-semibold">
                                    TAMPERED
                                  </span>
                                ) : chainVerification?.valid ? (
                                  <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-50 text-emerald-800 border border-emerald-200 font-semibold">
                                    VERIFIED
                                  </span>
                                ) : (
                                  <span className="px-2 py-0.5 rounded text-[10px] bg-slate-100 text-slate-600">
                                    UNCHECKED
                                  </span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="p-8 text-center text-xs text-slate-400 font-mono">NO TIMELINE EVENTS RECORDED.</div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 7: EVIDENCE */}
      {activeTab === 'evidence' && (
        <div className="space-y-6">
          {/* Upload Form */}
          <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-4">
            <h3 className="text-sm font-bold text-slate-900 tracking-wide uppercase flex items-center space-x-2">
              <Upload className="w-4 h-4 text-blue-600" />
              <span>Forensic Evidence Upload (Real SHA-256 Byte Hashing)</span>
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
              <div className="sm:col-span-1">
                <label className="block text-slate-600 font-medium mb-1">File Artifact</label>
                <input
                  type="file"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                  className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2 text-slate-900 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                />
              </div>

              <div>
                <label className="block text-slate-600 font-medium mb-1">Type</label>
                <select
                  value={fileType}
                  onChange={(e) => setFileType(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2 text-slate-900 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                >
                  <option value="LOG">LOG</option>
                  <option value="PCAP">PCAP</option>
                  <option value="MEMORY_DUMP">MEMORY_DUMP</option>
                  <option value="CONFIG">CONFIG</option>
                  <option value="DOCUMENT">DOCUMENT</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-600 font-medium mb-1">Description</label>
                <input
                  type="text"
                  value={fileDesc}
                  onChange={(e) => setFileDesc(e.target.value)}
                  placeholder="e.g. Proxy egress traffic logs"
                  className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2 text-slate-900 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                />
              </div>
            </div>

            <div className="flex justify-end">
              <button
                onClick={() => uploadMutation.mutate()}
                disabled={!selectedFile || uploadMutation.isPending}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-xs disabled:opacity-50 transition-colors"
              >
                {uploadMutation.isPending ? 'Hashing & Uploading...' : 'Upload & Compute SHA-256'}
              </button>
            </div>
          </div>

          {/* Evidence Inventory Table */}
          <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-4">
            <h3 className="text-sm font-bold text-slate-900 tracking-wide uppercase">Evidence Inventory</h3>
            {evidenceList && evidenceList.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                    <tr>
                      <th className="py-2.5 px-4 font-semibold">FILENAME</th>
                      <th className="py-2.5 px-4 font-semibold">TYPE</th>
                      <th className="py-2.5 px-4 font-semibold">SIZE</th>
                      <th className="py-2.5 px-4 font-semibold">COLLECTOR</th>
                      <th className="py-2.5 px-4 font-semibold">SHA-256 HASH</th>
                      <th className="py-2.5 px-4 font-semibold">INTEGRITY</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {evidenceList.map((ev) => (
                      <tr key={ev.id} className="hover:bg-slate-50/70">
                        <td className="py-3 px-4 text-slate-900 font-bold">{ev.filename}</td>
                        <td className="py-3 px-4 text-blue-700 font-semibold">{ev.file_type || ev.type}</td>
                        <td className="py-3 px-4 text-slate-500">{(ev.file_size ?? ev.size ?? 0).toLocaleString()} bytes</td>
                        <td className="py-3 px-4 text-slate-700">{ev.collector || ev.collected_by}</td>
                        <td className="py-3 px-4 text-emerald-700 text-[11px] truncate max-w-[180px]" title={ev.sha256}>
                          {ev.sha256}
                        </td>
                        <td className="py-3 px-4">
                          <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-50 text-emerald-800 border border-emerald-200 font-semibold">
                            {ev.integrity_status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-8 text-center text-xs text-slate-400 font-mono">NO EVIDENCE FILES UPLOADED.</div>
            )}
          </div>
        </div>
      )}

      {/* Tab 8: RESPONSE & SIMULATED CONTAINMENT */}
      {activeTab === 'response' && (
        <div className="space-y-6">
          {/* Safety Boundary Banner */}
          <div className="p-4 bg-blue-50 border border-blue-200 rounded-xl flex items-center space-x-3 text-xs font-mono text-blue-900 shadow-xs">
            <Info className="w-5 h-5 shrink-0 text-blue-600" />
            <div>
              <span className="font-bold text-slate-900">SIMULATION SAFETY BOUNDARY:</span> All containment actions execute strictly against isolated synthetic enterprise assets (Simulation DB).
              <div className="mt-0.5 text-blue-700 font-semibold">
                "SIMULATED ACTION — No production system was modified."
              </div>
            </div>
          </div>

          {/* Action Recommendations Grid */}
          <div className="space-y-4">
            <h3 className="text-sm font-bold text-slate-900 tracking-wide uppercase">
              Recommended Containment Actions ({responseActions?.length || 0})
            </h3>

            {responseActions && responseActions.length > 0 ? (
              <div className="grid grid-cols-1 gap-4">
                {responseActions.map((act) => (
                  <div
                    key={act.id}
                    className="p-5 bg-white border border-slate-200/80 rounded-xl shadow-xs space-y-4"
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div>
                        <div className="flex flex-wrap items-center gap-2 font-mono text-xs mb-1.5">
                          <span className="text-blue-700 font-bold">{act.action || act.action_type}</span>
                          {act.target_resource &&
                            act.target_resource !== 'Internal Asset' &&
                            act.target_resource !== 'Target Asset' &&
                            !act.action?.includes(act.target_resource) && (
                              <>
                                <span className="text-slate-400">&rarr;</span>
                                <span className="text-slate-800 font-bold px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-[11px]">
                                  {act.target_resource}
                                </span>
                              </>
                            )}
                          <span className="text-slate-400">•</span>
                          <span className="text-purple-700 font-semibold">PRIORITY: {act.priority ?? 'CRITICAL'}</span>
                          {act.attack_technique && (
                            <>
                              <span className="text-slate-400">•</span>
                              <span className="text-purple-600 font-mono text-[11px]">{act.attack_technique}</span>
                            </>
                          )}
                        </div>
                        <div className="text-xs text-slate-700 leading-relaxed font-sans">
                          {act.why || act.description}
                        </div>
                      </div>

                      <div className="flex items-center space-x-2 shrink-0">
                        {/* Why Am I Seeing This button */}
                        <button
                          onClick={() => {
                            setModalAction(act);
                            setIsWhyModalOpen(true);
                          }}
                          className="px-3 py-1.5 bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 rounded-lg text-xs font-mono flex items-center space-x-1.5 shadow-xs transition-colors"
                        >
                          <HelpCircle className="w-3.5 h-3.5 text-blue-600" />
                          <span>WHY AM I SEEING THIS?</span>
                        </button>

                        {/* Status / Dual-Control Controls */}
                        {act.status === 'PENDING' ? (
                          isLead ? (
                            <div className="flex items-center space-x-2">
                              <span className="px-2 py-1 rounded text-[10px] font-mono bg-slate-100 text-slate-700 border border-slate-200">
                                PROPOSED
                              </span>
                              <button
                                onClick={() => approveMutation.mutate(act.id)}
                                disabled={approveMutation.isPending}
                                className="px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-colors disabled:opacity-50 flex items-center space-x-1.5"
                              >
                                <ShieldCheck className="w-3.5 h-3.5" />
                                <span>AUTHORIZE &amp; EXECUTE</span>
                              </button>
                            </div>
                          ) : (
                            (() => {
                              const eligibleLeads = (leads || []).filter(
                                (l) => l.is_active && (isLead ? l.username !== user?.username : true)
                              );
                              const chosenLead = selectedLeadForAction[act.id] || eligibleLeads[0]?.username;
                              return (
                                <div className="flex flex-wrap items-center gap-2">
                                  {eligibleLeads.length > 1 && (
                                    <select
                                      value={chosenLead || ''}
                                      onChange={(e) =>
                                        setSelectedLeadForAction((prev) => ({ ...prev, [act.id]: e.target.value }))
                                      }
                                      className="bg-slate-50 border border-amber-300 text-amber-900 text-xs rounded px-2 py-1 font-mono focus:outline-none shadow-xs"
                                    >
                                      {eligibleLeads.map((l) => (
                                        <option key={l.username} value={l.username}>
                                          Lead: {l.full_name} (@{l.username})
                                        </option>
                                      ))}
                                    </select>
                                  )}
                                  <button
                                    onClick={() =>
                                      requestApprovalMutation.mutate({ actionId: act.id, requestedTo: chosenLead })
                                    }
                                    disabled={requestApprovalMutation.isPending || eligibleLeads.length === 0}
                                    className="px-3.5 py-1.5 bg-gradient-to-r from-amber-600 to-orange-600 hover:from-amber-700 hover:to-orange-700 text-white rounded-lg text-xs font-semibold shadow-xs flex items-center space-x-1.5 transition-all disabled:opacity-50"
                                    title="Submit containment action to SOC Lead for dual-control authorization"
                                  >
                                    <Lock className="w-3.5 h-3.5" />
                                    <span>REQUEST APPROVAL FROM SOC LEAD</span>
                                  </button>
                                </div>
                              );
                            })()
                          )
                        ) : act.status === 'PENDING_APPROVAL' ? (
                          isLead ? (
                            <div className="flex flex-col sm:flex-row items-end sm:items-center gap-2">
                              <div className="text-[11px] font-mono text-amber-800">
                                Requested by: <span className="font-bold text-slate-900">@{act.requested_by || 'analyst'}</span>
                              </div>
                              {act.requested_by === user?.username && (
                                <span className="text-[11px] font-mono text-amber-800 bg-amber-50 border border-amber-300 px-2 py-1 rounded">
                                  Cannot approve own request. Another Lead must approve.
                                </span>
                              )}
                              <div className="flex items-center space-x-2">
                                <button
                                  onClick={() => approveMutation.mutate(act.id)}
                                  disabled={approveMutation.isPending || act.requested_by === user?.username}
                                  className="px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-colors disabled:opacity-40 disabled:cursor-not-allowed flex items-center space-x-1.5"
                                  title={act.requested_by === user?.username ? 'Cannot approve own request. Another Lead must approve.' : 'Approve & Execute'}
                                >
                                  <ShieldCheck className="w-3.5 h-3.5" />
                                  <span>APPROVE &amp; EXECUTE</span>
                                </button>
                                <button
                                  onClick={() => rejectMutation.mutate(act.id)}
                                  disabled={rejectMutation.isPending}
                                  className="px-3.5 py-1.5 bg-red-50 hover:bg-red-100 border border-red-200 text-red-700 rounded-lg text-xs font-semibold shadow-xs transition-colors disabled:opacity-50"
                                >
                                  REJECT
                                </button>
                              </div>
                            </div>
                          ) : (
                            <div className="px-3 py-1.5 bg-amber-50 border border-amber-300 rounded-lg text-amber-800 text-xs flex items-center space-x-1.5 font-mono">
                              <Clock className="w-3.5 h-3.5 text-amber-600 shrink-0" />
                              <span>
                                PENDING LEAD APPROVAL &bull; Requested by @{act.requested_by || user?.username} &bull; Target: @{act.requested_to || 'SOC/IR Lead'}
                              </span>
                            </div>
                          )
                        ) : act.status === 'APPROVED' || act.status === 'SIMULATED_EXECUTED' ? (
                          <span className="px-3 py-1 rounded-md text-xs font-mono font-bold bg-emerald-50 text-emerald-800 border border-emerald-200 flex items-center space-x-1.5">
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                            <span>SIMULATED_EXECUTED</span>
                            {act.approved_by && (
                              <span className="text-slate-500 font-normal">(@{act.approved_by})</span>
                            )}
                          </span>
                        ) : (
                          <span className="px-3 py-1 rounded-md text-xs font-mono font-bold bg-red-50 text-red-700 border border-red-200 flex items-center space-x-1.5">
                            <AlertTriangle className="w-3.5 h-3.5 text-red-600" />
                            <span>REJECTED</span>
                          </span>
                        )}
                      </div>
                    </div>

                    {act.execution_result && (
                      <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 font-mono text-[11px] text-emerald-800">
                        MUTATION RESULT: {act.execution_result}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div className="p-8 text-center text-xs text-slate-400 font-mono">
                NO ACTIONS GENERATED YET. CLICK 'INVESTIGATE' IN HEADER.
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 9: COMPLIANCE & 72-HOUR CLOCK */}
      {activeTab === 'compliance' && (
        <div className="space-y-6">
          {/* Statutory 72h Clock Card */}
          <div className="bg-white border border-amber-200 rounded-xl p-6 shadow-xs space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-slate-200">
              <div>
                <div className="text-xs font-mono text-amber-800 font-semibold">FRAMEWORK: GDPR ARTICLE 33 STATUTORY COMPLIANCE</div>
                <h3 className="text-xl font-bold text-slate-900">72-Hour Regulatory Notification Clock</h3>
              </div>

              {/* Awareness Timestamp Editor Button */}
              <button
                onClick={() => {
                  setNewAwarenessTime(incident.awareness_timestamp.slice(0, 16));
                  setIsAwarenessModalOpen(true);
                }}
                className="px-3.5 py-1.5 bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 rounded-lg text-xs font-semibold shadow-xs transition-colors"
              >
                Modify Awareness Timestamp
              </button>
            </div>

            {latestCompliance ? (
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                  <div className="p-4 bg-slate-50 rounded-xl border border-slate-200">
                    <div className="text-slate-500 text-xs font-mono font-semibold">AWARENESS TIME</div>
                    <div className="text-sm font-bold text-slate-900 mt-1 font-mono">
                      {new Date(latestCompliance.awareness_timestamp).toUTCString()}
                    </div>
                  </div>

                  <div className="p-4 bg-slate-50 rounded-xl border border-slate-200">
                    <div className="text-slate-500 text-xs font-mono font-semibold">STATUTORY DEADLINE (+72h)</div>
                    <div className="text-sm font-bold text-amber-800 mt-1 font-mono">
                      {new Date(latestCompliance.deadline_timestamp).toUTCString()}
                    </div>
                  </div>

                  <div className="p-4 bg-slate-50 rounded-xl border border-slate-200">
                    <div className="text-slate-500 text-xs font-mono font-semibold">TIME REMAINING</div>
                    <div
                      className={`text-xl font-bold mt-1 font-mono ${
                        incident.status === 'CLOSED'
                          ? 'text-emerald-700'
                          : 'text-amber-800 animate-pulse'
                      }`}
                    >
                      {incident.status === 'CLOSED'
                        ? 'STOPPED (INCIDENT CLOSED)'
                        : latestCompliance.time_remaining_formatted || `${latestCompliance.clock_hours_remaining}h`}
                    </div>
                  </div>
                </div>

                <div className="p-4 bg-slate-50 rounded-xl border border-slate-200 space-y-2 text-xs">
                  <div className="flex justify-between items-center">
                    <span className="font-semibold text-slate-900">STATUTORY ASSESSMENT:</span>
                    <span
                      className={`font-mono font-bold ${
                        incident.status === 'CLOSED' ? 'text-emerald-700' : 'text-amber-800'
                      }`}
                    >
                      {incident.status === 'CLOSED'
                        ? 'CONCLUDED (INCIDENT CLOSED)'
                        : latestCompliance.status}
                    </span>
                  </div>
                  <p className="text-slate-700 leading-relaxed font-sans">{latestCompliance.rationale}</p>
                  {incident.status === 'CLOSED' ? (
                    <div className="mt-2 p-3 bg-emerald-50 border border-emerald-200 rounded text-emerald-800 font-mono text-[11px]">
                      STATUS: Incident closed. Regulatory audit trail and evidence hash chain are permanently sealed.
                    </div>
                  ) : latestCompliance.required_action ? (
                    <div className="mt-2 p-3 bg-amber-50 border border-amber-300 rounded text-amber-900 font-mono text-[11px]">
                      REQUIRED ACTION: {latestCompliance.required_action}
                    </div>
                  ) : null}
                </div>

                {/* Reviewer Sign-off controls */}
                <div className="p-4 bg-slate-50 rounded-xl border border-slate-200 flex items-center justify-between text-xs">
                  <div className="flex items-center space-x-2">
                    <span className="text-slate-500">REVIEW LIFECYCLE:</span>
                    <span className="font-mono text-blue-700 font-semibold">{latestCompliance.review_status}</span>
                    <span className="text-slate-400">•</span>
                    <span className="text-slate-500">REVIEWER: {latestCompliance.reviewer || user?.username || 'analyst'}</span>
                  </div>

                  <select
                    value={latestCompliance.review_status}
                    onChange={(e) => reviewStatusMutation.mutate(e.target.value)}
                    className="bg-white border border-slate-200 rounded-lg px-3 py-1 text-xs text-slate-800 shadow-xs focus:outline-none focus:ring-1 focus:ring-blue-500"
                  >
                    <option value="PENDING_REVIEW">PENDING_REVIEW</option>
                    <option value="IN_REVIEW">IN_REVIEW</option>
                    <option value="COMPLETED">COMPLETED</option>
                  </select>
                </div>
              </div>
            ) : (
              <div className="p-8 text-center text-xs text-slate-400 font-mono">
                NO COMPLIANCE EVALUATION RECORDED.
              </div>
            )}

            {/* Mandatory Legal Disclaimer */}
            <div className="p-4 bg-slate-50 border border-slate-200 rounded-xl text-[11px] text-slate-600 font-mono leading-relaxed">
              "This is an operational compliance aid, not legal advice. Final legal and regulatory determinations require authorized organizational/legal review."
            </div>
          </div>

          {/* Awareness Timestamp Modification Modal */}
          {isAwarenessModalOpen && (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
              <div className="bg-white border border-slate-200 rounded-xl max-w-md w-full p-6 shadow-xl text-slate-800">
                <h3 className="text-base font-bold text-slate-900 mb-2">Modify Incident Awareness Timestamp</h3>
                <p className="text-xs text-slate-500 mb-4">
                  Explicit analyst action. Records old value, new value, actor, and mandatory audit reason.
                </p>

                <div className="space-y-4 text-xs">
                  <div>
                    <label className="block text-slate-600 font-medium mb-1">New Awareness Time (UTC)</label>
                    <input
                      type="datetime-local"
                      value={newAwarenessTime}
                      onChange={(e) => setNewAwarenessTime(e.target.value)}
                      className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2.5 text-slate-900 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                    />
                  </div>

                  <div>
                    <label className="block text-slate-600 font-medium mb-1">Mandatory Regulatory Audit Reason</label>
                    <textarea
                      rows={3}
                      value={awarenessReason}
                      onChange={(e) => setAwarenessReason(e.target.value)}
                      placeholder="e.g. Forensic proxy inspection revealed staging occurred 4 hours prior..."
                      className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2.5 text-slate-900 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                    />
                  </div>
                </div>

                <div className="mt-6 flex justify-end space-x-3">
                  <button
                    onClick={() => setIsAwarenessModalOpen(false)}
                    className="px-4 py-2 bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 rounded-lg text-xs font-semibold shadow-xs transition-colors"
                  >
                    Cancel
                  </button>
                  <button
                    onClick={() => awarenessMutation.mutate()}
                    disabled={awarenessMutation.isPending || !awarenessReason.trim()}
                    className="px-4 py-2 bg-amber-600 hover:bg-amber-700 text-white rounded-lg text-xs font-semibold shadow-xs disabled:opacity-50 transition-colors"
                  >
                    {awarenessMutation.isPending ? 'Recalculating Clock...' : 'Confirm & Recalculate'}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 10: REPORT GENERATION & DOWNLOAD */}
      {activeTab === 'report' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200/80 rounded-xl p-6 shadow-xs space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200">
              <div>
                <h3 className="text-base font-bold text-slate-900 flex items-center space-x-2">
                  <FileText className="w-5 h-5 text-blue-600" />
                  <span>Defensible 21-Section ReportLab PDF Engine</span>
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Compiled directly from real database records with SHA-256 byte verification seal.
                </p>
              </div>

              <button
                onClick={() => reportMutation.mutate()}
                disabled={reportMutation.isPending}
                className="inline-flex items-center space-x-2 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-colors disabled:opacity-50"
              >
                <Download className="w-4 h-4" />
                <span>{reportMutation.isPending ? 'GENERATING PDF...' : 'GENERATE AUDIT PDF'}</span>
              </button>
            </div>

            {/* Generated Reports List */}
            {reportsList && reportsList.length > 0 ? (
              <div className="space-y-4">
                <h4 className="text-xs font-bold text-slate-500 uppercase font-mono">Available Incident Reports</h4>
                <div className="space-y-3">
                  {reportsList.map((rep) => (
                    <div
                      key={rep.id}
                      className="p-4 bg-slate-50 rounded-xl border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4 text-xs"
                    >
                      <div className="space-y-1">
                        <div className="font-bold text-slate-900 text-sm">{rep.title}</div>
                        <div className="font-mono text-slate-500 text-[11px]">
                          VERSION: {rep.report_version || '1.0'} • GENERATED: {new Date(rep.generated_at).toUTCString()}
                        </div>
                        <div className="font-mono text-emerald-700 text-[11px] truncate max-w-md" title={rep.sha256}>
                          SHA-256 SEAL: {rep.sha256}
                        </div>
                      </div>

                      <button
                        onClick={async () => {
                          try {
                            setDownloadingReportId(rep.id);
                            await downloadReportPdf(
                              rep.id,
                              `incident-${incident.id}-dossier-v${rep.report_version || '1.0'}.pdf`
                            );
                          } catch (err: any) {
                            toast.error('Download Failed', err.message || 'Failed to download report PDF.');
                          } finally {
                            setDownloadingReportId(null);
                          }
                        }}
                        disabled={downloadingReportId === rep.id}
                        className="inline-flex items-center space-x-2 px-4 py-2 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-xs font-semibold shrink-0 shadow-xs transition-colors disabled:opacity-50"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>{downloadingReportId === rep.id ? 'DOWNLOADING...' : 'DOWNLOAD PDF'}</span>
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="p-8 text-center text-xs text-slate-400 font-mono">
                NO REPORTS COMPILED YET. CLICK 'GENERATE AUDIT PDF' TO BUILD 21-SECTION DOSSIER.
              </div>
            )}

            {/* 21-Section Architecture Coverage Preview */}
            <div className="mt-6 pt-4 border-t border-slate-200 text-xs">
              <span className="font-mono text-slate-600 block mb-2 font-bold uppercase">
                21 Mandated Audit Report Sections:
              </span>
              <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2 font-mono text-[11px] text-slate-500">
                <span>1. Executive Summary</span>
                <span>2. Incident Details</span>
                <span>3. Detection/Awareness</span>
                <span>4. Severity & Impact</span>
                <span>5. Affected Assets</span>
                <span>6. IOCs Inventory</span>
                <span>7. Findings & Evidence</span>
                <span>8. Evidence Inventory</span>
                <span>9. Hash Chain Timeline</span>
                <span>10. NIST SP 800-61 Rev 3</span>
                <span>11. MITRE ATT&CK v19.2</span>
                <span>12. Response Actions</span>
                <span>13. Approval History</span>
                <span>14. Simulated Containment Actions</span>
                <span>15. Compliance Assessment</span>
                <span>16. Notification Status</span>
                <span>17. Missing Information</span>
                <span>18. Analyst Notes</span>
                <span>19. Final Status</span>
                <span>20. Evidence Integrity</span>
                <span>21. Audit Summary</span>
              </div>
            </div>
          </div>

          {/* Suggestion 3: OASIS STIX 2.1 Threat Intel Bundle Card */}
          <div className="bg-white border border-slate-200/80 rounded-xl p-6 shadow-xs space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200">
              <div>
                <h3 className="text-base font-bold text-slate-900 flex items-center space-x-2">
                  <Share2 className="w-5 h-5 text-indigo-600" />
                  <span>OASIS STIX 2.1 Cyber Threat Intelligence (CTI) Bundle</span>
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Standardized JSON bundle conforming to OASIS STIX 2.1 for cross-SOC sharing, MISP, OpenCTI, and threat intel sharing.
                </p>
              </div>

              <div className="flex items-center space-x-2">
                <button
                  onClick={handleToggleStixPreview}
                  disabled={loadingStixPreview}
                  className="inline-flex items-center space-x-1.5 px-3 py-2 bg-slate-50 hover:bg-slate-100 text-slate-700 rounded-lg text-xs font-semibold border border-slate-200 shadow-xs transition-colors"
                >
                  <Code2 className="w-4 h-4 text-blue-600" />
                  <span>{loadingStixPreview ? 'LOADING...' : showStixPreview ? 'HIDE JSON PREVIEW' : 'PREVIEW JSON'}</span>
                </button>

                <button
                  onClick={async () => {
                    try {
                      setDownloadingStix(true);
                      await downloadSTIXBundle(incident.id, `incident-${incident.id}-stix2.1.json`);
                    } catch (err: any) {
                      toast.error('Download Failed', err.message || 'Failed to download STIX bundle.');
                    } finally {
                      setDownloadingStix(false);
                    }
                  }}
                  disabled={downloadingStix}
                  className="inline-flex items-center space-x-2 px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-colors disabled:opacity-50"
                >
                  <Download className="w-4 h-4" />
                  <span>{downloadingStix ? 'DOWNLOADING...' : 'DOWNLOAD STIX 2.1 (.JSON)'}</span>
                </button>
              </div>
            </div>

            {/* STIX 2.1 Object Metrics Summary */}
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-3 text-xs font-mono">
              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Total Objects</div>
                <div className="text-xl font-bold text-slate-900 mt-0.5">
                  {stixSummary ? stixSummary.total_objects : '—'}
                </div>
                <div className="text-[10px] text-slate-400">Bundle SDO/SRO</div>
              </div>

              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Indicators</div>
                <div className="text-xl font-bold text-orange-600 mt-0.5">
                  {stixSummary ? stixSummary.indicator_count : '—'}
                </div>
                <div className="text-[10px] text-slate-400">IPs, Hashes, FQDNs</div>
              </div>

              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Attack Patterns</div>
                <div className="text-xl font-bold text-purple-700 mt-0.5">
                  {stixSummary ? stixSummary.attack_pattern_count : '—'}
                </div>
                <div className="text-[10px] text-slate-400">MITRE Techniques</div>
              </div>

              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Observed Data</div>
                <div className="text-xl font-bold text-emerald-700 mt-0.5">
                  {stixSummary ? stixSummary.observed_data_count : '—'}
                </div>
                <div className="text-[10px] text-slate-400">Forensic Evidence</div>
              </div>

              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Courses of Action</div>
                <div className="text-xl font-bold text-blue-700 mt-0.5">
                  {stixSummary ? stixSummary.action_count : '—'}
                </div>
                <div className="text-[10px] text-slate-400">IR Playbook Steps</div>
              </div>

              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <div className="text-slate-500 text-[10px] uppercase font-semibold">Relationships</div>
                <div className="text-xl font-bold text-indigo-700 mt-0.5">
                  {stixSummary ? stixSummary.relationship_count : '—'}
                </div>
                <div className="text-[10px] text-slate-400">Graph SRO Links</div>
              </div>
            </div>

            {/* STIX Spec Information Callout */}
            <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-xs font-mono text-slate-600 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <span className="text-slate-400">SPECIFICATION:</span> <span className="text-slate-800 font-semibold">OASIS STIX™ Version 2.1</span>
                <span className="mx-2 text-slate-300">•</span>
                <span className="text-slate-400">MARKING:</span> <span className="text-amber-700 font-semibold">TLP:AMBER</span>
                <span className="mx-2 text-slate-300">•</span>
                <span className="text-slate-400">IDENTITY:</span> <span className="text-slate-800 font-semibold">PacketPatrol CSIRT (Enterprise Cyber Defense)</span>
              </div>
              <div className="text-indigo-700 font-bold text-[11px]">
                BUNDLE ID: {stixSummary?.bundle_id ? stixSummary.bundle_id.slice(0, 24) + '...' : 'bundle--auto'}
              </div>
            </div>

            {/* Expandable JSON Preview */}
            {showStixPreview && (
              <div className="space-y-2 pt-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono text-slate-500 uppercase font-bold">
                    OASIS STIX 2.1 JSON Inspection
                  </span>
                  <button
                    onClick={() => {
                      if (stixPreviewJson) {
                        navigator.clipboard.writeText(stixPreviewJson);
                        toast.success('STIX 2.1 JSON copied to clipboard.', 'Copied');
                      }
                    }}
                    className="inline-flex items-center space-x-1 px-2.5 py-1 bg-slate-100 hover:bg-slate-200 text-xs text-slate-700 rounded font-mono border border-slate-200"
                  >
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy JSON</span>
                  </button>
                </div>
                <pre className="bg-slate-900 border border-slate-800 rounded-lg p-4 text-[11px] font-mono text-emerald-400 overflow-x-auto max-h-96 overflow-y-auto leading-relaxed">
                  {stixPreviewJson || 'Loading STIX 2.1 bundle representation...'}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Why Am I Seeing This Modal */}
      <WhyAmISeeingThisModal
        action={modalAction}
        isOpen={isWhyModalOpen}
        onClose={() => {
          setIsWhyModalOpen(false);
          setModalAction(null);
        }}
      />

      {/* Archive Incident Modal (SOC Lead with Mandatory Audit Reason) */}
      <ArchiveIncidentModal
        isOpen={isArchiveModalOpen}
        incidentId={incident.id}
        incidentTitle={incident.title}
        onClose={() => setIsArchiveModalOpen(false)}
        onConfirm={async (payload) => {
          await archiveMutation.mutateAsync(payload);
        }}
        isLoading={archiveMutation.isPending}
      />
    </div>
  );
};
