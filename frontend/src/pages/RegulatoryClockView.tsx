import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Clock,
  AlertTriangle,
  CheckCircle2,
  ArrowRight,
  ExternalLink,
  Search,
  Scale,
  Timer,
  RefreshCw,
  Info,
  Shield,
  FileText,
  AlertOctagon
} from 'lucide-react';
import { fetchIncidents, fetchCompliance, fetchAnalystsWorkload } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { IncidentListItem, ComplianceAssessment } from '../types';

export const RegulatoryClockView: React.FC = () => {
  const navigate = useNavigate();
  const { user, isLead } = useAuth();

  // Filter States
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ACTIVE'); // ACTIVE | CLOSED | ALL
  const [urgencyFilter, setUrgencyFilter] = useState<string>('ALL'); // ALL | CRITICAL | WARNING | ON_TRACK | CONCLUDED
  const [assigneeFilter, setAssigneeFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);

  // Live seconds ticker for client-side fluid countdown display
  const [currentTime, setCurrentTime] = useState<Date>(new Date());
  useEffect(() => {
    const timer = setInterval(() => setCurrentTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  // Fetch Incidents (Server-Authoritative Scope: Analyst sees workspace, Lead sees global)
  const {
    data: incidentListData,
    isLoading: isLoadingIncidents,
    refetch: refetchIncidents,
  } = useQuery({
    queryKey: ['clock-incidents', { limit: 100 }],
    queryFn: () => fetchIncidents({ limit: 100 }),
    refetchInterval: 15000,
  });

  // Fetch Analysts workload for Lead filter
  const { data: analysts } = useQuery({
    queryKey: ['analysts-workload'],
    queryFn: fetchAnalystsWorkload,
    enabled: isLead,
  });

  const allIncidents = useMemo(() => incidentListData?.items || [], [incidentListData]);

  // Filter incidents that have awareness timestamp
  const clockIncidents = useMemo(() => {
    return allIncidents.filter((inc) => !!inc.awareness_timestamp);
  }, [allIncidents]);

  // Auto-select most urgent incident if none selected
  useEffect(() => {
    if (!selectedIncidentId && clockIncidents.length > 0) {
      // Prioritize active incident with lowest hours remaining
      const active = clockIncidents.filter((i) => i.status !== 'CLOSED');
      if (active.length > 0) {
        active.sort((a, b) => {
          const dateA = new Date(a.awareness_timestamp).getTime();
          const dateB = new Date(b.awareness_timestamp).getTime();
          return dateA - dateB; // earlier awareness = less time remaining
        });
        setSelectedIncidentId(active[0].id);
      } else {
        setSelectedIncidentId(clockIncidents[0].id);
      }
    }
  }, [clockIncidents, selectedIncidentId]);

  // Selected incident details
  const selectedIncident = useMemo(() => {
    return clockIncidents.find((i) => i.id === selectedIncidentId) || clockIncidents[0] || null;
  }, [clockIncidents, selectedIncidentId]);

  // Authoritative Compliance Assessment for selected incident
  const { data: complianceAssessments, isLoading: isLoadingCompliance } = useQuery({
    queryKey: ['incident-compliance', selectedIncident?.id],
    queryFn: () => (selectedIncident ? fetchCompliance(selectedIncident.id) : Promise.resolve([])),
    enabled: !!selectedIncident?.id,
    refetchInterval: 10000,
  });

  const latestCompliance: ComplianceAssessment | null = useMemo(() => {
    if (!complianceAssessments || complianceAssessments.length === 0) return null;
    return complianceAssessments[complianceAssessments.length - 1];
  }, [complianceAssessments]);

  // Deterministic deadline calculation helper (awareness_timestamp + 72h)
  const calculateDeadline = (awarenessIso: string) => {
    const awareDate = new Date(awarenessIso);
    return new Date(awareDate.getTime() + 72 * 60 * 60 * 1000);
  };

  // Remaining time calculation in seconds
  const getRemainingSeconds = (incident: IncidentListItem) => {
    if (incident.status === 'CLOSED') return 0;
    const deadline = calculateDeadline(incident.awareness_timestamp);
    const diff = (deadline.getTime() - currentTime.getTime()) / 1000;
    return Math.max(0, diff);
  };

  // Filtered Incidents List
  const filteredIncidents = useMemo(() => {
    return clockIncidents.filter((inc) => {
      // Status filter
      if (statusFilter === 'ACTIVE' && inc.status === 'CLOSED') return false;
      if (statusFilter === 'CLOSED' && inc.status !== 'CLOSED') return false;

      // Severity filter
      if (severityFilter !== 'ALL' && inc.severity !== severityFilter) return false;

      // Assignee filter (Lead only)
      if (isLead && assigneeFilter !== 'ALL') {
        const ownerName = inc.owner || 'Unassigned';
        if (ownerName !== assigneeFilter) return false;
      }

      // Urgency filter
      if (urgencyFilter !== 'ALL') {
        if (inc.status === 'CLOSED') {
          if (urgencyFilter !== 'CONCLUDED') return false;
        } else {
          const remHours = getRemainingSeconds(inc) / 3600;
          if (urgencyFilter === 'CRITICAL' && remHours > 12) return false;
          if (urgencyFilter === 'WARNING' && (remHours <= 12 || remHours > 24)) return false;
          if (urgencyFilter === 'ON_TRACK' && remHours <= 24) return false;
        }
      }

      // Search query
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchTitle = inc.title.toLowerCase().includes(q);
        const matchType = inc.incident_type.toLowerCase().includes(q);
        const matchId = inc.id.toLowerCase().includes(q);
        const matchOwner = (inc.owner || '').toLowerCase().includes(q);
        if (!matchTitle && !matchType && !matchId && !matchOwner) return false;
      }

      return true;
    });
  }, [clockIncidents, statusFilter, severityFilter, urgencyFilter, assigneeFilter, searchQuery, isLead, currentTime]);

  // Selected incident clock metrics
  const selectedRemainingSecs = selectedIncident ? getRemainingSeconds(selectedIncident) : 0;
  const isSelectedClosed = selectedIncident?.status === 'CLOSED';

  const clockHours = Math.floor(selectedRemainingSecs / 3600);
  const clockMins = Math.floor((selectedRemainingSecs % 3600) / 60);
  const clockSecs = Math.floor(selectedRemainingSecs % 60);

  // Milestone phase determination
  // T+0 to T+4: Phase 1 (Detection & Triage)
  // T+4 to T+24: Phase 2 (Supervisory & Impact Review)
  // T+24 to T+54: Phase 3 (Formal Initial Notice)
  // T+54 to T+72: Phase 4 (Full Forensic Annex Filing)
  const elapsedHours = selectedIncident
    ? Math.max(0, (currentTime.getTime() - new Date(selectedIncident.awareness_timestamp).getTime()) / (1000 * 3600))
    : 0;

  const currentPhase = isSelectedClosed
    ? 5
    : elapsedHours < 4
    ? 1
    : elapsedHours < 24
    ? 2
    : elapsedHours < 54
    ? 3
    : 4;

  const phasePercentage = isSelectedClosed ? 100 : Math.min(100, Math.round((elapsedHours / 72) * 100));

  return (
    <div className="space-y-6">
      {/* 1. Header Banner */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-6 shadow-xs">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-blue-50 border border-blue-200 text-blue-700 text-xs font-mono font-bold tracking-wide mb-2 shadow-2xs">
              <span className="w-2 h-2 rounded-full bg-blue-600 animate-pulse"></span>
              <span>GDPR ART. 33 STATUTORY COMPLIANCE ENGINE</span>
              <span className="text-slate-300">|</span>
              <span>{isLead ? 'GLOBAL SUPERVISORY CONSOLE' : 'ASSIGNED WORKSPACE'}</span>
            </div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight flex items-center gap-2.5">
              <Clock className="w-6 h-6 text-blue-600" />
              <span>Regulatory 72-Hour Breach Clock</span>
            </h1>
            <p className="text-xs text-slate-500 font-sans mt-1 max-w-3xl leading-relaxed">
              Deterministic European Data Protection Commission (DPC) statutory deadline governance under GDPR Article 33.1.
              Deadlines are strictly locked to initial awareness verification (<code className="font-mono text-slate-700 bg-slate-100 px-1 py-0.5 rounded">awareness_timestamp + 72.0h</code>).
            </p>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              onClick={() => refetchIncidents()}
              className="inline-flex items-center space-x-1.5 px-3 py-2 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold transition-colors border border-slate-200/60"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh Feed</span>
            </button>
            {selectedIncident && (
              <button
                onClick={() => navigate(`/incidents/${selectedIncident.id}`)}
                className="inline-flex items-center space-x-1.5 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold shadow-xs transition-all active:scale-95"
              >
                <span>Open Dossier #{selectedIncident.id.slice(0, 8)}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* 2. Main Regulatory Clock & Active Incident Stage */}
      {selectedIncident ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Column (8-col): Digital Statutory Countdown Card + Milestone Timeline */}
          <div className="lg:col-span-8 space-y-6">
            {/* High-Contrast Digital Countdown Terminal Card */}
            <div className="bg-[#0c1322] text-white rounded-2xl p-6 sm:p-7 border border-slate-800 shadow-lg relative overflow-hidden ring-1 ring-blue-500/20">
              <div className="absolute -right-20 -top-20 w-80 h-80 bg-blue-600/15 rounded-full blur-3xl pointer-events-none animate-pulse"></div>
              <div className="absolute -left-20 -bottom-20 w-80 h-80 bg-amber-500/10 rounded-full blur-3xl pointer-events-none"></div>

              <div className="relative z-10 space-y-6">
                {/* Stage Header */}
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
                  <div className="flex items-center space-x-3">
                    <span className="p-2 bg-blue-950/80 text-blue-400 rounded-lg border border-blue-800/60">
                      <Timer className="w-5 h-5" />
                    </span>
                    <div>
                      <div className="text-[11px] font-mono text-slate-400 uppercase tracking-wider">
                        ARTICLE 33.1 STATUTORY BREACH COUNTDOWN
                      </div>
                      <div className="text-sm font-bold text-white tracking-tight flex items-center gap-2 mt-0.5">
                        <span>{selectedIncident.title}</span>
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 border border-slate-700">
                          #{selectedIncident.id.slice(0, 8)}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Urgency Badge */}
                  <div>
                    {isSelectedClosed ? (
                      <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-500/40 text-xs font-mono font-bold">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                        <span>CONCLUDED (INCIDENT CLOSED)</span>
                      </span>
                    ) : selectedRemainingSecs <= 0 ? (
                      <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-rose-950 text-rose-300 border border-rose-500/40 text-xs font-mono font-bold animate-pulse">
                        <AlertOctagon className="w-3.5 h-3.5 text-rose-400" />
                        <span>DEADLINE EXPIRED</span>
                      </span>
                    ) : selectedRemainingSecs <= 12 * 3600 ? (
                      <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-rose-950/80 text-rose-300 border border-rose-500/40 text-xs font-mono font-bold animate-pulse">
                        <AlertTriangle className="w-3.5 h-3.5 text-rose-400" />
                        <span>CRITICAL COUNTDOWN (&lt;12H)</span>
                      </span>
                    ) : selectedRemainingSecs <= 24 * 3600 ? (
                      <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-amber-950 text-amber-300 border border-amber-500/40 text-xs font-mono font-bold">
                        <Clock className="w-3.5 h-3.5 text-amber-400" />
                        <span>DEADLINE APPROACHING</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-blue-950 text-blue-300 border border-blue-500/40 text-xs font-mono font-bold">
                        <Shield className="w-3.5 h-3.5 text-blue-400" />
                        <span>STATUTORY CLOCK ACTIVE</span>
                      </span>
                    )}
                  </div>
                </div>

                {/* Big Digital Numbers */}
                <div className="py-2 flex flex-col sm:flex-row items-baseline sm:items-center justify-between gap-6">
                  {isSelectedClosed ? (
                    <div className="font-mono">
                      <div className="text-3xl sm:text-4xl font-extrabold text-emerald-400 tracking-tight">
                        STOPPED (INCIDENT CLOSED)
                      </div>
                      <div className="text-xs text-slate-400 mt-2 font-sans max-w-md">
                        The incident has been verified and closed. The tamper-evident evidence chain is permanently sealed.
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-baseline gap-3 sm:gap-4 font-mono select-none">
                      {/* Hours */}
                      <div className="flex flex-col">
                        <span className="text-5xl sm:text-6xl font-black tracking-tight text-white">
                          {String(clockHours).padStart(2, '0')}
                        </span>
                        <span className="text-[11px] text-slate-400 uppercase tracking-widest mt-1">Hours</span>
                      </div>
                      <span className="text-4xl sm:text-5xl font-black text-sky-400 pb-4">:</span>
                      {/* Minutes */}
                      <div className="flex flex-col">
                        <span className="text-5xl sm:text-6xl font-black tracking-tight text-white">
                          {String(clockMins).padStart(2, '0')}
                        </span>
                        <span className="text-[11px] text-slate-400 uppercase tracking-widest mt-1">Minutes</span>
                      </div>
                      <span className="text-4xl sm:text-5xl font-black text-sky-400 pb-4">:</span>
                      {/* Seconds */}
                      <div className="flex flex-col">
                        <span
                          className={`text-5xl sm:text-6xl font-black tracking-tight ${
                            selectedRemainingSecs <= 12 * 3600
                              ? 'text-rose-400'
                              : selectedRemainingSecs <= 24 * 3600
                              ? 'text-amber-400'
                              : 'text-sky-400'
                          }`}
                        >
                          {String(clockSecs).padStart(2, '0')}
                        </span>
                        <span className="text-[11px] text-slate-400 uppercase tracking-widest mt-1">Seconds</span>
                      </div>
                    </div>
                  )}

                  {/* Right Enclave Box */}
                  <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 text-right shrink-0">
                    <div className="text-[10px] font-mono text-slate-400 uppercase tracking-wider">
                      Authoritative Enclave Status
                    </div>
                    <div className="text-xs font-mono font-bold text-emerald-400 flex items-center gap-1.5 justify-end mt-1">
                      <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
                      <span>GDPR ART. 33 ENFORCED</span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-500 mt-1">
                      72.0h Deterministic Window
                    </div>
                  </div>
                </div>

                {/* 4 Bottom Metric Pills */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-4 border-t border-slate-800/80 font-mono text-xs">
                  <div className="bg-slate-900/70 p-3 rounded-xl border border-slate-800">
                    <span className="text-slate-400 block text-[10px] uppercase">Awareness Timestamp</span>
                    <span className="text-white font-bold mt-1 block truncate">
                      {new Date(selectedIncident.awareness_timestamp).toUTCString()}
                    </span>
                  </div>

                  <div className="bg-slate-900/70 p-3 rounded-xl border border-slate-800">
                    <span className="text-slate-400 block text-[10px] uppercase">Notification Deadline (+72h)</span>
                    <span className="text-amber-300 font-bold mt-1 block truncate">
                      {calculateDeadline(selectedIncident.awareness_timestamp).toUTCString()}
                    </span>
                  </div>

                  <div className="bg-slate-900/70 p-3 rounded-xl border border-slate-800">
                    <span className="text-slate-400 block text-[10px] uppercase">Supervisory Authority</span>
                    <span className="text-white font-bold mt-1 block truncate" title="Data Protection Commission (DPC)">
                      {latestCompliance?.regulatory_authority || 'DPC (Ireland) & ECB'}
                    </span>
                  </div>

                  <div className="bg-slate-900/70 p-3 rounded-xl border border-slate-800">
                    <span className="text-slate-400 block text-[10px] uppercase">Assigned Operator</span>
                    <span className="text-sky-300 font-bold mt-1 block truncate">
                      @{selectedIncident.owner || 'unassigned'}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* 4-Phase Statutory Milestone Progression */}
            <div className="bg-white rounded-2xl border border-slate-200/80 p-6 shadow-xs space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-center space-x-2">
                  <Scale className="w-4 h-4 text-blue-600" />
                  <h3 className="text-sm font-bold text-slate-900 uppercase font-mono tracking-wider">
                    4-Phase Statutory Milestone Progression
                  </h3>
                </div>

                <div className="flex items-center space-x-3">
                  <div className="flex items-center space-x-2">
                    <div className="w-24 h-2 bg-slate-100 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-blue-600 rounded-full transition-all duration-500"
                        style={{ width: `${phasePercentage}%` }}
                      />
                    </div>
                    <span className="text-[11px] font-mono text-slate-500">{phasePercentage}%</span>
                  </div>

                  <span className="text-[11px] font-mono font-bold px-2.5 py-0.5 rounded-full bg-blue-50 text-blue-700 border border-blue-200">
                    {isSelectedClosed ? 'CONCLUDED' : `Phase ${currentPhase} Active`}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-4 gap-3.5 pt-1">
                {/* Phase 1 */}
                <div
                  className={`p-4 rounded-xl border transition-all ${
                    currentPhase > 1
                      ? 'border-emerald-200 bg-emerald-50/40'
                      : currentPhase === 1
                      ? 'border-blue-500 bg-blue-50/40 ring-1 ring-blue-500/20'
                      : 'border-slate-200 bg-slate-50 opacity-60'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-mono font-bold text-slate-600">T+0h to T+4h</span>
                    {currentPhase > 1 ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                    ) : (
                      <span className="w-2 h-2 rounded-full bg-blue-600 animate-ping"></span>
                    )}
                  </div>
                  <div className="text-xs font-bold text-slate-900 mt-2">Phase 1: Detection &amp; Triage</div>
                  <p className="text-[11px] text-slate-500 mt-1 leading-normal">
                    Initial awareness logging, scope estimation, and evidence freeze.
                  </p>
                  <div className="mt-3 pt-2 border-t border-slate-200/60 text-[10px] font-mono text-slate-600 font-medium">
                    {currentPhase > 1 ? 'Complete' : 'In Progress'}
                  </div>
                </div>

                {/* Phase 2 */}
                <div
                  className={`p-4 rounded-xl border transition-all ${
                    currentPhase > 2
                      ? 'border-emerald-200 bg-emerald-50/40'
                      : currentPhase === 2
                      ? 'border-amber-400 bg-amber-50/40 ring-1 ring-amber-400/30'
                      : 'border-slate-200 bg-slate-50 opacity-60'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-mono font-bold text-slate-600">T+4h to T+24h</span>
                    {currentPhase > 2 ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                    ) : currentPhase === 2 ? (
                      <span className="w-2 h-2 rounded-full bg-amber-500 animate-ping"></span>
                    ) : (
                      <Clock className="w-3.5 h-3.5 text-slate-400" />
                    )}
                  </div>
                  <div className="text-xs font-bold text-slate-900 mt-2">Phase 2: Supervisory &amp; Impact Review</div>
                  <p className="text-[11px] text-slate-500 mt-1 leading-normal">
                    PII exposure quantification, dual-analyst containment, and legal threshold review.
                  </p>
                  <div className="mt-3 pt-2 border-t border-slate-200/60 text-[10px] font-mono text-slate-600 font-medium">
                    {currentPhase > 2 ? 'Complete' : currentPhase === 2 ? 'In Progress' : 'Pending'}
                  </div>
                </div>

                {/* Phase 3 */}
                <div
                  className={`p-4 rounded-xl border transition-all ${
                    currentPhase > 3
                      ? 'border-emerald-200 bg-emerald-50/40'
                      : currentPhase === 3
                      ? 'border-amber-400 bg-amber-50/40 ring-1 ring-amber-400/30'
                      : 'border-slate-200 bg-slate-50 opacity-60'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-mono font-bold text-slate-600">T+24h to T+54h</span>
                    {currentPhase > 3 ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                    ) : currentPhase === 3 ? (
                      <span className="w-2 h-2 rounded-full bg-amber-500 animate-ping"></span>
                    ) : (
                      <Clock className="w-3.5 h-3.5 text-slate-400" />
                    )}
                  </div>
                  <div className="text-xs font-bold text-slate-900 mt-2">Phase 3: Formal Initial Notice</div>
                  <p className="text-[11px] text-slate-500 mt-1 leading-normal">
                    Transmission of preliminary Article 33.1 formal disclosure to lead supervisory authority.
                  </p>
                  <div className="mt-3 pt-2 border-t border-slate-200/60 text-[10px] font-mono text-slate-600 font-medium">
                    {currentPhase > 3 ? 'Complete' : currentPhase === 3 ? 'In Progress' : 'Scheduled'}
                  </div>
                </div>

                {/* Phase 4 */}
                <div
                  className={`p-4 rounded-xl border transition-all ${
                    currentPhase > 4
                      ? 'border-emerald-200 bg-emerald-50/40'
                      : currentPhase === 4
                      ? 'border-rose-400 bg-rose-50/40 ring-1 ring-rose-400/30'
                      : 'border-slate-200 bg-slate-50 opacity-60'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-mono font-bold text-slate-600">T+54h to T+72h</span>
                    {currentPhase > 4 ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                    ) : (
                      <Clock className="w-3.5 h-3.5 text-slate-400" />
                    )}
                  </div>
                  <div className="text-xs font-bold text-slate-900 mt-2">Phase 4: Full Forensic Annex Filing</div>
                  <p className="text-[11px] text-slate-500 mt-1 leading-normal">
                    Exhaustive root-cause dossier, cryptographic evidence seals, and post-containment measures.
                  </p>
                  <div className="mt-3 pt-2 border-t border-slate-200/60 text-[10px] font-mono text-slate-600 font-medium">
                    {currentPhase > 4 ? 'Concluded' : 'Scheduled · Due at 72h'}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Right Column (4-col): Authoritative Statutory Assessment & Supervisory Review */}
          <div className="lg:col-span-4 space-y-6">
            <div className="bg-white rounded-2xl border border-slate-200/80 p-6 shadow-xs space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center space-x-2">
                  <FileText className="w-4 h-4 text-blue-600" />
                  <h3 className="text-sm font-bold text-slate-900 uppercase font-mono tracking-wider">
                    Statutory Assessment
                  </h3>
                </div>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-100 text-slate-700">
                  GDPR ART. 33
                </span>
              </div>

              {isLoadingCompliance ? (
                <div className="py-8 text-center text-xs font-mono text-slate-400">
                  Loading statutory compliance assessment...
                </div>
              ) : latestCompliance ? (
                <div className="space-y-4 text-xs">
                  {/* Status Box */}
                  <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 space-y-1">
                    <div className="text-[10px] font-mono text-slate-500 uppercase">Compliance Evaluation</div>
                    <div
                      className={`text-sm font-bold font-mono ${
                        selectedIncident.status === 'CLOSED'
                          ? 'text-emerald-700'
                          : latestCompliance.requires_notification
                          ? 'text-amber-800'
                          : 'text-slate-700'
                      }`}
                    >
                      {selectedIncident.status === 'CLOSED'
                        ? 'CONCLUDED (INCIDENT CLOSED)'
                        : latestCompliance.status || 'ACTION REQUIRED'}
                    </div>
                  </div>

                  {/* Requirements List */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                      <span className="text-slate-600">Personal Data Involved</span>
                      <span
                        className={`font-mono font-bold px-2 py-0.5 rounded text-[10px] ${
                          latestCompliance.personal_data_involvement
                            ? 'bg-amber-100 text-amber-800'
                            : 'bg-slate-200 text-slate-700'
                        }`}
                      >
                        {latestCompliance.personal_data_involvement ? 'YES' : 'NO'}
                      </span>
                    </div>

                    <div className="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                      <span className="text-slate-600">Breach Confirmed</span>
                      <span
                        className={`font-mono font-bold px-2 py-0.5 rounded text-[10px] ${
                          latestCompliance.breach_confirmation
                            ? 'bg-rose-100 text-rose-800'
                            : 'bg-slate-200 text-slate-700'
                        }`}
                      >
                        {latestCompliance.breach_confirmation ? 'YES' : 'NO'}
                      </span>
                    </div>

                    <div className="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                      <span className="text-slate-600">Risk to Data Subjects</span>
                      <span
                        className={`font-mono font-bold px-2 py-0.5 rounded text-[10px] ${
                          latestCompliance.risk_to_individuals === 'HIGH'
                            ? 'bg-rose-100 text-rose-800'
                            : latestCompliance.risk_to_individuals === 'MEDIUM'
                            ? 'bg-amber-100 text-amber-800'
                            : 'bg-emerald-100 text-emerald-800'
                        }`}
                      >
                        {latestCompliance.risk_to_individuals}
                      </span>
                    </div>

                    <div className="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                      <span className="text-slate-600">Notification Mandatory</span>
                      <span
                        className={`font-mono font-bold px-2 py-0.5 rounded text-[10px] ${
                          latestCompliance.requires_notification
                            ? 'bg-amber-100 text-amber-800 border border-amber-300'
                            : 'bg-slate-200 text-slate-700'
                        }`}
                      >
                        {latestCompliance.requires_notification ? 'YES (72H CLOCK)' : 'NO (INTERNAL LOG)'}
                      </span>
                    </div>
                  </div>

                  {/* Rationale */}
                  <div className="p-3 bg-slate-50 rounded-xl border border-slate-200 space-y-1">
                    <div className="text-[10px] font-mono text-slate-500 uppercase">Assessment Rationale</div>
                    <p className="text-[11px] text-slate-700 leading-relaxed font-sans">
                      {latestCompliance.rationale || 'Awaiting preliminary classification.'}
                    </p>
                  </div>

                  {/* Required Action */}
                  {latestCompliance.required_action && (
                    <div className="p-3 bg-amber-50 rounded-xl border border-amber-200 space-y-1">
                      <div className="text-[10px] font-mono text-amber-900 font-bold uppercase">Required Action</div>
                      <p className="text-[11px] text-amber-950 leading-relaxed font-sans font-medium">
                        {latestCompliance.required_action}
                      </p>
                    </div>
                  )}

                  {/* Action Link to Incident Dossier */}
                  <button
                    onClick={() => navigate(`/incidents/${selectedIncident.id}?tab=compliance`)}
                    className="w-full py-2.5 px-4 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-semibold flex items-center justify-center space-x-2 transition-colors shadow-xs"
                  >
                    <span>Manage Compliance in Case #{selectedIncident.id.slice(0, 8)}</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </button>
                </div>
              ) : (
                <div className="py-6 text-center text-xs text-slate-500 font-sans">
                  No compliance assessment recorded yet. Visit the case dossier to evaluate.
                </div>
              )}
            </div>
          </div>
        </div>
      ) : (
        <div className="p-12 bg-white border border-slate-200 rounded-2xl text-center space-y-3">
          <Clock className="w-10 h-10 text-slate-400 mx-auto" />
          <h3 className="text-base font-bold text-slate-900">No Incidents with Active Awareness Clocks</h3>
          <p className="text-xs text-slate-500 max-w-md mx-auto">
            Currently there are no incidents in your workspace with an awareness timestamp registered.
          </p>
        </div>
      )}

      {/* 3. Incidents Queue & Clock Filter Table */}
      <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
          <div>
            <h3 className="text-base font-bold text-slate-900 tracking-tight flex items-center space-x-2">
              <Timer className="w-4 h-4 text-blue-600" />
              <span>Breach Notification Inventory</span>
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              {isLead
                ? 'Global organizational view across all operator workspaces.'
                : 'Showing active and historical incidents assigned to your analyst workspace.'}
            </p>
          </div>

          <div className="text-xs font-mono text-slate-500">
            Total Monitored Cases: <span className="font-bold text-slate-900">{filteredIncidents.length}</span>
          </div>
        </div>

        {/* Filter Controls Bar */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 pt-1">
          {/* Search Box */}
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search title, ID, type..."
              className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-8 pr-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
            />
          </div>

          {/* Status Filter */}
          <div>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-1.5 text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
            >
              <option value="ACTIVE">Status: Active Only</option>
              <option value="CLOSED">Status: Concluded (Closed)</option>
              <option value="ALL">Status: All States</option>
            </select>
          </div>

          {/* Urgency Filter */}
          <div>
            <select
              value={urgencyFilter}
              onChange={(e) => setUrgencyFilter(e.target.value)}
              className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-1.5 text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
            >
              <option value="ALL">Urgency: All Windows</option>
              <option value="CRITICAL">Critical (&lt; 12h remaining)</option>
              <option value="WARNING">Approaching (12h - 24h)</option>
              <option value="ON_TRACK">On Track (&gt; 24h remaining)</option>
              <option value="CONCLUDED">Concluded (Closed)</option>
            </select>
          </div>

          {/* Severity Filter */}
          <div>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-1.5 text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
            >
              <option value="ALL">Severity: All Levels</option>
              <option value="CRITICAL">Severity: CRITICAL</option>
              <option value="HIGH">Severity: HIGH</option>
              <option value="MEDIUM">Severity: MEDIUM</option>
              <option value="LOW">Severity: LOW</option>
            </select>
          </div>

          {/* Assignee Filter (Lead Only) */}
          {isLead ? (
            <div>
              <select
                value={assigneeFilter}
                onChange={(e) => setAssigneeFilter(e.target.value)}
                className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-1.5 text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
              >
                <option value="ALL">Assignee: All Operators</option>
                {analysts?.map((a) => (
                  <option key={a.id} value={a.username}>
                    @{a.username} ({a.full_name})
                  </option>
                ))}
              </select>
            </div>
          ) : (
            <div className="flex items-center px-3 py-1.5 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono text-slate-500">
              <span>Scoped to: @{user?.username}</span>
            </div>
          )}
        </div>

        {/* Incidents Table */}
        <div className="overflow-x-auto pt-2">
          {isLoadingIncidents ? (
            <div className="py-12 text-center text-xs font-mono text-slate-400">
              Loading regulatory clock inventory...
            </div>
          ) : filteredIncidents.length === 0 ? (
            <div className="py-12 text-center text-xs font-mono text-slate-500">
              No incidents matching the active filter criteria.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-[10px] font-mono uppercase tracking-wider text-slate-600 bg-slate-50/50">
                  <th className="py-2.5 px-3">CASE ID &amp; TITLE</th>
                  <th className="py-2.5 px-3">SEVERITY</th>
                  <th className="py-2.5 px-3">STATUS</th>
                  <th className="py-2.5 px-3">AWARENESS TIME</th>
                  <th className="py-2.5 px-3">DEADLINE (+72H)</th>
                  <th className="py-2.5 px-3">TIME REMAINING</th>
                  {isLead && <th className="py-2.5 px-3">ASSIGNEE</th>}
                  <th className="py-2.5 px-3 text-right">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-sans">
                {filteredIncidents.map((inc) => {
                  const deadline = calculateDeadline(inc.awareness_timestamp);
                  const remSecs = getRemainingSeconds(inc);
                  const isClosed = inc.status === 'CLOSED';
                  const isSelected = inc.id === selectedIncidentId;

                  const remHours = Math.floor(remSecs / 3600);
                  const remMinutes = Math.floor((remSecs % 3600) / 60);

                  return (
                    <tr
                      key={inc.id}
                      onClick={() => setSelectedIncidentId(inc.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-blue-50/60 font-medium'
                          : 'hover:bg-slate-50/80'
                      }`}
                    >
                      <td className="py-3 px-3">
                        <div className="flex items-center space-x-2">
                          <span
                            className={`w-2 h-2 rounded-full shrink-0 ${
                              isClosed
                                ? 'bg-emerald-500'
                                : remSecs <= 12 * 3600
                                ? 'bg-rose-500 animate-ping'
                                : remSecs <= 24 * 3600
                                ? 'bg-amber-500'
                                : 'bg-blue-600'
                            }`}
                          />
                          <div>
                            <div className="font-bold text-slate-900 hover:text-blue-600 transition-colors">
                              {inc.title}
                            </div>
                            <div className="text-[10px] font-mono text-slate-600">
                              #{inc.id.slice(0, 8)} • {inc.incident_type}
                            </div>
                          </div>
                        </div>
                      </td>

                      <td className="py-3 px-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                            inc.severity === 'CRITICAL'
                              ? 'bg-rose-100 text-rose-800'
                              : inc.severity === 'HIGH'
                              ? 'bg-orange-100 text-orange-800'
                              : inc.severity === 'MEDIUM'
                              ? 'bg-amber-100 text-amber-800'
                              : 'bg-slate-100 text-slate-700'
                          }`}
                        >
                          {inc.severity}
                        </span>
                      </td>

                      <td className="py-3 px-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono ${
                            isClosed
                              ? 'bg-emerald-100 text-emerald-800 font-bold'
                              : 'bg-slate-100 text-slate-700'
                          }`}
                        >
                          {inc.status}
                        </span>
                      </td>

                      <td className="py-3 px-3 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                        {new Date(inc.awareness_timestamp).toLocaleDateString()} ·{' '}
                        {new Date(inc.awareness_timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                      </td>

                      <td className="py-3 px-3 font-mono text-[11px] text-amber-700 whitespace-nowrap font-medium">
                        {deadline.toLocaleDateString()} ·{' '}
                        {deadline.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                      </td>

                      <td className="py-3 px-3 font-mono whitespace-nowrap">
                        {isClosed ? (
                          <span className="text-emerald-700 font-bold text-[11px]">
                            STOPPED (CLOSED)
                          </span>
                        ) : remSecs <= 0 ? (
                          <span className="text-rose-700 font-bold text-[11px] animate-pulse">
                            0h 00m (EXPIRED)
                          </span>
                        ) : remSecs <= 12 * 3600 ? (
                          <span className="text-rose-700 font-bold text-[11px] animate-pulse">
                            {remHours}h {remMinutes}m (CRITICAL)
                          </span>
                        ) : remSecs <= 24 * 3600 ? (
                          <span className="text-amber-700 font-bold text-[11px]">
                            {remHours}h {remMinutes}m (APPROACHING)
                          </span>
                        ) : (
                          <span className="text-blue-700 font-bold text-[11px]">
                            {remHours}h {remMinutes}m (ON TRACK)
                          </span>
                        )}
                      </td>

                      {isLead && (
                        <td className="py-3 px-3 font-mono text-[11px] text-slate-600">
                          @{inc.owner || 'unassigned'}
                        </td>
                      )}

                      <td className="py-3 px-3 text-right">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            navigate(`/incidents/${inc.id}?tab=compliance`);
                          }}
                          className="px-2.5 py-1 bg-slate-100 hover:bg-blue-600 hover:text-white text-slate-700 rounded-lg text-[11px] font-semibold transition-colors"
                        >
                          Dossier
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* 4. Mandatory Legal Disclaimer Banner */}
      <div className="p-4 bg-amber-50/70 border border-amber-200/80 rounded-2xl flex items-start space-x-3 text-xs shadow-2xs">
        <Info className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
        <div className="space-y-0.5">
          <div className="font-semibold text-amber-900 font-mono text-[11px] uppercase tracking-wide">
            Statutory Legal Notice
          </div>
          <p className="text-amber-800 leading-relaxed font-sans">
            This is an operational compliance aid, not legal advice. Final legal and regulatory determinations require authorized organizational/legal review.
          </p>
        </div>
      </div>
    </div>
  );
};
export default RegulatoryClockView;
