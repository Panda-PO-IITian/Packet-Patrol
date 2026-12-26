import React, { useState } from 'react';
import { Shield, Clock, ShieldAlert, Sparkles, CheckCircle2, Download, Cpu, User as UserIcon, Archive } from 'lucide-react';
import { Incident, ComplianceAssessment, VerifyChainResponse, AIStatusResponse } from '../types';
import { formatIncidentClock } from '../lib/clock';
import { downloadSTIXBundle } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ConfirmDialog } from './ConfirmDialog';

interface IncidentHeaderProps {
  incident: Incident;
  compliance?: ComplianceAssessment | null;
  chainVerification?: VerifyChainResponse | null;
  aiStatus?: AIStatusResponse | null;
  onAnalyze?: () => void;
  onInvestigate?: () => void;
  onUpdateStatus?: (newStatus: string) => void;
  onArchive?: () => void;
  onUnarchive?: () => void | Promise<any>;
  isAnalyzing?: boolean;
  isInvestigating?: boolean;
  isUpdatingStatus?: boolean;
  isUnarchiving?: boolean;
  isLead?: boolean;
  activeAnalysts?: { username: string; full_name: string }[];
  onReassign?: (newOwner: string) => void;
}

export const IncidentHeader: React.FC<IncidentHeaderProps> = ({
  incident,
  compliance,
  chainVerification,
  aiStatus,
  onAnalyze,
  onInvestigate,
  onUpdateStatus,
  onArchive,
  onUnarchive,
  isAnalyzing,
  isInvestigating,
  isUpdatingStatus = false,
  isUnarchiving = false,
  isLead,
  activeAnalysts,
  onReassign,
}) => {
  const { user } = useAuth();
  const toast = useToast();
  const [isExportingSTIX, setIsExportingSTIX] = useState(false);
  const [isCloseModalOpen, setIsCloseModalOpen] = useState(false);
  const [isUnarchiveModalOpen, setIsUnarchiveModalOpen] = useState(false);
  const [isClosingIncident, setIsClosingIncident] = useState(false);
  const [isUnarchivingCase, setIsUnarchivingCase] = useState(false);

  const handleCloseIncident = async () => {
    try {
      setIsClosingIncident(true);
      await onUpdateStatus?.('CLOSED');
      setIsCloseModalOpen(false);
    } catch (err: any) {
      toast.error('Close Incident Failed', err?.message || 'Failed to close incident.');
    } finally {
      setIsClosingIncident(false);
    }
  };

  const handleUnarchiveIncident = async () => {
    try {
      setIsUnarchivingCase(true);
      await onUnarchive?.();
      setIsUnarchiveModalOpen(false);
    } catch (err: any) {
      toast.error('Unarchive Failed', err?.message || 'Failed to unarchive incident.');
    } finally {
      setIsUnarchivingCase(false);
    }
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev) {
      case 'CRITICAL':
        return 'bg-red-50 text-red-700 border-red-200';
      case 'HIGH':
        return 'bg-orange-50 text-orange-700 border-orange-200';
      case 'MEDIUM':
        return 'bg-amber-50 text-amber-700 border-amber-200';
      default:
        return 'bg-slate-50 text-slate-700 border-slate-200';
    }
  };

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'NEW':
        return 'bg-blue-50 text-blue-700 border-blue-200';
      case 'ANALYZING':
      case 'INVESTIGATING':
        return 'bg-cyan-50 text-cyan-700 border-cyan-300 animate-pulse';
      case 'RESPONSE_PLANNING':
        return 'bg-purple-50 text-purple-700 border-purple-200';
      case 'CONTAINED':
      case 'CONTAINMENT':
        return 'bg-emerald-50 text-emerald-700 border-emerald-200';
      case 'POST_INCIDENT':
        return 'bg-teal-50 text-teal-700 border-teal-200';
      case 'CLOSED':
        return 'bg-emerald-100 text-emerald-800 border-emerald-300 font-bold';
      default:
        return 'bg-slate-100 text-slate-700 border-slate-200';
    }
  };

  const computeDisplayClock = () => {
    if (incident.status === 'CLOSED') {
      return 'STOPPED (INCIDENT CLOSED)';
    }
    if (compliance?.time_remaining_formatted) {
      return compliance.time_remaining_formatted;
    }
    return formatIncidentClock(incident.awareness_timestamp, incident.status);
  };

  return (
    <div className="bg-white border border-slate-200/80 rounded-xl p-5 shadow-xs space-y-4">
      {/* Top Row: Title, ID, and Action Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2 text-[11px] font-mono text-slate-500 mb-1">
            <span>INCIDENT REF</span>
            <span>&bull;</span>
            <span className="font-semibold text-slate-700">{incident.id}</span>
          </div>
          <h1 className="text-xl sm:text-2xl font-bold text-slate-900 tracking-tight">
            {incident.title}
          </h1>
        </div>

        {/* Action Controls: Triage, Investigate, and Close Incident */}
        <div className="flex items-center space-x-2.5 shrink-0 flex-wrap gap-y-2">
          <button
            onClick={onAnalyze}
            disabled={isAnalyzing || incident.status === 'CLOSED'}
            className="inline-flex items-center space-x-2 px-3.5 py-1.5 bg-blue-50 hover:bg-blue-100 border border-blue-200 text-blue-700 rounded-lg text-xs font-semibold shadow-xs transition-colors disabled:opacity-40"
          >
            <Sparkles className={`w-3.5 h-3.5 ${isAnalyzing ? 'animate-spin' : ''}`} />
            <span>{isAnalyzing ? 'TRIAGING...' : 'ANALYZE (TRIAGE)'}</span>
          </button>

          <button
            onClick={onInvestigate}
            disabled={isInvestigating || incident.status === 'CLOSED'}
            className="inline-flex items-center space-x-2 px-3.5 py-1.5 bg-purple-50 hover:bg-purple-100 border border-purple-200 text-purple-700 rounded-lg text-xs font-semibold shadow-xs transition-colors disabled:opacity-40"
          >
            <ShieldAlert className={`w-3.5 h-3.5 ${isInvestigating ? 'animate-spin' : ''}`} />
            <span>{isInvestigating ? 'INVESTIGATING...' : 'INVESTIGATE'}</span>
          </button>

          {/* OASIS STIX 2.1 Intelligence Bundle Export */}
          <button
            onClick={async () => {
              try {
                setIsExportingSTIX(true);
                await downloadSTIXBundle(incident.id, `incident-${incident.id}-stix2.1.json`);
              } catch (err: any) {
                toast.error('STIX Export Failed', err.message || 'Unknown error');
              } finally {
                setIsExportingSTIX(false);
              }
            }}
            disabled={isExportingSTIX}
            className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-indigo-50 hover:bg-indigo-100 border border-indigo-200 text-indigo-700 rounded-lg text-xs font-semibold shadow-xs transition-colors disabled:opacity-50"
            title="Download Standardized OASIS STIX 2.1 Cyber Threat Intelligence Bundle"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isExportingSTIX ? 'EXPORTING...' : 'EXPORT STIX 2.1'}</span>
          </button>

          {/* Quick Close Incident / Re-Open Action */}
          {incident.status === 'CLOSED' ? (
            <button
              onClick={() => onUpdateStatus?.('POST_INCIDENT')}
              className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-700 rounded-lg text-xs font-semibold transition-colors"
            >
              <span>RE-OPEN INCIDENT</span>
            </button>
          ) : (
            <button
              onClick={() => setIsCloseModalOpen(true)}
              className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-emerald-50 hover:bg-emerald-100 border border-emerald-300 text-emerald-800 rounded-lg text-xs font-semibold shadow-xs transition-colors"
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>CLOSE INCIDENT</span>
            </button>
          )}

          {/* Archive / Unarchive Action (SOC Lead Only) */}
          {isLead && (
            incident.is_archived ? (
              <button
                onClick={() => setIsUnarchiveModalOpen(true)}
                className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-amber-50 hover:bg-amber-100 border border-amber-300 text-amber-800 rounded-lg text-xs font-semibold shadow-xs transition-colors"
              >
                <Archive className="w-3.5 h-3.5" />
                <span>UNARCHIVE CASE</span>
              </button>
            ) : (
              <button
                onClick={() => onArchive?.()}
                className="inline-flex items-center space-x-1.5 bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 rounded-lg text-xs font-semibold shadow-xs transition-colors"
              >
                <Archive className="w-3.5 h-3.5" />
                <span>ARCHIVE CASE</span>
              </button>
            )
          )}
        </div>
      </div>

      {/* Badges Bar: Severity, Activity-Driven State, NIST Phase, 72h Clock, Chain Integrity */}
      <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-100 text-xs">
        {/* Severity */}
        <div className={`px-2.5 py-1 rounded-md border font-semibold ${getSeverityBadge(incident.severity)}`}>
          SEVERITY: {incident.severity}
        </div>

        {/* Severity Engine Score & Confidence */}
        {incident.severity_score !== undefined && incident.severity_score !== null && (
          <div
            className="px-2.5 py-1 rounded-md border font-mono bg-slate-50 border-slate-200 text-slate-700 text-[11px]"
            title={`SOC Rule Matrix Score: ${incident.severity_score}/10.0\nConfidence: ${incident.severity_confidence || 'HIGH'}\nRationale: ${incident.severity_rationale || 'N/A'}`}
          >
            SCORE: {incident.severity_score.toFixed(1)}/10.0 ({incident.severity_confidence || 'HIGH'})
          </div>
        )}

        {/* Archived Status Badge with Reason */}
        {incident.is_archived && (
          <div
            className="px-2.5 py-1 rounded-md border font-mono font-bold bg-amber-50 text-amber-800 border-amber-300 flex items-center space-x-1.5"
            title={incident.archive_reason_detail ? `Archive Rationale: ${incident.archive_reason_detail}` : undefined}
          >
            <span>ARCHIVED</span>
            {incident.archive_reason && (
              <span className="text-[10px] font-normal text-amber-700 bg-amber-100/80 px-1.5 py-0.5 rounded">
                {incident.archive_reason.replace(/_/g, ' ')}
              </span>
            )}
          </div>
        )}

        {/* Activity-Driven State Badge (Changes automatically via SOC operations) */}
        <div className="flex items-center space-x-1.5">
          <span className="text-[11px] text-slate-500 font-mono">STATE:</span>
          <span
            className={`px-2.5 py-1 rounded-md border text-xs font-mono font-bold ${getStatusBadge(
              incident.status
            )}`}
            title="State updates automatically as activities are performed: Ingest -> Triage -> Investigate -> Contain -> Report -> Close"
          >
            {incident.status}
          </span>
        </div>

        {/* Challenge IR Phase */}
        <div className="px-2.5 py-1 rounded-md border bg-indigo-50 text-indigo-700 border-indigo-200 font-mono">
          CHALLENGE IR PHASE: {incident.challenge_nist_phase.replace(/_/g, ' ')}
        </div>

        {/* Assignee / Owner Badge with Reassign selector for Lead */}
        <div className="inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-md border font-mono bg-slate-50 border-slate-200">
          <UserIcon className="w-3.5 h-3.5 text-blue-600" />
          <span className="text-slate-500">ASSIGNEE:</span>
          {isLead && onReassign ? (
            <select
              value={incident.owner || user?.username || ''}
              onChange={(e) => onReassign(e.target.value)}
              className="bg-transparent text-purple-700 font-bold focus:outline-none cursor-pointer"
            >
              {user && (
                <option value={user.username} className="bg-white text-purple-700">
                  @{user.username} ({user.full_name || 'Lead'})
                </option>
              )}
              {activeAnalysts?.map((a) => (
                <option key={a.username} value={a.username} className="bg-white text-slate-800">
                  @{a.username} ({a.full_name})
                </option>
              ))}
            </select>
          ) : (
            <span className="text-slate-800 font-bold">@{incident.owner || 'unassigned'}</span>
          )}
        </div>

        {/* 72-Hour Compliance Clock Badge */}
        {(compliance || incident.awareness_timestamp) && (
          <div
            className={`inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-md border font-mono ${
              incident.status === 'CLOSED'
                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                : compliance?.requires_notification !== false
                ? 'bg-amber-50 text-amber-800 border-amber-300 animate-pulse'
                : 'bg-slate-50 text-slate-700 border-slate-200'
            }`}
          >
            <Clock className="w-3.5 h-3.5" />
            <span>GDPR 72h CLOCK: {computeDisplayClock()}</span>
            <span
              className={`text-[10px] uppercase font-bold ${
                incident.status === 'CLOSED' ? 'text-emerald-700' : 'text-amber-700'
              }`}
            >
              ({incident.status === 'CLOSED' ? 'CONCLUDED' : (compliance?.status || 'ACTION REQUIRED')})
            </span>
          </div>
        )}

        {/* Evidence Hash Chain Integrity Badge */}
        <div
          className={`inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-md border font-mono ${
            chainVerification?.valid
              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
              : 'bg-red-50 text-red-700 border-red-200'
          }`}
        >
          <Shield className="w-3.5 h-3.5" />
          <span>EVIDENCE CHAIN: {chainVerification?.result || 'VERIFYING...'}</span>
        </div>

        {/* Engine Source Badge (Tells user whether it's Live AI or Local) */}
        {aiStatus && (
          <div
            className={`inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-md border font-mono ${
              aiStatus.circuit_breaker_active || aiStatus.fallback_engaged || aiStatus.provider === 'demo'
                ? 'bg-amber-50 text-amber-800 border-amber-200'
                : 'bg-emerald-50 text-emerald-700 border-emerald-200'
            }`}
            title={
              aiStatus.circuit_breaker_active || aiStatus.fallback_engaged || aiStatus.provider === 'demo'
                ? 'Analysis generated by Local Deterministic Engine (Offline Fallback)'
                : `Analysis generated by Live AI (${aiStatus.provider.toUpperCase()} - ${aiStatus.model})`
            }
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>
              {aiStatus.circuit_breaker_active || aiStatus.fallback_engaged || aiStatus.provider === 'demo'
                ? 'ENGINE: LOCAL'
                : 'ENGINE: AI'}
            </span>
          </div>
        )}
      </div>

      {/* Close Incident Confirm Dialog */}
      <ConfirmDialog
        isOpen={isCloseModalOpen}
        title="Close Incident"
        message="Are you sure you want to close this incident? All investigative evidence and containment actions will be preserved in the audit trail."
        confirmLabel="Close Incident"
        cancelLabel="Cancel"
        variant="calm"
        meta={`CASE REF: ${incident.id}`}
        isLoading={isClosingIncident || isUpdatingStatus}
        onConfirm={handleCloseIncident}
        onCancel={() => setIsCloseModalOpen(false)}
      />

      {/* Restore Archived Incident Confirm Dialog */}
      <ConfirmDialog
        isOpen={isUnarchiveModalOpen}
        title="Restore Archived Incident"
        message="Restore this incident to the active case workspace?"
        confirmLabel="Unarchive Case"
        cancelLabel="Cancel"
        variant="amber"
        meta={`CASE REF: ${incident.id}`}
        isLoading={isUnarchivingCase || isUnarchiving}
        onConfirm={handleUnarchiveIncident}
        onCancel={() => setIsUnarchiveModalOpen(false)}
      />
    </div>
  );
};
