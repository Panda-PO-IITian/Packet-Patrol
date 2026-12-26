import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  ArrowRight,
  Layers,
  Clock,
  CheckCircle2,
  Users,
  RefreshCw,
  Info
} from 'lucide-react';
import { ScenarioModal } from '../components/ScenarioModal';
import { PendingApprovalsModal } from '../components/PendingApprovalsModal';
import {
  fetchIncidents,
  fetchPendingApprovals,
  fetchIncidentMetrics,
  fetchAnalystsWorkload
} from '../lib/api';
import { formatIncidentClock } from '../lib/clock';
import { useAuth } from '../context/AuthContext';
import { IncidentListItem } from '../types';

export const Dashboard: React.FC = () => {
  const navigate = useNavigate();
  const { user, isLead } = useAuth();
  const [isScenarioModalOpen, setIsScenarioModalOpen] = useState(false);
  const [isApprovalsModalOpen, setIsApprovalsModalOpen] = useState(false);

  // 1. Fetch real incidents (limit: 10 for dashboard overview)
  const {
    data: incidentData,
    isLoading: isLoadingIncidents,
    error: incidentError,
    refetch: refetchIncidents,
  } = useQuery({
    queryKey: ['incidents', { limit: 10 }],
    queryFn: () => fetchIncidents({ limit: 10 }),
    refetchInterval: 15000,
    enabled: !!user,
  });

  // 2. Fetch real aggregate metrics
  const {
    data: metrics,
    isLoading: isLoadingMetrics,
    refetch: refetchMetrics,
  } = useQuery({
    queryKey: ['incident-metrics'],
    queryFn: () => fetchIncidentMetrics(),
    refetchInterval: 15000,
    enabled: !!user,
  });

  // 3. Fetch pending dual-control approvals (for Leads)
  const {
    data: pendingApprovals,
    isLoading: isLoadingApprovals,
    refetch: refetchApprovals,
  } = useQuery({
    queryKey: ['pending-approvals'],
    queryFn: fetchPendingApprovals,
    refetchInterval: 5000,
    enabled: !!user && isLead,
  });

  // 4. Fetch analyst workload (for Leads)
  const { data: workload, isLoading: isLoadingWorkload } = useQuery({
    queryKey: ['analysts-workload'],
    queryFn: fetchAnalystsWorkload,
    refetchInterval: 20000,
    enabled: !!user && isLead,
  });

  const incidents: IncidentListItem[] = incidentData?.items || [];
  const pendingCount = pendingApprovals?.length || 0;

  // Real calculated values grounded in backend data
  const totalIncidents = metrics?.total ?? incidents.length;
  const activeIncidents = metrics?.active ?? incidents.filter((i) => i.status !== 'CLOSED' && !i.is_archived).length;
  const criticalCount = metrics?.critical ?? incidents.filter((i) => i.severity === 'CRITICAL' && i.status !== 'CLOSED' && !i.is_archived).length;
  const highCount = metrics?.high ?? incidents.filter((i) => i.severity === 'HIGH' && i.status !== 'CLOSED' && !i.is_archived).length;
  const mediumCount = metrics?.medium ?? incidents.filter((i) => i.severity === 'MEDIUM' && i.status !== 'CLOSED' && !i.is_archived).length;
  const lowCount = metrics?.low ?? incidents.filter((i) => i.severity === 'LOW' && i.status !== 'CLOSED' && !i.is_archived).length;


  const complianceIncidents = incidents.filter(
    (i) => i.status !== 'CLOSED' && i.awareness_timestamp
  );

  const handleRefresh = () => {
    refetchIncidents();
    refetchMetrics();
    if (isLead) refetchApprovals();
  };

  return (
    <div className="space-y-6 select-none font-sans">
      {/* Lead Pending Approvals Urgent Alert Banner */}
      {isLead && pendingCount > 0 && (
        <div className="bg-amber-50 border border-amber-300 rounded-2xl p-4 shadow-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3 animate-in fade-in">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 bg-amber-500 rounded-xl text-white shadow-xs shrink-0">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <div className="text-xs font-mono font-bold text-amber-900 uppercase tracking-wide">
                DUAL-CONTROL CONTAINMENT PENDING AUTHORIZATION
              </div>
              <div className="text-xs font-semibold text-slate-800 mt-0.5">
                {pendingCount} containment mitigation{pendingCount > 1 ? 's' : ''} submitted by security analysts require Lead sign-off before simulated execution.
              </div>
            </div>
          </div>
          <button
            onClick={() => setIsApprovalsModalOpen(true)}
            className="px-4 py-2 bg-amber-500 hover:bg-amber-600 text-slate-950 rounded-xl text-xs font-bold font-mono transition-all shrink-0 shadow-xs flex items-center justify-center space-x-1.5"
          >
            <span>REVIEW &amp; AUTHORIZE ({pendingCount})</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Hero Welcome & Scope Header */}
      <div className="bg-white border border-slate-200 rounded-2xl p-6 sm:p-7 shadow-xs relative overflow-hidden flex flex-col md:flex-row md:items-center justify-between gap-6">
        <div className="max-w-2xl">
          <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full text-xs font-mono font-semibold mb-3 border">
            {isLead ? (
              <span className="bg-purple-50 text-purple-700 border-purple-200">
                SOC LEAD CONSOLE &bull; GLOBAL QUEUE VISIBILITY
              </span>
            ) : (
              <span className="bg-blue-50 text-blue-700 border-blue-200">
                SECURITY ANALYST WORKSPACE &bull; ISOLATED OPERATOR QUEUE
              </span>
            )}
          </div>

          <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 tracking-tight">
            Incident Command Center
          </h1>
          <p className="mt-2 text-xs sm:text-sm text-slate-600 leading-relaxed font-sans">
            Welcome, <span className="font-semibold text-slate-900">{user?.full_name || 'Operator'}</span> (@{user?.username}).{' '}
            {isLead
              ? 'You have global authority across all enterprise investigations, dual-control response approvals, and workload distribution.'
              : 'You are operating in your isolated investigation workspace. Ingest forensic evidence, inspect attack paths, and stage simulated response actions.'}
          </p>

          <div className="mt-4 flex flex-wrap items-center gap-2.5">
            <button
              onClick={() => setIsScenarioModalOpen(true)}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold shadow-xs transition-all flex items-center space-x-2"
            >
              <Layers className="w-4 h-4" />
              <span>Scenario Center (19 Scenarios)</span>
            </button>

            <button
              onClick={() => navigate('/incidents?case_view=active')}
              className="px-3.5 py-2 bg-slate-50 hover:bg-slate-100 border border-slate-300 text-slate-700 rounded-xl text-xs font-semibold transition-all flex items-center space-x-1.5"
            >
              <span>{isLead ? 'View All Incidents' : 'View My Incidents'}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>

            <button
              onClick={handleRefresh}
              className="p-2 text-slate-400 hover:text-slate-700 hover:bg-slate-100 rounded-xl border border-slate-200 transition-colors"
              title="Refresh Dashboard Data"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Quick Scope & Scenario Center Tile */}
        <div className="shrink-0 bg-slate-50 border border-slate-200 rounded-2xl p-4 sm:p-5 flex flex-col items-center text-center max-w-xs w-full md:w-auto">
          <div className="w-10 h-10 rounded-xl bg-blue-100 text-blue-700 flex items-center justify-center mb-2.5">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div className="text-xs font-bold text-slate-900">Standard Incident Flow</div>
          <div className="text-[11px] text-slate-500 font-mono mt-0.5">
            NIST SP 800-61 Rev. 3 &bull; SHA-256
          </div>
          <p className="text-[11px] text-slate-600 mt-2 leading-tight font-sans">
            Launch scenarios with deterministic artifacts and sealed timeline logs.
          </p>
          <button
            onClick={() => setIsScenarioModalOpen(true)}
            className="w-full mt-3 py-1.5 px-3 bg-white hover:bg-slate-100 border border-slate-300 rounded-lg text-xs font-semibold text-slate-800 transition-all shadow-xs"
          >
            Open Scenario Center
          </button>
        </div>
      </div>

      {/* A. Operational Summary KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Card 1: Active Incidents */}
        <div
          onClick={() => navigate('/incidents?case_view=active')}
          className="bg-white border border-slate-200 hover:border-blue-400 rounded-2xl p-5 shadow-xs transition-all cursor-pointer group"
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-500">
              {isLead ? 'Active Enterprise Cases' : 'My Active Cases'}
            </span>
            <div className="p-1.5 rounded-lg bg-blue-50 text-blue-600">
              <Shield className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-3xl font-extrabold text-slate-900 group-hover:text-blue-600 transition-colors font-mono">
              {isLoadingMetrics ? '...' : activeIncidents}
            </span>
            <span className="text-xs font-mono text-slate-500">
              / {isLoadingMetrics ? '...' : totalIncidents} Total
            </span>
          </div>
          <div className="mt-2 text-[11px] text-slate-500 flex items-center justify-between">
            <span>{isLead ? 'Platform-wide queue' : 'Assigned to workspace'}</span>
            <ArrowRight className="w-3.5 h-3.5 text-slate-400 group-hover:translate-x-1 transition-transform" />
          </div>
        </div>

        {/* Card 2: Critical Severity */}
        <div
          onClick={() => navigate('/incidents?case_view=active&severity=CRITICAL')}
          className="bg-white border border-slate-200 hover:border-red-400 rounded-2xl p-5 shadow-xs transition-all cursor-pointer group"
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-500">
              Critical Severity
            </span>
            <div className="p-1.5 rounded-lg bg-red-50 text-red-600">
              <AlertTriangle className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-3xl font-extrabold text-red-600 font-mono">
              {isLoadingMetrics ? '...' : criticalCount}
            </span>
            <span className="text-xs font-mono font-bold px-2 py-0.5 rounded-full bg-red-50 text-red-700 border border-red-200">
              High Priority
            </span>
          </div>
          <div className="mt-2 text-[11px] text-slate-500 flex items-center justify-between">
            <span>+{highCount} High Severity cases</span>
            <ArrowRight className="w-3.5 h-3.5 text-slate-400 group-hover:translate-x-1 transition-transform" />
          </div>
        </div>

        {/* Card 3: 72-Hour Statutory Watchdog */}
        <div
          onClick={() => navigate('/clock')}
          className="bg-white border border-slate-200 hover:border-amber-400 rounded-2xl p-5 shadow-xs transition-all cursor-pointer group"
        >

          <div className="flex items-center justify-between">
            <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-500">
              72h Statutory Clock
            </span>
            <div className="p-1.5 rounded-lg bg-amber-50 text-amber-600">
              <Clock className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-3xl font-extrabold text-amber-600 font-mono">
              {complianceIncidents.length}
            </span>
            <span className="text-xs font-mono font-bold px-2 py-0.5 rounded-full bg-amber-50 text-amber-800 border border-amber-200">
              GDPR Art. 33
            </span>
          </div>
          <div className="mt-2 text-[11px] text-slate-500 flex items-center justify-between">
            <span>Ticking breach notifications</span>
            <ArrowRight className="w-3.5 h-3.5 text-slate-400 group-hover:translate-x-1 transition-transform" />
          </div>
        </div>

        {/* Card 4: Approvals or Contained Status */}
        {isLead ? (
          <div
            onClick={() => setIsApprovalsModalOpen(true)}
            className={`bg-white border rounded-2xl p-5 shadow-xs transition-all cursor-pointer group ${
              pendingCount > 0
                ? 'border-amber-300 hover:border-amber-500 bg-amber-50/20'
                : 'border-slate-200 hover:border-blue-400'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-500">
                Pending Approvals
              </span>
              <div
                className={`p-1.5 rounded-lg ${
                  pendingCount > 0 ? 'bg-amber-100 text-amber-700' : 'bg-slate-100 text-slate-600'
                }`}
              >
                <ShieldCheck className="w-4 h-4" />
              </div>
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span
                className={`text-3xl font-extrabold font-mono ${
                  pendingCount > 0 ? 'text-amber-600' : 'text-slate-900'
                }`}
              >
                {isLoadingApprovals ? '...' : pendingCount}
              </span>
              <span
                className={`text-xs font-mono font-bold px-2 py-0.5 rounded-full border ${
                  pendingCount > 0
                    ? 'bg-amber-100 text-amber-800 border-amber-300 animate-pulse'
                    : 'bg-slate-100 text-slate-600 border-slate-200'
                }`}
              >
                {pendingCount > 0 ? 'Action Needed' : 'Cleared'}
              </span>
            </div>
            <div className="mt-2 text-[11px] text-slate-500 flex items-center justify-between">
              <span>Dual-control sign-offs</span>
              <ArrowRight className="w-3.5 h-3.5 text-slate-400 group-hover:translate-x-1 transition-transform" />
            </div>
          </div>
        ) : (
          <div
            onClick={() => navigate('/incidents')}
            className="bg-white border border-slate-200 hover:border-emerald-400 rounded-2xl p-5 shadow-xs transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-500">
                Contained / Closed
              </span>
              <div className="p-1.5 rounded-lg bg-emerald-50 text-emerald-600">
                <CheckCircle2 className="w-4 h-4" />
              </div>
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-3xl font-extrabold text-emerald-600 font-mono">
                {isLoadingMetrics ? '...' : (metrics?.contained || 0) + (metrics?.closed || 0)}
              </span>
              <span className="text-xs font-mono font-bold px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-800 border border-emerald-200">
                Resolved
              </span>
            </div>
            <div className="mt-2 text-[11px] text-slate-500 flex items-center justify-between">
              <span>Verified mitigations</span>
              <ArrowRight className="w-3.5 h-3.5 text-slate-400 group-hover:translate-x-1 transition-transform" />
            </div>
          </div>
        )}
      </div>

      {/* Grid: Severity Distribution & 72-Hour Attention */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* B. Incident Severity Distribution */}
        <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center space-x-2">
                <div className="p-1.5 bg-blue-100 text-blue-700 rounded-lg">
                  <ShieldAlert className="w-4 h-4" />
                </div>
                <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
                  Severity Distribution
                </h2>
              </div>
              <span className="text-[11px] font-mono text-slate-500">
                {totalIncidents} Total Cases
              </span>
            </div>

            <p className="text-xs text-slate-600 mb-5 leading-relaxed font-sans">
              Real-time classification breakdown based on deterministic triage and multi-factor threat weights.
            </p>

            <div className="space-y-2">
              {/* Critical */}
              <div
                onClick={() => navigate('/incidents?case_view=active&severity=CRITICAL')}
                className="p-2 -mx-2 rounded-xl hover:bg-slate-50 transition-colors cursor-pointer group"
                title="View active Critical cases"
              >
                <div className="flex items-center justify-between text-xs font-mono mb-1">
                  <span className="flex items-center space-x-1.5 font-bold text-red-700 group-hover:text-red-800">
                    <span className="w-2 h-2 rounded-full bg-red-600 group-hover:scale-125 transition-transform" />
                    <span>CRITICAL</span>
                  </span>
                  <span className="font-bold text-slate-800 group-hover:text-red-700">{criticalCount}</span>
                </div>
                <div className="w-full bg-slate-100 rounded-full h-2 overflow-hidden">
                  <div
                    className="bg-red-600 h-2 rounded-full transition-all"
                    style={{
                      width: `${activeIncidents > 0 ? (criticalCount / activeIncidents) * 100 : 0}%`,
                    }}
                  />
                </div>
              </div>

              {/* High */}
              <div
                onClick={() => navigate('/incidents?case_view=active&severity=HIGH')}
                className="p-2 -mx-2 rounded-xl hover:bg-slate-50 transition-colors cursor-pointer group"
                title="View active High cases"
              >
                <div className="flex items-center justify-between text-xs font-mono mb-1">
                  <span className="flex items-center space-x-1.5 font-bold text-orange-700 group-hover:text-orange-800">
                    <span className="w-2 h-2 rounded-full bg-orange-500 group-hover:scale-125 transition-transform" />
                    <span>HIGH</span>
                  </span>
                  <span className="font-bold text-slate-800 group-hover:text-orange-700">{highCount}</span>
                </div>
                <div className="w-full bg-slate-100 rounded-full h-2 overflow-hidden">
                  <div
                    className="bg-orange-500 h-2 rounded-full transition-all"
                    style={{
                      width: `${activeIncidents > 0 ? (highCount / activeIncidents) * 100 : 0}%`,
                    }}
                  />
                </div>
              </div>

              {/* Medium */}
              <div
                onClick={() => navigate('/incidents?case_view=active&severity=MEDIUM')}
                className="p-2 -mx-2 rounded-xl hover:bg-slate-50 transition-colors cursor-pointer group"
                title="View active Medium cases"
              >
                <div className="flex items-center justify-between text-xs font-mono mb-1">
                  <span className="flex items-center space-x-1.5 font-bold text-amber-700 group-hover:text-amber-800">
                    <span className="w-2 h-2 rounded-full bg-amber-500 group-hover:scale-125 transition-transform" />
                    <span>MEDIUM</span>
                  </span>
                  <span className="font-bold text-slate-800 group-hover:text-amber-700">{mediumCount}</span>
                </div>
                <div className="w-full bg-slate-100 rounded-full h-2 overflow-hidden">
                  <div
                    className="bg-amber-500 h-2 rounded-full transition-all"
                    style={{
                      width: `${activeIncidents > 0 ? (mediumCount / activeIncidents) * 100 : 0}%`,
                    }}
                  />
                </div>
              </div>

              {/* Low */}
              <div
                onClick={() => navigate('/incidents?case_view=active&severity=LOW')}
                className="p-2 -mx-2 rounded-xl hover:bg-slate-50 transition-colors cursor-pointer group"
                title="View active Low cases"
              >
                <div className="flex items-center justify-between text-xs font-mono mb-1">
                  <span className="flex items-center space-x-1.5 font-bold text-slate-700 group-hover:text-slate-900">
                    <span className="w-2 h-2 rounded-full bg-slate-400 group-hover:scale-125 transition-transform" />
                    <span>LOW</span>
                  </span>
                  <span className="font-bold text-slate-800 group-hover:text-slate-900">{lowCount}</span>
                </div>
                <div className="w-full bg-slate-100 rounded-full h-2 overflow-hidden">
                  <div
                    className="bg-slate-400 h-2 rounded-full transition-all"
                    style={{
                      width: `${activeIncidents > 0 ? (lowCount / activeIncidents) * 100 : 0}%`,
                    }}
                  />
                </div>
              </div>
            </div>
          </div>


          <div className="mt-6 pt-4 border-t border-slate-100 flex items-center justify-between text-xs">
            <span className="text-slate-500">Need triage refinement?</span>
            <button
              onClick={() => navigate('/incidents?case_view=active')}
              className="text-blue-600 hover:text-blue-800 font-semibold"
            >
              Filter Incident Queue &rarr;
            </button>
          </div>
        </div>

        {/* E. 72-Hour Statutory Watchdog & Compliance */}
        <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center space-x-2">
                <div className="p-1.5 bg-amber-100 text-amber-700 rounded-lg">
                  <Clock className="w-4 h-4" />
                </div>
                <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
                  72-Hour Regulatory Watchdog
                </h2>
              </div>
              <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full bg-amber-50 text-amber-800 border border-amber-200">
                EU GDPR ART. 33
              </span>
            </div>

            <p className="text-xs text-slate-600 mb-4 leading-relaxed font-sans">
              Statutory 72-hour countdown monitoring for incidents where personal data breach triggers mandatory supervisory reporting.
            </p>

            {complianceIncidents.length === 0 ? (
              <div className="p-6 bg-slate-50 border border-slate-200 rounded-xl text-center">
                <CheckCircle2 className="w-8 h-8 text-emerald-500 mx-auto mb-2" />
                <div className="text-xs font-bold text-slate-800">
                  No Active 72h Deadlines
                </div>
                <p className="text-[11px] text-slate-500 mt-1 leading-normal font-sans">
                  All active cases are currently within compliance tolerances or not subject to GDPR Article 33.
                </p>
              </div>
            ) : (
              <div className="space-y-3">
                {complianceIncidents.slice(0, 3).map((inc) => (
                  <div
                    key={inc.id}
                    onClick={() => navigate(`/incidents/${inc.id}`)}
                    className="p-3 bg-slate-50 hover:bg-slate-100/80 border border-slate-200 rounded-xl cursor-pointer transition-colors"
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-bold text-slate-900 truncate max-w-[180px]">
                        {inc.title}
                      </span>
                      <span className="font-mono text-[11px] font-bold text-amber-700">
                        {formatIncidentClock(inc.awareness_timestamp, inc.status)}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between text-[10px] font-mono text-slate-500">
                      <span>{inc.id}</span>
                      <span>Assignee: @{inc.owner || 'unassigned'}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="mt-6 pt-4 border-t border-slate-100 flex items-center justify-between text-xs">
            <span className="text-slate-500">Jurisdiction: EU GDPR / DORA</span>
            <button
              onClick={() => navigate('/clock')}
              className="text-blue-600 hover:text-blue-800 font-semibold cursor-pointer"
            >
              View All Clocks &rarr;
            </button>

          </div>
        </div>

        {/* H. Analyst Workload (for Lead) or Workspace Scope (for Analyst) */}
        {isLead ? (
          <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center space-x-2">
                  <div className="p-1.5 bg-purple-100 text-purple-700 rounded-lg">
                    <Users className="w-4 h-4" />
                  </div>
                  <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
                    Analyst Workload
                  </h2>
                </div>
                <span className="text-[11px] font-mono text-slate-500">
                  {workload?.length || 0} Operators
                </span>
              </div>

              <p className="text-xs text-slate-600 mb-4 leading-relaxed font-sans">
                Real incident tasking across active security analysts in the enterprise SOC.
              </p>

              {isLoadingWorkload ? (
                <div className="p-6 text-center text-xs text-slate-500 font-mono">
                  LOADING ANALYST ROSTER...
                </div>
              ) : !workload || workload.length === 0 ? (
                <div className="p-6 bg-slate-50 border border-slate-200 rounded-xl text-center text-xs text-slate-500 font-mono">
                  NO ACTIVE ANALYSTS FOUND
                </div>
              ) : (
                <div className="space-y-3">
                  {workload.slice(0, 4).map((analyst) => (
                    <div
                      key={analyst.id}
                      onClick={() => navigate(`/incidents?case_view=active&owner=${encodeURIComponent(analyst.username)}`)}
                      className="p-3 bg-slate-50 hover:bg-slate-100/80 border border-slate-200 hover:border-purple-300 rounded-xl flex items-center justify-between text-xs cursor-pointer transition-all group"
                      title={`View active cases assigned to @${analyst.username}`}
                    >
                      <div className="min-w-0 flex items-center space-x-2.5">
                        <div className="w-7 h-7 rounded-lg bg-blue-600 group-hover:bg-purple-600 text-white font-bold text-xs flex items-center justify-center shrink-0 transition-colors">
                          {analyst.full_name ? analyst.full_name.charAt(0).toUpperCase() : 'A'}
                        </div>
                        <div className="min-w-0">
                          <div className="font-bold text-slate-900 group-hover:text-purple-700 transition-colors truncate">
                            {analyst.full_name}
                          </div>
                          <div className="text-[10px] font-mono text-slate-500 truncate">
                            @{analyst.username}
                          </div>
                        </div>
                      </div>

                      <div className="flex items-center space-x-2 shrink-0">
                        <div className="text-right">
                          <span className="font-mono font-bold text-slate-900 group-hover:text-purple-700 transition-colors">
                            {analyst.active_incident_count ?? analyst.incident_count ?? 0}
                          </span>
                          <span className="text-[10px] text-slate-500 font-mono block">
                            Active Cases
                          </span>
                        </div>
                        <ArrowRight className="w-3.5 h-3.5 text-slate-400 group-hover:text-purple-600 group-hover:translate-x-0.5 transition-all shrink-0" />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="mt-6 pt-4 border-t border-slate-100 flex items-center justify-between text-xs">
              <span className="text-slate-500">User Administration</span>
              <button
                onClick={() => navigate('/user-management')}
                className="text-purple-600 hover:text-purple-800 font-semibold"
              >
                Manage Operators &rarr;
              </button>
            </div>
          </div>
        ) : (
          <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs flex flex-col justify-between">
            <div>
              <div className="flex items-center space-x-2 mb-4">
                <div className="p-1.5 bg-blue-100 text-blue-700 rounded-lg">
                  <ShieldCheck className="w-4 h-4" />
                </div>
                <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
                  Analyst Workspace Isolation
                </h2>
              </div>

              <p className="text-xs text-slate-600 mb-4 leading-relaxed font-sans">
                Your workspace is strictly isolated to incidents assigned to <span className="font-semibold text-slate-800 font-mono">@{user?.username}</span> or created by you.
              </p>

              <div className="p-4 bg-slate-50 border border-slate-200 rounded-xl space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-slate-600">Assigned Queue:</span>
                  <span className="font-mono font-bold text-slate-900">{activeIncidents} Active</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-600">Evidence Integrity:</span>
                  <span className="font-mono font-bold text-emerald-700">SHA-256 Sealed</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-600">Response Authority:</span>
                  <span className="font-mono text-slate-800">Dual-Control Gate</span>
                </div>
              </div>
            </div>

            <div className="mt-6 pt-4 border-t border-slate-100 text-xs text-slate-500">
              High-impact response measures require independent Lead authorization.
            </div>
          </div>
        )}
      </div>

      {/* D. Recent Incidents Table */}
      <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center space-x-2.5">
            <div className="p-1.5 bg-blue-100 text-blue-700 rounded-lg">
              <Shield className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
                {isLead ? 'Recent Enterprise Incidents' : 'My Recent Incidents'}
              </h2>
              <p className="text-xs text-slate-500 font-sans">
                {isLead
                  ? 'Real platform incident records across all active security analysts.'
                  : `Incident investigations assigned to @${user?.username}.`}
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={() => navigate('/incidents?case_view=active')}
              className="px-3.5 py-1.5 bg-slate-50 hover:bg-slate-100 border border-slate-300 text-slate-700 rounded-lg text-xs font-semibold transition-all flex items-center space-x-1"
            >
              <span>View Full Queue</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {isLoadingIncidents ? (
          <div className="p-12 text-center text-xs text-slate-500 font-mono">
            <div className="w-6 h-6 border-2 border-blue-600 border-t-transparent rounded-full animate-spin mx-auto mb-2" />
            LOADING REAL INCIDENTS FROM BACKEND...
          </div>
        ) : incidentError ? (
          <div className="p-8 text-center text-xs text-red-600 font-mono">
            FAILED TO RETRIEVE INCIDENT RECORDS. PLEASE CHECK BACKEND CONNECTIVITY.
          </div>
        ) : incidents.length === 0 ? (
          <div className="p-12 text-center">
            <div className="w-12 h-12 rounded-2xl bg-slate-100 text-slate-400 flex items-center justify-center mx-auto mb-3">
              <Shield className="w-6 h-6" />
            </div>
            <h3 className="text-sm font-bold text-slate-800">
              {isLead ? 'No Incidents in Enterprise Queue' : 'No Incidents in Your Workspace'}
            </h3>
            <p className="text-xs text-slate-500 max-w-md mx-auto mt-1 font-sans">
              Launch one of the 19 preconfigured simulation scenarios or create a new incident to start investigating.
            </p>
            <div className="mt-4 flex items-center justify-center space-x-2">
              <button
                onClick={() => setIsScenarioModalOpen(true)}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold shadow-xs"
              >
                Launch Scenario Center
              </button>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-600 font-mono border-b border-slate-200 text-[10px] uppercase">
                <tr>
                  <th className="py-3 px-4 font-bold">CASE ID &bull; TITLE</th>
                  <th className="py-3 px-4 font-bold">TYPE</th>
                  <th className="py-3 px-4 font-bold">SEVERITY</th>
                  <th className="py-3 px-4 font-bold">STATUS</th>
                  <th className="py-3 px-4 font-bold">ASSIGNEE</th>
                  <th className="py-3 px-4 font-bold">72H CLOCK</th>
                  <th className="py-3 px-4 font-bold">CREATED</th>
                  <th className="py-3 px-4 font-bold text-right">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => navigate(`/incidents/${inc.id}`)}
                    className="hover:bg-blue-50/40 cursor-pointer transition-colors"
                  >
                    <td className="py-3.5 px-4">
                      <div className="font-bold text-slate-900">{inc.title}</div>
                      <div className="text-[10px] font-mono text-slate-500 mt-0.5">{inc.id}</div>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-slate-600">
                      {inc.incident_type}
                    </td>
                    <td className="py-3.5 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                          inc.severity === 'CRITICAL'
                            ? 'bg-red-50 text-red-700 border-red-200'
                            : inc.severity === 'HIGH'
                            ? 'bg-orange-50 text-orange-700 border-orange-200'
                            : inc.severity === 'MEDIUM'
                            ? 'bg-amber-50 text-amber-700 border-amber-200'
                            : 'bg-slate-50 text-slate-700 border-slate-200'
                        }`}
                      >
                        {inc.severity}
                      </span>
                    </td>
                    <td className="py-3.5 px-4">
                      <span className="font-mono text-[11px] font-semibold text-slate-700">
                        {inc.status}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-slate-600">
                      @{inc.owner || 'unassigned'}
                    </td>
                    <td className="py-3.5 px-4 font-mono font-semibold">
                      <span
                        className={
                          inc.status === 'CLOSED'
                            ? 'text-emerald-700 font-bold'
                            : 'text-amber-700'
                        }
                      >
                        {formatIncidentClock(inc.awareness_timestamp, inc.status)}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-[11px] text-slate-500">
                      {inc.created_at ? new Date(inc.created_at).toLocaleDateString() : '—'}
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <span className="text-blue-600 font-semibold hover:underline flex items-center justify-end space-x-1">
                        <span>Open</span>
                        <ArrowRight className="w-3 h-3" />
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Safety Boundary Banner */}
      <div className="bg-slate-50 border border-slate-200 rounded-2xl p-4 sm:p-5">
        <div className="flex items-start space-x-3">
          <Info className="w-5 h-5 text-blue-600 shrink-0 mt-0.5" />
          <div className="text-xs text-slate-600 leading-relaxed font-sans">
            <span className="font-bold text-slate-900 font-mono">SAFETY BOUNDARY GUARANTEE:</span>{' '}
            All database storage, RAG semantic retrieval, MITRE ATT&amp;CK validation, and timeline hashing are real. All containment actions (host isolation, account locks, session revocations) execute strictly against synthetic sandbox infrastructure tables.
            <div className="mt-1 font-mono text-blue-700 text-[11px] font-semibold">
              "SIMULATED ACTION — No production system was modified."
            </div>
          </div>
        </div>
      </div>

      {/* Modals */}
      <ScenarioModal
        isOpen={isScenarioModalOpen}
        onClose={() => setIsScenarioModalOpen(false)}
      />

      <PendingApprovalsModal
        isOpen={isApprovalsModalOpen}
        onClose={() => setIsApprovalsModalOpen(false)}
      />
    </div>
  );
};

export default Dashboard;
