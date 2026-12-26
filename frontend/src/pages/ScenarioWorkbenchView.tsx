import { portfolio, openRepository } from '../lib/portfolio';
import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Shield,
  ShieldCheck,
  AlertTriangle,
  Clock,
  Lock,
  ArrowRight,
  CheckCircle2,
  FileText,
  Fingerprint,
  GitBranch,
  Copy,
  Check,
  Info,
  Sparkles,
  ArrowLeft,
  Download,
  Activity,
  CheckCircle,
  XCircle,
  FileCode,
  Send
} from 'lucide-react';
import { fetchScenarioPreview, fetchPublicDemo, simulateScenarioTriage } from '../lib/api';
import { ScenarioWorkbenchResponse } from '../types';
import { useAuth } from '../context/AuthContext';


interface ScenarioWorkbenchViewProps {
  isPublicDemo?: boolean;
}

export const ScenarioWorkbenchView: React.FC<ScenarioWorkbenchViewProps> = ({ isPublicDemo = false }) => {
  const { scenarioId } = useParams<{ scenarioId: string }>();
  const navigate = useNavigate();
  const { user, isLead } = useAuth();

  const [activeTab, setActiveTab] = useState<
    'overview' | 'iocs' | 'graph' | 'evidence' | 'timeline' | 'actions' | 'compliance' | 'report'
  >('overview');
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [toastMessage, setToastMessage] = useState<{ title: string; body: string; type?: 'info' | 'success' | 'warn' } | null>(null);
  const [localActions, setLocalActions] = useState<any[]>([]);
  const [isRunningAI, setIsRunningAI] = useState<boolean>(false);
  const [activeTriage, setActiveTriage] = useState<any>(null);
  const [showRawEvidence, setShowRawEvidence] = useState<boolean>(false);

  // Determine query parameters based on mode
  const effectiveScenarioId = scenarioId || 'credential_compromise_data_exposure';

  const {
    data: snapshot,
    isLoading,
    error,
  } = useQuery<ScenarioWorkbenchResponse>({
    queryKey: isPublicDemo ? ['public-demo'] : ['scenario-preview', effectiveScenarioId],
    queryFn: () => (isPublicDemo ? fetchPublicDemo() : fetchScenarioPreview(effectiveScenarioId)),
  });

  // Sync snapshot to local interactive state
  useEffect(() => {
    if (snapshot) {
      if (snapshot.response_actions) {
        setLocalActions(snapshot.response_actions);
      }
      if (snapshot.triage) {
        setActiveTriage(snapshot.triage);
      }
    }
  }, [snapshot]);

  const showToast = (title: string, body: string, type: 'info' | 'success' | 'warn' = 'info') => {
    setToastMessage({ title, body, type });
    setTimeout(() => setToastMessage(null), 4500);
  };

  const copyToClipboard = (text: string, label: string = 'Hash') => {
    navigator.clipboard.writeText(text);
    setCopiedHash(text);
    showToast('Copied to Clipboard', `${label} copied successfully.`, 'success');
    setTimeout(() => setCopiedHash(null), 2500);
  };

  // Simulated Dual-Control Action Workflow
  const handleRequestApproval = (actionId: string, actionName: string) => {
    if (isPublicDemo) {
      showToast(
        'Read-Only Demonstration',
        'Public Demo is read-only. Run the full workspace to explore the interactive simulation workflow.',
        'warn'
      );
      return;
    }
    setLocalActions((prev) =>
      prev.map((act) =>
        act.id === actionId
          ? {
              ...act,
              status: 'PENDING_LEAD_APPROVAL_SIMULATED',
              simulated_status_label: 'PENDING LEAD APPROVAL — SIMULATION ONLY',
            }
          : act
      )
    );
    showToast(
      'Simulated Request Submitted',
      `Approval request for "${actionName}" dispatched to Lead queue in simulation memory. No production change performed.`,
      'info'
    );
  };

  const handleLeadDecision = (actionId: string, actionName: string, decision: 'APPROVED' | 'REJECTED') => {
    if (isPublicDemo) {
      showToast(
        'Read-Only Demonstration',
        'Public Demo is read-only. Run the full workspace to simulate lead decisions.',
        'warn'
      );
      return;
    }
    setLocalActions((prev) =>
      prev.map((act) =>
        act.id === actionId
          ? {
              ...act,
              status: decision === 'APPROVED' ? 'APPROVED_SIMULATED' : 'REJECTED_SIMULATED',
              simulated_status_label:
                decision === 'APPROVED' ? 'APPROVED (SIMULATED)' : 'REJECTED (SIMULATED)',
            }
          : act
      )
    );
    showToast(
      `Simulated ${decision === 'APPROVED' ? 'Approval' : 'Rejection'}`,
      `Dual-control containment action "${actionName}" marked as ${decision} in simulation memory.`,
      decision === 'APPROVED' ? 'success' : 'warn'
    );
  };

  // Simulated AI Re-run
  const handleRunSimulationAI = async () => {
    if (isPublicDemo) {
      showToast('Read-Only Mode', 'AI simulation re-runs are disabled in the public demo sandbox.', 'warn');
      return;
    }
    try {
      setIsRunningAI(true);
      const res = await simulateScenarioTriage(effectiveScenarioId);
      if (res && res.triage) {
        setActiveTriage(res.triage);
      }
      showToast('AI Simulation Completed', 'Deterministic Gemini/Demo engine analysis completed statelessly.', 'success');
    } catch (err: any) {
      showToast('AI Simulation Error', err.message || 'Simulation run failed.', 'warn');
    } finally {
      setIsRunningAI(false);
    }
  };

  if (isLoading) {
    return (
      <div className="min-h-screen bg-[#F8FAFC] flex flex-col items-center justify-center p-6 text-slate-700">
        <div className="w-12 h-12 border-3 border-blue-600 border-t-transparent rounded-full animate-spin mb-4" />
        <h2 className="text-lg font-bold text-slate-900">
          {isPublicDemo ? 'Mounting Live Demo Environment...' : 'Initializing Stateless Scenario Sandbox...'}
        </h2>
        <p className="text-xs text-slate-600 mt-1 font-mono">
          Loading synthetic artifacts, MITRE techniques, and NIST guidelines into workbench memory...
        </p>
      </div>
    );
  }

  if (error || !snapshot) {
    return (
      <div className="min-h-screen bg-[#F8FAFC] flex flex-col items-center justify-center p-6 text-slate-700">
        <div className="p-3 bg-red-100 text-red-600 rounded-xl mb-3">
          <AlertTriangle className="w-8 h-8" />
        </div>
        <h2 className="text-lg font-bold text-slate-900">Unable to load scenario workbench snapshot</h2>
        <p className="text-xs text-slate-600 mt-1 max-w-md text-center">
          The requested scenario template could not be retrieved from the simulation orchestrator.
        </p>
        <button
          onClick={() => navigate(isPublicDemo ? '/' : '/incidents')}
          className="mt-4 px-4 py-2 bg-blue-600 text-white rounded-lg text-xs font-semibold hover:bg-blue-700 cursor-pointer"
        >
          {isPublicDemo ? 'Return to Landing Page' : 'Return to Incident Queue'}
        </button>
      </div>
    );
  }

  const triage = activeTriage || snapshot.triage;

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-slate-900 flex flex-col font-sans selection:bg-blue-100 selection:text-blue-900">
      {/* Top Banner */}
      {isPublicDemo ? (
        <div className="bg-amber-500 text-amber-950 border-b border-amber-600/30 px-4 py-2.5 text-xs">
          <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2">
            <div className="flex items-center space-x-2 font-mono">
              <span className="px-2 py-0.5 bg-amber-950 text-amber-100 rounded text-[10px] font-bold uppercase tracking-wider">
                DEMO MODE
              </span>
              <span className="font-semibold">READ ONLY</span>
              <span className="text-amber-900">&bull;</span>
              <span className="font-medium text-amber-900">
                SIMULATED ACTION — No production system was modified.
              </span>
            </div>
            <div className="flex items-center space-x-3">
              <span className="text-[11px] text-amber-900 hidden md:inline">
                Public Read-Only Demonstration Sandbox
              </span>
              <button
                onClick={portfolio ? openRepository : () => navigate('/login')}
                className="px-3 py-1 bg-amber-950 hover:bg-black text-amber-100 rounded-lg text-[11px] font-semibold transition-all shadow-xs flex items-center space-x-1 cursor-pointer"
              >
                <span>{portfolio ? 'Full project on GitHub' : 'Sign in for Full Workspace'}</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            </div>
          </div>
        </div>
      ) : (
        <div className="bg-blue-50 text-blue-900 border-b border-blue-200 px-4 py-2.5 text-xs">
          <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2">
            <div className="flex items-center space-x-2 font-mono">
              <span className="px-2 py-0.5 bg-blue-700 text-white rounded text-[10px] font-bold uppercase tracking-wider">
                SCENARIO SIMULATION
              </span>
              <span className="font-semibold text-blue-800">NO LIVE INCIDENT CREATED</span>
              <span className="text-blue-300">&bull;</span>
              <span className="font-medium text-blue-700">
                In-Memory Safe Sandbox &bull; Zero Production Database Pollution
              </span>
            </div>
            <div className="flex items-center space-x-2">
              <button
                onClick={() => navigate('/dashboard')}
                className="text-[11px] font-medium text-blue-700 hover:text-blue-900 underline flex items-center space-x-1 cursor-pointer"
              >
                <ArrowLeft className="w-3 h-3" />
                <span>Exit Simulation</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Navigation Header */}
      <header className="bg-white border-b border-slate-200 sticky top-0 z-30 shadow-xs">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          <div
            className="flex items-center space-x-3 cursor-pointer"
            onClick={() => navigate(isPublicDemo ? '/' : '/dashboard')}
          >
            <div className="p-2 bg-blue-600 rounded-xl text-white shadow-xs">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <span className="font-bold text-slate-900 tracking-wider text-base">PACKETPATROL</span>
                <span
                  className={`text-[10px] font-mono font-medium px-2 py-0.5 rounded-full border ${
                    isPublicDemo
                      ? 'bg-amber-100 text-amber-800 border-amber-300'
                      : 'bg-blue-100 text-blue-800 border-blue-200'
                  }`}
                >
                  {isPublicDemo ? 'PUBLIC LIVE DEMO' : 'SCENARIO WORKBENCH'}
                </span>
              </div>
              <div className="text-[10px] font-mono text-slate-500 uppercase tracking-wider">
                {snapshot.category} &bull; {snapshot.incident_type}
              </div>
            </div>
          </div>

          <div className="flex items-center space-x-3">
            {isPublicDemo ? (
              <>
                <button
                  onClick={() => navigate('/')}
                  className="px-3 py-1.5 text-xs font-semibold text-slate-600 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
                >
                  Overview
                </button>
                <button
                  onClick={portfolio ? openRepository : () => navigate('/login')}
                  className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-xs flex items-center space-x-1.5 transition-all cursor-pointer"
                >
                  <span>{portfolio ? 'GitHub' : 'Sign In'}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </>
            ) : (
              <div className="flex items-center space-x-2">
                <button
                  onClick={handleRunSimulationAI}
                  disabled={isRunningAI}
                  className="px-3 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-lg text-xs font-semibold flex items-center space-x-1.5 transition-all cursor-pointer disabled:opacity-50"
                  title="Re-run deterministic AI triage analysis against synthetic telemetry"
                >
                  <Sparkles className="w-3.5 h-3.5 text-blue-600" />
                  <span>{isRunningAI ? 'Analyzing...' : 'Re-Run AI Triage'}</span>
                </button>
                <button
                  onClick={() => navigate('/incidents')}
                  className="px-3 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-xs flex items-center space-x-1.5 transition-all cursor-pointer"
                >
                  <span>Live Queue</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Toast Alert */}
      {toastMessage && (
        <div className="fixed top-20 right-6 z-50 max-w-md bg-slate-900 text-white px-4 py-3 rounded-xl shadow-2xl border border-slate-700 flex items-start space-x-3 animate-in fade-in slide-in-from-top-4">
          <Info
            className={`w-5 h-5 shrink-0 mt-0.5 ${
              toastMessage.type === 'success'
                ? 'text-emerald-400'
                : toastMessage.type === 'warn'
                ? 'text-amber-400'
                : 'text-blue-400'
            }`}
          />
          <div className="flex-1 text-xs">
            <div className="font-semibold text-slate-200">{toastMessage.title}</div>
            <div className="mt-0.5 text-slate-300 leading-relaxed">{toastMessage.body}</div>
          </div>
          <button
            onClick={() => setToastMessage(null)}
            className="text-slate-400 hover:text-white text-xs font-mono cursor-pointer"
          >
            &times;
          </button>
        </div>
      )}

      {/* Case Header Card */}
      <section className="bg-white border-b border-slate-200 py-6">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div>
              <div className="flex flex-wrap items-center gap-2 mb-2">
                <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-bold bg-rose-100 text-rose-800 border border-rose-300 flex items-center space-x-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-rose-600 animate-pulse" />
                  <span>
                    SEVERITY: {snapshot.severity} ({snapshot.severity_score}/10)
                  </span>
                </span>

                <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-blue-50 text-blue-700 border border-blue-200">
                  NIST: {snapshot.challenge_nist_phase || 'DETECTION_AND_ANALYSIS'}
                </span>

                <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                  STATUS: {snapshot.status}
                </span>

                <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-slate-100 text-slate-700 border border-slate-200">
                  SIMULATION ID: {snapshot.id}
                </span>

                {user && (
                  <span className="px-2.5 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-purple-50 text-purple-700 border border-purple-200">
                    OPERATOR: {user.username} ({user.role})
                  </span>
                )}
              </div>

              <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 tracking-tight">
                {snapshot.title}
              </h1>
              <p className="mt-1 text-xs sm:text-sm text-slate-600 max-w-3xl leading-relaxed">
                {snapshot.description}
              </p>
            </div>

            {/* 72h Clock Card */}
            <div className="bg-slate-50 border border-slate-200 rounded-2xl p-4 shrink-0 flex items-center space-x-4">
              <div
                className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${
                  snapshot.triggers_gdpr ? 'bg-amber-100 text-amber-700' : 'bg-blue-100 text-blue-700'
                }`}
              >
                <Clock className="w-5 h-5" />
              </div>
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-600">
                  {snapshot.triggers_gdpr ? '72H REGULATORY DEADLINE' : 'NIST INCIDENT CLOCK'}
                </div>
                <div
                  className={`text-xl font-bold font-mono ${
                    snapshot.triggers_gdpr ? 'text-amber-700' : 'text-blue-700'
                  }`}
                >
                  {snapshot.compliance?.clock_hours_remaining ?? 72.0}h REMAINING
                </div>
                <div className="text-[10px] text-slate-600 font-mono">
                  {snapshot.compliance?.framework} &bull; {snapshot.compliance?.regulatory_authority}
                </div>
              </div>
            </div>
          </div>

          {/* Workbench Tabs */}
          <div className="mt-6 flex overflow-x-auto space-x-2 border-b border-slate-200 pt-2 pb-0 text-xs font-semibold scrollbar-none">
            <button
              onClick={() => setActiveTab('overview')}
              className={`pb-3 px-3 border-b-2 transition-colors flex items-center space-x-1.5 whitespace-nowrap cursor-pointer ${
                activeTab === 'overview'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>AI Triage &amp; Strategy</span>
            </button>

            <button
              onClick={() => setActiveTab('iocs')}
              className={`pb-3 px-3 border-b-2 transition-colors flex items-center space-x-1.5 whitespace-nowrap cursor-pointer ${
                activeTab === 'iocs'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <Fingerprint className="w-3.5 h-3.5" />
              <span>Findings &amp; IOCs ({snapshot.iocs?.length || 0})</span>
            </button>

            <button
              onClick={() => setActiveTab('graph')}
              className={`pb-3 px-3 border-b-2 transition-colors flex items-center space-x-1.5 whitespace-nowrap cursor-pointer ${
                activeTab === 'graph'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <GitBranch className="w-3.5 h-3.5" />
              <span>ATT&amp;CK &amp; Graph</span>
            </button>

            <button
              onClick={() => setActiveTab('evidence')}
              className={`pb-3 px-3 border-b-2 transition-colors flex items-center space-x-1.5 whitespace-nowrap cursor-pointer ${
                activeTab === 'evidence'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <FileCode className="w-3.5 h-3.5" />
              <span>Synthetic Evidence ({snapshot.evidence?.length || 0})</span>
            </button>

            <button
              onClick={() => setActiveTab('timeline')}
              className={`pb-3 px-3 border-b-2 transition-colors flex items-center space-x-1.5 whitespace-nowrap cursor-pointer ${
                activeTab === 'timeline'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Hash Timeline ({snapshot.timeline?.length || 0})</span>
            </button>

            <button
              onClick={() => setActiveTab('actions')}
              className={`pb-3 px-3 border-b-2 transition-colors flex items-center space-x-1.5 whitespace-nowrap cursor-pointer ${
                activeTab === 'actions'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Dual-Control Response ({localActions?.length || 0})</span>
            </button>

            <button
              onClick={() => setActiveTab('compliance')}
              className={`pb-3 px-3 border-b-2 transition-colors flex items-center space-x-1.5 whitespace-nowrap cursor-pointer ${
                activeTab === 'compliance'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Compliance Assessment</span>
            </button>

            <button
              onClick={() => setActiveTab('report')}
              className={`pb-3 px-3 border-b-2 transition-colors flex items-center space-x-1.5 whitespace-nowrap cursor-pointer ${
                activeTab === 'report'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <Download className="w-3.5 h-3.5" />
              <span>Report Preview</span>
            </button>
          </div>
        </div>
      </section>

      {/* Main Tab Panels */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Tab 1: AI Triage & Strategy */}
        {activeTab === 'overview' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center space-x-2 text-xs font-bold text-blue-700 uppercase tracking-wide font-mono">
                  <Sparkles className="w-4 h-4 text-blue-600" />
                  <span>Deterministic AI Executive Assessment</span>
                </div>
                {!isPublicDemo && (
                  <button
                    onClick={handleRunSimulationAI}
                    disabled={isRunningAI}
                    className="text-xs text-blue-600 hover:text-blue-800 font-semibold flex items-center space-x-1 cursor-pointer"
                  >
                    <Activity className="w-3.5 h-3.5" />
                    <span>{isRunningAI ? 'Simulating...' : 'Run Analysis'}</span>
                  </button>
                )}
              </div>
              <p className="text-sm text-slate-700 leading-relaxed font-sans">
                {triage?.executive_summary}
              </p>

              <div className="mt-6 grid grid-cols-1 md:grid-cols-2 gap-4 pt-6 border-t border-slate-100">
                <div className="bg-slate-50 rounded-xl p-4 border border-slate-200">
                  <span className="text-[10px] font-mono uppercase text-slate-600 font-bold">
                    Primary Threat Vector
                  </span>
                  <p className="mt-1 text-xs text-slate-800 leading-relaxed">
                    {triage?.threat_vector}
                  </p>
                </div>

                <div className="bg-slate-50 rounded-xl p-4 border border-slate-200">
                  <span className="text-[10px] font-mono uppercase text-slate-600 font-bold">
                    Recommended Response Strategy
                  </span>
                  <p className="mt-1 text-xs text-slate-800 leading-relaxed">
                    {triage?.recommended_strategy}
                  </p>
                </div>
              </div>

              {/* Observed Behaviors & Inferences */}
              {triage?.inferences && triage.inferences.length > 0 && (
                <div className="mt-4 pt-4 border-t border-slate-100">
                  <div className="text-[10px] font-mono uppercase text-slate-500 font-bold mb-2">
                    Hypotheses &amp; Security Inferences
                  </div>
                  <ul className="space-y-1.5 text-xs text-slate-700">
                    {triage.inferences.map((inf: string, idx: number) => (
                      <li key={idx} className="flex items-start space-x-2">
                        <span className="text-blue-600 font-bold">&bull;</span>
                        <span>{inf}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {/* Severity Scoring Breakdown */}
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900 mb-1">
                Calculated Severity Factors (Score: {snapshot.severity_score} / 10.0)
              </h3>
              <p className="text-xs text-slate-500 mb-4">
                {snapshot.severity_rationale ||
                  'Transparent multi-factor score determined by vector criticalities and PII exposure metrics.'}
              </p>

              <div className="space-y-3">
                {snapshot.severity_factors?.map((factor) => (
                  <div
                    key={factor.factor_id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between p-3.5 bg-slate-50 border border-slate-200 rounded-xl text-xs gap-2"
                  >
                    <div>
                      <div className="font-semibold text-slate-900">{factor.name}</div>
                      <div className="text-slate-600 text-[11px] mt-0.5">{factor.description}</div>
                      <div className="mt-1 text-[10px] font-mono text-slate-600">
                        Triggered by:{' '}
                        {factor.matched_keywords?.map((kw, i) => (
                          <span key={i} className="px-1.5 py-0.2 bg-slate-200 rounded text-slate-800 mr-1">
                            {kw}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <span className="px-2 py-1 bg-red-100 text-red-800 rounded font-mono font-bold text-[11px]">
                        Weight +{factor.weight.toFixed(1)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Tab 2: Findings & IOCs */}
        {activeTab === 'iocs' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900 mb-4">
                Automated Investigative Findings
              </h3>
              <div className="space-y-3">
                {snapshot.findings?.map((finding) => (
                  <div key={finding.id} className="p-4 bg-slate-50 border border-slate-200 rounded-xl">
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <div className="flex items-center space-x-2">
                        <span className="font-bold text-slate-900 text-xs">{finding.title}</span>
                        <span
                          className={`px-2 py-0.2 rounded text-[10px] font-mono font-bold ${
                            finding.severity === 'CRITICAL'
                              ? 'bg-rose-100 text-rose-800'
                              : 'bg-amber-100 text-amber-800'
                          }`}
                        >
                          {finding.severity}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono text-slate-600">
                        Confidence: {finding.confidence}
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 leading-relaxed mt-1">
                      {finding.description}
                    </p>
                    <div className="mt-2 text-[10px] font-mono text-blue-700">
                      CATEGORY: {finding.category} &bull; SOURCE: {finding.source_reference || 'Synthetic Telemetry'}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900 mb-4">
                Discovered Indicators of Compromise (IOCs)
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-600 uppercase text-[10px]">
                      <th className="py-2.5 px-3">Type</th>
                      <th className="py-2.5 px-3">Artifact Value</th>
                      <th className="py-2.5 px-3">Confidence</th>
                      <th className="py-2.5 px-3">Context &amp; Intelligence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {snapshot.iocs?.map((ioc) => (
                      <tr key={ioc.id} className="hover:bg-slate-50 transition-colors">
                        <td className="py-3 px-3">
                          <span className="px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200 font-bold text-[10px]">
                            {ioc.ioc_type}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-semibold text-slate-900">
                          {ioc.value}
                        </td>
                        <td className="py-3 px-3">
                          <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-bold">
                            {ioc.confidence}
                          </span>
                        </td>
                        <td className="py-3 px-3 text-slate-600 font-sans">
                          {ioc.context}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* Tab 3: ATT&CK & Attack Graph */}
        {activeTab === 'graph' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Adversary Entity Attack Graph
                  </h3>
                  <p className="text-xs text-slate-600">
                    Automated topological correlation linking attacker infrastructure, compromised identities, and target assets.
                  </p>
                </div>
                <span className="px-2.5 py-1 rounded bg-purple-50 text-purple-700 border border-purple-200 text-xs font-mono font-bold">
                  {snapshot.attack_graph?.nodes?.length || 0} Nodes &bull; {snapshot.attack_graph?.edges?.length || 0} Edges
                </span>
              </div>

              {/* Graphical Node-Edge Representation */}
              <div className="p-6 bg-slate-900 rounded-xl text-white font-mono text-xs overflow-x-auto">
                <div className="flex flex-col md:flex-row items-center justify-between gap-4 min-w-[700px]">
                  {snapshot.attack_graph?.nodes?.map((node, i) => (
                    <React.Fragment key={node.id}>
                      <div className="p-3 bg-slate-800/90 border border-slate-700 rounded-xl text-center w-48 shrink-0 shadow-lg">
                        <div className="text-[10px] text-blue-400 uppercase font-bold">{node.type}</div>
                        <div className="text-xs font-bold text-white mt-0.5 truncate">{node.label}</div>
                        <div className="text-[9px] text-slate-400 mt-1">ID: {node.id}</div>
                      </div>

                      {i < (snapshot.attack_graph?.nodes?.length || 0) - 1 && (
                        <div className="text-slate-400 text-center shrink-0">
                          <div className="text-[10px] text-amber-300">
                            {snapshot.attack_graph?.edges?.[i]?.label || 'TRANSITION'}
                          </div>
                          <div className="text-base">&rarr;</div>
                        </div>
                      )}
                    </React.Fragment>
                  ))}
                </div>
              </div>
            </div>

            {/* MITRE ATT&CK Matrix Techniques */}
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900 mb-4">
                Mapped MITRE ATT&amp;CK Matrix Techniques
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {snapshot.techniques?.map((tech) => (
                  <div
                    key={tech.technique_id}
                    className="p-4 bg-slate-50 border border-slate-200 rounded-xl text-xs"
                  >
                    <div className="flex items-center justify-between mb-1.5">
                      <span className="font-mono font-bold text-blue-700 bg-blue-100 px-2 py-0.5 rounded">
                        {tech.technique_id}
                      </span>
                      <span className="font-mono text-[11px] text-slate-600">
                        TACTIC: {tech.tactic}
                      </span>
                    </div>
                    <div className="font-bold text-slate-900 text-xs mt-1">{tech.name}</div>
                    <p className="text-slate-600 text-[11px] mt-1 leading-relaxed">
                      {tech.rationale}
                    </p>
                    <div className="mt-2 text-[10px] font-mono text-emerald-700 font-semibold">
                      Confidence: {tech.confidence}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Tab 4: Synthetic Evidence Preview */}
        {activeTab === 'evidence' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <div className="flex items-center justify-between pb-4 border-b border-slate-200 mb-6">
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Synthetic Forensic Evidence &amp; Telemetry
                  </h3>
                  <p className="text-xs text-slate-600">
                    Simulated forensic capture with in-memory SHA-256 cryptographic digests. Never written to persistent case tables.
                  </p>
                </div>
                <span className="px-2.5 py-1 bg-blue-50 text-blue-700 border border-blue-200 rounded-lg text-xs font-mono font-bold">
                  IN-MEMORY DEMO
                </span>
              </div>

              <div className="space-y-4">
                {snapshot.evidence?.map((ev) => (
                  <div
                    key={ev.id}
                    className="p-5 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono"
                  >
                    <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                      <div>
                        <div className="flex items-center space-x-2">
                          <FileText className="w-4 h-4 text-blue-600" />
                          <span className="font-bold text-slate-900 text-sm">{ev.filename}</span>
                          <span className="px-1.5 py-0.2 rounded bg-slate-200 text-slate-700 text-[10px]">
                            {ev.file_type} &bull; {ev.size_bytes} bytes
                          </span>
                        </div>
                        <div className="text-slate-600 text-[11px] font-sans mt-1">
                          {ev.description}
                        </div>
                        <div className="text-slate-500 text-[10px] mt-1">
                          Collector: {ev.collector} &bull; Timestamp: {ev.collected_at}
                        </div>
                      </div>

                      <div className="shrink-0 bg-white border border-slate-200 rounded-lg p-2.5">
                        <div className="text-[10px] uppercase text-slate-600 font-bold mb-0.5">
                          SHA-256 Digest
                        </div>
                        <div className="flex items-center space-x-1 text-[11px] text-slate-800">
                          <span className="truncate max-w-[200px] sm:max-w-[280px]">{ev.sha256}</span>
                          <button
                            onClick={() => copyToClipboard(ev.sha256, 'SHA-256 Digest')}
                            className="p-1 text-slate-500 hover:text-blue-600 rounded cursor-pointer"
                            title="Copy SHA-256 Hash"
                          >
                            {copiedHash === ev.sha256 ? (
                              <Check className="w-3.5 h-3.5 text-emerald-600" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </div>
                    </div>

                    {/* Excerpt Section */}
                    {ev.excerpt && (
                      <div className="mt-4 pt-4 border-t border-slate-200">
                        <div className="flex items-center justify-between mb-2">
                          <span className="text-[10px] uppercase font-bold text-slate-600">
                            Artifact Excerpt
                          </span>
                          <button
                            onClick={() => setShowRawEvidence(!showRawEvidence)}
                            className="text-[10px] text-blue-600 hover:underline cursor-pointer"
                          >
                            {showRawEvidence ? 'View Raw' : 'Formatted View'}
                          </button>
                        </div>
                        <pre className="p-3 bg-slate-900 text-slate-100 rounded-lg text-[11px] overflow-x-auto whitespace-pre-wrap font-mono">
                          {ev.excerpt}
                        </pre>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Tab 5: Tamper-Evident Timeline */}
        {activeTab === 'timeline' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <div className="flex items-center justify-between pb-4 border-b border-slate-200 mb-6">
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Cryptographic SHA-256 Hash Chain Timeline
                  </h3>
                  <p className="text-xs text-slate-600">
                    Deterministic simulation hash chain proving sequence validity across forensic milestones.
                  </p>
                </div>
                <div className="flex items-center space-x-1.5 px-3 py-1 bg-emerald-50 text-emerald-700 border border-emerald-200 rounded-lg text-xs font-mono font-bold">
                  <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                  <span>SIMULATION CHAIN VERIFIED</span>
                </div>
              </div>

              <div className="space-y-4">
                {snapshot.timeline?.map((event) => (
                  <div
                    key={event.sequence_number}
                    className="p-4 bg-slate-50 border border-slate-200 rounded-xl relative pl-6"
                  >
                    <div className="absolute left-0 top-0 bottom-0 w-1.5 bg-blue-600 rounded-l-xl" />

                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                      <div className="flex items-center space-x-2">
                        <span className="font-mono font-bold px-1.5 py-0.5 rounded bg-blue-100 text-blue-800 text-[10px]">
                          BLOCK #{event.sequence_number}
                        </span>
                        <span className="font-bold text-slate-900">{event.action}</span>
                        <span className="text-[11px] text-slate-600 font-mono">
                          ({event.event_type})
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-600">
                        Actor: <span className="font-semibold text-slate-800">{event.actor}</span> &bull; {event.timestamp}
                      </div>
                    </div>

                    <p className="text-xs text-slate-700 mt-2 font-sans">
                      {event.description}
                    </p>

                    <div className="mt-3 pt-3 border-t border-slate-200 flex items-center justify-between font-mono text-[10px] text-slate-600">
                      <div>
                        Block Hash:{' '}
                        <span className="text-slate-800 font-semibold">{event.block_hash}</span>
                      </div>
                      <button
                        onClick={() => copyToClipboard(event.block_hash, 'Block Hash')}
                        className="text-blue-600 hover:underline flex items-center space-x-1 cursor-pointer"
                      >
                        {copiedHash === event.block_hash ? <span>Copied!</span> : <span>Copy Hash</span>}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Tab 6: Dual-Control Response Actions & Approvals */}
        {activeTab === 'actions' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <div className="flex items-center justify-between pb-4 border-b border-slate-200 mb-6">
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Dual-Control Simulated Containment Pipeline
                  </h3>
                  <p className="text-xs text-slate-600">
                    Interactive role simulation: Analysts request containment approvals; SOC Leads grant or reject authorizations.
                  </p>
                </div>
                <span className="px-2.5 py-1 bg-amber-50 text-amber-800 border border-amber-300 rounded-lg text-xs font-mono font-bold">
                  DUAL-CONTROL SIMULATOR
                </span>
              </div>

              {isPublicDemo && (
                <div className="mb-4 p-3.5 bg-amber-50 border border-amber-200 rounded-xl text-xs text-amber-900 flex items-start space-x-2">
                  <Info className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
                  <div>
                    <span className="font-bold">Public Demo Sandbox:</span> Simulated mutations are locked. Run the full workspace to test approvals with separate analyst and lead accounts.
                  </div>
                </div>
              )}

              <div className="space-y-4">
                {localActions.map((action) => {
                  const isApproved = action.status?.includes('APPROVED');
                  const isRejected = action.status?.includes('REJECTED');
                  const isPending = !isApproved && !isRejected;

                  return (
                    <div
                      key={action.id}
                      className="p-5 bg-slate-50 border border-slate-200 rounded-xl flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                    >
                      <div className="space-y-1.5 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-bold text-xs text-slate-900">
                            {action.action || action.action_type}
                          </span>
                          <span className="px-2 py-0.5 bg-slate-200 text-slate-700 rounded text-[10px] font-mono">
                            Target: {action.target}
                          </span>
                          <span className="px-2 py-0.5 bg-indigo-50 text-indigo-700 rounded text-[10px] font-mono">
                            Priority: {action.priority || 'P1'}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                              isApproved
                                ? 'bg-emerald-100 text-emerald-800 border border-emerald-300'
                                : isRejected
                                ? 'bg-rose-100 text-rose-800 border border-rose-300'
                                : 'bg-amber-100 text-amber-800 border border-amber-300'
                            }`}
                          >
                            {action.simulated_status_label || action.status}
                          </span>
                        </div>

                        <div className="text-xs text-slate-700">
                          <span className="font-semibold text-slate-900">Rationale: </span>
                          {action.why || action.description}
                        </div>

                        {action.evidence && (
                          <div className="text-[11px] text-slate-600 font-mono">
                            <span className="font-bold text-slate-700">Telemetry Grounding: </span>
                            {action.evidence}
                          </div>
                        )}

                        <div className="text-[10px] text-amber-700 font-mono">
                          Safety: {action.safety_disclaimer || 'SIMULATED ACTION — No production system was modified.'}
                        </div>
                      </div>

                      {/* Role Simulation Buttons */}
                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        {isPublicDemo ? (
                          <button
                            onClick={() => handleRequestApproval(action.id, action.action || action.action_type)}
                            className="px-3 py-1.5 bg-white border border-slate-300 text-slate-500 rounded-lg text-xs font-semibold shadow-xs transition-all flex items-center space-x-1 cursor-pointer"
                          >
                            <Lock className="w-3.5 h-3.5 text-slate-400" />
                            <span>Read-Only</span>
                          </button>
                        ) : isLead ? (
                          // Lead View: Simulate Approve or Reject
                          <>
                            <button
                              onClick={() => handleLeadDecision(action.id, action.action || action.action_type, 'APPROVED')}
                              disabled={isApproved}
                              className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-all flex items-center space-x-1 cursor-pointer disabled:opacity-40"
                            >
                              <CheckCircle className="w-3.5 h-3.5" />
                              <span>Simulate Approve</span>
                            </button>
                            <button
                              onClick={() => handleLeadDecision(action.id, action.action || action.action_type, 'REJECTED')}
                              disabled={isRejected}
                              className="px-3 py-1.5 bg-rose-600 hover:bg-rose-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-all flex items-center space-x-1 cursor-pointer disabled:opacity-40"
                            >
                              <XCircle className="w-3.5 h-3.5" />
                              <span>Simulate Reject</span>
                            </button>
                          </>
                        ) : (
                          // Analyst View: Simulate Approval Request
                          <button
                            onClick={() => handleRequestApproval(action.id, action.action || action.action_type)}
                            disabled={!isPending}
                            className="px-3 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-all flex items-center space-x-1 cursor-pointer disabled:opacity-40"
                          >
                            <Send className="w-3.5 h-3.5" />
                            <span>Simulate Approval Request</span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {/* Tab 7: Compliance Assessment */}
        {activeTab === 'compliance' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <div className="flex items-center justify-between pb-4 border-b border-slate-200 mb-6">
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Statutory Compliance Assessment ({snapshot.compliance?.framework})
                  </h3>
                  <p className="text-xs text-slate-600">
                    Legal obligation evaluation determining mandatory supervisory notification triggers.
                  </p>
                </div>
                <div
                  className={`px-3 py-1 rounded-lg text-xs font-mono font-bold border ${
                    snapshot.triggers_gdpr
                      ? 'bg-rose-50 text-rose-700 border-rose-200'
                      : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                  }`}
                >
                  {snapshot.compliance?.status ?? 'INTERNAL RESOLUTION'}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
                <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
                  <span className="text-slate-600 text-[10px] uppercase font-bold">Framework</span>
                  <div className="font-bold text-slate-900 mt-0.5">{snapshot.compliance?.framework}</div>
                </div>

                <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
                  <span className="text-slate-600 text-[10px] uppercase font-bold">Supervisory Authority</span>
                  <div className="font-bold text-slate-900 mt-0.5">{snapshot.compliance?.regulatory_authority}</div>
                </div>

                <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
                  <span className="text-slate-600 text-[10px] uppercase font-bold">Personal Data Compromised</span>
                  <div
                    className={`font-bold mt-0.5 ${
                      snapshot.compliance?.personal_data_involvement ? 'text-rose-700' : 'text-emerald-700'
                    }`}
                  >
                    {snapshot.compliance?.personal_data_involvement ? 'YES (CONFIRMED PII)' : 'NO (INTERNAL SCOPE)'}
                  </div>
                </div>

                <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
                  <span className="text-slate-600 text-[10px] uppercase font-bold">Risk to Data Subjects</span>
                  <div className="font-bold text-slate-900 mt-0.5">
                    {snapshot.compliance?.risk_to_individuals}
                  </div>
                </div>
              </div>

              <div className="mt-6 p-4 bg-blue-50 border border-blue-200 rounded-xl text-xs">
                <div className="font-bold text-blue-900 font-mono text-[11px] uppercase mb-1">
                  Required Statutory Action
                </div>
                <p className="text-slate-800 leading-relaxed font-sans">
                  {snapshot.compliance?.required_action}
                </p>
              </div>

              <div className="mt-4 text-[11px] text-slate-600 italic">
                {snapshot.compliance?.legal_disclaimer}
              </div>
            </div>
          </div>
        )}

        {/* Tab 8: Report Preview */}
        {activeTab === 'report' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
              <div className="flex items-center justify-between pb-4 border-b border-slate-200 mb-6">
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Simulated Incident Response Reports
                  </h3>
                  <p className="text-xs text-slate-600">
                    Ready-to-export Executive Summary and Full Technical Forensics generated from simulation memory.
                  </p>
                </div>
                <button
                  onClick={() =>
                    copyToClipboard(
                      `# Incident Report: ${snapshot.title}\n\n**Severity:** ${snapshot.severity} (${snapshot.severity_score}/10)\n**Type:** ${snapshot.incident_type}\n\n## Executive Summary\n${triage?.executive_summary}\n\n## Threat Vector\n${triage?.threat_vector}\n\n## Recommended Strategy\n${triage?.recommended_strategy}\n\n## Forensic Evidence\n${snapshot.evidence?.map(e => `- ${e.filename} (SHA-256: ${e.sha256})`).join('\n')}\n\n## Timeline Milestones\n${snapshot.timeline?.map(t => `${t.sequence_number}. ${t.timestamp} - ${t.action}: ${t.description}`).join('\n')}\n\n## Compliance\n- Framework: ${snapshot.compliance?.framework}\n- Status: ${snapshot.compliance?.status}\n- Authority: ${snapshot.compliance?.regulatory_authority}`,
                      'Markdown Report'
                    )
                  }
                  className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-xs flex items-center space-x-1.5 transition-all cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy Markdown Report</span>
                </button>
              </div>

              <div className="p-6 bg-slate-50 border border-slate-200 rounded-xl space-y-4 font-mono text-xs text-slate-800 max-h-[600px] overflow-y-auto">
                <div className="text-base font-bold text-slate-900 border-b border-slate-200 pb-2">
                  # Incident Summary: {snapshot.title}
                </div>
                <div className="text-xs space-y-1">
                  <div><strong>Scenario Key:</strong> {snapshot.scenario_key || snapshot.id}</div>
                  <div><strong>Severity Rating:</strong> {snapshot.severity} (Score: {snapshot.severity_score}/10.0)</div>
                  <div><strong>NIST Phase:</strong> {snapshot.challenge_nist_phase}</div>
                  <div><strong>PII Trigger:</strong> {snapshot.triggers_gdpr ? 'YES (Article 33 Active)' : 'NO'}</div>
                </div>

                <div className="pt-2">
                  <div className="font-bold text-slate-900 mb-1">## Executive Assessment</div>
                  <div className="font-sans text-xs text-slate-700">{triage?.executive_summary}</div>
                </div>

                <div className="pt-2">
                  <div className="font-bold text-slate-900 mb-1">## MITRE ATT&amp;CK Techniques</div>
                  <ul className="list-disc pl-5 font-sans text-xs text-slate-700 space-y-1">
                    {snapshot.techniques?.map((t) => (
                      <li key={t.technique_id}>
                        <strong>{t.technique_id} ({t.name}):</strong> {t.rationale}
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="pt-2">
                  <div className="font-bold text-slate-900 mb-1">## Preserved Synthetic Evidence</div>
                  <ul className="list-disc pl-5 font-mono text-[11px] text-slate-700 space-y-1">
                    {snapshot.evidence?.map((e) => (
                      <li key={e.id}>
                        {e.filename} &bull; SHA-256: {e.sha256}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          </div>
        )}
      </main>

      {/* Persistent Footer CTA */}
      <section className="bg-slate-900 text-white py-6 border-t border-slate-800 mt-auto">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-4">
          <div>
            <div className="text-sm font-bold text-white">
              {portfolio ? 'Try the full operator workspace' : isPublicDemo ? 'Ready for enterprise incident operations?' : 'Stateless Simulation Environment'}
            </div>
            <div className="text-xs text-slate-400 mt-0.5">
              {portfolio ? 'Run Packet Patrol locally to save cases, review evidence and approve simulated actions.' : isPublicDemo
                ? 'Sign in with your enterprise credentials to access your isolated workspace, ingest evidence, and request dual-control approvals.'
                : 'This simulation runs purely in memory without creating persistent cases or polluting the production queue.'}
            </div>
          </div>

          <div className="flex items-center space-x-3 shrink-0">
            {isPublicDemo ? (
              <>
                <button
                  onClick={() => navigate('/')}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-xl text-xs font-semibold transition-all border border-slate-700 cursor-pointer"
                >
                  Platform Overview
                </button>
                <button
                  onClick={portfolio ? openRepository : () => navigate('/login')}
                  className="px-5 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-xs font-bold transition-all shadow-md flex items-center space-x-1.5 cursor-pointer"
                >
                  <span>{portfolio ? 'Setup guide' : 'Sign In to Full Workspace'}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </>
            ) : (
              <button
                onClick={() => navigate('/dashboard')}
                className="px-5 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-xs font-bold transition-all shadow-md flex items-center space-x-1.5 cursor-pointer"
              >
                <span>Return to Dashboard</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      </section>
    </div>
  );
};

export default ScenarioWorkbenchView;
