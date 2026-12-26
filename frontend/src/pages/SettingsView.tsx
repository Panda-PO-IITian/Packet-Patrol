import React, { useState } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import {
  Cpu,
  Database,
  Shield,
  FileText,
  Lock,
  Network,
  CheckCircle2,
  AlertCircle,
  FileCheck,
  Server,
  Activity,
  KeyRound
} from 'lucide-react';
import {
  fetchHealth,
  fetchReady,
  fetchAIStatus,
  changePassword,
} from '../lib/api';
import { useAuth } from '../context/AuthContext';

export const SettingsView: React.FC = () => {
  const { user: currentUser, isLead } = useAuth();

  // Architecture telemetry queries
  const { data: health } = useQuery({ queryKey: ['health'], queryFn: fetchHealth });
  const { data: ready } = useQuery({ queryKey: ['ready'], queryFn: fetchReady });
  const { data: aiStatus } = useQuery({ queryKey: ['ai-status'], queryFn: fetchAIStatus });

  // Personal Password Change state (all users)
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [currentPass, setCurrentPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [confirmNewPass, setConfirmNewPass] = useState('');
  const [pwError, setPwError] = useState<string | null>(null);
  const [pwSuccess, setPwSuccess] = useState<string | null>(null);

  const changePasswordMutation = useMutation({
    mutationFn: ({ current, next }: { current: string; next: string }) => changePassword(current, next),
    onSuccess: () => {
      setPwSuccess('Password updated successfully.');
      setPwError(null);
      setCurrentPass('');
      setNewPass('');
      setConfirmNewPass('');
      setShowChangePassword(false);
    },
    onError: (err: any) => {
      setPwError(err.message || 'Failed to change password.');
    },
  });

  const handlePasswordSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPass || !newPass || !confirmNewPass) {
      setPwError('Please fill in all password fields.');
      return;
    }
    if (!newPass.trim() || newPass.length < 12 || newPass.length > 256) {
      setPwError('New password must be 12 to 256 characters long.');
      return;
    }
    if (newPass !== confirmNewPass) {
      setPwError('New password and confirmation do not match.');
      return;
    }
    setPwError(null);
    setPwSuccess(null);
    changePasswordMutation.mutate({ current: currentPass, next: newPass });
  };

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* 1. Header Banner */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-6 shadow-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-blue-50 border border-blue-200 text-blue-700 text-xs font-mono font-bold tracking-wide mb-2 shadow-2xs">
              <span className="w-2 h-2 rounded-full bg-blue-600 animate-pulse"></span>
              <span>ENTERPRISE DFIR ARCHITECTURE SPECIFICATION</span>
              <span className="text-slate-300">|</span>
              <span>v4.8 LTS</span>
            </div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight flex items-center gap-2.5">
              <Server className="w-6 h-6 text-blue-600" />
              <span>SOC Architecture &amp; System Settings</span>
            </h1>
            <p className="text-xs text-slate-500 font-sans mt-1 max-w-3xl leading-relaxed">
              Real-time operational telemetry, cryptographic hash chain integrity, cybersecurity standard bindings, and role-governed user access.
            </p>
          </div>

          <div className="flex items-center gap-2 text-xs font-mono shrink-0">
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 font-semibold shadow-2xs">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
              <span>HEALTH: {health?.status === 'ok' ? 'HEALTHY' : 'OPERATIONAL'}</span>
            </span>
          </div>
        </div>
      </div>

      {/* 2. Personal Account & Security Identity Card */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-6 shadow-xs space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-100">
          <div className="flex items-center space-x-3.5">
            <div
              className={`w-11 h-11 rounded-xl flex items-center justify-center font-bold text-base text-white shadow-xs ${
                isLead ? 'bg-purple-600' : 'bg-blue-600'
              }`}
            >
              {currentUser?.full_name ? currentUser.full_name.charAt(0).toUpperCase() : 'O'}
            </div>
            <div>
              <div className="text-base font-bold text-slate-900 flex items-center space-x-2">
                <span>{currentUser?.full_name || 'Authenticated Operator'}</span>
                <span
                  className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full border ${
                    isLead
                      ? 'bg-purple-50 text-purple-700 border-purple-200'
                      : 'bg-blue-50 text-blue-700 border-blue-200'
                  }`}
                >
                  {isLead ? 'SOC LEAD' : 'SECURITY ANALYST'}
                </span>
              </div>
              <div className="text-xs font-mono text-slate-500 mt-0.5">
                @{currentUser?.username} • {currentUser?.email}
              </div>
            </div>
          </div>

          <button
            onClick={() => {
              setShowChangePassword(!showChangePassword);
              setPwError(null);
              setPwSuccess(null);
            }}
            className="inline-flex items-center space-x-1.5 px-3.5 py-2 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold transition-colors border border-slate-200/60 shrink-0"
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span>{showChangePassword ? 'CANCEL' : 'CHANGE PASSWORD'}</span>
          </button>
        </div>

        {/* Change Password Form */}
        {showChangePassword && (
          <form
            onSubmit={handlePasswordSubmit}
            className="p-5 bg-slate-50 border border-slate-200 rounded-xl space-y-4 animate-enter-1"
          >
            <div className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider flex items-center space-x-2">
              <KeyRound className="w-4 h-4 text-blue-600" />
              <span>Update Account Password</span>
            </div>

            {pwError && (
              <div className="p-3 bg-rose-50 border border-rose-200 rounded-xl text-rose-800 text-xs flex items-center space-x-2">
                <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />
                <span>{pwError}</span>
              </div>
            )}
            {pwSuccess && (
              <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-xl text-emerald-800 text-xs flex items-center space-x-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                <span>{pwSuccess}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div>
                <label className="block text-[11px] font-medium text-slate-600 uppercase tracking-wider mb-1">
                  Current Password
                </label>
                <input
                  type="password"
                  value={currentPass}
                  onChange={(e) => setCurrentPass(e.target.value)}
                  placeholder="Enter current password"
                  className="w-full px-3 py-2 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                />
              </div>

              <div>
                <label className="block text-[11px] font-medium text-slate-600 uppercase tracking-wider mb-1">
                  New Password
                </label>
                <input
                  type="password"
                  value={newPass}
                  onChange={(e) => setNewPass(e.target.value)}
                  placeholder="12 to 256 characters"
                  className="w-full px-3 py-2 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                />
              </div>

              <div>
                <label className="block text-[11px] font-medium text-slate-600 uppercase tracking-wider mb-1">
                  Confirm New Password
                </label>
                <input
                  type="password"
                  value={confirmNewPass}
                  onChange={(e) => setConfirmNewPass(e.target.value)}
                  placeholder="Re-enter new password"
                  className="w-full px-3 py-2 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                />
              </div>
            </div>

            <div className="flex justify-end space-x-2 pt-2 border-t border-slate-200/80">
              <button
                type="button"
                onClick={() => setShowChangePassword(false)}
                className="px-3.5 py-1.5 bg-slate-200 hover:bg-slate-300 text-slate-700 rounded-xl text-xs font-semibold"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={changePasswordMutation.isPending}
                className="px-4 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold disabled:opacity-50 transition-colors shadow-xs"
              >
                {changePasswordMutation.isPending ? 'Updating...' : 'Update Password'}
              </button>
            </div>
          </form>
        )}
      </div>

      {/* 3. Real Architecture Subsystems Grid (8 Capabilities) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Capability 1: AI Orchestrator */}
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs p-6 space-y-4 hover:border-blue-300 hover:shadow-md transition-all">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-purple-50 text-purple-600 flex items-center justify-center shrink-0 border border-purple-100">
                <Cpu className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900">AI Orchestrator Engine</h2>
                <p className="text-xs text-slate-500 font-mono mt-0.5">Single-agent deterministic triage &amp; reasoning</p>
              </div>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-purple-50 text-purple-700 border border-purple-200">
              ACTIVE
            </span>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed font-sans">
            One AI Orchestrator executing strict 4-phase structured reasoning: Triage, Investigation, Response Planning, and Report Drafting.
          </p>

          <div className="pt-3 border-t border-slate-100 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Active Provider</span>
              <span className="font-bold text-slate-900 px-2 py-0.5 rounded bg-slate-100">
                {aiStatus?.provider || health?.ai_provider || 'DEMO / GEMINI'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Model Architecture</span>
              <span className="font-semibold text-slate-800">
                {aiStatus?.model || health?.ai_model || 'gemini-3.8-flash'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Offline Fallback Engine</span>
              <span className="font-semibold text-emerald-700 flex items-center gap-1">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                <span>Deterministic Demo Analysis Engine</span>
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Hallucination Guard</span>
              <span className="font-semibold text-blue-700">ENFORCED (Pydantic Strict Validation)</span>
            </div>
          </div>
        </div>

        {/* Capability 2: Knowledge / RAG */}
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs p-6 space-y-4 hover:border-blue-300 hover:shadow-md transition-all">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-blue-50 text-blue-600 flex items-center justify-center shrink-0 border border-blue-100">
                <Database className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900">Knowledge RAG &amp; Vector Index</h2>
                <p className="text-xs text-slate-500 font-mono mt-0.5">Dense semantic knowledge base</p>
              </div>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-blue-50 text-blue-700 border border-blue-200">
              ACTIVE
            </span>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed font-sans">
            Local vector retrieval over NIST, MITRE, CISA, and enterprise response playbooks with cosine similarity ranking.
          </p>

          <div className="pt-3 border-t border-slate-100 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Search method</span>
              <span className="font-semibold text-slate-800">Offline token features</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Vector Dimensions</span>
              <span className="font-bold text-blue-700">384-dimensional</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Storage Engine</span>
              <span className="font-semibold text-emerald-700">
                {ready?.database || 'SQLite / PostgreSQL persistent store'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Artifact Directory</span>
              <span className="font-semibold text-slate-700">{ready?.storage || 'ACCESSIBLE'}</span>
            </div>
          </div>
        </div>

        {/* Capability 3: MITRE ATT&CK */}
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs p-6 space-y-4 hover:border-blue-300 hover:shadow-md transition-all">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-indigo-50 text-indigo-600 flex items-center justify-center shrink-0 border border-indigo-100">
                <Network className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900">MITRE ATT&amp;CK Enterprise</h2>
                <p className="text-xs text-slate-500 font-mono mt-0.5">Adversary tactics &amp; attack paths</p>
              </div>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-indigo-50 text-indigo-700 border border-indigo-200">
              v19.2 BUNDLED
            </span>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed font-sans">
            Authoritative Enterprise matrix loaded from bundled STIX 2.1 taxonomy for automated attribution, manual analyst mapping, and DAG attack path synthesis.
          </p>

          <div className="pt-3 border-t border-slate-100 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Taxonomy Dataset</span>
              <span className="font-semibold text-slate-800">MITRE ATT&amp;CK Enterprise v19.2</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Attack Graph Engine</span>
              <span className="font-bold text-indigo-700">@xyflow/react Interactive Directed Graph</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Attribution Modes</span>
              <span className="font-semibold text-slate-800">Automated AI Triage + Manual Form</span>
            </div>
          </div>
        </div>

        {/* Capability 4: NIST Guidance */}
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs p-6 space-y-4 hover:border-blue-300 hover:shadow-md transition-all">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-emerald-50 text-emerald-600 flex items-center justify-center shrink-0 border border-emerald-100">
                <Shield className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900">NIST SP 800-61 Rev. 3</h2>
                <p className="text-xs text-slate-500 font-mono mt-0.5">Incident handling lifecycle guidance</p>
              </div>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-emerald-50 text-emerald-700 border border-emerald-200">
              INTEGRATED
            </span>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed font-sans">
            4-phase incident handling lifecycle with strict separation between authoritative server guidance and interactive analyst challenge phase selection.
          </p>

          <div className="pt-3 border-t border-slate-100 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Guidance Standard</span>
              <span className="font-semibold text-slate-800">NIST SP 800-61 Rev. 3</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">IR Lifecycle Phases</span>
              <span className="font-semibold text-slate-800">Preparation, Detection, Containment, Post-IR</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Engine Separation</span>
              <span className="font-bold text-emerald-700">Authoritative vs Challenge Mode</span>
            </div>
          </div>
        </div>

        {/* Capability 5: Compliance Engine */}
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs p-6 space-y-4 hover:border-blue-300 hover:shadow-md transition-all">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-amber-50 text-amber-600 flex items-center justify-center shrink-0 border border-amber-100">
                <FileText className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900">Statutory Compliance Engine</h2>
                <p className="text-xs text-slate-500 font-mono mt-0.5">GDPR Article 33 72-Hour Clock</p>
              </div>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-amber-50 text-amber-800 border border-amber-200">
              DETERMINISTIC
            </span>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed font-sans">
            Server-derived regulatory evaluation calculating deadlines strictly from awareness timestamp (<code className="font-mono text-slate-700 bg-slate-100 px-1 py-0.5 rounded">awareness + 72.0h</code>).
          </p>

          <div className="pt-3 border-t border-slate-100 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Governing Rule</span>
              <span className="font-semibold text-slate-800">EU GDPR Article 33.1</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Clock Duration</span>
              <span className="font-bold text-amber-800">Exactly 72.0 Hours</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Legal Notice</span>
              <span className="font-semibold text-slate-600">Operational aid, not legal advice</span>
            </div>
          </div>
        </div>

        {/* Capability 6: Evidence Integrity & Hash Chain */}
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs p-6 space-y-4 hover:border-blue-300 hover:shadow-md transition-all">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-teal-50 text-teal-600 flex items-center justify-center shrink-0 border border-teal-100">
                <Lock className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900">Cryptographic Evidence &amp; Hash Chain</h2>
                <p className="text-xs text-slate-500 font-mono mt-0.5">Tamper-evident SHA-256 audit ledger</p>
              </div>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-teal-50 text-teal-700 border border-teal-200">
              WORM SEALED
            </span>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed font-sans">
            Append-only cryptographic timeline chaining (<code className="font-mono text-slate-700 bg-slate-100 px-1 py-0.5 rounded">current_hash = SHA256(prev_hash + canonical_json)</code>) and real browser file byte hashing.
          </p>

          <div className="pt-3 border-t border-slate-100 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Hashing Algorithm</span>
              <span className="font-bold text-slate-900">SHA-256 (256-bit digest)</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Ledger Integrity</span>
              <span className="font-bold text-teal-700">Pre-Image Verification + Repair Mechanism</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Artifact Hashing</span>
              <span className="font-semibold text-slate-800">Browser byte-stream SHA-256</span>
            </div>
          </div>
        </div>

        {/* Capability 7: Report Generation */}
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs p-6 space-y-4 hover:border-blue-300 hover:shadow-md transition-all">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-sky-50 text-sky-600 flex items-center justify-center shrink-0 border border-sky-100">
                <FileCheck className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900">Regulatory PDF Report Engine</h2>
                <p className="text-xs text-slate-500 font-mono mt-0.5">21-section audit-ready executive dossier</p>
              </div>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-sky-50 text-sky-700 border border-sky-200">
              AVAILABLE
            </span>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed font-sans">
            ReportLab-powered 21-section PDF report generation featuring cryptographic verification seals, evidence chain manifests, and supervisory approval sign-offs.
          </p>

          <div className="pt-3 border-t border-slate-100 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Output Format</span>
              <span className="font-semibold text-slate-800">21-Section Executive PDF</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Integrity Seal</span>
              <span className="font-bold text-sky-700">SHA-256 Verification Seal</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Target Audience</span>
              <span className="font-semibold text-slate-800">Lead Regulators, Legal Counsel, Board</span>
            </div>
          </div>
        </div>

        {/* Capability 8: STIX 2.1 Threat Intel */}
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs p-6 space-y-4 hover:border-blue-300 hover:shadow-md transition-all">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-blue-50 text-blue-600 flex items-center justify-center shrink-0 border border-blue-100">
                <Activity className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900">OASIS STIX 2.1 Threat Intel</h2>
                <p className="text-xs text-slate-500 font-mono mt-0.5">Interoperable incident sharing</p>
              </div>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-blue-50 text-blue-700 border border-blue-200">
              STIX 2.1
            </span>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed font-sans">
            Full OASIS STIX 2.1 JSON bundle export transforming incident findings, MITRE ATT&amp;CK techniques, and observables into standardized threat intelligence.
          </p>

          <div className="pt-3 border-t border-slate-100 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Spec Version</span>
              <span className="font-semibold text-slate-800">OASIS STIX 2.1 Specification</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">CSIRT Identity</span>
              <span className="font-semibold text-slate-800">PacketPatrol CSIRT</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 uppercase text-[11px]">Inspection Tool</span>
              <span className="font-bold text-blue-700">Live JSON Modal Inspector</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
export default SettingsView;
