import { portfolio, openRepository } from '../lib/portfolio';
import React from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Shield,
  ArrowRight,
  Sparkles,
  Fingerprint,
  Compass,
  Crosshair,
  GitBranch,
  Link2,
  Lock,
  Clock,
  FileText,
  CheckCircle2,
  ExternalLink,
  ShieldCheck,
  Database,
  Users
} from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import { fetchHealth } from '../lib/api';
import { useAuth } from '../context/AuthContext';

export const Landing: React.FC = () => {
  const navigate = useNavigate();
  const { user } = useAuth();

  const { data: health } = useQuery({
    queryKey: ['health'],
    queryFn: fetchHealth,
    enabled: !portfolio,
    refetchInterval: 30000,
  });

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-slate-900 flex flex-col font-sans selection:bg-blue-100 selection:text-blue-900">
      {/* Enterprise Top Navigation */}
      <header className="sticky top-0 z-40 bg-white/90 backdrop-blur-md border-b border-slate-200 shadow-xs">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          {/* Brand Mark */}
          <div className="flex items-center space-x-3 cursor-pointer" onClick={() => navigate('/')}>
            <div className="p-2 bg-blue-600 rounded-xl shadow-xs text-white">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <span className="font-bold text-slate-900 tracking-wider text-base">PACKETPATROL</span>
                <span className="text-[10px] font-mono font-medium px-2 py-0.5 rounded-full bg-blue-50 text-blue-700 border border-blue-200">
                  ENTERPRISE DFIR
                </span>
              </div>
              <p className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
                DEFENSIBLE AI INCIDENT RESPONSE
              </p>
            </div>
          </div>

          {/* Quick Jump Links */}
          <nav className="hidden md:flex items-center space-x-8 text-xs font-semibold text-slate-600">
            <a href="#capabilities" className="hover:text-blue-600 transition-colors">
              Capabilities
            </a>
            <a href="#workflow" className="hover:text-blue-600 transition-colors">
              Lifecycle
            </a>
            <a href="#architecture" className="hover:text-blue-600 transition-colors">
              Architecture
            </a>
            <a href="#compliance" className="hover:text-blue-600 transition-colors">
              72h Compliance
            </a>
          </nav>

          {/* System Status & Actions */}
          <div className="flex items-center space-x-3">
            <div className="hidden sm:flex items-center space-x-2 px-2.5 py-1 bg-slate-50 border border-slate-200 rounded-lg text-[11px] font-mono text-slate-600">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
              <span>{portfolio ? 'MODE:' : 'ORCHESTRATOR:'}</span>
              <span className="font-semibold text-emerald-700">
                {portfolio ? 'SIMULATION' : health?.status === 'ok' || health?.status === 'healthy' ? 'ONLINE' : 'ACTIVE'}
              </span>
            </div>

            <button
              onClick={() => navigate('/demo')}
              className="px-3.5 py-1.5 rounded-lg text-xs font-semibold text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 hover:border-slate-400 transition-all shadow-xs flex items-center space-x-1.5"
            >
              <span>Try Live Demo</span>
              <ExternalLink className="w-3.5 h-3.5 text-slate-500" />
            </button>

            {user ? (
              <button
                onClick={() => navigate('/dashboard')}
                className="px-4 py-1.5 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 transition-all shadow-xs flex items-center space-x-1.5"
              >
                <span>Go to Dashboard</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            ) : (
              <button
                onClick={portfolio ? openRepository : () => navigate('/login')}
                className="px-4 py-1.5 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 transition-all shadow-xs flex items-center space-x-1.5"
              >
                <span>{portfolio ? 'GitHub' : 'Sign In'}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="relative pt-16 pb-20 overflow-hidden border-b border-slate-200 bg-gradient-to-b from-white to-slate-50/60">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 text-center relative z-10">
          {/* Eyebrow Pill */}
          <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full bg-blue-50 border border-blue-200 text-blue-700 text-xs font-semibold mb-6 shadow-xs">
            <ShieldCheck className="w-4 h-4 text-blue-600" />
            <span>NIST SP 800-61 Rev. 3 &amp; GDPR ART. 33 DEFENSE ARCHITECTURE</span>
          </div>

          {/* Main Headline */}
          <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold text-slate-900 tracking-tight max-w-4xl mx-auto leading-tight">
            From incident description to{' '}
            <span className="text-blue-600 underline decoration-blue-200 decoration-wavy">
              compliance-ready response
            </span>{' '}
            in minutes.
          </h1>

          {/* Subtitle */}
          <p className="mt-6 text-base sm:text-lg text-slate-600 max-w-2xl mx-auto leading-relaxed">
            PacketPatrol bridges the gap between raw cyber telemetry and court-defensible incident command. Unifying deterministic AI triage, cryptographic evidence custody, MITRE ATT&amp;CK correlation, and dual-control containment.
          </p>

          {/* Action CTAs */}
          <div className="mt-8 flex flex-col sm:flex-row items-center justify-center gap-3">
            <button
              onClick={() => navigate('/demo')}
              className="w-full sm:w-auto px-6 py-3 rounded-xl text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 shadow-sm transition-all flex items-center justify-center space-x-2 hover:translate-y-[-1px]"
            >
              <span>Explore Scenario #1 Live Demo</span>
              <ArrowRight className="w-4 h-4" />
            </button>

            <button
              onClick={portfolio ? openRepository : () => navigate(user ? '/dashboard' : '/login')}
              className="w-full sm:w-auto px-6 py-3 rounded-xl text-sm font-semibold text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 hover:border-slate-400 shadow-xs transition-all flex items-center justify-center space-x-2"
            >
              <Lock className="w-4 h-4 text-slate-500" />
              <span>{portfolio ? 'View on GitHub' : user ? 'Open Active Dashboard' : 'Operator Sign In'}</span>
            </button>
          </div>

          {/* Telemetry Strip */}
          <div className="mt-14 max-w-5xl mx-auto bg-white border border-slate-200 rounded-2xl p-4 shadow-sm grid grid-cols-2 md:grid-cols-4 gap-4 text-left">
            <div className="p-2 border-r border-slate-100 last:border-none">
              <div className="text-[11px] font-mono uppercase text-slate-600">AI Intake Speed</div>
              <div className="text-lg font-bold text-slate-900 mt-0.5">&lt; 30 Seconds</div>
              <div className="text-[11px] text-slate-600 mt-0.5">Automated entity &amp; IOC triage</div>
            </div>

            <div className="p-2 border-r border-slate-100 last:border-none">
              <div className="text-[11px] font-mono uppercase text-slate-600">Tamper Evidence</div>
              <div className="text-lg font-bold text-slate-900 mt-0.5">SHA-256 Hash Chain</div>
              <div className="text-[11px] text-slate-600 mt-0.5">Cryptographically sealed timeline</div>
            </div>

            <div className="p-2 border-r border-slate-100 last:border-none">
              <div className="text-[11px] font-mono uppercase text-slate-600">Containment Gate</div>
              <div className="text-lg font-bold text-slate-900 mt-0.5">Dual-Control Lead Sign-off</div>
              <div className="text-[11px] text-slate-600 mt-0.5">Mandatory high-impact approval</div>
            </div>

            <div className="p-2">
              <div className="text-[11px] font-mono uppercase text-slate-600">Regulatory Discipline</div>
              <div className="text-lg font-bold text-blue-600 mt-0.5">72-Hour Live Clock</div>
              <div className="text-[11px] text-slate-600 mt-0.5">GDPR Art. 33 &amp; DORA countdown</div>
            </div>
          </div>
        </div>
      </section>

      {/* Core Capabilities Section */}
      <section id="capabilities" className="py-20 bg-white border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-3xl mx-auto mb-14">
            <div className="inline-flex items-center space-x-1.5 px-3 py-0.5 rounded-full bg-slate-100 text-slate-700 text-xs font-mono font-medium mb-3">
              <span>PLATFORM SPECIFICATION</span>
            </div>
            <h2 className="text-3xl font-bold text-slate-900 tracking-tight">
              Nine Defensive Pillars Built for Tier-1 SOCs
            </h2>
            <p className="mt-3 text-slate-600 text-sm sm:text-base leading-relaxed">
              Every feature in PacketPatrol is designed to eliminate cognitive overload while preserving an unyielding, auditable chain of custody.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {/* 1. AI Incident Triage */}
            <div className="bg-slate-50/60 border border-slate-200/90 rounded-2xl p-6 hover:bg-white hover:shadow-md transition-all">
              <div className="w-10 h-10 rounded-xl bg-blue-100 text-blue-700 flex items-center justify-center mb-4">
                <Sparkles className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900">Deterministic AI Triage</h3>
              <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                Transforms unstructured security alerts, SIEM logs, and telemetry into structured severity ratings, affected asset lists, and immediate threat classifications.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-[11px] font-mono text-blue-600 font-medium">
                <span>Confidence Scored</span> &bull; <span>Multi-Factor Weights</span>
              </div>
            </div>

            {/* 2. Evidence Preservation */}
            <div className="bg-slate-50/60 border border-slate-200/90 rounded-2xl p-6 hover:bg-white hover:shadow-md transition-all">
              <div className="w-10 h-10 rounded-xl bg-indigo-100 text-indigo-700 flex items-center justify-center mb-4">
                <Fingerprint className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900">Forensic Evidence Custody</h3>
              <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                Automatic cryptographic SHA-256 calculation at ingestion. Log captures, network pcaps, and disk images are sealed with immutable metadata and collector attribution.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-[11px] font-mono text-indigo-600 font-medium">
                <span>SHA-256 Verified</span> &bull; <span>Tamper-Resistant</span>
              </div>
            </div>

            {/* 3. NIST Guidance */}
            <div className="bg-slate-50/60 border border-slate-200/90 rounded-2xl p-6 hover:bg-white hover:shadow-md transition-all">
              <div className="w-10 h-10 rounded-xl bg-emerald-100 text-emerald-700 flex items-center justify-center mb-4">
                <Compass className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900">NIST SP 800-61 Rev. 3 Guidance</h3>
              <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                Disciplined phase progression from Preparation through Detection &amp; Analysis, Containment, Eradication, and Post-Incident Recovery with explicit exit criteria.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-[11px] font-mono text-emerald-600 font-medium">
                <span>Phase Gates</span> &bull; <span>Regulatory Alignment</span>
              </div>
            </div>

            {/* 4. MITRE ATT&CK Mapping */}
            <div className="bg-slate-50/60 border border-slate-200/90 rounded-2xl p-6 hover:bg-white hover:shadow-md transition-all">
              <div className="w-10 h-10 rounded-xl bg-cyan-100 text-cyan-700 flex items-center justify-center mb-4">
                <Crosshair className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900">MITRE ATT&amp;CK Matrix</h3>
              <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                Real-time mapping of adversary behaviors to tactics and techniques (e.g., T1078 Valid Accounts, T1110 Brute Force, T1530 Cloud Storage Access) with technical rationales.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-[11px] font-mono text-cyan-600 font-medium">
                <span>v14.1 Enterprise</span> &bull; <span>Adversary Profiling</span>
              </div>
            </div>

            {/* 5. Attack Graph Correlation */}
            <div className="bg-slate-50/60 border border-slate-200/90 rounded-2xl p-6 hover:bg-white hover:shadow-md transition-all">
              <div className="w-10 h-10 rounded-xl bg-purple-100 text-purple-700 flex items-center justify-center mb-4">
                <GitBranch className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900">Correlation Attack Graph</h3>
              <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                Interactive node-edge graph linking initial ingress, compromised identities, lateral movement paths, targeted relational databases, and exfiltration staging artifacts.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-[11px] font-mono text-purple-600 font-medium">
                <span>Multi-Hop Traversal</span> &bull; <span>Entity Topology</span>
              </div>
            </div>

            {/* 6. Tamper-Evident Hash Chain */}
            <div className="bg-slate-50/60 border border-slate-200/90 rounded-2xl p-6 hover:bg-white hover:shadow-md transition-all">
              <div className="w-10 h-10 rounded-xl bg-amber-100 text-amber-700 flex items-center justify-center mb-4">
                <Link2 className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900">Cryptographic Timeline</h3>
              <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                Block-linked timeline where each investigation milestone, evidence item, and triage decision is chained via SHA-256 hashes. Retroactive tampering is immediately detectable.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-[11px] font-mono text-amber-600 font-medium">
                <span>Chain-Linked Blocks</span> &bull; <span>Court Auditable</span>
              </div>
            </div>

            {/* 7. Dual-Control Authorization */}
            <div className="bg-slate-50/60 border border-slate-200/90 rounded-2xl p-6 hover:bg-white hover:shadow-md transition-all">
              <div className="w-10 h-10 rounded-xl bg-rose-100 text-rose-700 flex items-center justify-center mb-4">
                <Lock className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900">Dual-Control Containment</h3>
              <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                High-impact mitigation measures—such as tenant-wide credential revocation or server network isolation—require independent SOC Lead review and sign-off before execution.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-[11px] font-mono text-rose-600 font-medium">
                <span>Four-Eyes Principle</span> &bull; <span>Prevents Blast Radius</span>
              </div>
            </div>

            {/* 8. 72-Hour Regulatory Clock */}
            <div className="bg-slate-50/60 border border-slate-200/90 rounded-2xl p-6 hover:bg-white hover:shadow-md transition-all">
              <div className="w-10 h-10 rounded-xl bg-blue-100 text-blue-700 flex items-center justify-center mb-4">
                <Clock className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900">72-Hour Regulatory Clock</h3>
              <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                Dedicated statutory countdown synchronized to breach awareness timestamps for GDPR Article 33, NIS2, and EU DORA regulatory filings with real-time risk scoring.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-[11px] font-mono text-blue-600 font-medium">
                <span>GDPR Article 33</span> &bull; <span>Statutory Notifications</span>
              </div>
            </div>

            {/* 9. Executive Dossier */}
            <div className="bg-slate-50/60 border border-slate-200/90 rounded-2xl p-6 hover:bg-white hover:shadow-md transition-all">
              <div className="w-10 h-10 rounded-xl bg-teal-100 text-teal-700 flex items-center justify-center mb-4">
                <FileText className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900">Executive &amp; PDF Dossiers</h3>
              <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                Deterministic generation of comprehensive executive briefs, technical chronology reports, IOC CSV lists, and STIX 2.1 threat intelligence bundles ready for legal counsel.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-[11px] font-mono text-teal-600 font-medium">
                <span>OASIS STIX 2.1</span> &bull; <span>Audit Artifacts</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 6-Stage Incident Lifecycle Walkthrough */}
      <section id="workflow" className="py-20 bg-slate-50 border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-3xl mx-auto mb-14">
            <div className="inline-flex items-center space-x-1.5 px-3 py-0.5 rounded-full bg-blue-50 text-blue-700 text-xs font-mono font-medium mb-3">
              <span>END-TO-END WORKFLOW</span>
            </div>
            <h2 className="text-3xl font-bold text-slate-900 tracking-tight">
              Defensible Incident Response in Six Stages
            </h2>
            <p className="mt-3 text-slate-600 text-sm sm:text-base leading-relaxed">
              Every step from initial ingestion to regulator notification is verifiable, reproducible, and role-governed.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {/* Stage 1 */}
            <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
              <div className="flex items-center justify-between mb-3">
                <span className="text-[11px] font-mono font-bold px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200">
                  STAGE 01
                </span>
                <span className="text-xs text-slate-600 font-mono">00:00 - 00:02</span>
              </div>
              <h4 className="text-sm font-bold text-slate-900">Intake &amp; AI Triage</h4>
              <p className="mt-1.5 text-xs text-slate-600">
                Security alerts or telemetry parsed. Immediate extraction of IOCs, severity scoring (1-10), and primary threat vector determination.
              </p>
            </div>

            {/* Stage 2 */}
            <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
              <div className="flex items-center justify-between mb-3">
                <span className="text-[11px] font-mono font-bold px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200">
                  STAGE 02
                </span>
                <span className="text-xs text-slate-600 font-mono">00:02 - 00:05</span>
              </div>
              <h4 className="text-sm font-bold text-slate-900">Evidence Ingestion &amp; Hashing</h4>
              <p className="mt-1.5 text-xs text-slate-600">
                Raw log exports, auth dumps, and network pcaps ingested. Cryptographic SHA-256 fingerprint computed and added to evidence custody log.
              </p>
            </div>

            {/* Stage 3 */}
            <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
              <div className="flex items-center justify-between mb-3">
                <span className="text-[11px] font-mono font-bold px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200">
                  STAGE 03
                </span>
                <span className="text-xs text-slate-600 font-mono">00:05 - 00:15</span>
              </div>
              <h4 className="text-sm font-bold text-slate-900">ATT&amp;CK &amp; Graph Correlation</h4>
              <p className="mt-1.5 text-xs text-slate-600">
                Correlates threat actor infrastructure with internal database queries. MITRE techniques mapped to produce interactive attack paths.
              </p>
            </div>

            {/* Stage 4 */}
            <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
              <div className="flex items-center justify-between mb-3">
                <span className="text-[11px] font-mono font-bold px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200">
                  STAGE 04
                </span>
                <span className="text-xs text-slate-600 font-mono">00:15 - 00:30</span>
              </div>
              <h4 className="text-sm font-bold text-slate-900">Dual-Control Approval</h4>
              <p className="mt-1.5 text-xs text-slate-600">
                Analyst stages critical response actions (e.g. host isolation, credential revocation). SOC Lead notified to review and grant approval.
              </p>
            </div>

            {/* Stage 5 */}
            <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
              <div className="flex items-center justify-between mb-3">
                <span className="text-[11px] font-mono font-bold px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200">
                  STAGE 05
                </span>
                <span className="text-xs text-slate-600 font-mono">00:30 - 01:00</span>
              </div>
              <h4 className="text-sm font-bold text-slate-900">Sealed Timeline Sealing</h4>
              <p className="mt-1.5 text-xs text-slate-600">
                All actions, human reviews, and forensic findings linked into the cryptographic SHA-256 block chain to establish tamper-evident proof.
              </p>
            </div>

            {/* Stage 6 */}
            <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
              <div className="flex items-center justify-between mb-3">
                <span className="text-[11px] font-mono font-bold px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200">
                  STAGE 06
                </span>
                <span className="text-xs text-slate-600 font-mono">Within 72 Hours</span>
              </div>
              <h4 className="text-sm font-bold text-slate-900">72h Regulatory Filing &amp; Dossier</h4>
              <p className="mt-1.5 text-xs text-slate-600">
                GDPR Article 33 / DORA compliance status confirmed. Executive PDF dossier and STIX threat bundle generated for regulators and DPO.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Enterprise Architecture & Workspace Isolation */}
      <section id="architecture" className="py-20 bg-white border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
            <div>
              <div className="inline-flex items-center space-x-1.5 px-3 py-0.5 rounded-full bg-slate-100 text-slate-700 text-xs font-mono font-medium mb-3">
                <span>SECURITY ARCHITECTURE</span>
              </div>
              <h2 className="text-3xl font-bold text-slate-900 tracking-tight">
                Two-Role Operational Isolation
              </h2>
              <p className="mt-4 text-slate-600 text-sm sm:text-base leading-relaxed">
                PacketPatrol enforces strict separation of concerns across the incident lifecycle. Analysts work in focused, isolated workspaces with zero distraction, while SOC Leads maintain high-altitude command and oversight.
              </p>

              <div className="mt-8 space-y-4">
                <div className="flex items-start space-x-3.5 p-4 rounded-xl bg-slate-50 border border-slate-200">
                  <div className="p-2 rounded-lg bg-blue-100 text-blue-700 shrink-0 mt-0.5">
                    <Users className="w-4 h-4" />
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wide">
                      Security Analyst Workspace
                    </h4>
                    <p className="mt-1 text-xs text-slate-600">
                      Isolated queue of assigned investigations. Uncompromised focus on evidence hashing, AI triage interaction, and staging simulated containment.
                    </p>
                  </div>
                </div>

                <div className="flex items-start space-x-3.5 p-4 rounded-xl bg-slate-50 border border-slate-200">
                  <div className="p-2 rounded-lg bg-purple-100 text-purple-700 shrink-0 mt-0.5">
                    <ShieldCheck className="w-4 h-4" />
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wide">
                      SOC Lead Enterprise Console
                    </h4>
                    <p className="mt-1 text-xs text-slate-600">
                      Global queue visibility, cross-analyst case assignment, dual-control containment approval gate, operator lifecycle, and statutory reporting authority.
                    </p>
                  </div>
                </div>

                <div className="flex items-start space-x-3.5 p-4 rounded-xl bg-slate-50 border border-slate-200">
                  <div className="p-2 rounded-lg bg-emerald-100 text-emerald-700 shrink-0 mt-0.5">
                    <Database className="w-4 h-4" />
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wide">
                      pgvector Semantic Knowledge Base
                    </h4>
                    <p className="mt-1 text-xs text-slate-600">
                      Retrieval-Augmented Generation grounded in enterprise playbooks and historical incidents with cosine similarity matching.
                    </p>
                  </div>
                </div>
              </div>
            </div>

            {/* Visual Architecture Box */}
            <div className="bg-slate-900 text-slate-100 rounded-2xl p-6 shadow-xl border border-slate-800 font-mono text-xs">
              <div className="flex items-center justify-between pb-4 border-b border-slate-800">
                <div className="flex items-center space-x-2">
                  <span className="w-3 h-3 rounded-full bg-rose-500" />
                  <span className="w-3 h-3 rounded-full bg-amber-500" />
                  <span className="w-3 h-3 rounded-full bg-emerald-500" />
                </div>
                <span className="text-[11px] text-slate-400">packetpatrol-core-audit.log</span>
              </div>

              <div className="mt-4 space-y-2 text-slate-300">
                <p className="text-slate-500"># Cryptographic Hash Chain Validation</p>
                <p>
                  <span className="text-cyan-400">[00:01:04]</span>{' '}
                  <span className="text-amber-300">BLOCK_01:</span> GENESIS_SEALED{' '}
                  <span className="text-slate-500 text-[11px]">(sha256: e3b0c442...)</span>
                </p>
                <p>
                  <span className="text-cyan-400">[00:02:18]</span>{' '}
                  <span className="text-amber-300">BLOCK_02:</span> AI_TRIAGE_VERIFIED{' '}
                  <span className="text-slate-500 text-[11px]">(sha256: a4f891b2...)</span>
                </p>
                <p>
                  <span className="text-cyan-400">[00:05:40]</span>{' '}
                  <span className="text-amber-300">BLOCK_03:</span> EVIDENCE_PRESERVED{' '}
                  <span className="text-slate-500 text-[11px]">(sha256: b5e902c3...)</span>
                </p>
                <p>
                  <span className="text-cyan-400">[00:08:12]</span>{' '}
                  <span className="text-amber-300">BLOCK_04:</span> GDPR_ART_33_EVAL{' '}
                  <span className="text-slate-500 text-[11px]">(sha256: c6f013d4...)</span>
                </p>

                <div className="mt-4 pt-4 border-t border-slate-800 text-emerald-400 flex items-center space-x-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span>INTEGRITY VERIFIED: 4/4 BLOCKS VALID</span>
                </div>

                <div className="mt-2 text-[11px] text-slate-400">
                  DUAL-CONTROL STATUS: PENDING_LEAD_SIGN_OFF on action resp-03
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Scenario #1 Live Demo Teaser Section */}
      <section id="compliance" className="py-20 bg-slate-50 border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="bg-gradient-to-r from-blue-900 to-indigo-900 rounded-3xl p-8 sm:p-12 text-white shadow-xl relative overflow-hidden">
            <div className="relative z-10 max-w-2xl">
              <span className="inline-flex items-center space-x-1.5 px-3 py-1 rounded-full bg-blue-500/20 border border-blue-400/30 text-blue-200 text-xs font-mono font-medium mb-4">
                <span>INTERACTIVE DEMONSTRATION</span>
              </span>
              <h3 className="text-2xl sm:text-3xl font-extrabold tracking-tight">
                Inspect Scenario 01: Credential Compromise &amp; Customer Data Exposure
              </h3>
              <p className="mt-3 text-sm text-blue-100 leading-relaxed">
                Test the live public preview without creating an account. Examine simulated triage results, interactive attack graphs, IOC indicators, the 72-hour countdown clock, and sealed SHA-256 timeline blocks.
              </p>

              <div className="mt-6 flex flex-wrap items-center gap-3">
                <button
                  onClick={() => navigate('/demo')}
                  className="px-6 py-3 rounded-xl text-xs font-bold uppercase tracking-wider text-blue-950 bg-white hover:bg-blue-50 transition-all shadow-md flex items-center space-x-2"
                >
                  <span>Launch Live Demo</span>
                  <ArrowRight className="w-4 h-4 text-blue-900" />
                </button>

                <button
                  onClick={portfolio ? openRepository : () => navigate('/login')}
                  className="px-5 py-3 rounded-xl text-xs font-semibold text-white bg-blue-800/80 hover:bg-blue-800 border border-blue-400/30 transition-all flex items-center space-x-2"
                >
                  <span>{portfolio ? 'Run the full workspace' : 'Operator Login'}</span>
                </button>
              </div>
            </div>

            {/* Subtle decorative emblem */}
            <div className="hidden lg:block absolute -right-10 -bottom-10 opacity-10">
              <Shield className="w-80 h-80 text-white" />
            </div>
          </div>
        </div>
      </section>

      {/* Enterprise Footer */}
      <footer className="mt-auto bg-white border-t border-slate-200 py-12">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex flex-col md:flex-row items-center justify-between gap-6 pb-8 border-b border-slate-200 text-xs text-slate-500">
            <div className="flex items-center space-x-3">
              <div className="p-1.5 bg-blue-600 rounded-lg text-white">
                <Shield className="w-4 h-4" />
              </div>
              <span className="font-bold text-slate-900 text-sm">PACKETPATROL</span>
              <span>&bull; Defensible AI Incident Response Systems</span>
            </div>

            <div className="flex items-center space-x-6 font-mono text-[11px]">
              <span>NIST SP 800-61 Rev. 3</span>
              <span>&bull;</span>
              <span>ISO/IEC 27035</span>
              <span>&bull;</span>
              <span>GDPR ART. 33</span>
              <span>&bull;</span>
              <span>EU DORA</span>
            </div>
          </div>

          <div className="pt-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-[11px] text-slate-600">
            <div>
              &copy; {new Date().getFullYear()} PacketPatrol. Enterprise Digital Forensics &amp; Incident Response. All rights reserved.
            </div>
            <div className="flex items-center space-x-4">
              <span className="text-slate-600">Simulated Action Engine v1.0.0</span>
              <button
                onClick={() => navigate('/demo')}
                className="text-blue-600 hover:underline font-medium"
              >
                Public Live Demo
              </button>
              <button
                onClick={portfolio ? openRepository : () => navigate('/login')}
                className="text-blue-600 hover:underline font-medium"
              >
                {portfolio ? 'Source code' : 'Operator Console'}
              </button>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
};

export default Landing;
