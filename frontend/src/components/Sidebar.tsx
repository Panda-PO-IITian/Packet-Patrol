import React from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard,
  ShieldAlert,
  Clock,
  Settings,
  BookOpen,
  FileCheck,
  Users,
  ShieldCheck,
  X,
  Layers,
  ChevronRight,
  Shield
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useQuery } from '@tanstack/react-query';
import { fetchPendingApprovals, fetchIncidents } from '../lib/api';

interface SidebarProps {
  isOpen: boolean;
  onClose: () => void;
  onOpenScenarioModal?: () => void;
  onOpenApprovalsModal?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  isOpen,
  onClose,
  onOpenScenarioModal,
  onOpenApprovalsModal,
}) => {
  const navigate = useNavigate();
  const { user, isLead } = useAuth();

  const { data: pendingApprovals } = useQuery({
    queryKey: ['pending-approvals'],
    queryFn: fetchPendingApprovals,
    refetchInterval: 5000,
    enabled: !!user && isLead,
  });

  const { data: incidentData } = useQuery({
    queryKey: ['incidents', { limit: 100 }],
    queryFn: () => fetchIncidents({ limit: 100 }),
    refetchInterval: 15000,
    enabled: !!user,
  });

  const pendingCount = pendingApprovals?.length || 0;
  const incidents = incidentData?.items || [];
  const activeCount = incidents.filter((i) => i.status !== 'CLOSED').length;
  const complianceCount = incidents.filter(
    (i) => i.status !== 'CLOSED' && i.awareness_timestamp
  ).length;

  const navLinkClasses = ({ isActive }: { isActive: boolean }) =>
    `flex items-center justify-between px-3 py-2 rounded-xl text-xs font-semibold transition-all group ${
      isActive
        ? 'bg-blue-600 text-white shadow-xs font-bold'
        : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100/80'
    }`;

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white select-none">
      {/* Mobile Header / Close Button */}
      <div className="lg:hidden flex items-center justify-between p-4 border-b border-slate-200">
        <div className="flex items-center space-x-2">
          <div className="p-1.5 bg-blue-600 rounded-lg text-white">
            <Shield className="w-4 h-4" />
          </div>
          <span className="font-extrabold text-slate-900 text-sm tracking-tight">PACKETPATROL</span>
        </div>
        <button
          onClick={onClose}
          className="p-1.5 text-slate-400 hover:text-slate-700 rounded-lg hover:bg-slate-100"
          aria-label="Close Sidebar"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Operator Status Pill Card */}
      <div className="p-4 border-b border-slate-100">
        <div className="p-3 bg-slate-50 border border-slate-200 rounded-xl">
          <div className="flex items-center space-x-2.5">
            <div
              className={`w-8 h-8 rounded-lg flex items-center justify-center font-bold text-xs text-white shadow-xs ${
                isLead ? 'bg-purple-600' : 'bg-blue-600'
              }`}
            >
              {user?.full_name ? user.full_name.charAt(0).toUpperCase() : 'O'}
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-xs font-bold text-slate-900 truncate">
                {user?.full_name || 'Operator'}
              </div>
              <div className="text-[10px] font-mono text-slate-500 truncate">
                @{user?.username}
              </div>
            </div>
          </div>
          <div className="mt-2.5 flex items-center justify-between pt-2 border-t border-slate-200/60 text-[10px] font-mono">
            <span
              className={`px-1.5 py-0.5 rounded font-bold uppercase ${
                isLead
                  ? 'bg-purple-100 text-purple-800 border border-purple-200'
                  : 'bg-blue-100 text-blue-800 border border-blue-200'
              }`}
            >
              {isLead ? 'SOC LEAD' : 'ANALYST'}
            </span>
            <span className="text-slate-500 font-medium">
              {isLead ? 'GLOBAL SCOPE' : 'WORKSPACE'}
            </span>
          </div>
        </div>
      </div>

      {/* Navigation Groups */}
      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        {/* Primary Navigation */}
        <div>
          <div className="px-3 mb-2 text-[10px] font-mono font-bold uppercase tracking-wider text-slate-600">
            Operations
          </div>
          <nav className="space-y-1">
            <NavLink to="/dashboard" end className={navLinkClasses} onClick={() => onClose()}>
              <div className="flex items-center space-x-2.5">
                <LayoutDashboard className="w-4 h-4" />
                <span>Overview</span>
              </div>
            </NavLink>

            <NavLink to="/incidents" className={navLinkClasses} onClick={() => onClose()}>
              <div className="flex items-center space-x-2.5">
                <ShieldAlert className="w-4 h-4" />
                <span>{isLead ? 'Incident Queue' : 'My Incidents'}</span>
              </div>
              {activeCount > 0 && (
                <span className="px-1.5 py-0.2 rounded-full bg-slate-200 text-slate-800 text-[10px] font-mono font-bold group-[.font-bold]:bg-blue-700 group-[.font-bold]:text-white">
                  {activeCount}
                </span>
              )}
            </NavLink>

            <NavLink
              to="/clock"
              className={navLinkClasses}
              onClick={() => onClose()}
            >
              <div className="flex items-center space-x-2.5">
                <Clock className="w-4 h-4" />
                <span>72-Hour Clock</span>
              </div>
              {complianceCount > 0 && (
                <span className="px-1.5 py-0.2 rounded-full bg-amber-100 text-amber-800 text-[10px] font-mono font-bold group-[.font-bold]:bg-blue-700 group-[.font-bold]:text-white">
                  {complianceCount}
                </span>
              )}
            </NavLink>

            <NavLink to="/settings" className={navLinkClasses} onClick={() => onClose()}>
              <div className="flex items-center space-x-2.5">
                <Settings className="w-4 h-4" />
                <span>Architecture &amp; Settings</span>
              </div>
            </NavLink>
          </nav>
        </div>

        {/* Secondary Navigation */}
        <div>
          <div className="px-3 mb-2 text-[10px] font-mono font-bold uppercase tracking-wider text-slate-600">
            Intelligence &amp; Audit
          </div>
          <nav className="space-y-1">
            <NavLink to="/knowledge" className={navLinkClasses} onClick={() => onClose()}>
              <div className="flex items-center space-x-2.5">
                <BookOpen className="w-4 h-4" />
                <span>Knowledge Base</span>
              </div>
            </NavLink>

            <NavLink to="/audit" className={navLinkClasses} onClick={() => onClose()}>
              <div className="flex items-center space-x-2.5">
                <FileCheck className="w-4 h-4" />
                <span>Audit Chronology</span>
              </div>
            </NavLink>
          </nav>
        </div>

        {/* Lead-Only Management & Authorization */}
        {isLead && (
          <div>
            <div className="px-3 mb-2 text-[10px] font-mono font-bold uppercase tracking-wider text-purple-700">
              Lead Authority
            </div>
            <nav className="space-y-1">
              {onOpenApprovalsModal && (
                <button
                  type="button"
                  onClick={() => {
                    onOpenApprovalsModal();
                    onClose();
                  }}
                  className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-semibold transition-all text-left ${
                    pendingCount > 0
                      ? 'bg-amber-50 text-amber-900 border border-amber-300 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100/80'
                  }`}
                >
                  <div className="flex items-center space-x-2.5">
                    <ShieldCheck className={`w-4 h-4 ${pendingCount > 0 ? 'text-amber-600' : ''}`} />
                    <span>Dual-Control Approvals</span>
                  </div>
                  {pendingCount > 0 && (
                    <span className="px-1.5 py-0.2 rounded-full bg-amber-600 text-white text-[10px] font-mono font-bold animate-pulse">
                      {pendingCount}
                    </span>
                  )}
                </button>
              )}

              <button
                type="button"
                onClick={() => {
                  navigate('/user-management');
                  onClose();
                }}
                className="w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-semibold text-slate-600 hover:text-slate-900 hover:bg-slate-100/80 transition-all text-left"
              >
                <div className="flex items-center space-x-2.5">
                  <Users className="w-4 h-4" />
                  <span>User Management</span>
                </div>
                <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
              </button>
            </nav>
          </div>
        )}

        {/* Scenario Center Shortcut Trigger */}
        {onOpenScenarioModal && (
          <div className="pt-2">
            <button
              type="button"
              onClick={() => {
                onOpenScenarioModal();
                onClose();
              }}
              className="w-full p-3 bg-gradient-to-r from-blue-50 to-indigo-50 hover:from-blue-100 hover:to-indigo-100 border border-blue-200 rounded-xl text-left transition-all group"
            >
              <div className="flex items-center space-x-2 text-blue-700">
                <Layers className="w-4 h-4 shrink-0" />
                <span className="text-xs font-bold font-mono">SCENARIO CENTER</span>
              </div>
              <p className="text-[11px] text-slate-600 mt-1 leading-tight">
                19 preconfigured DFIR simulation scenarios.
              </p>
            </button>
          </div>
        )}
      </div>

      {/* Footer Info Box */}
      <div className="p-3 border-t border-slate-100 text-[10px] font-mono text-slate-600">
        <div className="flex items-center justify-between">
          <span>PACKETPATROL v2.4</span>
          <span className="text-emerald-700 font-bold">ONLINE</span>
        </div>
        <div className="text-[9px] text-slate-600 mt-0.5 truncate">
          NIST SP 800-61 Rev. 3 &bull; GDPR ART. 33
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Persistent Sidebar */}
      <aside className="w-64 bg-white border-r border-slate-200 shrink-0 hidden lg:flex flex-col z-30">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer Backdrop & Slide-over */}
      {isOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div
            className="fixed inset-0 bg-slate-900/50 backdrop-blur-xs transition-opacity"
            onClick={onClose}
          />
          <div className="relative flex-1 flex flex-col max-w-xs w-full bg-white shadow-2xl z-10 animate-in slide-in-from-left duration-200">
            {sidebarContent}
          </div>
        </div>
      )}
    </>
  );
};

export default Sidebar;
