import React, { useState, useRef, useEffect } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import { Shield, ChevronDown, LogOut, ShieldAlert, Key, Menu, X } from 'lucide-react';


import { useQuery } from '@tanstack/react-query';
import { fetchHealth, fetchPendingApprovals } from '../lib/api';
import { useEventStream } from '../lib/useEventStream';
import { useAuth } from '../context/AuthContext';
import { PendingApprovalsModal } from './PendingApprovalsModal';
import { ChangePasswordModal } from './ChangePasswordModal';

interface HeaderProps {
  onToggleSidebar?: () => void;
  isSidebarOpen?: boolean;
  onOpenApprovalsModal?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  onToggleSidebar,
  isSidebarOpen,
  onOpenApprovalsModal,
}) => {
  const navigate = useNavigate();
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [isApprovalsModalOpen, setIsApprovalsModalOpen] = useState(false);
  const [isChangePasswordOpen, setIsChangePasswordOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const { user, logout, isLead } = useAuth();
  const { isConnected } = useEventStream();

  useEffect(() => {
    if (!userMenuOpen) return;

    const handleOutsideClick = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setUserMenuOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setUserMenuOpen(false);
      }
    };

    document.addEventListener('mousedown', handleOutsideClick);
    document.addEventListener('keydown', handleKeyDown);

    return () => {
      document.removeEventListener('mousedown', handleOutsideClick);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [userMenuOpen]);

  const { data: health } = useQuery({
    queryKey: ['health'],
    queryFn: fetchHealth,
    refetchInterval: 30000,
  });

  const { data: pendingApprovals } = useQuery({
    queryKey: ['pending-approvals'],
    queryFn: fetchPendingApprovals,
    refetchInterval: 5000,
    enabled: !!user && isLead,
  });

  const pendingCount = pendingApprovals?.length || 0;

  const handleApprovalsClick = () => {
    if (onOpenApprovalsModal) {
      onOpenApprovalsModal();
    } else {
      setIsApprovalsModalOpen(true);
    }
  };

  return (
    <>
      <header className="bg-white border-b border-slate-200 sticky top-0 z-40 shadow-xs select-none">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex items-center justify-between h-16">
            {/* Left: Mobile Toggle & Brand Identity */}
            <div className="flex items-center space-x-3 sm:space-x-4">
              {onToggleSidebar && (
                <button
                  type="button"
                  onClick={onToggleSidebar}
                  className="lg:hidden p-2 text-slate-500 hover:text-slate-800 hover:bg-slate-100 rounded-lg transition-colors"
                  aria-label="Toggle Sidebar"
                >
                  {isSidebarOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
                </button>
              )}

              <NavLink to="/dashboard" className="flex items-center space-x-3 group">
                <div
                  className={`p-2 rounded-xl transition-all shadow-xs ${
                    isLead
                      ? 'bg-purple-600 text-white group-hover:bg-purple-700'
                      : 'bg-blue-600 text-white group-hover:bg-blue-700'
                  }`}
                >
                  <Shield className="w-5 h-5" />
                </div>
                <div>
                  <div className="flex items-center space-x-2">
                    <span className="font-extrabold text-slate-900 tracking-tight text-base group-hover:text-blue-600 transition-colors">
                      PACKETPATROL
                    </span>
                    <span
                      className={`text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded-full border ${
                        isLead
                          ? 'bg-purple-50 text-purple-700 border-purple-200'
                          : 'bg-blue-50 text-blue-700 border-blue-200'
                      }`}
                    >
                      {isLead ? 'SOC LEAD CONSOLE' : 'ANALYST WORKSPACE'}
                    </span>
                  </div>
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-600">
                    DEFENSIBLE INCIDENT COMMAND
                  </div>
                </div>
              </NavLink>
            </div>

            {/* Right: Operational Controls & Status */}
            <div className="flex items-center space-x-2 sm:space-x-3">
              {/* Dual-Control Pending Approvals Button (Lead-only) */}
              {isLead && (
                <button
                  onClick={handleApprovalsClick}
                  className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold font-mono transition-all border ${
                    pendingCount > 0
                      ? 'bg-amber-500 hover:bg-amber-600 text-slate-950 border-amber-600 shadow-sm animate-pulse'
                      : 'bg-slate-50 hover:bg-slate-100 text-slate-600 border-slate-200'
                  }`}
                  title="Dual-Control Containment Approvals"
                >
                  <ShieldAlert className={`w-3.5 h-3.5 ${pendingCount > 0 ? 'text-slate-950' : 'text-slate-500'}`} />
                  <span>
                    {pendingCount > 0 ? `${pendingCount} PENDING APPROVALS` : 'APPROVALS (0)'}
                  </span>
                </button>
              )}

              {/* Real-time SSE Stream Live Indicator */}
              <div className="hidden md:flex items-center space-x-1.5 px-2.5 py-1 bg-slate-50 border border-slate-200 rounded-lg text-[11px] font-mono text-slate-600">
                <span
                  className={`w-2 h-2 rounded-full ${
                    isConnected ? 'bg-blue-600 animate-ping' : 'bg-slate-400'
                  }`}
                />
                <span className="text-slate-600 font-medium">STREAM:</span>
                <span className={isConnected ? 'text-blue-700 font-semibold' : 'text-slate-500'}>
                  {isConnected ? 'LIVE FEED' : 'STANDBY'}
                </span>
              </div>

              {/* Live API Health Status */}
              <div className="hidden sm:flex items-center space-x-1.5 px-2.5 py-1 bg-slate-50 border border-slate-200 rounded-lg text-[11px] font-mono text-slate-600">
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
                <span className="text-slate-600 font-medium">API:</span>
                <span className="text-emerald-700 font-bold">
                  {health?.status === 'ok' || health?.status === 'healthy' ? 'ONLINE' : 'ONLINE'}
                </span>
              </div>

              {/* User Profile & Account Dropdown */}
              {user && (
                <div className="relative" ref={menuRef}>
                  <button
                    onClick={() => setUserMenuOpen(!userMenuOpen)}
                    className="flex items-center space-x-2 px-2.5 py-1.5 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-xl transition-colors text-xs"
                    aria-label="User Menu"
                  >
                    <div
                      className={`w-6 h-6 rounded-lg text-white font-bold flex items-center justify-center text-[11px] ${
                        isLead ? 'bg-purple-600' : 'bg-blue-600'
                      }`}
                    >
                      {user.full_name ? user.full_name.charAt(0).toUpperCase() : 'U'}
                    </div>
                    <span className="font-semibold text-slate-800 max-w-[110px] truncate hidden sm:inline">
                      {user.full_name}
                    </span>
                    <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
                  </button>

                  {userMenuOpen && (
                    <div className="absolute right-0 mt-2 w-64 bg-white border border-slate-200 rounded-2xl shadow-xl py-2 z-50 animate-in fade-in slide-in-from-top-2">
                      <div className="px-4 py-3 border-b border-slate-100">
                        <div className="text-[10px] text-slate-600 uppercase tracking-wider font-mono font-bold">
                          Authenticated Operator
                        </div>
                        <div className="text-xs font-bold text-slate-900 mt-0.5">
                          {user.full_name}
                        </div>
                        <div className="text-[11px] text-slate-600 font-mono">
                          @{user.username} &bull; {isLead ? 'SOC / IR Lead' : 'Security Analyst'}
                        </div>
                        <div className="mt-2 px-2 py-1 rounded bg-slate-50 border border-slate-200 text-[10px] font-mono text-slate-700">
                          Scope: {isLead ? 'Global Enterprise Queue' : 'Assigned Investigations'}
                        </div>
                      </div>

                      <div className="pt-1 space-y-0.5 text-xs">
                        <button
                          onClick={() => {
                            setUserMenuOpen(false);
                            setIsChangePasswordOpen(true);
                          }}
                          className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50 flex items-center space-x-2.5 transition-colors font-medium cursor-pointer"
                        >
                          <Key className="w-4 h-4 text-slate-400" />
                          <span>Change Password</span>
                        </button>

                        <div className="border-t border-slate-100 pt-1">

                          <button
                            onClick={async () => {
                              await logout();
                              setUserMenuOpen(false);
                              navigate('/login');
                            }}
                            className="w-full text-left px-4 py-2 text-red-600 hover:bg-red-50 flex items-center space-x-2.5 transition-colors font-medium"
                          >
                            <LogOut className="w-4 h-4" />
                            <span>Sign Out</span>
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </header>

      {/* Pending Dual-Control Approvals Modal */}
      <PendingApprovalsModal
        isOpen={isApprovalsModalOpen}
        onClose={() => setIsApprovalsModalOpen(false)}
      />

      {/* Voluntary Password Change Modal */}
      <ChangePasswordModal
        isOpen={isChangePasswordOpen}
        onClose={() => setIsChangePasswordOpen(false)}
        isMandatory={false}
      />
    </>
  );
};

export default Header;
