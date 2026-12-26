import React, { useState, useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ShieldCheck,
  RefreshCw,
  User,
  Activity,
  Layers,
  FileCheck
} from 'lucide-react';
import { fetchAuditLogs } from '../lib/api';

export const AuditView: React.FC = () => {
  const [filterActor, setFilterActor] = useState('');
  const [filterAction, setFilterAction] = useState('');

  const { data: auditLogs, isLoading, refetch, isFetching } = useQuery({
    queryKey: ['audit-logs'],
    queryFn: () => fetchAuditLogs(100),
    refetchInterval: 15000,
  });

  const logs = auditLogs || [];

  const filtered = useMemo(() => {
    return logs.filter((log) => {
      const matchActor =
        !filterActor ||
        (log.performed_by && log.performed_by.toLowerCase().includes(filterActor.toLowerCase()));
      const matchAction =
        !filterAction ||
        (log.action && log.action.toLowerCase().includes(filterAction.toLowerCase()));
      return matchActor && matchAction;
    });
  }, [logs, filterActor, filterAction]);

  const commonActions = ['ALL', 'APPROVE', 'REJECT', 'CREATE', 'ANALYZE', 'INVESTIGATE', 'COMPLIANCE', 'TIMELINE'];

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* 1. Header Banner */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-6 shadow-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-blue-50 border border-blue-200 text-blue-700 text-xs font-mono font-bold tracking-wide mb-2 shadow-2xs">
              <span className="w-2 h-2 rounded-full bg-blue-600 animate-pulse"></span>
              <span>REGULATORY AUDIT CHRONOLOGY</span>
              <span className="text-slate-300">|</span>
              <span>APPEND-ONLY INTEGRITY</span>
            </div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight flex items-center gap-2.5">
              <FileCheck className="w-6 h-6 text-blue-600" />
              <span>System Audit Ledger</span>
            </h1>
            <p className="text-xs text-slate-500 font-sans mt-1 max-w-3xl leading-relaxed">
              Cryptographically timestamped audit trail recording every analyst action, dual-control containment approval, compliance assessment revision, and AI orchestration transaction.
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={() => refetch()}
              disabled={isFetching}
              className="inline-flex items-center space-x-1.5 px-3 py-2 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold transition-colors border border-slate-200/60"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
            <div className="text-xs font-mono text-emerald-700 bg-emerald-50 border border-emerald-200 px-3 py-2 rounded-xl flex items-center space-x-1.5 shadow-2xs font-semibold">
              <ShieldCheck className="w-4 h-4 text-emerald-600" />
              <span>IMMUTABLE LEDGER</span>
            </div>
          </div>
        </div>
      </div>

      {/* 2. Filter Bar */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-6 shadow-xs space-y-4">
        <div className="flex flex-col sm:flex-row gap-3">
          {/* Filter by Actor */}
          <div className="relative flex-1">
            <User className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
            <input
              type="text"
              value={filterActor}
              onChange={(e) => setFilterActor(e.target.value)}
              placeholder="Filter by operator username (e.g. claire.harris, marcus.vance, system)..."
              className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-10 pr-4 py-2 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 font-mono"
            />
          </div>

          {/* Filter by Action Keyword */}
          <div className="relative flex-1">
            <Activity className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
            <input
              type="text"
              value={filterAction}
              onChange={(e) => setFilterAction(e.target.value)}
              placeholder="Filter by action keyword (e.g. APPROVE, UPDATE_AWARENESS)..."
              className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-10 pr-4 py-2 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 font-mono"
            />
          </div>
        </div>

        {/* Quick Action Chips */}
        <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
          <span className="text-slate-600 font-mono text-[11px] uppercase tracking-wide">
            Filter Action:
          </span>
          {commonActions.map((act) => {
            const isActive = act === 'ALL' ? !filterAction : filterAction.toUpperCase() === act;
            return (
              <button
                key={act}
                onClick={() => {
                  setFilterAction(act === 'ALL' ? '' : act);
                }}
                className={`px-2.5 py-1 rounded-lg text-xs font-mono transition-colors border ${
                  isActive
                    ? 'bg-blue-50 text-blue-700 border-blue-200 font-bold'
                    : 'bg-slate-50 hover:bg-slate-100 text-slate-600 border-slate-200'
                }`}
              >
                {act}
              </button>
            );
          })}
        </div>
      </div>

      {/* 3. Audit Records Table */}
      <div className="bg-white rounded-2xl border border-slate-200/80 shadow-xs overflow-hidden">
        <div className="p-4 border-b border-slate-100 flex items-center justify-between text-xs font-mono text-slate-600">
          <div>
            SHOWING <strong className="text-slate-900">{filtered.length}</strong> OF <strong className="text-slate-900">{logs.length}</strong> AUDIT RECORDS
          </div>
          <div className="text-[11px] text-slate-500">
            CHRONOLOGICAL UTC ORDER
          </div>
        </div>

        {isLoading ? (
          <div className="p-12 text-center text-xs font-mono text-slate-400 space-y-2">
            <div className="w-6 h-6 border-2 border-blue-600 border-t-transparent rounded-full animate-spin mx-auto"></div>
            <div>VERIFYING AUDIT RECORDS FROM LEDGER...</div>
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-12 text-center text-xs text-slate-500 font-mono space-y-2">
            <Layers className="w-8 h-8 text-slate-300 mx-auto" />
            <div>NO AUDIT RECORDS FOUND MATCHING THE APPLIED FILTERS.</div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-50/70 text-slate-600 border-b border-slate-200 text-[10px] uppercase tracking-wider">
                <tr>
                  <th className="py-3 px-4">TIMESTAMP (UTC)</th>
                  <th className="py-3 px-4">PERFORMED BY</th>
                  <th className="py-3 px-4">ACTION</th>
                  <th className="py-3 px-4">TARGET ENTITY</th>
                  <th className="py-3 px-4">AUDIT TRAIL DETAILS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filtered.map((log) => {
                  const isApproval = log.action.toUpperCase().includes('APPROVE');
                  const isRejection = log.action.toUpperCase().includes('REJECT');
                  const isCompliance = log.action.toUpperCase().includes('COMPLIANCE') || log.action.toUpperCase().includes('AWARENESS');
                  const isSystem = log.performed_by.toLowerCase() === 'system';

                  return (
                    <tr key={log.id} className="hover:bg-slate-50/80 transition-colors">
                      <td className="py-3 px-4 text-slate-600 whitespace-nowrap text-[11px]">
                        {new Date(log.timestamp).toUTCString()}
                      </td>

                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`font-bold inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] ${
                            isSystem
                              ? 'bg-slate-100 text-slate-700'
                              : log.performed_by.includes('vance')
                              ? 'bg-purple-50 text-purple-700 border border-purple-200'
                              : 'bg-blue-50 text-blue-700 border border-blue-200'
                          }`}
                        >
                          @{log.performed_by}
                        </span>
                      </td>

                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`px-2 py-0.5 rounded font-bold text-[10px] uppercase border ${
                            isApproval
                              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                              : isRejection
                              ? 'bg-rose-50 text-rose-700 border-rose-200'
                              : isCompliance
                              ? 'bg-amber-50 text-amber-700 border-amber-200'
                              : 'bg-slate-100 text-slate-700 border-slate-200'
                          }`}
                        >
                          {log.action}
                        </span>
                      </td>

                      <td className="py-3 px-4 text-slate-700 whitespace-nowrap text-[11px]">
                        <span className="font-semibold text-slate-900">{log.entity_type}</span>:
                        <span className="text-slate-500 font-mono ml-0.5">
                          {log.entity_id ? `${log.entity_id.slice(0, 8)}...` : 'N/A'}
                        </span>
                      </td>

                      <td className="py-3 px-4 text-slate-700 max-w-lg truncate font-sans text-xs" title={log.details}>
                        {log.details}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
export default AuditView;
