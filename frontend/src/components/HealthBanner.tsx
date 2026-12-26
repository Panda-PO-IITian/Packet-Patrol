import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { fetchHealth, fetchReady } from '../lib/api';
import { CheckCircle2, AlertCircle, RefreshCw, Server, HardDrive, Cpu } from 'lucide-react';

export const HealthBanner: React.FC = () => {
  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: fetchHealth,
    refetchInterval: 5000,
  });

  const readyQuery = useQuery({
    queryKey: ['system-ready'],
    queryFn: fetchReady,
    refetchInterval: 10000,
  });

  const isHealthy = healthQuery.data?.status === 'healthy' || healthQuery.data?.status === 'ok';
  const isReady = readyQuery.data?.status === 'ready' || readyQuery.data?.database === 'connected';

  return (
    <div className="bg-white border border-slate-200/80 rounded-2xl p-4 shadow-xs">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        {/* Status indicator */}
        <div className="flex items-center space-x-3">
          <div
            className={`p-2.5 rounded-xl border ${
              isHealthy && isReady
                ? 'bg-emerald-50 border-emerald-200 text-emerald-600'
                : 'bg-amber-50 border-amber-200 text-amber-600'
            }`}
          >
            {isHealthy && isReady ? (
              <CheckCircle2 className="w-5 h-5" />
            ) : (
              <AlertCircle className="w-5 h-5 animate-pulse" />
            )}
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <span className="text-sm font-bold text-slate-900">System Telemetry</span>
              <span
                className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full border uppercase ${
                  isHealthy && isReady
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : 'bg-amber-50 text-amber-700 border-amber-200'
                }`}
              >
                {isHealthy && isReady ? 'ALL SYSTEMS OPERATIONAL' : 'SYSTEM CONNECTING'}
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              FastAPI v{healthQuery.data?.version || '0.1.0'} • Mode:{' '}
              <span className="text-blue-700 font-mono font-semibold">
                {healthQuery.data?.environment || 'development'}
              </span>
            </p>
          </div>
        </div>

        {/* Diagnostic Badges */}
        <div className="flex flex-wrap items-center gap-2">
          {/* API Health */}
          <div className="flex items-center space-x-2 px-3 py-1.5 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono">
            <Server className="w-3.5 h-3.5 text-blue-600" />
            <span className="text-slate-500">API:</span>
            <span className={healthQuery.isSuccess ? 'text-emerald-700 font-bold' : 'text-rose-600 font-bold'}>
              {healthQuery.isSuccess ? 'ONLINE' : 'OFFLINE'}
            </span>
          </div>

          {/* AI Provider */}
          <div className="flex items-center space-x-2 px-3 py-1.5 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono">
            <Cpu className="w-3.5 h-3.5 text-purple-600" />
            <span className="text-slate-500">AI:</span>
            <span className="text-purple-700 font-bold uppercase">
              {healthQuery.data?.ai_provider || 'DEMO'}
            </span>
          </div>

          {/* Storage / Ready */}
          <div className="flex items-center space-x-2 px-3 py-1.5 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono">
            <HardDrive className="w-3.5 h-3.5 text-blue-600" />
            <span className="text-slate-500">Storage:</span>
            <span className="text-slate-800 font-bold">
              {readyQuery.data?.storage || 'ACCESSIBLE'}
            </span>
          </div>

          {/* Refresh action */}
          <button
            onClick={() => {
              healthQuery.refetch();
              readyQuery.refetch();
            }}
            className="p-1.5 text-slate-400 hover:text-slate-700 hover:bg-slate-100 rounded-xl transition-colors"
            title="Refresh Health Status"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
};
export default HealthBanner;
