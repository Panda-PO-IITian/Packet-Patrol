import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  ShieldAlert,
  ShieldCheck,
  X,
  AlertTriangle,
  Clock,
  User,
  ArrowRight,
  CheckCircle,
  Info
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { fetchPendingApprovals, approveResponseAction, rejectResponseAction } from '../lib/api';

interface PendingApprovalsModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const PendingApprovalsModal: React.FC<PendingApprovalsModalProps> = ({ isOpen, onClose }) => {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { isLead, user } = useAuth();
  const toast = useToast();
  const [commentInput, setCommentInput] = useState<Record<string, string>>({});
  const [activeActionId, setActiveActionId] = useState<string | null>(null);

  const { data: pendingList, isLoading } = useQuery({
    queryKey: ['pending-approvals'],
    queryFn: fetchPendingApprovals,
    enabled: isOpen,
    refetchInterval: isOpen ? 5000 : false,
  });

  const approveMutation = useMutation({
    mutationFn: ({ incidentId, actionId, comment }: { incidentId: string; actionId: string; comment?: string }) =>
      approveResponseAction(incidentId, actionId, { comment }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['pending-approvals'] });
      queryClient.invalidateQueries({ queryKey: ['response-actions'] });
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      setActiveActionId(null);
    },
    onError: (err: any) => {
      toast.error('Approval Failed', err.message || 'Unknown error');
    },
  });

  const rejectMutation = useMutation({
    mutationFn: ({ incidentId, actionId, comment }: { incidentId: string; actionId: string; comment?: string }) =>
      rejectResponseAction(incidentId, actionId, { comment }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['pending-approvals'] });
      queryClient.invalidateQueries({ queryKey: ['response-actions'] });
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      setActiveActionId(null);
    },
    onError: (err: any) => {
      toast.error('Rejection Failed', err.message || 'Unknown error');
    },
  });

  if (!isOpen) return null;

  const items = pendingList || [];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
      <div className="bg-white border border-slate-200 rounded-2xl max-w-3xl w-full p-6 shadow-2xl text-slate-900 max-h-[90vh] flex flex-col">
        {/* Header */}
        <div className="flex items-center justify-between pb-4 border-b border-slate-100">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 bg-amber-50 border border-amber-200 rounded-xl text-amber-700">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h2 className="text-base font-bold text-slate-900 tracking-tight">
                  Dual-Control Response Approvals
                </h2>
                <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-amber-100 text-amber-800 border border-amber-200">
                  {items.length} PENDING
                </span>
              </div>
              <p className="text-xs text-slate-500 mt-0.5">
                {isLead
                  ? 'Authoritative SOC Lead review queue for consequential containment actions.'
                  : 'Containment actions awaiting dual-control authorization from SOC Lead.'}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 hover:bg-slate-100 rounded-xl text-slate-400 hover:text-slate-700 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content list */}
        <div className="flex-1 overflow-y-auto py-4 space-y-4">
          {isLoading ? (
            <div className="p-12 text-center text-xs font-mono text-slate-400">
              Polling pending approvals...
            </div>
          ) : items.length === 0 ? (
            <div className="p-12 text-center space-y-3">
              <CheckCircle className="w-10 h-10 text-emerald-500 mx-auto" />
              <div className="text-sm font-bold text-slate-800">
                No Pending Containment Approvals
              </div>
              <p className="text-xs text-slate-500 max-w-sm mx-auto">
                All proposed consequential actions have either been reviewed or executed against simulated infrastructure.
              </p>
            </div>
          ) : (
            items.map((item) => {
              const comment = commentInput[item.action_id] || '';
              const isWorking =
                (approveMutation.isPending || rejectMutation.isPending) &&
                activeActionId === item.action_id;

              return (
                <div
                  key={item.action_id}
                  className="bg-slate-50 border border-slate-200/80 hover:border-slate-300 rounded-xl p-4 transition-all space-y-3"
                >
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <div className="flex items-center space-x-2 text-xs">
                        <span className="font-bold text-slate-900 font-mono">{item.action}</span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${
                            item.incident_severity === 'CRITICAL'
                              ? 'bg-rose-100 text-rose-800 border-rose-200'
                              : 'bg-orange-100 text-orange-800 border-orange-200'
                          }`}
                        >
                          {item.incident_severity}
                        </span>
                        <span className="text-slate-300">•</span>
                        <span className="text-slate-500 text-[11px]">
                          Incident: <span className="text-slate-800 font-semibold">{item.incident_title}</span>
                        </span>
                      </div>
                      {item.why && (
                        <div className="text-xs text-slate-600 mt-1 leading-relaxed">
                          {item.why}
                        </div>
                      )}
                    </div>

                    <button
                      onClick={() => {
                        onClose();
                        navigate(`/incidents/${item.incident_id}?tab=response`);
                      }}
                      className="text-xs text-blue-600 hover:text-blue-700 font-semibold flex items-center space-x-1 shrink-0 self-start sm:self-center"
                    >
                      <span>View Dossier</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  {/* Metadata */}
                  <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-slate-200/60 text-[11px] font-mono text-slate-500">
                    <div className="flex items-center space-x-1">
                      <User className="w-3 h-3 text-blue-600" />
                      <span>Requested by: <strong className="text-slate-800">@{item.requested_by || 'analyst'}</strong></span>
                    </div>
                    {item.requested_to && (
                      <div className="flex items-center space-x-1">
                        <span>Target: <strong className="text-purple-700">{item.requested_to}</strong></span>
                      </div>
                    )}
                    {item.requested_at && (
                      <div className="flex items-center space-x-1">
                        <Clock className="w-3 h-3 text-slate-400" />
                        <span>{new Date(item.requested_at).toLocaleTimeString()}</span>
                      </div>
                    )}
                  </div>

                  {/* Lead review controls */}
                  {isLead ? (
                    <div className="pt-2 space-y-2">
                      <input
                        type="text"
                        value={comment}
                        onChange={(e) =>
                          setCommentInput((prev) => ({
                            ...prev,
                            [item.action_id]: e.target.value,
                          }))
                        }
                        placeholder="Optional Lead authorization / rejection SOP notes..."
                        className="w-full bg-white border border-slate-200 rounded-xl px-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 font-sans"
                      />
                      <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                        {Boolean(item.requested_by && item.requested_by === user?.username) && (
                          <span className="text-[11px] font-mono text-amber-800 bg-amber-50 border border-amber-200 px-2 py-1 rounded-lg">
                            Cannot approve own request. Another Lead must approve.
                          </span>
                        )}
                        <button
                          onClick={() => {
                            setActiveActionId(item.action_id);
                            rejectMutation.mutate({
                              incidentId: item.incident_id,
                              actionId: item.action_id,
                              comment: comment || undefined,
                            });
                          }}
                          disabled={isWorking}
                          className="px-3.5 py-1.5 bg-rose-50 hover:bg-rose-100 border border-rose-200 text-rose-700 rounded-xl text-xs font-semibold transition-colors disabled:opacity-50"
                        >
                          {isWorking ? 'Processing...' : 'Reject Action'}
                        </button>
                        <button
                          onClick={() => {
                            setActiveActionId(item.action_id);
                            approveMutation.mutate({
                              incidentId: item.incident_id,
                              actionId: item.action_id,
                              comment: comment || undefined,
                            });
                          }}
                          disabled={isWorking || Boolean(item.requested_by && item.requested_by === user?.username)}
                          className="px-4 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded-xl text-xs font-semibold shadow-xs transition-all disabled:opacity-40 disabled:cursor-not-allowed flex items-center space-x-1.5"
                          title={Boolean(item.requested_by && item.requested_by === user?.username) ? 'Cannot approve own request. Another Lead must approve.' : 'Approve & Execute'}
                        >
                          <ShieldCheck className="w-3.5 h-3.5" />
                          <span>{isWorking ? 'Executing...' : 'Approve & Execute'}</span>
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="pt-2">
                      <div className="p-2.5 bg-amber-50 border border-amber-200 rounded-xl text-amber-800 text-[11px] font-mono flex items-center space-x-2">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-amber-600" />
                        <span>Dual control enforced: Pending authorization from SOC Lead.</span>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        {/* Footer */}
        <div className="pt-3 border-t border-slate-100 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs">
          <div className="flex items-center space-x-2 text-[11px] font-mono text-slate-500">
            <Info className="w-3.5 h-3.5 text-blue-600" />
            <span>"SIMULATED ACTION — No production system was modified."</span>
          </div>
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold transition-colors border border-slate-200/60"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
export default PendingApprovalsModal;
