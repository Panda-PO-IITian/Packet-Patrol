import React, { useState, useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Shield, Plus, Search, Layers } from 'lucide-react';
import { ScenarioModal } from '../components/ScenarioModal';
import { ArchiveIncidentModal } from '../components/ArchiveIncidentModal';
import { ConfirmDialog } from '../components/ConfirmDialog';
import {
  fetchIncidents,
  createIncident,
  fetchUsers,
  reassignIncident,
  archiveIncident,
  unarchiveIncident,
} from '../lib/api';
import { formatIncidentClock } from '../lib/clock';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ArchiveIncidentPayload } from '../types';

export const IncidentsList: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const { user, isLead } = useAuth();
  const toast = useToast();

  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState(searchParams.get('severity') || '');
  const [statusFilter, setStatusFilter] = useState(searchParams.get('status') || '');
  const [ownerFilter, setOwnerFilter] = useState(searchParams.get('owner') || '');
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [isScenarioModalOpen, setIsScenarioModalOpen] = useState(false);
  const [mutatingIncidentId, setMutatingIncidentId] = useState<string | null>(null);
  const [archiveTarget, setArchiveTarget] = useState<{ id: string; title: string } | null>(null);
  const [unarchiveTarget, setUnarchiveTarget] = useState<{ id: string; title: string } | null>(null);

  // Case view parameter from URL: defaults to 'active'
  const rawCaseView = searchParams.get('case_view');
  const caseView: 'all' | 'active' | 'archived' | 'closed' =
    rawCaseView === 'all'
      ? 'all'
      : rawCaseView === 'archived'
      ? 'archived'
      : rawCaseView === 'closed'
      ? 'closed'
      : 'active';

  // Synchronize filter states whenever URL searchParams change
  useEffect(() => {
    setSeverityFilter(searchParams.get('severity') || '');
    setStatusFilter(searchParams.get('status') || '');
    setOwnerFilter(searchParams.get('owner') || '');
  }, [searchParams]);

  const handleCaseViewChange = (newView: 'all' | 'active' | 'archived' | 'closed') => {
    const nextParams = new URLSearchParams(searchParams);
    nextParams.set('case_view', newView);
    setSearchParams(nextParams);
  };

  const handleSeverityChange = (newSeverity: string) => {
    setSeverityFilter(newSeverity);
    const nextParams = new URLSearchParams(searchParams);
    if (newSeverity) {
      nextParams.set('severity', newSeverity);
    } else {
      nextParams.delete('severity');
    }
    setSearchParams(nextParams);
  };

  const handleStatusChange = (newStatus: string) => {
    setStatusFilter(newStatus);
    const nextParams = new URLSearchParams(searchParams);
    if (newStatus) {
      nextParams.set('status', newStatus);
    } else {
      nextParams.delete('status');
    }
    setSearchParams(nextParams);
  };

  const handleOwnerChange = (newOwner: string) => {
    setOwnerFilter(newOwner);
    const nextParams = new URLSearchParams(searchParams);
    if (newOwner) {
      nextParams.set('owner', newOwner);
    } else {
      nextParams.delete('owner');
    }
    setSearchParams(nextParams);
  };

  // New incident modal state
  const [newTitle, setNewTitle] = useState('');
  const [newRaw, setNewRaw] = useState('');
  const [newType, setNewType] = useState('CREDENTIAL_COMPROMISE');
  const [newAssignee, setNewAssignee] = useState('');

  // Fetch available users for Lead assignee selector
  const { data: usersList } = useQuery({
    queryKey: ['users'],
    queryFn: fetchUsers,
    enabled: isLead,
  });

  const activeAnalysts = usersList?.filter((u) => u.role === 'ANALYST' && u.is_active) || [];

  const { data: incidentData, isLoading } = useQuery({
    queryKey: [
      'incidents',
      {
        status: statusFilter,
        severity: severityFilter,
        owner: ownerFilter,
        case_view: caseView,
      },
    ],
    queryFn: () =>
      fetchIncidents({
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
        owner: isLead ? ownerFilter || undefined : undefined,
        case_view: caseView,
        limit: 100,
      }),
  });

  const createMutation = useMutation({
    mutationFn: createIncident,
    onSuccess: (data) => {
      setIsModalOpen(false);
      setNewTitle('');
      setNewRaw('');
      setNewAssignee('');
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      queryClient.invalidateQueries({ queryKey: ['incident-metrics'] });
      navigate(`/incidents/${data.id}`);
    },
    onError: (err: any) => {
      toast.error('Incident Creation Failed', err.message || 'Unknown error');
    },
  });

  const reassignMutation = useMutation({
    mutationFn: ({ incidentId, owner }: { incidentId: string; owner: string }) =>
      reassignIncident(incidentId, owner),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
    },
    onError: (err: any) => {
      toast.error('Reassignment Failed', err.message || 'Unknown error');
    },
  });

  const archiveMutation = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: ArchiveIncidentPayload }) =>
      archiveIncident(id, payload),
    onMutate: ({ id }) => {
      setMutatingIncidentId(id);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      queryClient.invalidateQueries({ queryKey: ['incident-metrics'] });
    },
    onError: (err: any) => {
      toast.error('Archive Failed', err.message || 'Unknown error');
    },
    onSettled: () => {
      setMutatingIncidentId(null);
    },
  });

  const unarchiveMutation = useMutation({
    mutationFn: (id: string) => unarchiveIncident(id),
    onMutate: (id) => {
      setMutatingIncidentId(id);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      queryClient.invalidateQueries({ queryKey: ['incident-metrics'] });
    },
    onError: (err: any) => {
      toast.error('Unarchive Failed', err.message || 'Unknown error');
    },
    onSettled: () => {
      setMutatingIncidentId(null);
    },
  });

  const incidents = incidentData?.items || [];
  const filtered = incidents.filter((i) => {
    const matchSearch =
      search === '' ||
      i.title.toLowerCase().includes(search.toLowerCase()) ||
      i.id.toLowerCase().includes(search.toLowerCase()) ||
      i.incident_type.toLowerCase().includes(search.toLowerCase()) ||
      (i.owner && i.owner.toLowerCase().includes(search.toLowerCase()));
    return matchSearch;
  });

  return (
    <div className="space-y-6">
      {/* Header and Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2.5">
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
              {isLead ? 'All Incidents' : 'My Incidents'}
            </h1>
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                isLead
                  ? 'bg-purple-50 text-purple-700 border-purple-200'
                  : 'bg-blue-50 text-blue-700 border-blue-200'
              }`}
            >
              {isLead ? 'SOC LEAD GLOBAL QUEUE' : 'ANALYST WORKSPACE'}
            </span>
          </div>
          <p className="text-xs text-slate-500 mt-1">
            {isLead
              ? 'Authoritative platform-wide incident queue with analyst assignment, oversight, and response management.'
              : `Assigned incident workspace for ${user?.full_name || 'authenticated operator'} (@${user?.username}). Isolated to your active investigations.`}
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => setIsScenarioModalOpen(true)}
            className="inline-flex items-center space-x-2 px-3.5 py-2 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-all"
          >
            <Layers className="w-3.5 h-3.5" />
            <span>SCENARIO CENTER</span>
          </button>

          <button
            onClick={() => {
              setNewAssignee(isLead ? '' : user?.username || '');
              setIsModalOpen(true);
            }}
            className="inline-flex items-center space-x-2 px-3.5 py-2 bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 rounded-lg text-xs font-semibold shadow-xs transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>CREATE INCIDENT</span>
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="bg-white border border-slate-200/80 rounded-xl p-4 shadow-xs flex flex-col md:flex-row gap-4 justify-between items-center">
        <div className="relative w-full md:w-80">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by title, ID, type, assignee..."
            className="w-full bg-slate-50/70 border border-slate-200 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3 w-full md:w-auto">
          {isLead && (
            <select
              value={ownerFilter}
              onChange={(e) => handleOwnerChange(e.target.value)}
              className="bg-slate-50/70 border border-slate-200 rounded-lg px-3 py-1.5 text-xs text-purple-700 font-mono font-medium focus:outline-none focus:ring-2 focus:ring-purple-500/20 focus:border-purple-500"
            >
              <option value="">All Analysts / Global</option>
              {activeAnalysts.map((a) => (
                <option key={a.id} value={a.username}>
                  @{a.username} ({a.full_name})
                </option>
              ))}
            </select>
          )}

          <select
            value={severityFilter}
            onChange={(e) => handleSeverityChange(e.target.value)}
            className="bg-slate-50/70 border border-slate-200 rounded-lg px-3 py-1.5 text-xs text-slate-700 font-medium focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => handleStatusChange(e.target.value)}
            className="bg-slate-50/70 border border-slate-200 rounded-lg px-3 py-1.5 text-xs text-slate-700 font-medium focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
          >
            <option value="">All States</option>
            <option value="NEW">NEW</option>
            <option value="ANALYZING">ANALYZING</option>
            <option value="INVESTIGATING">INVESTIGATING</option>
            <option value="RESPONSE_PLANNING">RESPONSE_PLANNING</option>
            <option value="CONTAINED">CONTAINED</option>
            <option value="CLOSED">CLOSED</option>
          </select>

          {/* Case View Dropdown */}
          <div className="flex items-center space-x-1.5">
            <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-500">
              CASE VIEW:
            </span>
            <select
              value={caseView}
              onChange={(e) => handleCaseViewChange(e.target.value as 'all' | 'active' | 'archived' | 'closed')}
              className="bg-slate-50/70 border border-slate-200 rounded-lg px-3 py-1.5 text-xs text-slate-800 font-semibold focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 cursor-pointer"
            >
              <option value="all">All Cases</option>
              <option value="active">Active Cases</option>
              <option value="archived">Archived Cases</option>
              <option value="closed">Closed Cases</option>
            </select>
          </div>
        </div>
      </div>

      {/* Incidents Table */}
      <div className="bg-white border border-slate-200/80 rounded-xl shadow-xs overflow-hidden">
        {isLoading ? (
          <div className="p-8 text-center text-xs text-slate-400 font-mono">LOADING INCIDENTS...</div>
        ) : filtered.length === 0 ? (
          <div className="p-12 text-center space-y-3">
            <Shield className="w-8 h-8 text-slate-300 mx-auto" />
            <div className="text-sm font-semibold text-slate-700">No matching incidents found</div>
            <p className="text-xs text-slate-500 max-w-sm mx-auto">
              {isLead
                ? "Click 'SCENARIO CENTER' to select from 19 simulation scenarios or create a new incident."
                : "No incidents are currently assigned to your workspace. Click 'SCENARIO CENTER' or 'CREATE INCIDENT'."}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 font-mono text-[11px] uppercase tracking-wider border-b border-slate-200">
                <tr>
                  <th className="py-3 px-4 font-semibold">INCIDENT</th>
                  <th className="py-3 px-4 font-semibold">TYPE</th>
                  <th className="py-3 px-4 font-semibold">SEVERITY</th>
                  <th className="py-3 px-4 font-semibold">STATE</th>
                  <th className="py-3 px-4 font-semibold">ASSIGNEE</th>
                  <th className="py-3 px-4 font-semibold">GDPR 72h CLOCK</th>
                  <th className="py-3 px-4 font-semibold">CHALLENGE IR PHASE</th>
                  <th className="py-3 px-4 font-semibold">CREATED</th>
                  <th className="py-3 px-4 text-right font-semibold">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filtered.map((inc) => (
                  <tr
                    key={inc.id}
                    className="hover:bg-slate-50/70 transition-colors group"
                  >
                    <td
                      onClick={() => navigate(`/incidents/${inc.id}`)}
                      className="py-3 px-4 cursor-pointer"
                    >
                      <div className="flex items-center space-x-2">
                        <span className="font-semibold text-slate-900 group-hover:text-blue-600 transition-colors">
                          {inc.title}
                        </span>
                        {inc.is_archived && (
                          <span
                            className="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-amber-50 text-amber-800 border border-amber-300 shrink-0"
                          >
                            ARCHIVED
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] font-mono text-slate-400">{inc.id}</div>
                      {inc.is_archived && (
                        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-amber-900 bg-amber-50/80 border border-amber-200/80 rounded px-2 py-0.5 font-mono">
                          <span className="font-bold">Reason:</span>
                          <span className="font-semibold">{inc.archive_reason ? inc.archive_reason.replace(/_/g, ' ') : 'N/A'}</span>
                          {inc.archive_reason_detail && (
                            <span className="text-amber-800 italic" title={inc.archive_reason_detail}>
                              — "{inc.archive_reason_detail}"
                            </span>
                          )}
                          {inc.archived_by && (
                            <>
                              <span className="text-amber-700/50">•</span>
                              <span>by @{inc.archived_by}</span>
                            </>
                          )}
                          {inc.archived_at && (
                            <>
                              <span className="text-amber-700/50">•</span>
                              <span>at {new Date(inc.archived_at).toLocaleString()}</span>
                            </>
                          )}
                        </div>
                      )}
                    </td>
                    <td
                      onClick={() => navigate(`/incidents/${inc.id}`)}
                      className="py-3 px-4 font-mono text-slate-600 cursor-pointer text-[11px]"
                    >
                      {inc.incident_type}
                    </td>
                    <td
                      onClick={() => navigate(`/incidents/${inc.id}`)}
                      className="py-3 px-4 cursor-pointer"
                    >
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${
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
                    <td
                      onClick={() => navigate(`/incidents/${inc.id}`)}
                      className="py-3 px-4 font-mono cursor-pointer"
                    >
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold ${
                        inc.status === 'CLOSED'
                          ? 'bg-slate-100 text-slate-600 border border-slate-300'
                          : 'bg-blue-50 text-blue-700 border border-blue-200/60'
                      }`}>
                        {inc.status}
                      </span>
                    </td>

                    {/* ASSIGNEE / REASSIGN */}
                    <td className="py-3 px-4 font-mono text-[11px]">
                      {isLead ? (
                        <div className="flex items-center space-x-1.5" onClick={(e) => e.stopPropagation()}>
                          <select
                            value={inc.owner || ''}
                            onChange={(e) => {
                              const val = e.target.value;
                              if (val && val !== inc.owner) {
                                reassignMutation.mutate({ incidentId: inc.id, owner: val });
                              }
                            }}
                            className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-[11px] text-slate-800 focus:outline-none focus:ring-1 focus:ring-purple-500 font-mono"
                          >
                            <option value={inc.owner || user?.username || ''}>
                              @{inc.owner || user?.username} (Current)
                            </option>
                            {activeAnalysts
                              .filter((a) => a.username !== inc.owner)
                              .map((a) => (
                                <option key={a.id} value={a.username}>
                                  @{a.username} ({a.full_name})
                                </option>
                              ))}
                          </select>
                        </div>
                      ) : (
                        <span className="text-slate-700 font-medium">
                          @{inc.owner || user?.username}
                        </span>
                      )}
                    </td>

                    <td
                      onClick={() => navigate(`/incidents/${inc.id}`)}
                      className="py-3 px-4 font-mono font-semibold cursor-pointer text-[11px]"
                    >
                      <span className={inc.status === 'CLOSED' ? 'text-emerald-700 font-bold' : 'text-amber-700'}>
                        {formatIncidentClock(inc.awareness_timestamp, inc.status)}
                      </span>
                    </td>
                    <td
                      onClick={() => navigate(`/incidents/${inc.id}`)}
                      className="py-3 px-4 font-mono text-slate-600 text-[11px] cursor-pointer"
                    >
                      {inc.challenge_nist_phase.replace(/_/g, ' ')}
                    </td>
                    <td
                      onClick={() => navigate(`/incidents/${inc.id}`)}
                      className="py-3 px-4 text-slate-400 font-mono text-[11px] cursor-pointer"
                    >
                      {new Date(inc.created_at).toLocaleDateString()}
                    </td>
                    <td className="py-3 px-4 text-right" onClick={(e) => e.stopPropagation()}>
                      {isLead ? (
                        <div className="inline-flex items-center space-x-1 justify-end">
                          {mutatingIncidentId === inc.id ? (
                            <span className="text-[11px] font-mono text-purple-600 animate-pulse font-semibold">
                              Updating...
                            </span>
                          ) : (
                            <select
                              aria-label="Incident actions"
                              defaultValue=""
                              onChange={(e) => {
                                const action = e.target.value;
                                e.target.value = '';
                                if (action === 'view') {
                                  navigate(`/incidents/${inc.id}`);
                                } else if (action === 'archive') {
                                  setArchiveTarget({ id: inc.id, title: inc.title });
                                } else if (action === 'unarchive') {
                                  setUnarchiveTarget({ id: inc.id, title: inc.title });
                                }
                              }}
                              disabled={mutatingIncidentId === inc.id}
                              className="bg-slate-50 hover:bg-slate-100 border border-slate-300 text-slate-800 rounded-lg px-2.5 py-1 text-xs font-semibold focus:outline-none focus:ring-1 focus:ring-purple-500 cursor-pointer disabled:opacity-50"
                            >
                              <option value="" disabled hidden>
                                Actions ▾
                              </option>
                              <option value="view">View</option>
                              {inc.is_archived ? (
                                <option value="unarchive">Unarchive</option>
                              ) : (
                                <option value="archive">Archive</option>
                              )}
                            </select>
                          )}
                        </div>
                      ) : (
                        <button
                          onClick={() => navigate(`/incidents/${inc.id}`)}
                          className="text-blue-600 hover:text-blue-800 font-semibold text-xs"
                        >
                          Open &rarr;
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Incident Creation Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white border border-slate-200 rounded-xl max-w-lg w-full p-6 shadow-xl text-slate-800">
            <h2 className="text-lg font-bold text-slate-900 mb-4">Create Security Incident</h2>
            <div className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-600 font-medium mb-1">Title</label>
                <input
                  type="text"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="e.g. Core Customer DB Exfiltration Alert"
                  className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2.5 text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 text-xs"
                />
              </div>

              <div>
                <label className="block text-slate-600 font-medium mb-1">Raw Telemetry / SIEM Log</label>
                <textarea
                  rows={4}
                  value={newRaw}
                  onChange={(e) => setNewRaw(e.target.value)}
                  placeholder="Paste plain text logs, SIEM JSON object, or syslog stream..."
                  className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2.5 text-slate-900 placeholder-slate-400 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-slate-600 font-medium mb-1">Incident Type</label>
                  <select
                    value={newType}
                    onChange={(e) => setNewType(e.target.value)}
                    className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2.5 text-slate-900 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                  >
                    <option value="CREDENTIAL_COMPROMISE">CREDENTIAL_COMPROMISE</option>
                    <option value="RANSOMWARE">RANSOMWARE</option>
                    <option value="DATA_EXPOSURE">DATA_EXPOSURE</option>
                    <option value="UNAUTHORIZED_ACCESS">UNAUTHORIZED_ACCESS</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-600 font-medium mb-1">Severity Engine</label>
                  <div className="bg-blue-50 border border-blue-200/80 rounded-lg p-2.5 text-[11px] text-blue-900">
                    <span className="font-semibold block font-mono text-[10px] text-blue-700">AUTOMATED ENGINE</span>
                    Severity is classified automatically based on forensic indicators and compliance impact.
                  </div>
                </div>
              </div>

              {/* Assignee Selection (Role-Aware) */}
              <div>
                <label className="block text-slate-600 font-medium mb-1">Incident Ownership / Assignee</label>
                {isLead ? (
                  <select
                    value={newAssignee}
                    onChange={(e) => setNewAssignee(e.target.value)}
                    className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2.5 text-slate-900 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
                  >
                    <option value="">
                      {user?.full_name || 'SOC / IR Lead'} (@{user?.username || 'lead'}) [SOC / IR Lead]
                    </option>
                    {activeAnalysts.map((a) => (
                      <option key={a.id} value={a.username}>
                        {a.full_name} (@{a.username}) [Security Analyst]
                      </option>
                    ))}
                  </select>
                ) : (
                  <div className="p-2.5 bg-slate-50 border border-slate-200 rounded-lg text-slate-800 font-mono text-xs flex items-center justify-between">
                    <span>
                      {user?.full_name} (@{user?.username})
                    </span>
                    <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-blue-100 text-blue-800 border border-blue-200">
                      Locked to Active Analyst
                    </span>
                  </div>
                )}
              </div>
            </div>

            <div className="mt-6 pt-4 border-t border-slate-100 flex justify-end space-x-3">
              <button
                onClick={() => setIsModalOpen(false)}
                className="px-4 py-2 bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 rounded-lg text-xs font-semibold shadow-xs transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={() =>
                  createMutation.mutate({
                    title: newTitle || undefined,
                    raw_input: newRaw || 'Automated manual alert ingestion payload',
                    incident_type: newType,
                    owner: isLead ? newAssignee || undefined : user?.username,
                  })
                }
                disabled={createMutation.isPending}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-xs disabled:opacity-50 transition-colors"
              >
                {createMutation.isPending ? 'Creating...' : 'Create Incident'}
              </button>
            </div>
          </div>
        </div>
      )}
      <ScenarioModal
        isOpen={isScenarioModalOpen}
        onClose={() => setIsScenarioModalOpen(false)}
      />
      {archiveTarget && (
        <ArchiveIncidentModal
          isOpen={!!archiveTarget}
          incidentId={archiveTarget.id}
          incidentTitle={archiveTarget.title}
          onClose={() => setArchiveTarget(null)}
          onConfirm={async (payload) => {
            await archiveMutation.mutateAsync({ id: archiveTarget.id, payload });
          }}
          isLoading={archiveMutation.isPending}
        />
      )}
      {unarchiveTarget && (
        <ConfirmDialog
          isOpen={!!unarchiveTarget}
          title="Restore Archived Incident"
          meta={`ID: ${unarchiveTarget.id}`}
          message={
            <span>
              Are you sure you want to restore{' '}
              <span className="font-semibold text-slate-900">{unarchiveTarget.title}</span> to active cases?
              The unarchive transition will be permanently recorded in the cryptographic audit trail.
            </span>
          }
          confirmLabel="Confirm Unarchive"
          cancelLabel="Cancel"
          variant="amber"
          isLoading={unarchiveMutation.isPending}
          onConfirm={async () => {
            if (unarchiveTarget) {
              await unarchiveMutation.mutateAsync(unarchiveTarget.id);
              setUnarchiveTarget(null);
            }
          }}
          onCancel={() => setUnarchiveTarget(null)}
        />
      )}
    </div>
  );
};
