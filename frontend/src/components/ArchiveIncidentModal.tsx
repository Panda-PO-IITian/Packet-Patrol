import React, { useState } from 'react';
import { Archive, AlertTriangle, X } from 'lucide-react';
import { ArchiveReasonCategory, ArchiveIncidentPayload } from '../types';

interface ArchiveIncidentModalProps {
  isOpen: boolean;
  incidentId: string;
  incidentTitle: string;
  onClose: () => void;
  onConfirm: (payload: ArchiveIncidentPayload) => Promise<void> | void;
  isLoading?: boolean;
}

const REASON_OPTIONS: { value: ArchiveReasonCategory; label: string; desc: string }[] = [
  {
    value: 'DUPLICATE',
    label: 'Duplicate Incident',
    desc: 'Incident was already logged and tracked under another ticket.',
  },
  {
    value: 'CREATED_BY_MISTAKE',
    label: 'Created by Mistake',
    desc: 'Erroneous ingestion or test data created during setup.',
  },
  {
    value: 'FALSE_POSITIVE',
    label: 'False Positive',
    desc: 'Investigated activity confirmed as benign or expected behavior.',
  },
  {
    value: 'MERGED_INTO_ANOTHER_CASE',
    label: 'Merged into Another Case',
    desc: 'Activity consolidated into a broader active investigation campaign.',
  },
  {
    value: 'ADMINISTRATIVE_CLEANUP',
    label: 'Administrative Cleanup',
    desc: 'Routine case lifecycle transition or archival by SOC Lead.',
  },
  {
    value: 'OTHER',
    label: 'Other (Requires Rationale)',
    desc: 'Custom reason requiring an explicit justification in audit trail.',
  },
];

export const ArchiveIncidentModal: React.FC<ArchiveIncidentModalProps> = ({
  isOpen,
  incidentId,
  incidentTitle,
  onClose,
  onConfirm,
  isLoading = false,
}) => {
  const [category, setCategory] = useState<ArchiveReasonCategory>('ADMINISTRATIVE_CLEANUP');
  const [detail, setDetail] = useState('');
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (category === 'OTHER' && (!detail || detail.trim().length < 3)) {
      setError('Detail rationale is required when selecting "Other" (minimum 3 characters).');
      return;
    }

    try {
      await onConfirm({
        reason_category: category,
        reason_detail: detail.trim() ? detail.trim() : undefined,
      });
      onClose();
    } catch (err: any) {
      setError(err?.message || 'Failed to archive incident.');
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-xs">
      <div className="bg-white rounded-xl shadow-2xl border border-slate-200 max-w-lg w-full overflow-hidden">
        {/* Header */}
        <div className="p-5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
          <div className="flex items-center space-x-2.5">
            <div className="p-2 bg-amber-100 text-amber-800 rounded-lg">
              <Archive className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-900">Archive Incident Case</h2>
              <p className="text-xs text-slate-500 font-mono">ID: {incidentId}</p>
            </div>
          </div>
          <button
            onClick={onClose}
            disabled={isLoading}
            className="p-1 rounded-md text-slate-400 hover:text-slate-600 hover:bg-slate-200 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-6 space-y-5">
          <div className="p-3 bg-amber-50 border border-amber-200 rounded-lg flex items-start space-x-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
            <div className="text-xs text-amber-800 leading-relaxed">
              Archiving moves <span className="font-semibold">{incidentTitle}</span> to the archived case registry.
              The archive reason category and rationale are permanently recorded in the cryptographic SHA-256 hash
              chain audit log.
            </div>
          </div>

          {error && (
            <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-700 font-medium">
              {error}
            </div>
          )}

          {/* Reason Category Selection */}
          <div className="space-y-1.5">
            <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
              Reason Category <span className="text-red-500">*</span>
            </label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value as ArchiveReasonCategory)}
              className="w-full bg-slate-50 border border-slate-300 rounded-lg px-3 py-2 text-xs text-slate-800 font-medium focus:outline-none focus:ring-2 focus:ring-amber-500/20 focus:border-amber-500"
            >
              {REASON_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label} — {opt.desc}
                </option>
              ))}
            </select>
          </div>

          {/* Reason Detail / Rationale */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                Reason Detail / Notes {category === 'OTHER' && <span className="text-red-500">*</span>}
              </label>
              {category !== 'OTHER' && (
                <span className="text-[10px] text-slate-400 font-mono uppercase">Optional</span>
              )}
            </div>
            <textarea
              rows={3}
              value={detail}
              onChange={(e) => setDetail(e.target.value)}
              placeholder={
                category === 'OTHER'
                  ? 'Provide mandatory justification for archival...'
                  : 'Optional additional context recorded in the audit trail...'
              }
              className="w-full bg-slate-50 border border-slate-300 rounded-lg p-2.5 text-xs text-slate-800 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-amber-500/20 focus:border-amber-500"
            />
          </div>

          {/* Footer Actions */}
          <div className="pt-3 border-t border-slate-200 flex items-center justify-end space-x-3">
            <button
              type="button"
              onClick={onClose}
              disabled={isLoading}
              className="px-4 py-2 border border-slate-300 text-slate-700 hover:bg-slate-50 rounded-lg text-xs font-semibold transition-colors disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isLoading || (category === 'OTHER' && detail.trim().length < 3)}
              className="inline-flex items-center space-x-1.5 px-4 py-2 bg-amber-600 hover:bg-amber-700 text-white rounded-lg text-xs font-semibold shadow-xs transition-colors disabled:opacity-50"
            >
              <Archive className="w-3.5 h-3.5" />
              <span>{isLoading ? 'Archiving...' : 'Confirm Archival'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
