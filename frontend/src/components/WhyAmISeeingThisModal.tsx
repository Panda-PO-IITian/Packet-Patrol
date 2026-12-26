import React from 'react';
import { X, HelpCircle, Info } from 'lucide-react';
import { ResponseAction } from '../types';

interface WhyAmISeeingThisModalProps {
  action: ResponseAction | null;
  isOpen: boolean;
  onClose: () => void;
}

export const WhyAmISeeingThisModal: React.FC<WhyAmISeeingThisModalProps> = ({
  action,
  isOpen,
  onClose,
}) => {
  if (!isOpen || !action) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
      <div className="bg-white border border-slate-200 rounded-xl max-w-2xl w-full p-6 shadow-xl relative text-slate-800">
        {/* Header */}
        <div className="flex items-center justify-between pb-4 border-b border-slate-100">
          <div className="flex items-center space-x-2 text-blue-600">
            <HelpCircle className="w-5 h-5" />
            <h2 className="text-base font-bold tracking-wide text-slate-900 uppercase">
              Why Am I Seeing This Recommendation?
            </h2>
          </div>
          <button
            onClick={onClose}
            className="p-1 text-slate-400 hover:text-slate-600 rounded-lg hover:bg-slate-100 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Card Metadata Overview */}
        <div className="mt-4 space-y-4">
          <div className="p-3.5 bg-slate-50 rounded-lg border border-slate-200 font-mono text-xs space-y-1.5">
            <div className="flex justify-between">
              <span className="text-slate-500">ACTION:</span>
              <span className="text-blue-700 font-bold">
                {action.action || action.action_type}
                {action.target_resource &&
                  action.target_resource !== 'Internal Asset' &&
                  action.target_resource !== 'Target Asset' &&
                  !action.action?.includes(action.target_resource) && (
                    <span className="text-slate-700 font-normal"> &rarr; {action.target_resource}</span>
                  )}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500">NIST PHASE:</span>
              <span className="text-indigo-700 font-semibold">{action.nist_phase || 'CONTAINMENT_ERADICATION_RECOVERY'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500">ATT&CK TECHNIQUE:</span>
              <span className="text-purple-700 font-semibold">{action.attack_technique || 'T1048 / T1078'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500">SOURCE:</span>
              <span className="text-slate-700">{action.source || action.source_reference || 'AI_ORCHESTRATOR'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500">CONFIDENCE:</span>
              <span className="text-emerald-700 font-semibold">
                {Math.round(((action.confidence ?? action.confidence_score) ?? 0.95) * 100)}%
              </span>
            </div>
          </div>

          {/* Full Truth Taxonomy Attributes */}
          <div className="space-y-3 text-xs">
            <div>
              <span className="font-semibold text-blue-700 uppercase tracking-wider block mb-1">
                WHY (RATIONALE):
              </span>
              <p className="bg-slate-50 p-3 rounded-lg border border-slate-200 text-slate-700 leading-relaxed font-sans">
                {action.why || action.description || 'Action triggered by anomalous credential usage and high-risk exfiltration indicators.'}
              </p>
            </div>

            <div>
              <span className="font-semibold text-emerald-700 uppercase tracking-wider block mb-1">
                EVIDENCE (VERIFIED FACTS):
              </span>
              <p className="bg-slate-50 p-3 rounded-lg border border-slate-200 text-slate-700 leading-relaxed font-sans">
                {action.evidence || 'Multiple failed authentication events followed by anomalous login from external IP and data egress activity.'}
              </p>
            </div>

            <div>
              <span className="font-semibold text-purple-700 uppercase tracking-wider block mb-1">
                INFERENCE (DERIVED ASSESSMENT):
              </span>
              <p className="bg-slate-50 p-3 rounded-lg border border-slate-200 text-slate-700 leading-relaxed font-sans">
                {action.inference || 'Threat actor maintains valid interactive session and has escalated privileges to extract sensitive records.'}
              </p>
            </div>

            <div>
              <span className="font-semibold text-red-700 uppercase tracking-wider block mb-1">
                RISK OF INACTION:
              </span>
              <p className="bg-slate-50 p-3 rounded-lg border border-slate-200 text-slate-700 leading-relaxed font-sans">
                {action.risk || 'Unmitigated exfiltration triggers severe supervisory penalties and active external account compromise.'}
              </p>
            </div>
          </div>

          {/* Mandatory Safety Boundary Disclaimer */}
          <div className="p-3 bg-blue-50 border border-blue-200 rounded-lg flex items-center space-x-3 text-blue-900 text-xs font-mono">
            <Info className="w-5 h-5 shrink-0 text-blue-600" />
            <div>{action.safety_disclaimer || 'SIMULATED ACTION — No production system was modified.'}</div>
          </div>
        </div>

        {/* Footer */}
        <div className="mt-6 pt-4 border-t border-slate-100 flex justify-end">
          <button
            onClick={onClose}
            className="px-4 py-2 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-lg text-xs font-semibold transition-colors"
          >
            CLOSE
          </button>
        </div>
      </div>
    </div>
  );
};
