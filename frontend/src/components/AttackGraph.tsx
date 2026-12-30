import React, { useMemo } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  Node,
  Edge,
  MarkerType,
  Position,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { GitBranch } from 'lucide-react';
import { AttackGraphResponse } from '../types';

interface AttackGraphProps {
  trainingLayout?: 'column' | 'fold' | 'row';
  graphData?: AttackGraphResponse | null;
}

export const AttackGraph: React.FC<AttackGraphProps> = ({ graphData, trainingLayout }) => {
  const vertical = trainingLayout === 'column';
  const fold = trainingLayout === 'fold';
  const hasNodes = Boolean(graphData && graphData.nodes && graphData.nodes.length > 0);

  const { nodes, edges } = useMemo(() => {
    if (!graphData || !graphData.nodes || graphData.nodes.length === 0) {
      return { nodes: [], edges: [] };
    }

    // Convert API nodes with uniform height, vertical centering, and level handle alignment
    const convertedNodes: Node[] = graphData.nodes.map((n, index) => {
      const isDirect = n.data.is_direct_evidence ?? (n.data.evidence_type === 'DIRECT_EVIDENCE');
      const sublabel = n.data.sublabel || n.data.asset || (n.data.technique ? `MITRE ${n.data.technique}` : '');
      return {
        id: n.id,
        // Fit the four-event exercise around a single bend on laptop screens.
        position: vertical ? { x: 50, y: index * 155 }
          : fold ? { x: index === 1 || index === 2 ? 415 : 0, y: index < 2 ? 0 : 182 }
          : { x: n.position.x || 50, y: n.position.y || 140 },
        sourcePosition: vertical || (fold && index === 1) ? Position.Bottom : fold && index === 2 ? Position.Left : Position.Right,
        targetPosition: vertical || (fold && index === 2) ? Position.Top : fold && index === 3 ? Position.Right : Position.Left,
        data: {
          label: `${n.data.label}${sublabel ? `\n(${sublabel})` : ''}`,
        },
        style: {
          background: isDirect ? '#ffffff' : '#faf5ff',
          color: isDirect ? '#0f172a' : '#581c87',
          border: isDirect ? '2px solid #2563eb' : '2px dashed #9333ea',
          borderRadius: '8px',
          padding: '10px 14px',
          fontSize: trainingLayout ? '14px' : '12px',
          fontWeight: 600,
          width: 220,
          height: 84,
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'center',
          alignItems: 'center',
          textAlign: 'center',
          lineHeight: '1.35',
          whiteSpace: 'pre-wrap',
          boxShadow: isDirect
            ? '0 2px 10px 0 rgba(37, 99, 235, 0.12)'
            : '0 2px 10px 0 rgba(147, 51, 234, 0.12)',
        },
      };
    });

    // Convert API edges with prominent arrowheads and centered level badges
    const convertedEdges: Edge[] = (graphData.edges || []).map((e) => {
      const isDirect =
        e.data?.relationship_type === 'DIRECT_EVIDENCE' ||
        (e.label?.includes('DIRECT EVIDENCE') ?? false);
      const strokeColor = isDirect ? '#2563eb' : '#9333ea';
      const cleanLabel = isDirect ? 'DIRECT EVIDENCE' : 'DERIVED';

      return {
        id: e.id,
        source: e.source,
        target: e.target,
        type: 'straight',
        label: cleanLabel,
        labelStyle: {
          fill: isDirect ? '#1d4ed8' : '#7e22ce',
          fontSize: trainingLayout ? 11 : 9,
          fontWeight: 700,
          fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
          letterSpacing: '0.04em',
        },
        labelBgStyle: {
          fill: '#ffffff',
          stroke: isDirect ? '#2563eb' : '#9333ea',
          strokeWidth: 1.5,
          rx: 5,
          ry: 5,
        },
        labelBgPadding: [6, 3] as [number, number],
        labelBgBorderRadius: 5,
        animated: e.animated ?? true,
        style: {
          stroke: strokeColor,
          strokeWidth: 2,
          strokeDasharray: isDirect ? undefined : '5,5',
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 20,
          height: 20,
          color: strokeColor,
        },
      };
    });

    return { nodes: convertedNodes, edges: convertedEdges };
  }, [graphData, vertical, fold, trainingLayout]);

  if (!hasNodes) {
    return (
      <div className="h-[460px] w-full bg-white rounded-xl border border-slate-200/80 flex flex-col items-center justify-center p-8 text-center relative overflow-hidden shadow-xs">
        <div className="w-16 h-16 rounded-2xl bg-blue-50 border border-blue-200 flex items-center justify-center mb-4 shadow-xs">
          <GitBranch className="w-8 h-8 text-blue-600" />
        </div>
        <h4 className="text-base font-semibold text-slate-900 tracking-wide mb-2">
          Attack Path Not Yet Mapped
        </h4>
        <p className="text-sm text-slate-500 max-w-lg mb-6 leading-relaxed">
          {graphData?.attack_path_summary ||
            "Attack path mapping requires MITRE ATT&CK technique correlation from deep investigation. Click 'INVESTIGATE' in the header to correlate evidence and generate the attack path graph."}
        </p>
        <div className="inline-flex items-center space-x-2 px-3.5 py-1.5 rounded-full bg-slate-50 border border-slate-200 text-xs font-mono text-blue-700">
          <span className="w-2 h-2 rounded-full bg-blue-600 animate-pulse"></span>
          <span>AWAITING DEEP INVESTIGATION</span>
        </div>
      </div>
    );
  }

  return (
    <div className="attackCanvas h-[480px] w-full bg-slate-50/50 rounded-xl border border-slate-200/80 relative overflow-hidden shadow-xs">
      {/* Legend Badge */}
      <div className="attackLegend absolute top-3 left-3 z-10 bg-white/95 border border-slate-200 rounded-lg p-3 text-xs space-y-1.5 backdrop-blur-xs shadow-xs">
        <div className="font-semibold text-slate-900">ATTACK PATH TAXONOMY</div>
        <div className="flex items-center space-x-2">
          <span className="w-3 h-3 rounded-sm bg-white border-2 border-blue-600"></span>
          <span className="text-blue-700 font-mono text-[11px] font-semibold">DIRECT EVIDENCE (Observed)</span>
        </div>
        <div className="flex items-center space-x-2">
          <span className="w-3 h-3 rounded-sm bg-purple-50 border-2 border-purple-600 border-dashed"></span>
          <span className="text-purple-700 font-mono text-[11px] font-semibold">DERIVED RELATIONSHIP (Inferred)</span>
        </div>
      </div>

      <ReactFlow
        nodes={nodes}
        edges={edges}
        defaultEdgeOptions={{
          type: 'straight',
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 20,
            height: 20,
          },
        }}
        fitView
        fitViewOptions={{ padding: trainingLayout ? 0.08 : 0.2, maxZoom: trainingLayout ? 1.2 : 2 }}
      >
        <Background color="#cbd5e1" gap={16} />
        <Controls className="bg-white border border-slate-200 text-slate-700 shadow-xs" />
      </ReactFlow>
    </div>
  );
};
