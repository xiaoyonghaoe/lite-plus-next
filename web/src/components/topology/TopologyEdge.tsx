import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  type EdgeProps,
} from '@xyflow/react';
import { X } from 'lucide-react';
import { cn } from '@/lib/utils';
import type { TopologyEdgeData } from './graphBuilder';

const TONE_COLOR: Record<TopologyEdgeData['tone'], string> = {
  green: '#10b981',
  cyan: '#06b6d4',
  amber: '#f59e0b',
  blue: '#3b82f6',
  violet: '#8b5cf6',
  pink: '#ec4899',
};

export function TopologyEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  selected,
}: EdgeProps) {
  const d = (data ?? {
    category: 'routing',
    tone: 'blue',
    label: '',
  }) as TopologyEdgeData;

  const [edgePath, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });

  const stroke = TONE_COLOR[d.tone] ?? TONE_COLOR.blue;
  const strokeWidth = d.traceHit ? 3.5 : selected ? 3 : 2.1;

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        style={{
          stroke,
          strokeWidth,
          opacity: d.dimmed ? 0.14 : 1,
          strokeDasharray: d.dashed ? '4 5' : d.animated || d.traceHit ? '6 5' : undefined,
          filter: d.traceHit ? `drop-shadow(0 0 6px ${stroke})` : undefined,
        }}
        className={cn((d.animated || d.traceHit) && 'animate-[dashflow_0.9s_linear_infinite]')}
      />
      {d.label && (
        <EdgeLabelRenderer>
          <div
            style={{
              position: 'absolute',
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: 'all',
            }}
            className={cn(
              'nodrag nopan group inline-flex items-center gap-1 rounded-full border border-[var(--topo-border)] bg-[var(--topo-surface)] px-2.5 py-0.5 text-[10.5px] font-medium text-[var(--topo-fg)] shadow-md transition-all hover:border-blue-500',
              selected && 'border-blue-500 ring-2 ring-blue-500/25',
              d.traceHit && 'bg-blue-600 text-white border-blue-500 shadow-[0_0_14px_rgba(59,130,246,0.65)]',
              d.dimmed && 'opacity-15 pointer-events-none',
            )}
          >
            <span
              className="h-1.5 w-1.5 rounded-full shrink-0"
              style={{ backgroundColor: d.traceHit ? '#ffffff' : stroke }}
            />
            <span className="whitespace-nowrap">{d.label}</span>
            {d.onDelete && (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  d.onDelete?.(id);
                }}
                title="删除连线"
                className="ml-0.5 hidden group-hover:inline-flex h-3.5 w-3.5 items-center justify-center rounded-full bg-rose-500/15 text-rose-500 hover:bg-rose-500 hover:text-white"
              >
                <X className="h-2.5 w-2.5" />
              </button>
            )}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const TOPOLOGY_EDGE_TYPES = {
  topology: TopologyEdge,
};
