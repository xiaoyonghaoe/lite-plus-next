import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  useReactFlow,
  type EdgeProps,
} from '@xyflow/react';
import { useState, type PointerEvent as ReactPointerEvent } from 'react';
import { cn } from '@/lib/utils';
import type { TopologyEdgeData } from './graphBuilder';

const TONE_COLOR: Record<TopologyEdgeData['tone'], string> = {
  green: '#22c55e',
  cyan: '#06b6d4',
  amber: '#f59e0b',
  blue: '#3b82f6',
  violet: '#a78bfa',
  pink: '#f472b6',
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
  const { getZoom } = useReactFlow();
  const d = (data ?? {
    category: 'routing',
    tone: 'blue',
    label: '',
  }) as TopologyEdgeData;

  const [hovered, setHovered] = useState(false);
  const [draggingOffset, setDraggingOffset] = useState<{ dx: number; dy: number } | null>(null);

  const activeOffset = draggingOffset ?? d.bendOffset ?? null;
  const hasOffset = Boolean(
    activeOffset && (Math.abs(activeOffset.dx) > 1 || Math.abs(activeOffset.dy) > 1),
  );

  const [defaultPath, defaultLabelX, defaultLabelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });

  let edgePath = defaultPath;
  let labelX = defaultLabelX;
  let labelY = defaultLabelY;

  if (hasOffset && activeOffset) {
    const px = defaultLabelX + activeOffset.dx;
    const py = defaultLabelY + activeOffset.dy;
    const ctrlX = 2 * px - 0.5 * (sourceX + targetX);
    const ctrlY = 2 * py - 0.5 * (sourceY + targetY);
    edgePath = `M ${sourceX},${sourceY} Q ${ctrlX},${ctrlY} ${targetX},${targetY}`;
    labelX = px;
    labelY = py;
  }

  const stroke = TONE_COLOR[d.tone] ?? TONE_COLOR.blue;
  const isSelected = Boolean(selected || d.isSelected);
  const isActive = hovered || isSelected || Boolean(draggingOffset) || Boolean(d.traceHit);
  const strokeWidth = d.traceHit ? 4.5 : isSelected ? 4.2 : isActive ? 3.8 : 3;
  const latency = d.latency;
  const showText = !d.hideLatency && !d.dimmed && (Boolean(latency) || isActive);

  const latencyTextClass = (() => {
    if (d.traceHit) return 'text-blue-500 dark:text-blue-300 font-semibold';
    if (!latency) return 'text-[var(--topo-fg-muted)]';
    if (latency.status === 'loading') return 'text-blue-500 dark:text-blue-400';
    if (latency.status === 'error' || latency.rttMs === null) return 'text-rose-500';
    if (latency.rttMs < 100) return 'text-emerald-600 dark:text-emerald-400';
    if (latency.rttMs < 250) return 'text-amber-600 dark:text-amber-400';
    return 'text-rose-500';
  })();

  const latencyText = (() => {
    if (!latency) return '测延迟';
    if (latency.status === 'loading') {
      return '测速中...';
    }
    if (latency.status === 'error' || latency.rttMs === null) return '超时';
    if (latency.rttMs < 1) return '<1';
    return String(Math.round(latency.rttMs));
  })();

  const textTooltip = (() => {
    if (latency?.status === 'loading') return '正在测试延迟...';
    if (latency?.detail) return `${latency.detail} · 点击延迟数字重新测试`;
    return '点击延迟数字重新测试（选中线条按 Delete 删除）';
  })();

  const startWireInteraction = (
    e: ReactPointerEvent<HTMLElement | SVGPathElement>,
    clickAction: 'select' | 'probe',
  ) => {
    e.stopPropagation();
    const startX = e.clientX;
    const startY = e.clientY;
    const baseDx = d.bendOffset?.dx ?? 0;
    const baseDy = d.bendOffset?.dy ?? 0;
    const zoom = Math.max(getZoom(), 0.2);

    let moved = false;
    let latest = { dx: baseDx, dy: baseDy };

    const onMove = (ev: PointerEvent) => {
      const distX = (ev.clientX - startX) / zoom;
      const distY = (ev.clientY - startY) / zoom;
      if (!moved && Math.hypot(distX, distY) < 3) return;
      moved = true;
      latest = {
        dx: Math.round(baseDx + distX),
        dy: Math.round(baseDy + distY),
      };
      setDraggingOffset(latest);
    };

    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      if (moved) {
        d.onChangeBend?.(id, latest);
      } else if (clickAction === 'probe') {
        d.onProbeLatency?.(id);
      } else {
        d.onSelect?.(id);
      }
      setDraggingOffset(null);
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        interactionWidth={0}
        style={{
          stroke,
          strokeWidth,
          strokeLinecap: 'round',
          opacity: d.dimmed ? 0.14 : 1,
          strokeDasharray: d.dashed ? '9 9' : '12 6',
          filter:
            d.traceHit || isSelected || hovered
              ? `drop-shadow(0 0 ${isSelected ? 8 : 6}px ${stroke})`
              : undefined,
        }}
        className={cn(
          d.traceHit
            ? 'animate-[dashflow_0.65s_linear_infinite]'
            : 'animate-[dashflow_1.15s_linear_infinite]',
        )}
      />
      {/* Wide transparent hover, click-to-select (Delete to remove) & drag-to-bend hit area */}
      <path
        d={edgePath}
        fill="none"
        stroke="transparent"
        strokeWidth={18}
        className="react-flow__edge-interaction cursor-pointer active:cursor-grabbing"
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => setHovered(false)}
        onPointerDown={(e) => startWireInteraction(e, 'select')}
        onDoubleClick={(e) => {
          e.stopPropagation();
          if (hasOffset) d.onChangeBend?.(id, null);
        }}
      />
      {showText && (
        <EdgeLabelRenderer>
          <span
            onMouseEnter={() => setHovered(true)}
            onMouseLeave={() => setHovered(false)}
            onPointerDown={(e) => startWireInteraction(e, 'probe')}
            title={textTooltip}
            style={{
              position: 'absolute',
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: 'all',
              zIndex: isActive ? 45 : 30,
            }}
            className={cn(
              'nodrag nopan rounded bg-[var(--topo-bg)]/85 px-1.5 py-0.5 font-mono text-[11px] font-semibold leading-none whitespace-nowrap tabular-nums cursor-pointer select-none transition-transform hover:scale-110',
              latencyTextClass,
            )}
          >
            {latencyText}
          </span>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const TOPOLOGY_EDGE_TYPES = {
  topology: TopologyEdge,
};
