import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  useReactFlow,
  type EdgeProps,
} from '@xyflow/react';
import { GripVertical, Loader2, RotateCcw, X } from 'lucide-react';
import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react';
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
  const hideTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (hideTimerRef.current) window.clearTimeout(hideTimerRef.current);
    };
  }, []);

  const enterHover = () => {
    if (hideTimerRef.current) {
      window.clearTimeout(hideTimerRef.current);
      hideTimerRef.current = null;
    }
    setHovered(true);
  };

  const leaveHover = () => {
    if (hideTimerRef.current) window.clearTimeout(hideTimerRef.current);
    hideTimerRef.current = window.setTimeout(() => {
      setHovered(false);
      hideTimerRef.current = null;
    }, 180);
  };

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
  const isActive = hovered || selected || Boolean(draggingOffset) || Boolean(d.traceHit);
  const strokeWidth = d.traceHit ? 4.5 : isActive ? 3.8 : 3;
  const latency = d.latency;
  const hasLatency = Boolean(latency);
  const showPill = !d.dimmed && (hasLatency || isActive);

  const latencyDotColor = (() => {
    if (d.traceHit) return '#ffffff';
    if (!latency) return stroke;
    if (latency.status === 'loading') return '#3b82f6';
    if (latency.status === 'error' || latency.rttMs === null) return '#ef4444';
    if (latency.rttMs < 100) return '#22c55e';
    if (latency.rttMs < 250) return '#f59e0b';
    return '#ef4444';
  })();

  const latencyText = (() => {
    if (!latency) return '点击测延迟';
    if (latency.status === 'loading') {
      return latency.rttMs !== null ? `${Math.round(latency.rttMs)} ms` : '测速中...';
    }
    if (latency.status === 'error' || latency.rttMs === null) return '不可达';
    if (latency.rttMs < 1) return '<1 ms';
    return `${Math.round(latency.rttMs)} ms`;
  })();

  const pillTooltip = (() => {
    if (latency?.status === 'loading') return '正在探测实时延迟...';
    if (latency?.detail) return `${latency.detail} · 点击重新测试延迟，拖动可微调连线`;
    return '点击重新测试延迟，拖动可微调连线，双击还原默认弧度';
  })();

  const handleDragStart = (e: ReactPointerEvent<HTMLElement | SVGPathElement>) => {
    if ((e.target as HTMLElement).closest?.('button')) return;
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
      } else {
        d.onProbeLatency?.(id);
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
          filter: d.traceHit || hovered ? `drop-shadow(0 0 6px ${stroke})` : undefined,
        }}
        className={cn(
          d.traceHit
            ? 'animate-[dashflow_0.65s_linear_infinite]'
            : 'animate-[dashflow_1.15s_linear_infinite]',
        )}
      />
      {/* Wide transparent hover, click-to-retest & drag hit area along the entire curve */}
      <path
        d={edgePath}
        fill="none"
        stroke="transparent"
        strokeWidth={18}
        className="react-flow__edge-interaction cursor-pointer active:cursor-grabbing"
        onMouseEnter={enterHover}
        onMouseLeave={leaveHover}
        onPointerDown={handleDragStart}
      />
      {showPill && (
        <EdgeLabelRenderer>
          <div
            onMouseEnter={enterHover}
            onMouseLeave={leaveHover}
            onPointerDown={handleDragStart}
            onDoubleClick={(e) => {
              e.stopPropagation();
              if (hasOffset) d.onChangeBend?.(id, null);
            }}
            title={pillTooltip}
            style={{
              position: 'absolute',
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: 'all',
              zIndex: isActive ? 45 : 30,
            }}
            className={cn(
              'nodrag nopan inline-flex items-center gap-1 rounded-full border border-[var(--topo-border)] bg-[var(--topo-surface)]/95 px-2 py-0.5 text-[10.5px] font-mono font-medium text-[var(--topo-fg)] shadow-md backdrop-blur-sm transition-all hover:border-blue-500 cursor-pointer active:cursor-grabbing select-none',
              (selected || draggingOffset) && 'border-blue-500 ring-2 ring-blue-500/25',
              latency?.status === 'error' &&
                !d.traceHit &&
                'border-rose-500/45 text-rose-500',
              d.traceHit &&
                'bg-blue-600 text-white border-blue-500 shadow-[0_0_14px_rgba(59,130,246,0.65)]',
            )}
          >
            {isActive && (
              <GripVertical className="h-2.5 w-2.5 text-[var(--topo-fg-muted)] shrink-0 -ml-0.5" />
            )}
            {latency?.status === 'loading' ? (
              <Loader2 className="h-2.5 w-2.5 animate-spin text-blue-500 shrink-0" />
            ) : (
              <span
                className="h-1.5 w-1.5 rounded-full shrink-0"
                style={{ backgroundColor: latencyDotColor }}
              />
            )}
            <span className="whitespace-nowrap tabular-nums">{latencyText}</span>
            {isActive && hasOffset && d.onChangeBend && (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  d.onChangeBend?.(id, null);
                }}
                title="还原连线默认位置"
                className="ml-0.5 inline-flex h-3.5 w-3.5 items-center justify-center rounded-full bg-blue-500/15 text-blue-500 hover:bg-blue-500 hover:text-white"
              >
                <RotateCcw className="h-2.5 w-2.5" />
              </button>
            )}
            {isActive && d.onDelete && (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  d.onDelete?.(id);
                }}
                title="删除连线"
                className="ml-0.5 inline-flex h-3.5 w-3.5 items-center justify-center rounded-full bg-rose-500/15 text-rose-500 hover:bg-rose-500 hover:text-white"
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
