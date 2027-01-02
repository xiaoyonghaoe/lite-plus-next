import {
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  applyNodeChanges,
  useReactFlow,
  type Connection,
  type Edge,
  type MiniMapNodeProps,
  type Node,
  type NodeChange,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  ExternalLink,
  Eye,
  EyeOff,
  GitBranch,
  Globe,
  Layers,
  LayoutGrid,
  Maximize2,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  RefreshCw,
  RotateCcw,
  Route,
  Save,
  Search,
  Send,
  Server,
  Shield,
  Sparkles,
  X,
} from 'lucide-react';
import {
  Component,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ErrorInfo,
  type ReactNode,
} from 'react';
import { Link } from 'react-router-dom';
import { toast } from 'sonner';
import { apiRequest } from '@/api/client';
import {
  useSaveTopologyLayoutMutation,
  useTopologyGraph,
  useTopologyInboundPortCheckMutation,
} from '@/api/endpoints';
import type {
  OutboundItem,
  OutboundProbeNodeResult,
  PingProbeResult,
  RouteGroup,
  RouteGroupInput,
  RouteHitTestResult,
  RouteSourceRef,
  TopologyOperation,
} from '@/api/types';
import {
  applyDraftOverlay,
  autoLayoutWithDagre,
  buildTopologyFlowGraph,
  buildTraceHighlight,
  type ActiveTraceHighlight,
  type EdgeLatencyInfo,
  type IngressNodeData,
  type ServerNodeData,
  type SpawnedCidrIngress,
  type SpawnedGeoIngress,
  type TopologyEdgeData,
  type TopologyViewMode,
} from '@/components/topology/graphBuilder';
import { InspectorDrawer } from '@/components/topology/InspectorDrawer';
import { TOPOLOGY_EDGE_TYPES } from '@/components/topology/TopologyEdge';
import {
  DryRunApplyModal,
  PathSimulatorModal,
  RouteGroupEditorModal,
} from '@/components/topology/TopologyModals';
import { TOPOLOGY_NODE_TYPES } from '@/components/topology/TopologyNodes';
import { Button } from '@/components/ui/button';
import { MultiCombobox, SearchableSelect, type ComboboxOption } from '@/components/ui/combobox';
import {
  buildFirewallSourceOptions,
  formatGeoIpCodeLabel,
  parseFirewallSourceToken,
  splitSourceTokens,
} from '@/lib/firewallSources';
import { LoadingBar } from '@/components/ui/Feedback';
import { Input } from '@/components/ui/input';
import { Pill } from '@/components/ui/Pill';
import { formatApiError } from '@/lib/format';
import { cn } from '@/lib/utils';

function TopologyMiniMapNode({
  id,
  x,
  y,
  width,
  height,
  color,
  selected,
  onClick,
}: MiniMapNodeProps) {
  const accent = color || '#3b82f6';
  const w = Math.max(width, 40);
  const h = Math.max(height, 24);
  const r = 10;

  if (id.startsWith('ingress:')) {
    return (
      <g onClick={(e) => onClick?.(e, id)} style={{ cursor: 'pointer' }}>
        <rect
          x={x}
          y={y}
          width={w}
          height={h}
          rx={r}
          fill="var(--topo-surface)"
          stroke={selected ? '#3b82f6' : accent}
          strokeWidth={selected ? 6 : 4}
        />
        <rect x={x} y={y + 4} width={10} height={Math.max(h - 8, 8)} rx={4} fill={accent} />
        <circle cx={x + 30} cy={y + h / 2} r={11} fill={accent} fillOpacity={0.28} />
        <rect
          x={x + 50}
          y={y + h * 0.28}
          width={Math.max(w - 72, 24)}
          height={10}
          rx={5}
          fill="var(--topo-fg)"
          fillOpacity={0.75}
        />
        <rect
          x={x + 50}
          y={y + h * 0.56}
          width={Math.max((w - 72) * 0.65, 16)}
          height={8}
          rx={4}
          fill={accent}
          fillOpacity={0.65}
        />
      </g>
    );
  }

  if (id.startsWith('rg:')) {
    const headerH = Math.min(44, h * 0.34);
    const bodyH = Math.max(h - headerH - 14, 0);
    const rowCount = Math.min(3, Math.max(1, Math.floor(bodyH / 28)));
    return (
      <g onClick={(e) => onClick?.(e, id)} style={{ cursor: 'pointer' }}>
        <rect
          x={x}
          y={y}
          width={w}
          height={h}
          rx={r}
          fill="var(--topo-surface)"
          stroke={selected ? '#3b82f6' : '#a78bfa'}
          strokeWidth={selected ? 6 : 4}
        />
        <rect
          x={x + 2}
          y={y + 2}
          width={Math.max(w - 4, 10)}
          height={headerH}
          rx={8}
          fill="#a78bfa"
          fillOpacity={0.26}
        />
        <rect
          x={x + 16}
          y={y + headerH * 0.34}
          width={w * 0.52}
          height={11}
          rx={5}
          fill="var(--topo-fg)"
          fillOpacity={0.82}
        />
        {Array.from({ length: rowCount }).map((_, idx) => {
          const ry = y + headerH + 14 + idx * 26;
          if (ry + 12 > y + h - 6) return null;
          return (
            <g key={idx}>
              <rect
                x={x + 16}
                y={ry}
                width={w * 0.56}
                height={10}
                rx={4}
                fill="var(--topo-fg-muted)"
                fillOpacity={0.45}
              />
              <rect
                x={x + w - 50}
                y={ry}
                width={34}
                height={10}
                rx={4}
                fill="#3b82f6"
                fillOpacity={0.55}
              />
            </g>
          );
        })}
      </g>
    );
  }

  if (id.startsWith('extob:')) {
    return (
      <g onClick={(e) => onClick?.(e, id)} style={{ cursor: 'pointer' }}>
        <rect
          x={x}
          y={y}
          width={w}
          height={h}
          rx={r}
          fill="var(--topo-surface)"
          stroke={selected ? '#3b82f6' : '#f472b6'}
          strokeWidth={selected ? 6 : 4}
        />
        <rect
          x={x + w - 10}
          y={y + 4}
          width={10}
          height={Math.max(h - 8, 8)}
          rx={4}
          fill="#f472b6"
        />
        <rect
          x={x + 18}
          y={y + h * 0.28}
          width={Math.max(w - 48, 24)}
          height={11}
          rx={5}
          fill="var(--topo-fg)"
          fillOpacity={0.78}
        />
        <rect
          x={x + 18}
          y={y + h * 0.58}
          width={Math.max((w - 48) * 0.6, 16)}
          height={8}
          rx={4}
          fill="#f472b6"
          fillOpacity={0.6}
        />
      </g>
    );
  }

  // Server card miniature schematic
  const headerH = Math.min(48, h * 0.34);
  const bodyH = Math.max(h - headerH - 16, 0);
  const rowCount = Math.min(4, Math.max(1, Math.floor(bodyH / 32)));
  return (
    <g onClick={(e) => onClick?.(e, id)} style={{ cursor: 'pointer' }}>
      <rect
        x={x}
        y={y}
        width={w}
        height={h}
        rx={r}
        fill="var(--topo-surface)"
        stroke={selected ? '#3b82f6' : accent}
        strokeWidth={selected ? 6 : 4}
      />
      <rect
        x={x + 2}
        y={y + 2}
        width={Math.max(w - 4, 10)}
        height={headerH}
        rx={8}
        fill="var(--topo-surface-2)"
      />
      <circle cx={x + 20} cy={y + headerH / 2 + 1} r={7} fill={accent} />
      <rect
        x={x + 36}
        y={y + headerH * 0.32}
        width={w * 0.44}
        height={12}
        rx={5}
        fill="var(--topo-fg)"
        fillOpacity={0.85}
      />
      <rect
        x={x + w - 58}
        y={y + headerH * 0.32}
        width={42}
        height={12}
        rx={5}
        fill="#f59e0b"
        fillOpacity={0.45}
      />
      {Array.from({ length: rowCount }).map((_, idx) => {
        const ry = y + headerH + 16 + idx * 30;
        if (ry + 12 > y + h - 8) return null;
        return (
          <g key={idx}>
            <circle cx={x + 2} cy={ry + 6} r={5} fill="#22c55e" />
            <rect
              x={x + 18}
              y={ry}
              width={44}
              height={12}
              rx={4}
              fill="#3b82f6"
              fillOpacity={0.4}
            />
            <rect
              x={x + 70}
              y={ry + 1}
              width={Math.max(w - 132, 24)}
              height={10}
              rx={4}
              fill="var(--topo-fg-muted)"
              fillOpacity={0.45}
            />
            <circle cx={x + w - 2} cy={ry + 6} r={5} fill="#3b82f6" />
          </g>
        );
      })}
    </g>
  );
}

function parseServerSourceHandle(handle?: string | null): RouteSourceRef | null {
  if (!handle || !handle.startsWith('out:')) return null;
  const raw = handle.slice(4);
  if (raw.includes('::')) {
    const [inboundId, vid] = raw.split('::');
    if (!inboundId || !vid) return null;
    return { inbound_id: inboundId, virtual_inbound_id: Number(vid) };
  }
  return { inbound_id: raw, virtual_inbound_id: null };
}

function parseServerTargetHandle(
  handle?: string | null,
):
  | { kind: 'inbound'; inboundId: string; virtualInboundId: number | null }
  | { kind: 'manual'; ruleId: string }
  | null {
  if (!handle || !handle.startsWith('in:')) return null;
  const raw = handle.slice(3);
  if (raw.startsWith('manual:')) {
    return { kind: 'manual', ruleId: raw.slice(7) };
  }
  if (raw.includes('::')) {
    const [inboundId, vid] = raw.split('::');
    if (!inboundId || !vid) return null;
    return { kind: 'inbound', inboundId, virtualInboundId: Number(vid) };
  }
  return { kind: 'inbound', inboundId: raw, virtualInboundId: null };
}

function TopologyCanvasInner() {
  const { fitView, getViewport } = useReactFlow();
  const { data: baseSnapshot, isLoading, error, refetch, isFetching } = useTopologyGraph('default');
  const saveLayoutMut = useSaveTopologyLayoutMutation();
  const { mutateAsync: checkInboundPort } = useTopologyInboundPortCheckMutation();

  const [viewMode, setViewMode] = useState<TopologyViewMode>('all');
  const [paletteOpen, setPaletteOpen] = useState(true);
  const [showIp, setShowIp] = useState(true);
  const showIpRef = useRef(showIp);
  showIpRef.current = showIp;
  const [ingressRuleTokens, setIngressRuleTokens] = useState<string[]>([]);
  const [ingressPendingQuery, setIngressPendingQuery] = useState('');
  const [customIpLabel, setCustomIpLabel] = useState('');
  const [spawnedGeoIngresses, setSpawnedGeoIngresses] = useState<SpawnedGeoIngress[]>([]);
  const [spawnedCidrIngresses, setSpawnedCidrIngresses] = useState<SpawnedCidrIngress[]>([]);

  // Staged batch operations (applied safely via Dry-Run -> Commit)
  const [stagedOps, setStagedOps] = useState<TopologyOperation[]>([]);

  // Positions, per-edge fine-tuning offsets, live edge latencies & hidden servers
  const [positions, setPositions] = useState<Record<string, { x: number; y: number }>>({});
  const [edgeOffsets, setEdgeOffsets] = useState<Record<string, { dx: number; dy: number }>>({});
  const [edgeLatencies, setEdgeLatencies] = useState<Record<string, EdgeLatencyInfo>>({});
  const autoProbedRef = useRef<Set<string>>(new Set());
  const probingRef = useRef<Set<string>>(new Set());
  const [savedHiddenServers, setSavedHiddenServers] = useState<string[]>([]);
  const [hiddenServerUuids, setHiddenServerUuids] = useState<string[]>([]);
  const [selectedHiddenServer, setSelectedHiddenServer] = useState<string>('');
  const positionsRef = useRef(positions);
  positionsRef.current = positions;
  const edgeOffsetsRef = useRef(edgeOffsets);
  edgeOffsetsRef.current = edgeOffsets;
  const savedHiddenServersRef = useRef(savedHiddenServers);
  savedHiddenServersRef.current = savedHiddenServers;
  const layoutHydratedRef = useRef(false);
  const saveTimerRef = useRef<number | null>(null);

  // Selection & Modals & Trace
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [simOpen, setSimOpen] = useState(false);
  const [applyOpen, setApplyOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<{
    open: boolean;
    group: RouteGroup | null;
    isGlobalBaseDefault?: boolean;
  }>({ open: false, group: null });
  const [trace, setTrace] = useState<ActiveTraceHighlight | null>(null);

  // Hydrate saved positions & custom edge bend offsets once snapshot arrives
  useEffect(() => {
    if (!baseSnapshot || layoutHydratedRef.current) return;
    layoutHydratedRef.current = true;
    const saved = baseSnapshot.layout?.positions ?? {};
    if (Object.keys(saved).length > 0) {
      setPositions(saved);
    }
    const rawOffsets = baseSnapshot.layout?.ui_prefs?.edge_offsets;
    if (rawOffsets && typeof rawOffsets === 'object') {
      setEdgeOffsets(rawOffsets as Record<string, { dx: number; dy: number }>);
    }
    const rawHidden = baseSnapshot.layout?.ui_prefs?.hidden_servers;
    if (Array.isArray(rawHidden)) {
      const cleaned = rawHidden.filter((x): x is string => typeof x === 'string');
      setSavedHiddenServers(cleaned);
      setHiddenServerUuids(cleaned);
    }
    const rawShowIp = baseSnapshot.layout?.ui_prefs?.show_ip;
    if (typeof rawShowIp === 'boolean') {
      setShowIp(rawShowIp);
      showIpRef.current = rawShowIp;
    }
  }, [baseSnapshot]);

  const effectiveSnapshot = useMemo(() => {
    if (!baseSnapshot) return null;
    return applyDraftOverlay(baseSnapshot, stagedOps);
  }, [baseSnapshot, stagedOps]);

  const stageOperation = useCallback((op: TopologyOperation, toastMsg?: string) => {
    setStagedOps((prev) => [...prev, op]);
    if (toastMsg) toast.info(toastMsg);
  }, []);

  const saveLayoutMutateRef = useRef(saveLayoutMut.mutate);
  saveLayoutMutateRef.current = saveLayoutMut.mutate;
  const getViewportRef = useRef(getViewport);
  getViewportRef.current = getViewport;

  const persistLayoutDebounced = useCallback(
    (
      nextPos: Record<string, { x: number; y: number }>,
      nextEdgeOffsets: Record<string, { dx: number; dy: number }>,
      nextHiddenServers?: string[],
      nextShowIp?: boolean,
    ) => {
      // Only persist savedHiddenServers unless explicitly committing hidden servers
      const hidden = nextHiddenServers ?? savedHiddenServersRef.current;
      const ipVisible = nextShowIp ?? showIpRef.current;
      if (saveTimerRef.current) window.clearTimeout(saveTimerRef.current);
      saveTimerRef.current = window.setTimeout(() => {
        const vp = getViewportRef.current();
        saveLayoutMutateRef.current({
          view_key: 'default',
          viewport: { x: vp.x, y: vp.y, zoom: vp.zoom },
          positions: nextPos,
          ui_prefs: {
            edge_offsets: nextEdgeOffsets,
            hidden_servers: hidden,
            show_ip: ipVisible,
          },
        });
      }, 650);
    },
    [],
  );

  const handleToggleShowIp = useCallback(() => {
    setShowIp((prev) => {
      const next = !prev;
      showIpRef.current = next;
      persistLayoutDebounced(positionsRef.current, edgeOffsetsRef.current, undefined, next);
      return next;
    });
  }, [persistLayoutDebounced]);

  const commitHiddenServersNow = useCallback((nextHidden: string[], showToast = true) => {
    if (saveTimerRef.current) window.clearTimeout(saveTimerRef.current);
    const vp = getViewportRef.current();
    setSavedHiddenServers(nextHidden);
    savedHiddenServersRef.current = nextHidden;
    saveLayoutMutateRef.current(
      {
        view_key: 'default',
        viewport: { x: vp.x, y: vp.y, zoom: vp.zoom },
        positions: positionsRef.current,
        ui_prefs: {
          edge_offsets: edgeOffsetsRef.current,
          hidden_servers: nextHidden,
          show_ip: showIpRef.current,
        },
      },
      {
        onSuccess: () => {
          if (showToast) toast.success('已保存画布节点展示变更');
        },
        onError: (err) => {
          toast.error(`保存画布失败：${formatApiError(err)}`);
        },
      },
    );
  }, []);

  const handleHideServer = useCallback(
    (serverUuid: string) => {
      const srv = effectiveSnapshot?.servers.find((s) => s.uuid === serverUuid);
      const nodeId = `srv:${serverUuid}`;
      const connectedEdges = edgesRef.current.filter(
        (e) => e.source === nodeId || e.target === nodeId,
      );
      if (connectedEdges.length > 0) {
        toast.error(
          `无法移除「${srv?.name ?? serverUuid}」：该机器仍有 ${connectedEdges.length} 条连线引用，请先删除所有相关连线后再移除`,
        );
        return;
      }
      setHiddenServerUuids((prev) => (prev.includes(serverUuid) ? prev : [...prev, serverUuid]));
      if (selectedNodeId === nodeId) setSelectedNodeId(null);
      toast.info(
        `已暂存隐藏「${srv?.name ?? serverUuid}」（点击顶部「保存画布变更」生效，刷新或撤销草稿可还原）`,
      );
    },
    [effectiveSnapshot, selectedNodeId],
  );

  const handleRestoreServer = useCallback(
    (serverUuid: string) => {
      if (!serverUuid) return;
      const srv = effectiveSnapshot?.servers.find((s) => s.uuid === serverUuid);
      setHiddenServerUuids((prev) => prev.filter((id) => id !== serverUuid));
      setSelectedHiddenServer('');
      toast.info(`已暂存将「${srv?.name ?? serverUuid}」添加到画布（点击顶部保存生效）`);
    },
    [effectiveSnapshot],
  );

  const handleRestoreAllServers = useCallback(() => {
    setHiddenServerUuids([]);
    setSelectedHiddenServer('');
    toast.info('已暂存恢复显示全部服务器节点（点击顶部保存生效）');
  }, []);

  const handleChangeEdgeBend = useCallback(
    (edgeId: string, next: { dx: number; dy: number } | null) => {
      setEdgeOffsets((prev) => {
        const updated = { ...prev };
        if (next === null) {
          delete updated[edgeId];
        } else {
          updated[edgeId] = next;
        }
        persistLayoutDebounced(positionsRef.current, updated);
        return updated;
      });
    },
    [persistLayoutDebounced],
  );

  // Edge deletion mapped cleanly to staged TopologyOperations
  const handleDeleteEdgeByObject = useCallback(
    (edge: Edge) => {
      if (!effectiveSnapshot) return;
      const d = edge.data as TopologyEdgeData | undefined;
      const meta = (d?.meta ?? {}) as Record<string, unknown>;
      const kind = String(meta.kind ?? '');

      if (kind === 'public' && typeof meta.inboundId === 'string') {
        stageOperation(
          { kind: 'set_inbound_firewall', inbound_id: meta.inboundId, firewall_public: false },
          '已暂存关闭公网全网放行',
        );
      } else if (kind === 'geo' && typeof meta.inboundId === 'string') {
        const inb = effectiveSnapshot.inbounds.find((i) => i.id === meta.inboundId);
        if (!inb) return;
        const nextGeo = (inb.firewall_geo_rules ?? []).filter(
          (r) => !(r.mode === meta.mode && r.code === meta.code),
        );
        stageOperation(
          {
            kind: 'set_inbound_firewall',
            inbound_id: inb.id,
            firewall_geo_rules: nextGeo,
          },
          `已暂存移除 GeoIP 防火墙入口 (${meta.mode === 'exclude' ? '!' : ''}${String(meta.code)})`,
        );
      } else if (kind === 'external_inbound' && typeof meta.inboundId === 'string') {
        const inb = effectiveSnapshot.inbounds.find((i) => i.id === meta.inboundId);
        if (!inb) return;
        const nextExt = (inb.firewall_allow_external_inbounds ?? []).filter(
          (id) => id !== meta.externalInboundId,
        );
        stageOperation(
          {
            kind: 'set_inbound_firewall',
            inbound_id: inb.id,
            firewall_allow_external_inbounds: nextExt,
          },
          '已暂存移除外部入站白名单放行',
        );
      } else if (kind === 'manual' && typeof meta.ruleId === 'string') {
        const ruleId = meta.ruleId;
        if (ruleId.startsWith('draft-fw-')) {
          setStagedOps((prev) =>
            prev.filter((op) => !(op.kind === 'create_manual_fw_rule' && op.rule_id === ruleId)),
          );
          toast.info('已取消暂存的 IP 放行规则');
        } else {
          stageOperation(
            { kind: 'delete_manual_fw_rule', rule_id: ruleId },
            '已暂存删除非托管宿主机端口规则',
          );
        }
      } else if (kind === 'route_group_binding' && meta.source) {
        stageOperation(
          {
            kind: 'bind_route_group',
            source: meta.source as RouteSourceRef,
            group_id: '',
          },
          '已暂存解除入站路由绑定',
        );
      } else if (kind === 'direct_binding' && meta.source) {
        const ops: TopologyOperation[] = [
          {
            kind: 'bind_route_group',
            source: meta.source as RouteSourceRef,
            group_id: '',
          },
        ];
        if (typeof meta.outboundId === 'string' && typeof meta.relayNodeUuid === 'string') {
          ops.push({
            kind: 'unlink_outbound_firewall',
            outbound_id: meta.outboundId,
            relay_node_uuid: meta.relayNodeUuid,
          });
        }
        setStagedOps((prev) => [...prev, ...ops]);
        toast.info('已暂存解除中转直通连线与落地机自动白名单');
      } else if (kind === 'outbound_link' && typeof meta.outboundId === 'string') {
        stageOperation(
          {
            kind: 'unlink_outbound_firewall',
            outbound_id: meta.outboundId,
            relay_node_uuid: typeof meta.relayNodeUuid === 'string' ? meta.relayNodeUuid : undefined,
          },
          '已暂存解除落地机自动防火墙白名单联动',
        );
      } else if (kind === 'outbound_chain' && typeof meta.outboundId === 'string') {
        stageOperation(
          { kind: 'set_outbound_chain', outbound_id: meta.outboundId, via_outbound_id: '' },
          '已暂存解除链式代理 (via_outbound)',
        );
      } else if (
        (kind === 'group_rule' || kind === 'failover' || kind === 'group_final') &&
        typeof meta.groupId === 'string'
      ) {
        const grp = effectiveSnapshot.route_groups.find((g) => g.id === meta.groupId);
        if (!grp) return;
        const nextRules = grp.rules.map((r) => {
          if (kind === 'group_rule' && r.id === meta.ruleId) {
            return { ...r, target_outbound_tag: 'direct' };
          }
          if (kind === 'failover' && r.id === meta.ruleId) {
            return { ...r, failover_policy: 'none' as const, backup_outbound_tag: undefined };
          }
          return r;
        });
        stageOperation(
          {
            kind: 'upsert_route_group',
            group_id: grp.id,
            route_group: {
              name: grp.name,
              description: grp.description,
              inherit_global_base: grp.inherit_global_base,
              final_outbound_tag: kind === 'group_final' ? 'direct' : grp.final_outbound_tag,
              is_global_base: grp.is_global_base,
              rules: nextRules,
            },
          },
          '已暂存移除分流规则目标连线（重置为 direct）',
        );
      }
      if (selectedEdgeId === edge.id) setSelectedEdgeId(null);
    },
    [effectiveSnapshot, selectedEdgeId, stageOperation],
  );

  // Build React Flow graph from effectiveSnapshot
  const edgesRef = useRef<Edge[]>([]);

  const handleDeleteEdgeById = useCallback(
    (edgeId: string) => {
      const targetEdge = edgesRef.current.find((e) => e.id === edgeId);
      if (targetEdge) handleDeleteEdgeByObject(targetEdge);
    },
    [handleDeleteEdgeByObject],
  );

  const handleMoveRule = useCallback(
    (groupId: string, idx: number, dir: -1 | 1) => {
      if (!effectiveSnapshot) return;
      const grp = effectiveSnapshot.route_groups.find((g) => g.id === groupId);
      if (!grp) return;
      const targetIdx = idx + dir;
      if (targetIdx < 0 || targetIdx >= grp.rules.length) return;
      const next = [...grp.rules];
      const [moved] = next.splice(idx, 1);
      if (!moved) return;
      next.splice(targetIdx, 0, moved);
      const renumbered = next.map((r, i) => ({ ...r, priority: (i + 1) * 10 }));
      stageOperation(
        {
          kind: 'upsert_route_group',
          group_id: grp.id,
          route_group: {
            name: grp.name,
            description: grp.description,
            inherit_global_base: grp.inherit_global_base,
            final_outbound_tag: grp.final_outbound_tag,
            is_global_base: grp.is_global_base,
            rules: renumbered,
          },
        },
        `已暂存调整「${grp.name}」规则优先级`,
      );
    },
    [effectiveSnapshot, stageOperation],
  );

  const handleDeleteRule = useCallback(
    (groupId: string, ruleId: string) => {
      if (!effectiveSnapshot) return;
      const grp = effectiveSnapshot.route_groups.find((g) => g.id === groupId);
      if (!grp) return;
      const next = grp.rules.filter((r) => r.id !== ruleId);
      stageOperation(
        {
          kind: 'upsert_route_group',
          group_id: grp.id,
          route_group: {
            name: grp.name,
            description: grp.description,
            inherit_global_base: grp.inherit_global_base,
            final_outbound_tag: grp.final_outbound_tag,
            is_global_base: grp.is_global_base,
            rules: next,
          },
        },
        '已暂存删除分流规则',
      );
    },
    [effectiveSnapshot, stageOperation],
  );

  const handleDeleteGroup = useCallback(
    (groupId: string) => {
      stageOperation({ kind: 'delete_route_group', group_id: groupId }, '已暂存删除分流开关板');
      if (selectedNodeId === `rg:${groupId}`) setSelectedNodeId(null);
    },
    [selectedNodeId, stageOperation],
  );

  const handleEditGroup = useCallback((group: RouteGroup) => {
    setEditingGroup({ open: true, group });
  }, []);

  const handleRemoveGeoIngress = useCallback(
    (id: string) => {
      if (id.startsWith('ingress:cidr:')) {
        const cidr = id.slice('ingress:cidr:'.length);
        setSpawnedCidrIngresses((prev) => prev.filter((x) => x.id !== id));
        if (!effectiveSnapshot) return;
        const matching = effectiveSnapshot.manual_firewall_rules.filter((r) => r.source === cidr);
        const draftIds = new Set(matching.filter((r) => r.id.startsWith('draft-fw-')).map((r) => r.id));
        const persistedOps: TopologyOperation[] = matching
          .filter((r) => !r.id.startsWith('draft-fw-'))
          .map((r) => ({ kind: 'delete_manual_fw_rule', rule_id: r.id }));
        if (draftIds.size > 0 || persistedOps.length > 0) {
          setStagedOps((prev) => [
            ...prev.filter(
              (op) => !(op.kind === 'create_manual_fw_rule' && op.rule_id && draftIds.has(op.rule_id)),
            ),
            ...persistedOps,
          ]);
          toast.info(`已暂存移除 IP 规则 ${cidr} 的全部关联放行`);
        }
        return;
      }
      // Remove legacy spawned GeoIP card and unlink any draft geo rules pointing from it
      setSpawnedGeoIngresses((prev) => prev.filter((x) => x.id !== id));
      if (!effectiveSnapshot || !id.startsWith('ingress:geo:')) return;
      const parts = id.split(':');
      const mode = parts[2] as 'include' | 'exclude';
      const code = parts[3];
      const ops: TopologyOperation[] = [];
      for (const inb of effectiveSnapshot.inbounds) {
        if ((inb.firewall_geo_rules ?? []).some((r) => r.mode === mode && r.code === code)) {
          ops.push({
            kind: 'set_inbound_firewall',
            inbound_id: inb.id,
            firewall_geo_rules: (inb.firewall_geo_rules ?? []).filter(
              (r) => !(r.mode === mode && r.code === code),
            ),
          });
        }
      }
      if (ops.length > 0) {
        setStagedOps((prev) => [...prev, ...ops]);
        toast.info(`已暂存移除 ${mode === 'exclude' ? '!' : ''}geoip:${code} 的全部关联放行`);
      }
    },
    [effectiveSnapshot],
  );

  const handleProbeEdgeLatency = useCallback(
    async (edgeId: string, silent = false) => {
      const snap = effectiveSnapshot;
      const edge = edgesRef.current.find((e) => e.id === edgeId);
      if (!snap || !edge) return;
      const edgeData = edge.data as TopologyEdgeData | undefined;
      if (edgeData?.hideLatency) return;
      if (probingRef.current.has(edgeId)) return;
      probingRef.current.add(edgeId);

      setEdgeLatencies((prev) => ({
        ...prev,
        [edgeId]: {
          status: 'loading',
          rttMs: prev[edgeId]?.rttMs ?? null,
          detail: prev[edgeId]?.detail,
        },
      }));

      const meta = ((edge.data as TopologyEdgeData | undefined)?.meta ?? {}) as Record<
        string,
        unknown
      >;
      const kind = String(meta.kind ?? '');

      const formatHostPort = (host: string, port: number | string) => {
        const clean = host.trim();
        if (!clean) return '';
        return clean.includes(':') && !clean.startsWith('[')
          ? `[${clean}]:${port}`
          : `${clean}:${port}`;
      };

      const runInboundPortCheck = async (nodeUuid: string, inboundId: string, port: number) => {
        const res = await checkInboundPort({
          node_uuid: nodeUuid,
          inbound_id: inboundId,
        });
        if (!res.ok) {
          return {
            status: 'error' as const,
            rttMs: null,
            detail: res.error || `本地端口探测失败 (:${port})`,
          };
        }
        return {
          status: 'ok' as const,
          rttMs: res.avg_rtt_ms,
          detail: `TCP ${Math.round(res.avg_rtt_ms)} ms (127.0.0.1:${port})`,
        };
      };

      const runTcpPing = async (nodeUuid: string, target: string) => {
        const res = await apiRequest<PingProbeResult>('/api/v1/monitor/ping', {
          method: 'POST',
          body: {
            node_uuid: nodeUuid,
            target,
            mode: 'tcping',
            count: 2,
            timeout_sec: 3,
          },
        });
        if (!res.ok) {
          return {
            status: 'error' as const,
            rttMs: null,
            detail: res.error || `TCP 探测失败 (${target})`,
          };
        }
        return {
          status: 'ok' as const,
          rttMs: res.avg_rtt_ms,
          detail: `TCP ${Math.round(res.avg_rtt_ms)} ms (${target})`,
        };
      };

      const runInboundProbe = async (inboundId: string, nodeUuid: string) => {
        const draft = await apiRequest<Partial<OutboundItem>>('/api/v1/outbounds/from-inbound', {
          method: 'POST',
          body: { inbound_id: inboundId },
        });
        const probe = await apiRequest<{ results: OutboundProbeNodeResult[] }>(
          '/api/v1/outbounds/probe',
          {
            method: 'POST',
            body: { draft, node_uuids: [nodeUuid] },
          },
        );
        const first = probe.results[0];
        if (!first || !first.ok) {
          return {
            status: 'error' as const,
            rttMs: null,
            detail: first?.error_detail || first?.error_category || '入站探测不可达',
          };
        }
        const rtt =
          typeof first.tcp_rtt_ms === 'number'
            ? first.tcp_rtt_ms
            : typeof first.http_rtt_ms === 'number'
              ? first.http_rtt_ms
              : null;
        return {
          status: 'ok' as const,
          rttMs: rtt,
          detail:
            typeof first.http_rtt_ms === 'number' && typeof first.tcp_rtt_ms === 'number'
              ? `TCP ${Math.round(first.tcp_rtt_ms)} ms · HTTP ${Math.round(first.http_rtt_ms)} ms`
              : `探测正常 (${rtt !== null ? `${Math.round(rtt)} ms` : 'ok'})`,
        };
      };

      try {
        let nextInfo: EdgeLatencyInfo;

        // 1. Outbound / Routing / Linkage / Failover / Chain edges
        if (
          kind === 'direct_binding' ||
          kind === 'group_rule' ||
          kind === 'group_final' ||
          kind === 'failover' ||
          kind === 'outbound_link' ||
          kind === 'outbound_chain'
        ) {
          const outboundId = typeof meta.outboundId === 'string' ? meta.outboundId : '';
          const ob = snap.outbounds.find((o) => o.id === outboundId);
          let relayNodeUuid =
            typeof meta.relayNodeUuid === 'string' ? meta.relayNodeUuid : '';
          if (!relayNodeUuid && typeof meta.groupId === 'string') {
            const grp = snap.route_groups.find((g) => g.id === meta.groupId);
            const bInb = snap.inbounds.find((i) => i.id === grp?.bindings[0]?.inbound_id);
            if (bInb?.node_uuid) relayNodeUuid = bInb.node_uuid;
          }
          if (!relayNodeUuid && ob?.node_uuids?.[0]) {
            relayNodeUuid = ob.node_uuids[0];
          }
          if (!relayNodeUuid) {
            const landingNode = ob?.source_inbound_id
              ? snap.inbounds.find((i) => i.id === ob.source_inbound_id)?.node_uuid
              : undefined;
            relayNodeUuid =
              snap.servers.find((s) => s.online && s.uuid !== landingNode)?.uuid ??
              snap.servers.find((s) => s.online)?.uuid ??
              '';
          }

          if (!ob) {
            nextInfo = { status: 'error', rttMs: null, detail: '未找到关联出站' };
          } else if (!relayNodeUuid) {
            nextInfo = { status: 'error', rttMs: null, detail: '无在线节点可执行延迟探测' };
          } else if (!ob.id.startsWith('draft-')) {
            const probe = await apiRequest<{ results: OutboundProbeNodeResult[] }>(
              '/api/v1/outbounds/probe',
              {
                method: 'POST',
                body: { outbound_id: ob.id, node_uuids: [relayNodeUuid] },
              },
            );
            const first = probe.results[0];
            if (!first || !first.ok) {
              nextInfo = {
                status: 'error',
                rttMs: null,
                detail: first?.error_detail || first?.error_category || `出站 ${ob.tag} 不可达`,
              };
            } else {
              const rtt =
                typeof first.tcp_rtt_ms === 'number'
                  ? first.tcp_rtt_ms
                  : typeof first.http_rtt_ms === 'number'
                    ? first.http_rtt_ms
                    : null;
              const detailParts: string[] = [];
              if (typeof first.tcp_rtt_ms === 'number') {
                detailParts.push(`TCP ${Math.round(first.tcp_rtt_ms)} ms`);
              }
              if (typeof first.http_rtt_ms === 'number') {
                detailParts.push(`HTTP ${Math.round(first.http_rtt_ms)} ms`);
              }
              nextInfo = {
                status: 'ok',
                rttMs: rtt,
                detail: `${ob.tag} · ${detailParts.join(' · ') || '已连通'}`,
              };
            }
          } else {
            // Unsaved draft outbound: TCP ping target address:port from relay node
            const target = formatHostPort(ob.address, ob.port);
            if (!target) {
              nextInfo = { status: 'error', rttMs: null, detail: '目标地址为空，请先保存下发后再测' };
            } else {
              nextInfo = await runTcpPing(relayNodeUuid, target);
            }
          }
        }
        // 2. Inbound -> RouteGroup local binding edge
        else if (kind === 'route_group_binding') {
          const src = meta.source as RouteSourceRef | undefined;
          const inb = src ? snap.inbounds.find((i) => i.id === src.inbound_id) : undefined;
          const srv = inb ? snap.servers.find((s) => s.uuid === inb.node_uuid) : undefined;
          if (!inb || !srv || !srv.online) {
            nextInfo = { status: 'error', rttMs: null, detail: '所属节点离线' };
          } else if (inb.protocol === 'hysteria2' || inb.protocol === 'tuic') {
            nextInfo = { status: 'ok', rttMs: 0.5, detail: '节点内部路由分发 (<1 ms)' };
          } else {
            nextInfo = await runInboundPortCheck(srv.uuid, inb.id, inb.port);
          }
        }
        // 3. Firewall Ingress edges (All / CIDR / Geo / External / Manual)
        else {
          const inboundId = typeof meta.inboundId === 'string' ? meta.inboundId : '';
          const inb = inboundId ? snap.inbounds.find((i) => i.id === inboundId) : undefined;
          const manualRule =
            typeof meta.ruleId === 'string'
              ? snap.manual_firewall_rules.find((r) => r.id === meta.ruleId)
              : undefined;
          const targetNodeUuid = inb?.node_uuid || manualRule?.node_uuid || '';
          const targetSrv = snap.servers.find((s) => s.uuid === targetNodeUuid);
          const port = inb?.port ?? (manualRule ? Number(manualRule.port) : 0);
          const proto = (inb?.protocol || manualRule?.protocol || 'tcp').toLowerCase();

          if (!targetSrv || !port) {
            nextInfo = { status: 'error', rttMs: null, detail: '未找到目标端口' };
          } else {
            const peerNode =
              kind === 'public'
                ? snap.servers.find((s) => s.online && s.uuid !== targetSrv.uuid)
                : undefined;
            const probeNode =
              peerNode ??
              (targetSrv.online ? targetSrv : snap.servers.find((s) => s.online));
            if (!probeNode) {
              nextInfo = { status: 'error', rttMs: null, detail: '目标节点离线' };
            } else if ((proto === 'hysteria2' || proto === 'tuic' || proto === 'udp') && inb) {
              nextInfo = await runInboundProbe(inb.id, probeNode.uuid);
            } else {
              const host = targetSrv.ipv4 || targetSrv.ipv6 || '';
              const target = formatHostPort(host, port);
              if (!target) {
                if (inb && probeNode.uuid === targetSrv.uuid) {
                  nextInfo = await runInboundPortCheck(targetSrv.uuid, inb.id, inb.port);
                } else {
                  nextInfo = { status: 'error', rttMs: null, detail: '节点尚未上报公网 IP' };
                }
              } else {
                nextInfo = await runTcpPing(probeNode.uuid, target);
              }
            }
          }
        }

        setEdgeLatencies((prev) => ({ ...prev, [edgeId]: nextInfo }));
        if (!silent) {
          if (nextInfo.status === 'ok' && nextInfo.rttMs !== null) {
            toast.success(
              `延迟测试完成：${nextInfo.rttMs < 1 ? '<1' : `${Math.round(nextInfo.rttMs)}`}`,
            );
          } else {
            toast.error(nextInfo.detail || '延迟测试失败');
          }
        }
      } catch (err) {
        const msg = formatApiError(err);
        setEdgeLatencies((prev) => ({
          ...prev,
          [edgeId]: { status: 'error', rttMs: null, detail: msg },
        }));
        if (!silent) {
          toast.error(`延迟测试失败：${msg}`);
        }
      } finally {
        probingRef.current.delete(edgeId);
      }
    },
    [effectiveSnapshot, checkInboundPort],
  );

  const graphCallbacksRef = useRef({
    onDeleteEdge: handleDeleteEdgeById,
    onChangeEdgeBend: handleChangeEdgeBend,
    onProbeEdgeLatency: (edgeId: string) => void handleProbeEdgeLatency(edgeId, false),
    onSelectEdge: (edgeId: string) => {
      setSelectedEdgeId(edgeId);
      setSelectedNodeId(null);
    },
    onRemoveGeoIngress: handleRemoveGeoIngress,
    onHideServer: handleHideServer,
    onMoveRule: handleMoveRule,
    onDeleteRule: handleDeleteRule,
    onDeleteGroup: handleDeleteGroup,
    onEditGroup: handleEditGroup,
  });
  graphCallbacksRef.current = {
    onDeleteEdge: handleDeleteEdgeById,
    onChangeEdgeBend: handleChangeEdgeBend,
    onProbeEdgeLatency: (edgeId: string) => void handleProbeEdgeLatency(edgeId, false),
    onSelectEdge: (edgeId: string) => {
      setSelectedEdgeId(edgeId);
      setSelectedNodeId(null);
    },
    onRemoveGeoIngress: handleRemoveGeoIngress,
    onHideServer: handleHideServer,
    onMoveRule: handleMoveRule,
    onDeleteRule: handleDeleteRule,
    onDeleteGroup: handleDeleteGroup,
    onEditGroup: handleEditGroup,
  };

  const stableGraphCallbacks = useMemo(
    () => ({
      onDeleteEdge: (edgeId: string) => graphCallbacksRef.current.onDeleteEdge(edgeId),
      onChangeEdgeBend: (edgeId: string, next: { dx: number; dy: number } | null) =>
        graphCallbacksRef.current.onChangeEdgeBend(edgeId, next),
      onProbeEdgeLatency: (edgeId: string) =>
        graphCallbacksRef.current.onProbeEdgeLatency(edgeId),
      onSelectEdge: (edgeId: string) => graphCallbacksRef.current.onSelectEdge(edgeId),
      onRemoveGeoIngress: (id: string) => graphCallbacksRef.current.onRemoveGeoIngress(id),
      onHideServer: (uuid: string) => graphCallbacksRef.current.onHideServer(uuid),
      onMoveRule: (groupId: string, idx: number, dir: -1 | 1) =>
        graphCallbacksRef.current.onMoveRule(groupId, idx, dir),
      onDeleteRule: (groupId: string, ruleId: string) =>
        graphCallbacksRef.current.onDeleteRule(groupId, ruleId),
      onDeleteGroup: (groupId: string) => graphCallbacksRef.current.onDeleteGroup(groupId),
      onEditGroup: (group: RouteGroup) => graphCallbacksRef.current.onEditGroup(group),
    }),
    [],
  );

  const hiddenServerSet = useMemo(() => new Set(hiddenServerUuids), [hiddenServerUuids]);

  const computedGraph = useMemo(() => {
    if (!effectiveSnapshot) return { nodes: [] as Node[], edges: [] as Edge[] };
    return buildTopologyFlowGraph({
      snapshot: effectiveSnapshot,
      spawnedGeoIngresses,
      spawnedCidrIngresses,
      viewMode,
      trace,
      savedPositions: positions,
      edgeOffsets,
      edgeLatencies,
      selectedEdgeId,
      showIp,
      hiddenServerUuids: hiddenServerSet,
      callbacks: stableGraphCallbacks,
    });
  }, [
    effectiveSnapshot,
    spawnedGeoIngresses,
    spawnedCidrIngresses,
    viewMode,
    trace,
    positions,
    edgeOffsets,
    edgeLatencies,
    selectedEdgeId,
    showIp,
    hiddenServerSet,
    stableGraphCallbacks,
  ]);

  edgesRef.current = computedGraph.edges;
  const edgeIdListKey = useMemo(
    () =>
      computedGraph.edges
        .filter((e) => !(e.data as TopologyEdgeData | undefined)?.hideLatency)
        .map((e) => e.id)
        .join('|'),
    [computedGraph.edges],
  );

  // Auto-probe latency once for newly displayed edges (bounded concurrency = 4)
  const probeEdgeLatencyRef = useRef(handleProbeEdgeLatency);
  probeEdgeLatencyRef.current = handleProbeEdgeLatency;
  useEffect(() => {
    if (!edgeIdListKey) return;
    const pendingIds = edgeIdListKey
      .split('|')
      .filter((id) => id && !autoProbedRef.current.has(id));
    if (pendingIds.length === 0) return;

    let cancelled = false;
    const queue = [...pendingIds];
    const worker = async () => {
      while (!cancelled && queue.length > 0) {
        const nextId = queue.shift();
        if (nextId && !autoProbedRef.current.has(nextId)) {
          autoProbedRef.current.add(nextId);
          await probeEdgeLatencyRef.current(nextId, true);
        }
      }
    };
    const concurrency = Math.min(4, queue.length);
    for (let i = 0; i < concurrency; i++) {
      void worker();
    }
    return () => {
      cancelled = true;
    };
  }, [edgeIdListKey]);

  // Auto-run Dagre layout the very first time if backend had no saved positions
  const didAutoLayoutRef = useRef(false);
  useEffect(() => {
    if (!baseSnapshot || didAutoLayoutRef.current || computedGraph.nodes.length === 0) return;
    didAutoLayoutRef.current = true;
    const savedCount = Object.keys(baseSnapshot.layout?.positions ?? {}).length;
    if (savedCount === 0) {
      const laidOut = autoLayoutWithDagre(computedGraph.nodes, computedGraph.edges);
      setPositions(laidOut);
      window.setTimeout(() => void fitView({ padding: 0.16, duration: 250 }), 60);
    }
  }, [baseSnapshot, computedGraph.nodes, computedGraph.edges, fitView]);

  const [rfNodes, setRfNodes] = useState<Node[]>([]);
  useEffect(() => {
    setRfNodes(computedGraph.nodes);
  }, [computedGraph.nodes]);
  edgesRef.current = computedGraph.edges;

  const onNodesChange = useCallback((changes: NodeChange[]) => {
    setRfNodes((nds) => applyNodeChanges(changes, nds));
  }, []);

  const onNodeDragStop = useCallback(
    (_evt: unknown, node: Node) => {
      setPositions((prev) => {
        const next = {
          ...prev,
          [node.id]: { x: Math.round(node.position.x), y: Math.round(node.position.y) },
        };
        persistLayoutDebounced(next, edgeOffsetsRef.current);
        return next;
      });
    },
    [persistLayoutDebounced],
  );

  // Smart Drag-to-Connect Handler
  const handleConnect = useCallback(
    (conn: Connection) => {
      if (!effectiveSnapshot || !conn.source || !conn.target) return;
      const { source, sourceHandle, target, targetHandle } = conn;

      // 1. Left Ingress -> Server Inbound Firewall Allow
      if (source.startsWith('ingress:') && target.startsWith('srv:')) {
        const parsedTarget = parseServerTargetHandle(targetHandle);
        if (!parsedTarget || parsedTarget.kind !== 'inbound') {
          toast.error('请拖线至服务器卡片左侧的「入站插槽」圆点');
          return;
        }
        const inb = effectiveSnapshot.inbounds.find((i) => i.id === parsedTarget.inboundId);
        const srv = effectiveSnapshot.servers.find((s) => s.uuid === inb?.node_uuid);
        if (!inb || !srv) return;

        if (source === 'ingress:all') {
          stageOperation(
            { kind: 'set_inbound_firewall', inbound_id: inb.id, firewall_public: true },
            `已暂存 ${srv.name} :${inb.port} 全网公网放行`,
          );
          return;
        }
        if (source.startsWith('ingress:cidr:')) {
          const cidr = source.slice('ingress:cidr:'.length);
          if (!cidr) return;
          const isV6 = cidr.includes(':');
          const proto: 'tcp' | 'udp' =
            inb.protocol === 'hysteria2' || inb.protocol === 'tuic' ? 'udp' : 'tcp';
          const cidrCard = spawnedCidrIngresses.find((c) => c.id === source);
          const draftRuleId = `draft-fw-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
          stageOperation(
            {
              kind: 'create_manual_fw_rule',
              rule_id: draftRuleId,
              node_uuid: srv.uuid,
              action: 'allow',
              protocol: proto,
              port: String(inb.port),
              source_cidr: cidr,
              source_kind: 'cidr',
              stack: isV6 ? 'v6' : 'v4',
              comment: cidrCard?.label || `IP 规则 ${cidr}`,
            },
            `已暂存 ${srv.name} :${inb.port} 仅放行 ${cidr}`,
          );
          return;
        }
        if (source.startsWith('ingress:geo:')) {
          const [, , mode, code] = source.split(':');
          if (!mode || !code) return;
          if (srv.online && !srv.firewall_geoip_supported) {
            toast.warning(
              `节点「${srv.name}」当前未上报 nftables GeoIP 能力，下发时将校验或要求升级为 nftables`,
            );
          }
          const existing = inb.firewall_geo_rules ?? [];
          if (existing.some((r) => r.mode === mode && r.code === code)) {
            toast.info('该 GeoIP 放行规则已存在');
            return;
          }
          stageOperation(
            {
              kind: 'set_inbound_firewall',
              inbound_id: inb.id,
              firewall_geo_rules: [...existing, { mode: mode as 'include' | 'exclude', code }],
            },
            `已暂存 ${srv.name} :${inb.port} ${mode === 'exclude' ? '排除' : '仅放行'} geoip:${code}`,
          );
          return;
        }
        if (source.startsWith('ingress:ext:')) {
          const extId = source.slice('ingress:ext:'.length);
          const existing = inb.firewall_allow_external_inbounds ?? [];
          if (existing.includes(extId)) {
            toast.info('此外部入站已在白名单中');
            return;
          }
          stageOperation(
            {
              kind: 'set_inbound_firewall',
              inbound_id: inb.id,
              firewall_allow_external_inbounds: [...existing, extId],
            },
            `已暂存外部入站白名单放行 → ${srv.name} :${inb.port}`,
          );
          return;
        }
      }

      // 2. Server Inbound / Virtual Inbound -> RouteGroup (1:1 Binding)
      if (source.startsWith('srv:') && target.startsWith('rg:')) {
        const srcRef = parseServerSourceHandle(sourceHandle);
        if (!srcRef) return;
        const groupId = target.slice(3);
        const grp = effectiveSnapshot.route_groups.find((g) => g.id === groupId);
        const inb = effectiveSnapshot.inbounds.find((i) => i.id === srcRef.inbound_id);
        if (!grp || !inb) return;
        const srcVName =
          srcRef.virtual_inbound_id != null
            ? inb.virtual_inbounds?.find((v) => v.id === srcRef.virtual_inbound_id)?.name
            : null;
        const srcDisplay = srcVName ? `${inb.name} / [${srcVName}]` : inb.name;
        const prevGroupId =
          srcRef.virtual_inbound_id != null
            ? inb.virtual_group_ids?.[String(srcRef.virtual_inbound_id)]
            : inb.bound_group_id;
        stageOperation(
          { kind: 'bind_route_group', source: srcRef, group_id: groupId },
          prevGroupId && prevGroupId !== groupId
            ? `1:1 唯一路由：已将「${srcDisplay}」切换至「${grp.name}」（自动替换原路由）`
            : `已暂存绑定「${srcDisplay}」→「${grp.name}」`,
        );
        return;
      }

      // 3. Server Inbound / Virtual Inbound -> Managed Landing Inbound / Virtual Inbound (Direct Stage, No Modal)
      if (source.startsWith('srv:') && target.startsWith('srv:')) {
        const srcRef = parseServerSourceHandle(sourceHandle);
        const parsedTarget = parseServerTargetHandle(targetHandle);
        if (!srcRef || !parsedTarget || parsedTarget.kind !== 'inbound') return;
        const srcInb = effectiveSnapshot.inbounds.find((i) => i.id === srcRef.inbound_id);
        const dstInb = effectiveSnapshot.inbounds.find((i) => i.id === parsedTarget.inboundId);
        if (!srcInb || !dstInb) return;
        if (srcInb.node_uuid === dstInb.node_uuid) {
          toast.error('不能将同一台服务器的入站连向自身');
          return;
        }
        const relaySrv = effectiveSnapshot.servers.find((s) => s.uuid === srcInb.node_uuid);
        const landingSrv = effectiveSnapshot.servers.find((s) => s.uuid === dstInb.node_uuid);
        if (!relaySrv || !landingSrv) return;
        const dstVid = parsedTarget.virtualInboundId;
        const dstVName =
          dstVid != null
            ? dstInb.virtual_inbounds?.find((v) => v.id === dstVid)?.name
            : null;
        const existingOb = effectiveSnapshot.outbounds.find(
          (o) =>
            o.source_inbound_id === dstInb.id &&
            (o.source_virtual_inbound_id ?? null) === dstVid,
        );
        const outboundTag =
          existingOb?.tag ||
          (dstVName ? `${dstInb.name}-${dstVName}-out` : `${dstInb.name}-out`);
        stageOperation(
          {
            kind: 'link_relay_to_landing',
            relay_node_uuid: relaySrv.uuid,
            landing_inbound_id: dstInb.id,
            landing_virtual_inbound_id: dstVid,
            outbound_tag: outboundTag,
            firewall_auto_allow: true,
            source: srcRef,
          },
          dstVName
            ? `已暂存中转连线：${relaySrv.name} → ${landingSrv.name} :${dstInb.port} / [${dstVName}]（自动加白）`
            : `已暂存中转连线：${relaySrv.name} → ${landingSrv.name} :${dstInb.port}（自动加白）`,
        );
        return;
      }

      // 4. Server Inbound / Virtual Inbound -> External Outbound (Direct Pass)
      if (source.startsWith('srv:') && target.startsWith('extob:')) {
        const srcRef = parseServerSourceHandle(sourceHandle);
        const ob = effectiveSnapshot.outbounds.find((o) => o.id === target.slice(6));
        if (!srcRef || !ob) return;
        stageOperation(
          { kind: 'set_direct_outbound', source: srcRef, target_outbound_tag: ob.tag },
          `已暂存直通外部出站「${ob.tag}」`,
        );
        return;
      }

      // 5. RouteGroup Rule / Final -> Managed Landing Inbound / Virtual Inbound or External Outbound
      if (source.startsWith('rg:') && (target.startsWith('srv:') || target.startsWith('extob:'))) {
        const groupId = source.slice(3);
        const grp = effectiveSnapshot.route_groups.find((g) => g.id === groupId);
        if (!grp || !sourceHandle?.startsWith('out:')) return;
        const ruleKey = sourceHandle.slice(4); // either ruleId or 'final'

        if (target.startsWith('extob:')) {
          const ob = effectiveSnapshot.outbounds.find((o) => o.id === target.slice(6));
          if (!ob) return;
          const nextRules = grp.rules.map((r) =>
            r.id === ruleKey ? { ...r, target_outbound_tag: ob.tag } : r,
          );
          stageOperation(
            {
              kind: 'upsert_route_group',
              group_id: grp.id,
              route_group: {
                name: grp.name,
                description: grp.description,
                inherit_global_base: grp.inherit_global_base,
                final_outbound_tag: ruleKey === 'final' ? ob.tag : grp.final_outbound_tag,
                is_global_base: grp.is_global_base,
                rules: nextRules,
              },
            },
            `已暂存将分流目标指向外部出站「${ob.tag}」`,
          );
          return;
        }

        const parsedTarget = parseServerTargetHandle(targetHandle);
        if (!parsedTarget || parsedTarget.kind !== 'inbound') return;
        const landingInb = effectiveSnapshot.inbounds.find((i) => i.id === parsedTarget.inboundId);
        const landingSrv = effectiveSnapshot.servers.find((s) => s.uuid === landingInb?.node_uuid);
        if (!landingInb || !landingSrv) return;

        // Infer upstream relay server from the RouteGroup's bindings
        const boundInboundId = grp.bindings[0]?.inbound_id;
        const relayInb = effectiveSnapshot.inbounds.find((i) => i.id === boundInboundId);
        const relaySrv =
          effectiveSnapshot.servers.find((s) => s.uuid === relayInb?.node_uuid) ??
          effectiveSnapshot.servers.find((s) => s.uuid !== landingSrv.uuid);
        if (!relaySrv) {
          toast.error('请先将一台上游中转服务器入站连接到此分流开关板');
          return;
        }
        if (relaySrv.uuid === landingSrv.uuid) {
          toast.error('不能将同一台服务器的路由连向自身的入站');
          return;
        }
        const landingVid = parsedTarget.virtualInboundId;
        const landingVName =
          landingVid != null
            ? landingInb.virtual_inbounds?.find((v) => v.id === landingVid)?.name
            : null;
        const existingOb = effectiveSnapshot.outbounds.find(
          (o) =>
            o.source_inbound_id === landingInb.id &&
            (o.source_virtual_inbound_id ?? null) === landingVid,
        );
        const outboundTag =
          existingOb?.tag ||
          (landingVName ? `${landingInb.name}-${landingVName}-out` : `${landingInb.name}-out`);

        const nextRules = grp.rules.map((r) =>
          r.id === ruleKey ? { ...r, target_outbound_tag: outboundTag } : r,
        );
        setStagedOps((prev) => [
          ...prev,
          {
            kind: 'link_relay_to_landing',
            relay_node_uuid: relaySrv.uuid,
            landing_inbound_id: landingInb.id,
            landing_virtual_inbound_id: landingVid,
            outbound_tag: outboundTag,
            firewall_auto_allow: true,
          },
          {
            kind: 'upsert_route_group',
            group_id: grp.id,
            route_group: {
              name: grp.name,
              description: grp.description,
              inherit_global_base: grp.inherit_global_base,
              final_outbound_tag: ruleKey === 'final' ? outboundTag : grp.final_outbound_tag,
              is_global_base: grp.is_global_base,
              rules: nextRules,
            },
          },
        ]);
        toast.success(
          landingVName
            ? `已暂存分流连线：${grp.name} → ${landingSrv.name} :${landingInb.port} / [${landingVName}]（自动加白）`
            : `已暂存分流连线：${grp.name} → ${landingSrv.name} :${landingInb.port}（自动加白）`,
        );
        return;
      }

      // 6. External Outbound -> External Outbound or Managed Landing (via_outbound_id Chaining)
      if (source.startsWith('extob:')) {
        const viaOb = effectiveSnapshot.outbounds.find((o) => o.id === source.slice(6));
        if (!viaOb) return;
        if (target.startsWith('extob:')) {
          const targetOb = effectiveSnapshot.outbounds.find((o) => o.id === target.slice(6));
          if (!targetOb || targetOb.id === viaOb.id) return;
          stageOperation(
            {
              kind: 'set_outbound_chain',
              outbound_id: targetOb.id,
              via_outbound_id: viaOb.id,
            },
            `已暂存链式代理：${targetOb.tag} 经由 ${viaOb.tag}`,
          );
          return;
        }
        if (target.startsWith('srv:')) {
          const parsedTarget = parseServerTargetHandle(targetHandle);
          if (!parsedTarget || parsedTarget.kind !== 'inbound') return;
          const landingOb = effectiveSnapshot.outbounds.find(
            (o) =>
              o.source_inbound_id === parsedTarget.inboundId &&
              (o.source_virtual_inbound_id ?? null) === parsedTarget.virtualInboundId,
          );
          if (!landingOb) {
            toast.error('请先建立中转到该落地入站的出站关联，再配置链式前置');
            return;
          }
          stageOperation(
            {
              kind: 'set_outbound_chain',
              outbound_id: landingOb.id,
              via_outbound_id: viaOb.id,
            },
            `已暂存链式代理：${landingOb.tag} 经由 ${viaOb.tag}`,
          );
          return;
        }
      }

      toast.error('当前不支持该方向的连线组合');
    },
    [effectiveSnapshot, spawnedCidrIngresses, stageOperation],
  );

  // Keyboard Delete / Backspace shortcut for selected edge
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Delete' && e.key !== 'Backspace') return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (selectedEdgeId) {
        e.preventDefault();
        handleDeleteEdgeById(selectedEdgeId);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedEdgeId, handleDeleteEdgeById]);

  const handleAutoLayout = () => {
    const laidOut = autoLayoutWithDagre(rfNodes, computedGraph.edges);
    setPositions(laidOut);
    setEdgeOffsets({});
    persistLayoutDebounced(laidOut, {});
    window.setTimeout(() => void fitView({ padding: 0.16, duration: 280 }), 40);
    toast.success('已按拓扑层级自动重新排版');
  };

  const firewallIngressOptions = useMemo<ComboboxOption[]>(
    () => buildFirewallSourceOptions(effectiveSnapshot?.geo_catalog?.geoips),
    [effectiveSnapshot?.geo_catalog?.geoips],
  );

  const handleSpawnIngressRules = () => {
    const combinedTokens = [
      ...ingressRuleTokens,
      ...splitSourceTokens(ingressPendingQuery),
    ];
    if (combinedTokens.length === 0) {
      toast.error('请先从下拉框选择 GeoIP 地区，或输入一个或多个 IP / CIDR 网段');
      return;
    }

    const existingIds = new Set(rfNodes.map((n) => n.id));
    const nextGeo: SpawnedGeoIngress[] = [];
    const nextCidr: SpawnedCidrIngress[] = [];
    const invalidTokens: string[] = [];
    let skippedDup = 0;

    for (const rawToken of combinedTokens) {
      const parsed = parseFirewallSourceToken(rawToken);
      if (parsed.kind === 'invalid') {
        invalidTokens.push(rawToken);
        continue;
      }

      if (parsed.kind === 'geoip' || parsed.kind === 'geoip_not') {
        const mode: 'include' | 'exclude' = parsed.kind === 'geoip_not' ? 'exclude' : 'include';
        const id = `ingress:geo:${mode}:${parsed.code}`;
        if (existingIds.has(id) || nextGeo.some((g) => g.id === id)) {
          skippedDup += 1;
          continue;
        }
        existingIds.add(id);
        const desc = formatGeoIpCodeLabel(parsed.code, effectiveSnapshot?.geo_catalog?.geoips);
        const label =
          customIpLabel.trim() && combinedTokens.length === 1
            ? customIpLabel.trim()
            : mode === 'exclude'
              ? `排除 ${desc}`
              : `仅放行 ${desc}`;
        nextGeo.push({ id, mode, code: parsed.code, label });
        continue;
      }

      const id = `ingress:cidr:${parsed.cidr}`;
      if (existingIds.has(id) || nextCidr.some((c) => c.id === id)) {
        skippedDup += 1;
        continue;
      }
      existingIds.add(id);
      const label = customIpLabel.trim()
        ? combinedTokens.length > 1
          ? `${customIpLabel.trim()} · ${parsed.cidr}`
          : customIpLabel.trim()
        : `IP 白名单 · ${parsed.cidr}`;
      nextCidr.push({ id, cidr: parsed.cidr, label });
    }

    if (invalidTokens.length > 0) {
      toast.error(`以下格式无效，已跳过：${invalidTokens.join('、')}`);
    }
    if (nextGeo.length > 0) {
      setSpawnedGeoIngresses((prev) => [...prev, ...nextGeo]);
    }
    if (nextCidr.length > 0) {
      setSpawnedCidrIngresses((prev) => [...prev, ...nextCidr]);
    }

    const totalAdded = nextGeo.length + nextCidr.length;
    if (totalAdded > 0) {
      setIngressRuleTokens([]);
      setIngressPendingQuery('');
      setCustomIpLabel('');
      toast.success(
        `已添加 ${totalAdded} 个防火墙放行入口到画布${skippedDup > 0 ? `（跳过 ${skippedDup} 个重复项）` : ''}，拖线至服务器端口即可生效`,
      );
    } else if (skippedDup > 0 && invalidTokens.length === 0) {
      toast.info('所选规则入口均已在画布上');
    }
  };

  const handleSaveRouteGroup = (groupId: string | undefined, input: RouteGroupInput) => {
    const resolvedId = groupId || `draft-rg-${Date.now()}`;
    stageOperation(
      {
        kind: 'upsert_route_group',
        group_id: resolvedId,
        route_group: input,
      },
      groupId
        ? `已暂存更新开关板「${input.name}」`
        : `已添加到画布：「${input.name}」（可直接拖线连接入站与出站）`,
    );
  };

  const handleApplyTrace = (summary: string, res: RouteHitTestResult) => {
    const hl = buildTraceHighlight(summary, res.trace_hops ?? [], computedGraph.edges);
    setTrace(hl);
    setSimOpen(false);
    toast.success('已在画布高亮模拟路径');
  };

  const selectedNode = useMemo(
    () => rfNodes.find((n) => n.id === selectedNodeId) ?? null,
    [rfNodes, selectedNodeId],
  );

  const miniMapNodeColor = useCallback((node: Node): string => {
    if (node.type === 'lane') return 'transparent';
    if (node.type === 'ingress') {
      const d = node.data as IngressNodeData | undefined;
      if (d?.kind === 'all') return '#22c55e';
      if (d?.kind === 'geo' || d?.kind === 'cidr') return '#06b6d4';
      return '#f59e0b';
    }
    if (node.type === 'server') {
      const d = node.data as ServerNodeData | undefined;
      return d?.server?.online ? '#22c55e' : '#ef4444';
    }
    if (node.type === 'router') return '#a78bfa';
    if (node.type === 'externalOutbound') return '#f472b6';
    return '#64748b';
  }, []);

  const hasHiddenDraft = useMemo(() => {
    if (hiddenServerUuids.length !== savedHiddenServers.length) return true;
    const savedSet = new Set(savedHiddenServers);
    return hiddenServerUuids.some((id) => !savedSet.has(id));
  }, [hiddenServerUuids, savedHiddenServers]);

  const hiddenServerOptions = useMemo<ComboboxOption[]>(() => {
    const servers = effectiveSnapshot?.servers ?? [];
    return servers
      .filter((s) => hiddenServerSet.has(s.uuid))
      .map((s) => ({
        value: s.uuid,
        label: s.region ? `[${s.region}] ${s.name}` : s.name,
        description: s.ipv4 || s.ipv6 || '待上报 IP',
        badge: s.online ? '在线' : '离线',
        keywords: `${s.name} ${s.region ?? ''} ${s.ipv4 ?? ''}`,
      }));
  }, [effectiveSnapshot?.servers, hiddenServerSet]);

  const globalBaseGroup = useMemo(
    () => effectiveSnapshot?.route_groups.find((g) => g.is_global_base) ?? null,
    [effectiveSnapshot?.route_groups],
  );

  const unmigratedLegacyCount = useMemo(
    () => (effectiveSnapshot?.legacy_routes ?? []).filter((r) => !r.system_managed).length,
    [effectiveSnapshot?.legacy_routes],
  );

  if (isLoading) {
    return (
      <div className="p-6">
        <LoadingBar text="正在加载全网拓扑画布..." />
      </div>
    );
  }

  if (error || !effectiveSnapshot) {
    return (
      <div className="p-6 space-y-3 text-xs">
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-rose-500">
          加载网络拓扑失败：{formatApiError(error)}
        </div>
        <Button variant="outline" size="sm" onClick={() => void refetch()}>
          <RefreshCw className="h-3.5 w-3.5" /> 重新加载
        </Button>
      </div>
    );
  }

  const inspectorOpen = Boolean(selectedNode);

  return (
    <div className="topo-canvas relative h-[calc(100dvh-6.75rem)] lg:h-[calc(100dvh-4rem)] w-full overflow-hidden">
      {/* ================= FLOATING TOP TOOLBAR ================= */}
      <div className="pointer-events-none absolute left-3.5 right-3.5 top-3 z-20 flex flex-wrap items-center justify-between gap-2">
        <div className="pointer-events-auto flex w-[280px] items-center gap-1.5 rounded-xl border border-[var(--topo-border)] bg-[var(--topo-glass)] p-1.5 shadow-[var(--topo-shadow-float)] backdrop-blur-xl">
          <button
            type="button"
            onClick={() => setPaletteOpen((v) => !v)}
            title={paletteOpen ? '收起拓扑组件库' : '展开拓扑组件库'}
            className={cn(
              'inline-flex h-7 shrink-0 items-center gap-1 rounded-lg border px-2 text-[11px] font-medium transition',
              paletteOpen
                ? 'border-blue-500/35 bg-blue-500/12 text-blue-600 dark:text-blue-400'
                : 'border-[var(--topo-border)] bg-[var(--topo-surface)] text-[var(--topo-fg)] hover:bg-[var(--topo-surface-hover)]',
            )}
          >
            {paletteOpen ? (
              <PanelLeftClose className="h-3.5 w-3.5" />
            ) : (
              <PanelLeftOpen className="h-3.5 w-3.5" />
            )}
            <span>组件库</span>
          </button>
          <div className="grid flex-1 grid-cols-3 items-center gap-0.5 rounded-lg border border-[var(--topo-border)] bg-[var(--topo-muted)] p-0.5">
            {(
              [
                { k: 'all', label: '全部拓扑' },
                { k: 'firewall', label: '仅防火墙' },
                { k: 'routing', label: '仅路由' },
              ] as const
            ).map((item) => (
              <button
                key={item.k}
                type="button"
                onClick={() => setViewMode(item.k)}
                className={cn(
                  'rounded-md py-1 text-center text-[11px] font-medium transition-all whitespace-nowrap',
                  viewMode === item.k
                    ? 'bg-[var(--topo-surface)] text-[var(--topo-fg)] shadow-sm'
                    : 'text-[var(--topo-fg-muted)] hover:text-[var(--topo-fg)]',
                )}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>

        <div className="pointer-events-auto flex flex-wrap items-center gap-1.5 rounded-xl border border-[var(--topo-border)] bg-[var(--topo-glass)] p-1.5 shadow-[var(--topo-shadow-float)] backdrop-blur-xl">
          <button
            type="button"
            onClick={handleToggleShowIp}
            title={showIp ? '点击隐藏节点 IP 地址' : '点击显示节点 IP 地址'}
            className={cn(
              'inline-flex h-7 items-center gap-1.5 rounded-lg border px-2.5 text-[11px] font-medium transition',
              showIp
                ? 'border-[var(--topo-border)] bg-[var(--topo-surface)] text-[var(--topo-fg)] hover:bg-[var(--topo-surface-hover)]'
                : 'border-blue-500/45 bg-blue-500/15 text-blue-600 dark:text-blue-400 hover:bg-blue-500/20',
            )}
          >
            {showIp ? (
              <Eye className="h-3.5 w-3.5 text-[var(--topo-fg-muted)]" />
            ) : (
              <EyeOff className="h-3.5 w-3.5" />
            )}
            <span>{showIp ? '隐藏 IP' : '显示 IP'}</span>
          </button>
          <button
            type="button"
            onClick={handleAutoLayout}
            title="按层级自动排版"
            className="inline-flex h-7 items-center gap-1.5 rounded-lg border border-[var(--topo-border)] bg-[var(--topo-surface)] px-2.5 text-[11px] font-medium text-[var(--topo-fg)] hover:bg-[var(--topo-surface-hover)] transition"
          >
            <LayoutGrid className="h-3.5 w-3.5 text-blue-500" /> 自动排版
          </button>
          <button
            type="button"
            onClick={() => void fitView({ padding: 0.16, duration: 240 })}
            title="适应画布"
            className="inline-flex h-7 items-center gap-1.5 rounded-lg border border-[var(--topo-border)] bg-[var(--topo-surface)] px-2.5 text-[11px] font-medium text-[var(--topo-fg)] hover:bg-[var(--topo-surface-hover)] transition"
          >
            <Maximize2 className="h-3.5 w-3.5 text-[var(--topo-fg-muted)]" /> 适应视图
          </button>
          <button
            type="button"
            onClick={() => void refetch()}
            disabled={isFetching}
            title="刷新实时状态"
            className="inline-flex h-7 items-center gap-1.5 rounded-lg border border-[var(--topo-border)] bg-[var(--topo-surface)] px-2.5 text-[11px] font-medium text-[var(--topo-fg)] hover:bg-[var(--topo-surface-hover)] transition disabled:opacity-50"
          >
            <RefreshCw className={cn('h-3.5 w-3.5 text-[var(--topo-fg-muted)]', isFetching && 'animate-spin')} /> 刷新
          </button>

          {(stagedOps.length > 0 || hasHiddenDraft) && (
            <>
              <div className="h-4 w-px bg-[var(--topo-border)] mx-0.5" />
              <button
                type="button"
                onClick={() => {
                  setStagedOps([]);
                  setHiddenServerUuids(savedHiddenServers);
                  toast.info('已撤销全部未保存草稿');
                }}
                className="inline-flex h-7 items-center gap-1 rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 text-[11px] font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/20 transition"
              >
                <RotateCcw className="h-3 w-3" /> 撤销草稿
              </button>
              {stagedOps.length > 0 ? (
                <button
                  type="button"
                  onClick={() => setApplyOpen(true)}
                  className="inline-flex h-7 items-center gap-1.5 rounded-lg bg-blue-600 px-3 text-[11px] font-semibold text-white shadow-sm hover:bg-blue-500 transition"
                >
                  <Send className="h-3 w-3" />
                  变更预览与下发
                  <span className="rounded-full bg-amber-400 px-1.5 py-0 font-mono text-[10px] font-bold text-slate-950">
                    {stagedOps.length + (hasHiddenDraft ? 1 : 0)}
                  </span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => commitHiddenServersNow(hiddenServerUuids, true)}
                  disabled={saveLayoutMut.isPending}
                  className="inline-flex h-7 items-center gap-1.5 rounded-lg bg-blue-600 px-3 text-[11px] font-semibold text-white shadow-sm hover:bg-blue-500 transition disabled:opacity-60"
                >
                  <Save className="h-3 w-3" />
                  保存画布变更
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {/* ================= FLOATING LEFT COLLAPSIBLE PALETTE ================= */}
      {paletteOpen && (
        <aside className="absolute left-3.5 top-[62px] z-20 w-[280px] max-h-[calc(100%-132px)] rounded-xl border border-[var(--topo-border)] bg-[var(--topo-glass)] text-[var(--topo-fg)] shadow-[var(--topo-shadow-float)] backdrop-blur-xl flex flex-col overflow-hidden">
          <div className="flex items-center justify-between gap-2 border-b border-[var(--topo-border)] bg-[var(--topo-surface-2)] px-3 py-2 shrink-0">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--topo-fg-muted)]">
              <Layers className="h-3.5 w-3.5 text-blue-500" />
              <span>拓扑组件库</span>
            </div>
            <button
              type="button"
              onClick={() => setPaletteOpen(false)}
              className="rounded-md p-1 text-[var(--topo-fg-muted)] hover:bg-[var(--topo-surface-hover)] hover:text-[var(--topo-fg)]"
              title="收起组件库"
            >
              <PanelLeftClose className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="flex-1 overflow-y-auto p-2.5 space-y-3.5 text-xs scrollbar-thin">
            {/* Two Clean Firewall Ingress Modes: Allow All vs By IP Rule */}
            <section className="space-y-2">
              <div className="text-[11px] font-semibold flex items-center gap-1.5">
                <Shield className="h-3.5 w-3.5 text-emerald-500" />
                <span>防火墙放行入口</span>
              </div>

              {/* 1. Allow All Internet */}
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/8 px-2.5 py-2 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <Globe className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                  <div className="min-w-0">
                    <div className="text-[11px] font-semibold truncate">放行全部（所有互联网）</div>
                    <div className="font-mono text-[9.5px] text-[var(--topo-fg-muted)]">
                      0.0.0.0/0 · ::/0
                    </div>
                  </div>
                </div>
                <Pill variant="success" className="text-[9.5px] px-1.5 py-0">
                  已在画布
                </Pill>
              </div>

              {/* 2. Allow By GeoIP / Multi-IP / Multi-CIDR Rule */}
              <div className="rounded-lg border border-[var(--topo-border)] bg-[var(--topo-surface)] p-2.5 space-y-2">
                <div className="text-[11px] font-semibold text-cyan-600 dark:text-cyan-400">
                  按 GeoIP / 多 IP / 多网段放行
                </div>
                <MultiCombobox
                  values={ingressRuleTokens}
                  onChange={setIngressRuleTokens}
                  inputValue={ingressPendingQuery}
                  onInputValueChange={setIngressPendingQuery}
                  options={firewallIngressOptions}
                  creatable
                  openOnFocus={false}
                  commitOnBlur
                  createLabelPrefix="添加 IP / 网段"
                  mono
                  placeholder="输入多个 IP/网段，或点右侧 ▼ 选 GeoIP"
                  footerHint="可同时混选 GeoIP（如 geoip:cn）与多个 IP/网段（逗号或回车分隔）"
                  ariaLabel="选择 GeoIP 或输入多个 IP/网段"
                />
                <Input
                  value={customIpLabel}
                  onChange={(e) => setCustomIpLabel(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') handleSpawnIngressRules();
                  }}
                  placeholder="备注名称（可选，如公司 IP 组）"
                  className="h-7.5 text-[11px]"
                />
                <Button
                  size="xs"
                  variant="outline"
                  className="w-full"
                  onClick={handleSpawnIngressRules}
                  disabled={
                    ingressRuleTokens.length === 0 && ingressPendingQuery.trim().length === 0
                  }
                >
                  <Plus className="h-3 w-3 text-cyan-500" />
                  <span>
                    添加到画布
                    {ingressRuleTokens.length + splitSourceTokens(ingressPendingQuery).length > 0
                      ? `（${ingressRuleTokens.length + splitSourceTokens(ingressPendingQuery).length} 项）`
                      : ''}
                  </span>
                </Button>
              </div>
            </section>

            {/* Canvas Server Nodes Visibility Manager (Hide Unused / Re-Add to Canvas) */}
            <section className="space-y-2 border-t border-[var(--topo-border)] pt-2.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold flex items-center gap-1.5">
                  <Server className="h-3.5 w-3.5 text-blue-500" />
                  画布服务器节点
                </span>
                <Link
                  to="/servers"
                  className="inline-flex items-center gap-0.5 text-[10.5px] font-medium text-blue-600 dark:text-blue-400 hover:underline"
                >
                  管理 <ExternalLink className="h-2.5 w-2.5" />
                </Link>
              </div>
              {hiddenServerOptions.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[var(--topo-border)] bg-[var(--topo-surface)]/50 p-2 text-[10px] text-[var(--topo-fg-muted)] leading-relaxed">
                  全部 {effectiveSnapshot.servers.length} 台服务器均在画布显示。悬浮卡片右上角点击「×」可隐藏暂未使用的机器。
                </div>
              ) : (
                <div className="rounded-lg border border-[var(--topo-border)] bg-[var(--topo-surface)] p-2 space-y-2">
                  <div className="flex items-center justify-between text-[10.5px] text-[var(--topo-fg-muted)]">
                    <span>已隐藏 {hiddenServerOptions.length} 台机器</span>
                    <button
                      type="button"
                      onClick={handleRestoreAllServers}
                      className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
                    >
                      全部显示
                    </button>
                  </div>
                  <SearchableSelect
                    value={selectedHiddenServer}
                    onChange={setSelectedHiddenServer}
                    options={hiddenServerOptions}
                    placeholder="选择要添加到画布的机器..."
                    searchPlaceholder="搜索机器名、地区或 IP..."
                    className="h-7.5 text-[11px]"
                    ariaLabel="选择要添加到画布的服务器"
                  />
                  <Button
                    size="xs"
                    variant="outline"
                    className="w-full"
                    disabled={!selectedHiddenServer}
                    onClick={() => handleRestoreServer(selectedHiddenServer)}
                  >
                    <Plus className="h-3 w-3 text-blue-500" /> 添加此服务器到画布
                  </Button>
                </div>
              )}
            </section>

            {/* External Inbounds */}
            <section className="space-y-1.5 border-t border-[var(--topo-border)] pt-2.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold">外部非托管入站</span>
                <Link
                  to="/inbounds"
                  className="inline-flex items-center gap-0.5 text-[10.5px] font-medium text-blue-600 dark:text-blue-400 hover:underline"
                >
                  录入 <ExternalLink className="h-2.5 w-2.5" />
                </Link>
              </div>
              {effectiveSnapshot.external_inbounds.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[var(--topo-border)] bg-[var(--topo-surface)]/50 p-2 text-[10px] text-[var(--topo-fg-muted)]">
                  在「入站管理」录入 IPLC / 第三方中转后自动显示在画布左侧。
                </div>
              ) : (
                <div className="space-y-1">
                  {effectiveSnapshot.external_inbounds.map((ext) => (
                    <div
                      key={ext.id}
                      className="rounded-lg border border-[var(--topo-border)] bg-[var(--topo-surface)] px-2 py-1.5 flex items-center justify-between gap-1.5"
                    >
                      <span className="truncate font-medium text-[11px]">{ext.name}</span>
                      <span className="rounded bg-amber-500/14 border border-amber-500/35 px-1.5 py-0 font-mono text-[9.5px] font-semibold text-amber-600 dark:text-amber-400 shrink-0">
                        {ext.settings?.egress_ips?.length ?? 0} IP
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Virtual Route Groups (1:1 Switchboards) */}
            <section className="space-y-1.5 border-t border-[var(--topo-border)] pt-2.5">
              <div className="text-[11px] font-semibold flex items-center gap-1">
                <GitBranch className="h-3.5 w-3.5 text-violet-500" />
                虚拟分流开关板 (1:1)
              </div>
              <button
                type="button"
                onClick={() =>
                  setEditingGroup({ open: true, group: null, isGlobalBaseDefault: false })
                }
                className="flex w-full items-center gap-2 rounded-lg border border-[var(--topo-border)] bg-[var(--topo-surface)] px-2.5 py-1.5 text-[11px] font-medium hover:border-violet-500/45 hover:bg-[var(--topo-surface-hover)] transition text-left"
              >
                <span className="flex h-5 w-5 items-center justify-center rounded-md bg-violet-500/15 text-violet-500 shrink-0">
                  <Plus className="h-3 w-3" />
                </span>
                <span>新建分流开关板</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  setEditingGroup({
                    open: true,
                    group: globalBaseGroup,
                    isGlobalBaseDefault: true,
                  })
                }
                className="flex w-full items-center gap-2 rounded-lg border border-[var(--topo-border)] bg-[var(--topo-surface)] px-2.5 py-1.5 text-[11px] font-medium hover:border-blue-500/45 hover:bg-[var(--topo-surface-hover)] transition text-left"
              >
                <span className="flex h-5 w-5 items-center justify-center rounded-md bg-blue-500/15 text-blue-500 shrink-0">
                  <Sparkles className="h-3 w-3" />
                </span>
                <span className="truncate">
                  {globalBaseGroup
                    ? `全局公共前置 (${globalBaseGroup.rules.length} 条)`
                    : '创建全局公共前置规则'}
                </span>
              </button>
              {unmigratedLegacyCount > 0 && (
                <Link
                  to="/routes"
                  className="flex w-full items-center justify-between gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-[10.5px] font-medium text-amber-700 dark:text-amber-300 hover:bg-amber-500/15 transition"
                >
                  <span className="truncate">有 {unmigratedLegacyCount} 条旧版路由待迁移</span>
                  <ExternalLink className="h-3 w-3 shrink-0" />
                </Link>
              )}
            </section>
          </div>
        </aside>
      )}

      {/* ================= FULL-BLEED INFINITE CANVAS ================= */}
      <div className="h-full w-full">
        <ReactFlow
          nodes={rfNodes}
          edges={computedGraph.edges}
          nodeTypes={TOPOLOGY_NODE_TYPES}
          edgeTypes={TOPOLOGY_EDGE_TYPES}
          onNodesChange={onNodesChange}
          onNodeDragStop={onNodeDragStop}
          onConnect={handleConnect}
          onNodeClick={(_e, node) => {
            if (node.type === 'lane') return;
            setSelectedNodeId(node.id);
            setSelectedEdgeId(null);
          }}
          onEdgeClick={(_e, edge) => {
            setSelectedEdgeId(edge.id);
            setSelectedNodeId(null);
          }}
          onPaneClick={() => {
            setSelectedNodeId(null);
            setSelectedEdgeId(null);
          }}
          fitView
          fitViewOptions={{ padding: 0.16 }}
          minZoom={0.2}
          maxZoom={1.8}
          deleteKeyCode={null}
        >
          <Background variant={BackgroundVariant.Dots} gap={22} size={1.3} color="var(--topo-dot)" />
          <Controls position="bottom-left" orientation="horizontal" />
          <MiniMap
            position="bottom-right"
            pannable
            zoomable
            nodeColor={miniMapNodeColor}
            nodeComponent={TopologyMiniMapNode}
            maskColor="rgba(100, 116, 139, 0.16)"
            style={{
              marginBottom: 42,
              marginRight: inspectorOpen ? 356 : 0,
              transition: 'margin-right 0.2s ease',
            }}
            className="!h-32 !w-52"
          />
        </ReactFlow>
      </div>

      {/* ================= BOTTOM-CENTER FLOATING PATH SIMULATOR BAR ================= */}
      <div className="pointer-events-none absolute bottom-3.5 left-1/2 -translate-x-1/2 z-20 flex items-center gap-2 max-w-[80%]">
        <div className="pointer-events-auto flex items-center gap-2 rounded-xl border border-[var(--topo-border)] bg-[var(--topo-glass)] px-2.5 py-1.5 shadow-[var(--topo-shadow-float)] backdrop-blur-xl">
          <button
            type="button"
            onClick={() => setSimOpen(true)}
            className={cn(
              'inline-flex h-7 items-center gap-1.5 rounded-lg px-3 text-[11px] font-semibold transition',
              trace
                ? 'border border-[var(--topo-border)] bg-[var(--topo-surface)] text-[var(--topo-fg)] hover:bg-[var(--topo-surface-hover)]'
                : 'bg-blue-600 text-white shadow-sm hover:bg-blue-500',
            )}
          >
            <Search className="h-3.5 w-3.5" />
            模拟路径（选用户 · 入站 · 网址）
          </button>
          {trace && (
            <>
              <div className="flex items-center gap-1.5 text-[11px] font-medium text-[var(--topo-fg)] max-w-[340px] truncate">
                <Route className="h-3.5 w-3.5 text-blue-500 shrink-0" />
                <span className="truncate" title={trace.summary}>
                  {trace.summary}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setTrace(null)}
                className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-[var(--topo-muted)] text-[var(--topo-fg-muted)] hover:bg-rose-500/15 hover:text-rose-500"
                title="清除模拟高亮"
              >
                <X className="h-3 w-3" />
              </button>
            </>
          )}
        </div>
      </div>

      {/* ================= BOTTOM-RIGHT FLOATING LEGEND PILL ================= */}
      <div
        className={cn(
          'pointer-events-auto hidden md:flex absolute bottom-3.5 z-20 items-center gap-2.5 rounded-xl border border-[var(--topo-border)] bg-[var(--topo-glass)] px-3 py-1.5 text-[10.5px] text-[var(--topo-fg-muted)] shadow-[var(--topo-shadow-float)] backdrop-blur-xl transition-all',
          inspectorOpen ? 'right-[368px]' : 'right-3.5',
        )}
      >
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-full bg-emerald-500" /> 公网放行
        </span>
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-full bg-cyan-500" /> IP 规则
        </span>
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-full bg-amber-500" /> 外部/备线
        </span>
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-full bg-violet-500" /> 1:1 路由
        </span>
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-full bg-blue-500" /> 中转加白
        </span>
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-full bg-pink-500" /> 链式套娃
        </span>
      </div>

      {/* ================= FLOATING RIGHT INSPECTOR DRAWER ================= */}
      <InspectorDrawer
        selectedNode={selectedNode}
        selectedEdge={null}
        onClose={() => {
          setSelectedNodeId(null);
          setSelectedEdgeId(null);
        }}
        onStageOp={stageOperation}
        onDeleteEdge={handleDeleteEdgeById}
        onEditGroup={handleEditGroup}
      />

      {/* ================= MODALS ================= */}
      <PathSimulatorModal
        open={simOpen}
        onClose={() => setSimOpen(false)}
        snapshot={effectiveSnapshot}
        onApplyTrace={handleApplyTrace}
      />

      <DryRunApplyModal
        open={applyOpen}
        onClose={() => setApplyOpen(false)}
        operations={stagedOps}
        onApplied={() => {
          setStagedOps([]);
          setTrace(null);
          if (hasHiddenDraft) {
            commitHiddenServersNow(hiddenServerUuids, false);
          }
        }}
      />

      <RouteGroupEditorModal
        open={editingGroup.open}
        onClose={() => setEditingGroup({ open: false, group: null })}
        initialGroup={editingGroup.group}
        isGlobalBaseDefault={editingGroup.isGlobalBaseDefault}
        geoCatalog={effectiveSnapshot.geo_catalog}
        onSave={handleSaveRouteGroup}
      />
    </div>
  );
}

class TopologyErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('TopologyPage render error:', error, info);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="p-6 space-y-3 text-xs">
          <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-rose-500 space-y-1">
            <div className="font-semibold">拓扑画布渲染异常</div>
            <div className="font-mono text-[11px]">{this.state.error.message}</div>
          </div>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              this.setState({ error: null });
              window.location.reload();
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" /> 重新加载页面
          </Button>
        </div>
      );
    }
    return this.props.children;
  }
}

export function TopologyPage() {
  return (
    <TopologyErrorBoundary>
      <ReactFlowProvider>
        <TopologyCanvasInner />
      </ReactFlowProvider>
    </TopologyErrorBoundary>
  );
}

export default TopologyPage;
