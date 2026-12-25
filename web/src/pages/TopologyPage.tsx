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
  type Node,
  type NodeChange,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  ExternalLink,
  GitBranch,
  Layers,
  LayoutGrid,
  Maximize2,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  RefreshCw,
  RotateCcw,
  Route,
  Search,
  Send,
  Shield,
  Sparkles,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { toast } from 'sonner';
import {
  useSaveTopologyLayoutMutation,
  useTopologyGraph,
} from '@/api/endpoints';
import type {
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
  type SpawnedGeoIngress,
  type TopologyEdgeData,
  type TopologyViewMode,
} from '@/components/topology/graphBuilder';
import { InspectorDrawer } from '@/components/topology/InspectorDrawer';
import { TOPOLOGY_EDGE_TYPES } from '@/components/topology/TopologyEdge';
import {
  DryRunApplyModal,
  LinkageConfirmModal,
  PathSimulatorModal,
  RouteGroupEditorModal,
  type PendingLinkageState,
} from '@/components/topology/TopologyModals';
import { TOPOLOGY_NODE_TYPES } from '@/components/topology/TopologyNodes';
import { Button } from '@/components/ui/button';
import { LoadingBar } from '@/components/ui/Feedback';
import { formatApiError } from '@/lib/format';
import { cn } from '@/lib/utils';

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
): { kind: 'inbound'; inboundId: string } | { kind: 'manual'; ruleId: string } | null {
  if (!handle || !handle.startsWith('in:')) return null;
  const raw = handle.slice(3);
  if (raw.startsWith('manual:')) {
    return { kind: 'manual', ruleId: raw.slice(7) };
  }
  return { kind: 'inbound', inboundId: raw };
}

function TopologyCanvasInner() {
  const { fitView, getViewport } = useReactFlow();
  const { data: baseSnapshot, isLoading, error, refetch, isFetching } = useTopologyGraph('default');
  const saveLayoutMut = useSaveTopologyLayoutMutation();

  const [viewMode, setViewMode] = useState<TopologyViewMode>('all');
  const [paletteOpen, setPaletteOpen] = useState(true);
  const [geoSearch, setGeoSearch] = useState('');
  const [selectedGeoCode, setSelectedGeoCode] = useState('cn');
  const [spawnedGeoIngresses, setSpawnedGeoIngresses] = useState<SpawnedGeoIngress[]>([]);

  // Staged batch operations (applied safely via Dry-Run -> Commit)
  const [stagedOps, setStagedOps] = useState<TopologyOperation[]>([]);

  // Positions persisted in layout API
  const [positions, setPositions] = useState<Record<string, { x: number; y: number }>>({});
  const layoutHydratedRef = useRef(false);
  const saveTimerRef = useRef<number | null>(null);

  // Selection & Modals & Trace
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [simOpen, setSimOpen] = useState(false);
  const [applyOpen, setApplyOpen] = useState(false);
  const [pendingLinkage, setPendingLinkage] = useState<PendingLinkageState | null>(null);
  const [editingGroup, setEditingGroup] = useState<{
    open: boolean;
    group: RouteGroup | null;
    isGlobalBaseDefault?: boolean;
  }>({ open: false, group: null });
  const [trace, setTrace] = useState<ActiveTraceHighlight | null>(null);

  // Hydrate saved positions once snapshot arrives
  useEffect(() => {
    if (!baseSnapshot || layoutHydratedRef.current) return;
    layoutHydratedRef.current = true;
    const saved = baseSnapshot.layout?.positions ?? {};
    if (Object.keys(saved).length > 0) {
      setPositions(saved);
    }
    const firstGeo = baseSnapshot.geo_catalog?.geoips?.find((g) => g.code.toLowerCase() === 'cn')
      ?.code ?? baseSnapshot.geo_catalog?.geoips?.[0]?.code;
    if (firstGeo) setSelectedGeoCode(firstGeo.toLowerCase());
  }, [baseSnapshot]);

  const effectiveSnapshot = useMemo(() => {
    if (!baseSnapshot) return null;
    return applyDraftOverlay(baseSnapshot, stagedOps);
  }, [baseSnapshot, stagedOps]);

  const stageOperation = useCallback((op: TopologyOperation, toastMsg?: string) => {
    setStagedOps((prev) => [...prev, op]);
    if (toastMsg) toast.info(toastMsg);
  }, []);

  const persistPositionsDebounced = useCallback(
    (nextPos: Record<string, { x: number; y: number }>) => {
      if (saveTimerRef.current) window.clearTimeout(saveTimerRef.current);
      saveTimerRef.current = window.setTimeout(() => {
        const vp = getViewport();
        saveLayoutMut.mutate({
          view_key: 'default',
          viewport: { x: vp.x, y: vp.y, zoom: vp.zoom },
          positions: nextPos,
          ui_prefs: {},
        });
      }, 650);
    },
    [getViewport, saveLayoutMut],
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
        stageOperation(
          { kind: 'delete_manual_fw_rule', rule_id: meta.ruleId },
          '已暂存删除非托管宿主机端口规则',
        );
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
      // Remove spawned card and unlink any draft geo rules pointing from it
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

  const computedGraph = useMemo(() => {
    if (!effectiveSnapshot) return { nodes: [] as Node[], edges: [] as Edge[] };
    return buildTopologyFlowGraph({
      snapshot: effectiveSnapshot,
      spawnedGeoIngresses,
      viewMode,
      trace,
      savedPositions: positions,
      callbacks: {
        onDeleteEdge: handleDeleteEdgeById,
        onRemoveGeoIngress: handleRemoveGeoIngress,
        onMoveRule: handleMoveRule,
        onDeleteRule: handleDeleteRule,
        onDeleteGroup: handleDeleteGroup,
        onEditGroup: handleEditGroup,
      },
    });
  }, [
    effectiveSnapshot,
    spawnedGeoIngresses,
    viewMode,
    trace,
    positions,
    handleDeleteEdgeById,
    handleRemoveGeoIngress,
    handleMoveRule,
    handleDeleteRule,
    handleDeleteGroup,
    handleEditGroup,
  ]);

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
        persistPositionsDebounced(next);
        return next;
      });
    },
    [persistPositionsDebounced],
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
        const prevGroupId =
          srcRef.virtual_inbound_id != null
            ? inb.virtual_group_ids?.[String(srcRef.virtual_inbound_id)]
            : inb.bound_group_id;
        stageOperation(
          { kind: 'bind_route_group', source: srcRef, group_id: groupId },
          prevGroupId && prevGroupId !== groupId
            ? `1:1 唯一路由：已将「${inb.name}」切换至「${grp.name}」（自动替换原路由）`
            : `已暂存绑定「${inb.name}」→「${grp.name}」`,
        );
        return;
      }

      // 3. Server Inbound / Virtual Inbound -> Managed Landing Inbound (Relay -> Landing Linkage)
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
        const vName =
          srcRef.virtual_inbound_id != null
            ? srcInb.virtual_inbounds?.find((v) => v.id === srcRef.virtual_inbound_id)?.name
            : null;
        setPendingLinkage({
          relayNodeUuid: relaySrv.uuid,
          relayNodeName: relaySrv.name,
          landingInbound: dstInb,
          landingServerName: landingSrv.name,
          source: srcRef,
          sourceLabel: vName
            ? `${relaySrv.name} · ${srcInb.name} / [${vName}]`
            : `${relaySrv.name} · ${srcInb.name} (:${srcInb.port})`,
        });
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

      // 5. RouteGroup Rule / Final -> Managed Landing Inbound or External Outbound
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
        setPendingLinkage({
          relayNodeUuid: relaySrv.uuid,
          relayNodeName: relaySrv.name,
          landingInbound: landingInb,
          landingServerName: landingSrv.name,
          sourceLabel: `分流开关板「${grp.name}」`,
          routeGroupId: grp.id,
          routeRuleId: ruleKey,
        });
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
            (o) => o.source_inbound_id === parsedTarget.inboundId,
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
    [effectiveSnapshot, stageOperation],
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
    persistPositionsDebounced(laidOut);
    window.setTimeout(() => void fitView({ padding: 0.16, duration: 280 }), 40);
    toast.success('已按拓扑层级自动重新排版');
  };

  const handleSpawnGeoIngress = (mode: 'include' | 'exclude') => {
    if (!effectiveSnapshot) return;
    const code = selectedGeoCode.trim().toLowerCase();
    if (!code) {
      toast.error('请先选择一个 GeoIP 规则码');
      return;
    }
    const id = `ingress:geo:${mode}:${code}`;
    if (rfNodes.some((n) => n.id === id)) {
      toast.info(`画布上已存在 ${mode === 'exclude' ? '!' : ''}geoip:${code} 入口`);
      return;
    }
    const geoItem = effectiveSnapshot.geo_catalog?.geoips?.find(
      (g) => g.code.toLowerCase() === code,
    );
    const desc = geoItem?.description || code.toUpperCase();
    setSpawnedGeoIngresses((prev) => [
      ...prev,
      {
        id,
        mode,
        code,
        label: mode === 'exclude' ? `排除 ${desc}` : `仅放行 ${desc}`,
      },
    ]);
    toast.success(`已添加左侧入口：${mode === 'exclude' ? '排除' : '仅放行'} ${desc}（拖线至右侧入站端口生效）`);
  };

  const handleSaveRouteGroup = (groupId: string | undefined, input: RouteGroupInput) => {
    stageOperation(
      {
        kind: 'upsert_route_group',
        group_id: groupId,
        route_group: input,
      },
      groupId ? `已暂存更新开关板「${input.name}」` : `已暂存新建开关板「${input.name}」`,
    );
  };

  const handleConfirmLinkage = (opts: { firewallAutoAllow: boolean; outboundTag: string }) => {
    if (!pendingLinkage || !effectiveSnapshot) return;
    const ops: TopologyOperation[] = [
      {
        kind: 'link_relay_to_landing',
        relay_node_uuid: pendingLinkage.relayNodeUuid,
        landing_inbound_id: pendingLinkage.landingInbound.id,
        outbound_tag: opts.outboundTag,
        firewall_auto_allow: opts.firewallAutoAllow,
        source: pendingLinkage.source,
      },
    ];
    if (pendingLinkage.routeGroupId && pendingLinkage.routeRuleId) {
      const grp = effectiveSnapshot.route_groups.find((g) => g.id === pendingLinkage.routeGroupId);
      if (grp) {
        const nextRules = grp.rules.map((r) =>
          r.id === pendingLinkage.routeRuleId
            ? { ...r, target_outbound_tag: opts.outboundTag }
            : r,
        );
        ops.push({
          kind: 'upsert_route_group',
          group_id: grp.id,
          route_group: {
            name: grp.name,
            description: grp.description,
            inherit_global_base: grp.inherit_global_base,
            final_outbound_tag:
              pendingLinkage.routeRuleId === 'final' ? opts.outboundTag : grp.final_outbound_tag,
            is_global_base: grp.is_global_base,
            rules: nextRules,
          },
        });
      }
    }
    setStagedOps((prev) => [...prev, ...ops]);
    toast.success(
      `已暂存联动：${pendingLinkage.relayNodeName} → ${pendingLinkage.landingServerName} :${pendingLinkage.landingInbound.port}`,
    );
    setPendingLinkage(null);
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
  const selectedEdge = useMemo(
    () => computedGraph.edges.find((e) => e.id === selectedEdgeId) ?? null,
    [computedGraph.edges, selectedEdgeId],
  );

  const filteredGeoIps = useMemo(() => {
    const list = effectiveSnapshot?.geo_catalog?.geoips ?? [];
    const q = geoSearch.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (g) => g.code.toLowerCase().includes(q) || (g.description ?? '').toLowerCase().includes(q),
    );
  }, [effectiveSnapshot?.geo_catalog?.geoips, geoSearch]);

  const outboundTags = useMemo(
    () => (effectiveSnapshot?.outbounds ?? []).filter((o) => o.protocol !== 'freedom').map((o) => o.tag),
    [effectiveSnapshot?.outbounds],
  );

  const globalBaseGroup = useMemo(
    () => effectiveSnapshot?.route_groups.find((g) => g.is_global_base) ?? null,
    [effectiveSnapshot?.route_groups],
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

  return (
    <div className="relative flex h-[calc(100dvh-3.5rem)] w-full overflow-hidden bg-background">
      {/* ================= LEFT COLLAPSIBLE PALETTE ================= */}
      {paletteOpen ? (
        <aside className="w-[260px] shrink-0 border-r border-border bg-card/95 backdrop-blur-md flex flex-col h-full z-20">
          <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2.5 shrink-0">
            <div className="flex items-center gap-1.5 text-xs font-semibold">
              <Layers className="h-3.5 w-3.5 text-primary" />
              <span>拓扑组件库</span>
            </div>
            <button
              type="button"
              onClick={() => setPaletteOpen(false)}
              className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
              title="收起组件库"
            >
              <PanelLeftClose className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="flex-1 overflow-y-auto p-3 space-y-4 text-xs scrollbar-thin">
            {/* Dynamic GeoData Firewall Ingresses */}
            <section className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold flex items-center gap-1">
                  <Shield className="h-3.5 w-3.5 text-cyan-500" />
                  动态 GeoData 流量入口
                </span>
                {effectiveSnapshot.geo_catalog?.manifest?.version && (
                  <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[9.5px] text-muted-foreground">
                    {effectiveSnapshot.geo_catalog.manifest.version}
                  </span>
                )}
              </div>
              <input
                value={geoSearch}
                onChange={(e) => setGeoSearch(e.target.value)}
                placeholder="搜索 GeoIP 规则码（如 cn / us / cloudflare）"
                className="h-7 w-full rounded-md border border-input bg-background px-2 text-[11px]"
              />
              <select
                value={selectedGeoCode}
                onChange={(e) => setSelectedGeoCode(e.target.value)}
                className="h-8 w-full rounded-md border border-input bg-background px-2 font-mono text-[11px]"
              >
                {filteredGeoIps.length === 0 ? (
                  <option value="">无匹配 GeoIP 条目</option>
                ) : (
                  filteredGeoIps.map((g) => (
                    <option key={g.code} value={g.code.toLowerCase()}>
                      geoip:{g.code} {g.description ? `· ${g.description}` : ''}
                    </option>
                  ))
                )}
              </select>
              <div className="grid grid-cols-2 gap-1.5">
                <Button
                  size="xs"
                  variant="outline"
                  onClick={() => handleSpawnGeoIngress('exclude')}
                  disabled={!selectedGeoCode}
                >
                  <Plus className="h-3 w-3" /> 排除 (!)
                </Button>
                <Button
                  size="xs"
                  variant="outline"
                  onClick={() => handleSpawnGeoIngress('include')}
                  disabled={!selectedGeoCode}
                >
                  <Plus className="h-3 w-3" /> 仅放行
                </Button>
              </div>
              <p className="text-[10.5px] text-muted-foreground leading-relaxed">
                例如选 <code className="font-mono">cn</code> 点「排除 (!)」，即生成「非国内互联网」入口并拖线放行至端口。
              </p>
            </section>

            {/* External Inbounds */}
            <section className="space-y-2 border-t border-border pt-3">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold">外部非托管入站</span>
                <Link
                  to="/inbounds"
                  className="inline-flex items-center gap-0.5 text-[10.5px] text-primary hover:underline"
                >
                  录入 <ExternalLink className="h-2.5 w-2.5" />
                </Link>
              </div>
              {effectiveSnapshot.external_inbounds.length === 0 ? (
                <div className="rounded-lg border border-dashed border-border p-2.5 text-[10.5px] text-muted-foreground">
                  暂无外部入站（如 IPLC/IEPL、第三方中转）。在「入站管理」录入后会自动出现在画布左侧。
                </div>
              ) : (
                <div className="space-y-1">
                  {effectiveSnapshot.external_inbounds.map((ext) => (
                    <div
                      key={ext.id}
                      className="rounded-md border border-border bg-muted/25 px-2 py-1.5 flex items-center justify-between gap-1.5"
                    >
                      <span className="truncate font-medium text-[11px]">{ext.name}</span>
                      <span className="font-mono text-[10px] text-amber-500 shrink-0">
                        {ext.settings?.egress_ips?.length ?? 0} IP
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Virtual Route Groups (1:1 Switchboards) */}
            <section className="space-y-2 border-t border-border pt-3">
              <div className="text-[11px] font-semibold flex items-center gap-1">
                <GitBranch className="h-3.5 w-3.5 text-violet-500" />
                虚拟分流开关板 (1:1 绑定)
              </div>
              <Button
                size="sm"
                variant="outline"
                className="w-full justify-start"
                onClick={() =>
                  setEditingGroup({ open: true, group: null, isGlobalBaseDefault: false })
                }
              >
                <Plus className="h-3.5 w-3.5 text-violet-500" /> 新建分流开关板
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="w-full justify-start"
                onClick={() =>
                  setEditingGroup({
                    open: true,
                    group: globalBaseGroup,
                    isGlobalBaseDefault: true,
                  })
                }
              >
                <Sparkles className="h-3.5 w-3.5 text-primary" />
                {globalBaseGroup
                  ? `全局公共前置 (${globalBaseGroup.rules.length} 条)`
                  : '创建全局公共前置规则'}
              </Button>
            </section>

            {/* Quick Legend */}
            <section className="space-y-1.5 border-t border-border pt-3 text-[10.5px] text-muted-foreground">
              <div className="font-semibold text-foreground">连线图例</div>
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full bg-emerald-500" /> 全网公网放行
              </div>
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full bg-cyan-500" /> GeoIP nftables 放行
              </div>
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full bg-amber-500" /> 外部入站白名单 / 备线
              </div>
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full bg-violet-500" /> 入站 1:1 绑定开关板
              </div>
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full bg-blue-500" /> 中转 → 落地联动放行
              </div>
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full bg-pink-500" /> 链式代理 (via_outbound)
              </div>
            </section>
          </div>
        </aside>
      ) : (
        <button
          type="button"
          onClick={() => setPaletteOpen(true)}
          className="absolute left-3 top-3 z-20 inline-flex items-center gap-1.5 rounded-lg border border-border bg-card/95 px-2.5 py-1.5 text-xs font-medium shadow-md hover:bg-muted"
        >
          <PanelLeftOpen className="h-3.5 w-3.5 text-primary" />
          组件库
        </button>
      )}

      {/* ================= MAIN INFINITE CANVAS ================= */}
      <div className="relative flex-1 min-w-0 h-full">
        {/* Top Floating Toolbar */}
        <div className="pointer-events-none absolute left-3 right-3 top-3 z-10 flex flex-wrap items-center justify-between gap-2">
          <div className="pointer-events-auto flex items-center gap-1 rounded-lg border border-border bg-card/95 p-1 shadow-md backdrop-blur-md">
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
                  'rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors',
                  viewMode === item.k
                    ? 'bg-primary text-primary-foreground shadow-sm'
                    : 'text-muted-foreground hover:bg-muted hover:text-foreground',
                )}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="pointer-events-auto flex flex-wrap items-center gap-1.5 rounded-lg border border-border bg-card/95 p-1 shadow-md backdrop-blur-md">
            <Button size="xs" variant="ghost" onClick={handleAutoLayout} title="按层级自动排版">
              <LayoutGrid className="h-3.5 w-3.5" /> 自动排版
            </Button>
            <Button
              size="xs"
              variant="ghost"
              onClick={() => void fitView({ padding: 0.16, duration: 240 })}
              title="适应画布"
            >
              <Maximize2 className="h-3.5 w-3.5" /> 适应视图
            </Button>
            <Button
              size="xs"
              variant="ghost"
              onClick={() => void refetch()}
              disabled={isFetching}
              title="刷新实时状态"
            >
              <RefreshCw className={cn('h-3.5 w-3.5', isFetching && 'animate-spin')} /> 刷新
            </Button>

            {stagedOps.length > 0 && (
              <>
                <div className="h-4 w-px bg-border mx-0.5" />
                <Button
                  size="xs"
                  variant="outline"
                  onClick={() => {
                    setStagedOps([]);
                    toast.info('已清空全部未下发草稿');
                  }}
                >
                  <RotateCcw className="h-3 w-3" /> 撤销草稿
                </Button>
                <Button size="xs" onClick={() => setApplyOpen(true)}>
                  <Send className="h-3 w-3" />
                  变更预览与下发
                  <span className="ml-0.5 rounded-full bg-primary-foreground/20 px-1.5 font-mono text-[10px]">
                    {stagedOps.length}
                  </span>
                </Button>
              </>
            )}
          </div>
        </div>

        {/* React Flow Infinite Canvas */}
        <ReactFlow
          nodes={rfNodes}
          edges={computedGraph.edges}
          nodeTypes={TOPOLOGY_NODE_TYPES}
          edgeTypes={TOPOLOGY_EDGE_TYPES}
          onNodesChange={onNodesChange}
          onNodeDragStop={onNodeDragStop}
          onConnect={handleConnect}
          onNodeClick={(_e, node) => {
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
          <Background variant={BackgroundVariant.Dots} gap={20} size={1} />
          <Controls position="bottom-left" />
          <MiniMap
            position="bottom-right"
            pannable
            zoomable
            nodeStrokeWidth={2}
            className="!h-28 !w-44"
          />
        </ReactFlow>

        {/* Bottom-Center Floating Path Simulator Bar */}
        <div className="pointer-events-none absolute bottom-4 left-1/2 -translate-x-1/2 z-10 flex items-center gap-2 max-w-[90%]">
          <div className="pointer-events-auto flex items-center gap-2 rounded-full border border-border bg-card/95 px-2.5 py-1.5 shadow-lg backdrop-blur-md">
            <Button
              size="xs"
              variant={trace ? 'secondary' : 'default'}
              className="rounded-full"
              onClick={() => setSimOpen(true)}
            >
              <Search className="h-3 w-3" />
              模拟路径（选用户 · 入站 · 网址）
            </Button>
            {trace && (
              <>
                <div className="flex items-center gap-1.5 text-[11px] font-medium text-foreground max-w-[340px] truncate">
                  <Route className="h-3.5 w-3.5 text-primary shrink-0" />
                  <span className="truncate" title={trace.summary}>
                    {trace.summary}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setTrace(null)}
                  className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-muted text-muted-foreground hover:bg-rose-500/15 hover:text-rose-500"
                  title="清除模拟高亮"
                >
                  <X className="h-3 w-3" />
                </button>
              </>
            )}
          </div>
        </div>
      </div>

      {/* ================= RIGHT INSPECTOR DRAWER ================= */}
      <InspectorDrawer
        selectedNode={selectedNode}
        selectedEdge={selectedEdge}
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

      <LinkageConfirmModal
        pending={pendingLinkage}
        onClose={() => setPendingLinkage(null)}
        onConfirm={handleConfirmLinkage}
      />

      <DryRunApplyModal
        open={applyOpen}
        onClose={() => setApplyOpen(false)}
        operations={stagedOps}
        onApplied={() => {
          setStagedOps([]);
          setTrace(null);
        }}
      />

      <RouteGroupEditorModal
        open={editingGroup.open}
        onClose={() => setEditingGroup({ open: false, group: null })}
        initialGroup={editingGroup.group}
        isGlobalBaseDefault={editingGroup.isGlobalBaseDefault}
        outboundTags={outboundTags}
        onSave={handleSaveRouteGroup}
      />
    </div>
  );
}

export function TopologyPage() {
  return (
    <ReactFlowProvider>
      <TopologyCanvasInner />
    </ReactFlowProvider>
  );
}

export default TopologyPage;
