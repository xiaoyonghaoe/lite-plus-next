import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  Copy,
  ExternalLink,
  GitBranch,
  GripVertical,
  Loader2,
  Lock,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import {
  useDeleteRouteGroupMutation,
  useDeleteRouteMutation,
  useExportShadowrocketMutation,
  useGeoDataConfig,
  useGeoRuleContent,
  useInbounds,
  useOutbounds,
  useProxyUsers,
  useRefreshGeoDataMutation,
  useReorderRoutesMutation,
  useRouteGroups,
  useRouteHitTestMutation,
  useRoutes,
  useSaveGeoDataConfigMutation,
  useServers,
  useUpsertRouteMutation,
} from '../api/endpoints';
import type {
  GeoDataSourceConfig,
  RouteGroup,
  RouteHitTestResult,
  RouteItem,
  RouteSourceRef,
} from '../api/types';
import { Button } from '@/components/ui/button';
import { MultiCombobox, SearchableSelect, type ComboboxOption } from '@/components/ui/combobox';
import { confirmAction } from '@/components/ui/confirm-dialog';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '@/components/ui/Feedback';
import { Input } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { NumberInput } from '@/components/ui/NumberInput';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';
import { copyText } from '../lib/format';
import { BUILTIN_GEO_RULES, checkCrossCoreRouteConflict } from '../lib/routeRules';

const NUMBER_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70 font-mono tabular-nums';

type RouteTab = 'rules' | 'geodata' | 'tester';

interface RouteDraft {
  id?: string;
  name: string;
  priority: number;
  enabled: boolean;
  node_uuids: string[];
  sources: RouteSourceRef[];
  domainsText: string;
  ipsText: string;
  ports: string;
  network: string;
  protocols: string[];
  target_outbound_tag: string;
  failover_policy: 'none' | 'failover';
  backup_outbound_tag: string;
}

const EMPTY_ROUTE: RouteDraft = {
  name: '',
  priority: 100,
  enabled: true,
  node_uuids: [],
  sources: [],
  domainsText: '',
  ipsText: '',
  ports: '',
  network: '',
  protocols: [],
  target_outbound_tag: 'direct',
  failover_policy: 'none',
  backup_outbound_tag: '',
};

const DEFAULT_GEO: GeoDataSourceConfig = {
  repo: 'xiaoyonghaoe/geo-rules',
  branch: 'release',
  path_prefix: '',
  mirror_base_url: 'https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}',
  refresh_interval_hours: 24,
  strict_parity: true,
};

const COMMON_IP_PRESETS: readonly ComboboxOption[] = [
  { value: '10.0.0.0/8', label: '10.0.0.0/8', description: '私有网段 A 类' },
  { value: '172.16.0.0/12', label: '172.16.0.0/12', description: '私有网段 B 类' },
  { value: '192.168.0.0/16', label: '192.168.0.0/16', description: '局域网 C 类' },
  { value: '100.64.0.0/10', label: '100.64.0.0/10', description: 'CGNAT / Tailscale / NetBird' },
];

const RULE_ITEM_TYPE_META: Record<string, { label: string; tone: 'primary' | 'success' | 'warning' | 'muted' }> = {
  domain: { label: 'DOMAIN-SUFFIX', tone: 'primary' },
  full: { label: 'DOMAIN', tone: 'success' },
  keyword: { label: 'KEYWORD', tone: 'warning' },
  regexp: { label: 'REGEXP', tone: 'warning' },
  ip_cidr: { label: 'IP-CIDR', tone: 'warning' },
  ip_range: { label: 'IP-RANGE', tone: 'muted' },
};

const RULE_CONTENT_PAGE_SIZE = 100;

function encodeSourceKey(inboundId: string, virtualInboundId: number | null | undefined): string {
  return virtualInboundId !== null && virtualInboundId !== undefined
    ? `${inboundId}::${virtualInboundId}`
    : inboundId;
}

function parseRuleTokenList(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export function RoutesPage() {
  const navigate = useNavigate();
  const routesQuery = useRoutes();
  const routeGroupsQuery = useRouteGroups();
  const serversQuery = useServers();
  const inboundsQuery = useInbounds();
  const outboundsQuery = useOutbounds();
  const usersQuery = useProxyUsers();
  const geoQuery = useGeoDataConfig();

  const upsertRouteMutation = useUpsertRouteMutation();
  const deleteRouteMutation = useDeleteRouteMutation();
  const deleteRouteGroupMutation = useDeleteRouteGroupMutation();
  const reorderRoutesMutation = useReorderRoutesMutation();
  const saveGeoMutation = useSaveGeoDataConfigMutation();
  const refreshGeoMutation = useRefreshGeoDataMutation();
  const exportShadowrocketMutation = useExportShadowrocketMutation();
  const hitTestMutation = useRouteHitTestMutation();

  const [tab, setTab] = useState<RouteTab>('rules');
  const [search, setSearch] = useState('');
  const [nodeFilter, setNodeFilter] = useState('all');
  const [dragRouteId, setDragRouteId] = useState<string | null>(null);
  const [dragOverRouteId, setDragOverRouteId] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [draft, setDraft] = useState<RouteDraft>(EMPTY_ROUTE);

  const [geoDraft, setGeoDraft] = useState<GeoDataSourceConfig | null>(null);
  const [selectedRuleToken, setSelectedRuleToken] = useState<string>('');
  const [ruleContentSearch, setRuleContentSearch] = useState('');
  const [ruleContentPage, setRuleContentPage] = useState(0);

  // Hit tester state
  const [testNode, setTestNode] = useState('');
  const [testInbound, setTestInbound] = useState('');
  const [testUser, setTestUser] = useState('');
  const [testTarget, setTestTarget] = useState('ppemby.com');
  const [testPort, setTestPort] = useState(443);
  const [testNet, setTestNet] = useState<'tcp' | 'udp'>('tcp');
  const [testResult, setTestResult] = useState<RouteHitTestResult | null>(null);

  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const routes = useMemo(() => routesQuery.data ?? [], [routesQuery.data]);
  const routeGroups = useMemo(() => routeGroupsQuery.data ?? [], [routeGroupsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const inbounds = useMemo(
    () => (inboundsQuery.data ?? []).filter((i) => i.source_type !== 'external'),
    [inboundsQuery.data],
  );
  const outbounds = useMemo(() => outboundsQuery.data ?? [], [outboundsQuery.data]);
  const users = useMemo(() => usersQuery.data ?? [], [usersQuery.data]);

  const effectiveGeo = geoDraft ?? geoQuery.data ?? DEFAULT_GEO;
  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);
  const inboundLookup = useMemo(() => new Map(inbounds.map((i) => [i.id, i])), [inbounds]);

  const resolveSourceLabels = (src: RouteSourceRef): { inboundName: string; virtualName: string } => {
    const inb = inboundLookup.get(src.inbound_id);
    const inboundName = src.inbound_name || inb?.name || src.inbound_id;
    let virtualName = src.virtual_inbound_name || '';
    if (!virtualName && src.virtual_inbound_id !== null && src.virtual_inbound_id !== undefined && inb) {
      virtualName = inb.virtual_inbounds.find((v) => v.id === src.virtual_inbound_id)?.name || '';
    }
    return { inboundName, virtualName };
  };

  const sortedRoutes = useMemo(
    () => [...routes].sort((a, b) => a.priority - b.priority),
    [routes],
  );

  const filteredRoutes = useMemo(() => {
    const q = search.trim().toLowerCase();
    return sortedRoutes.filter((r) => {
      if (nodeFilter !== 'all' && !r.node_uuids.includes(nodeFilter)) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.target_outbound_tag.toLowerCase().includes(q) ||
        r.domains.some((d) => d.toLowerCase().includes(q)) ||
        r.ips.some((ip) => ip.toLowerCase().includes(q))
      );
    });
  }, [sortedRoutes, search, nodeFilter]);

  const filteredRouteGroups = useMemo(() => {
    const q = search.trim().toLowerCase();
    return routeGroups.filter((g: RouteGroup) => {
      if (nodeFilter !== 'all' && !g.is_global_base) {
        const boundNodeMatch = g.bindings.some((b) => {
          const inb = inboundLookup.get(b.inbound_id);
          return inb?.node_uuid === nodeFilter;
        });
        if (!boundNodeMatch) return false;
      }
      if (!q) return true;
      if (
        g.name.toLowerCase().includes(q) ||
        (g.description ?? '').toLowerCase().includes(q) ||
        g.final_outbound_tag.toLowerCase().includes(q)
      ) {
        return true;
      }
      if (
        g.bindings.some((b) => {
          const inb = inboundLookup.get(b.inbound_id);
          return (
            (b.inbound_name ?? inb?.name ?? '').toLowerCase().includes(q) ||
            (b.virtual_inbound_name ?? '').toLowerCase().includes(q)
          );
        })
      ) {
        return true;
      }
      return g.rules.some(
        (r) =>
          r.name.toLowerCase().includes(q) ||
          r.target_outbound_tag.toLowerCase().includes(q) ||
          r.domains.some((d) => d.toLowerCase().includes(q)) ||
          r.ips.some((ip) => ip.toLowerCase().includes(q)),
      );
    });
  }, [routeGroups, search, nodeFilter, inboundLookup]);

  const handleDropReorderRoute = (sourceId: string, targetId: string) => {
    setDragRouteId(null);
    setDragOverRouteId(null);
    if (!sourceId || !targetId || sourceId === targetId) return;
    const srcRoute = sortedRoutes.find((item) => item.id === sourceId);
    const dstRoute = sortedRoutes.find((item) => item.id === targetId);
    if (!srcRoute || !dstRoute || srcRoute.system_managed || dstRoute.system_managed) return;
    const nextIds = sortedRoutes.filter((item) => !item.system_managed).map((item) => item.id);
    const fromIdx = nextIds.indexOf(sourceId);
    const toIdx = nextIds.indexOf(targetId);
    if (fromIdx < 0 || toIdx < 0) return;
    const [moved] = nextIds.splice(fromIdx, 1);
    if (!moved) return;
    nextIds.splice(toIdx, 0, moved);
    setErrorState(null);
    setNotice(null);
    reorderRoutesMutation.mutate(nextIds, {
      onSuccess: () => setNotice('路由优先级已调整并下发关联节点生效 ✓'),
      onError: (err) => setErrorState(err),
    });
  };

  const handleStepReorderRoute = (idx: number, direction: -1 | 1) => {
    const current = filteredRoutes[idx];
    const target = filteredRoutes[idx + direction];
    if (!current || !target || current.system_managed || target.system_managed) return;
    handleDropReorderRoute(current.id, target.id);
  };

  const outboundLookup = useMemo(() => {
    const map = new Map<string, { tag: string; protocol: OutboundItemProto; transport?: string }>();
    map.set('direct', { tag: 'direct', protocol: 'direct' });
    map.set('block', { tag: 'block', protocol: 'block' });
    for (const o of outbounds) {
      map.set(o.tag, {
        tag: o.tag,
        protocol: o.protocol,
        transport: String(o.settings['transport'] ?? ''),
      });
    }
    return map;
  }, [outbounds]);

  type OutboundItemProto = 'direct' | 'block' | 'freedom' | InboundProto;
  type InboundProto = NonNullable<(typeof inbounds)[number]>['protocol'];

  const crossCoreCheck = useMemo(() => {
    const sourceItems = draft.sources
      .map((src) => {
        const inb = inbounds.find((i) => i.id === src.inbound_id);
        if (!inb) return null;
        return {
          inbound_id: inb.id,
          inbound_name: src.virtual_inbound_name
            ? `${inb.name} [${src.virtual_inbound_name}]`
            : inb.name,
          core: inb.core,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    const targetOut = outboundLookup.get(draft.target_outbound_tag) ?? null;
    const backupOut =
      draft.failover_policy === 'failover' && draft.backup_outbound_tag
        ? (outboundLookup.get(draft.backup_outbound_tag) ?? null)
        : null;

    return checkCrossCoreRouteConflict(sourceItems, targetOut, backupOut);
  }, [
    draft.sources,
    draft.target_outbound_tag,
    draft.failover_policy,
    draft.backup_outbound_tag,
    inbounds,
    outboundLookup,
  ]);

  const outboundDetailMap = useMemo(
    () => new Map(outbounds.map((o) => [o.tag, o])),
    [outbounds],
  );

  const selectedTargetOutbound = outboundDetailMap.get(draft.target_outbound_tag) ?? null;

  // Nodes eligible for the chosen outbound: custom outbound's bound nodes, or all servers for direct/block.
  const eligibleServers = useMemo(() => {
    if (!selectedTargetOutbound) return servers;
    const allowed = new Set(selectedTargetOutbound.node_uuids);
    return servers.filter((s) => allowed.has(s.uuid));
  }, [servers, selectedTargetOutbound]);

  // Only show inbounds belonging to the currently selected nodes.
  const eligibleInbounds = useMemo(() => {
    if (draft.node_uuids.length === 0) return [];
    const selectedSet = new Set(draft.node_uuids);
    return inbounds.filter((i) => selectedSet.has(i.node_uuid));
  }, [inbounds, draft.node_uuids]);

  const openNewModal = (prefill?: { domain?: string; ip?: string; name?: string }) => {
    const nextPriority =
      routes.length > 0 ? Math.max(...routes.map((r) => r.priority)) + 1 : 1;
    setDraft({
      ...EMPTY_ROUTE,
      name: prefill?.name ?? '',
      priority: nextPriority,
      domainsText: prefill?.domain ?? '',
      ipsText: prefill?.ip ?? '',
      node_uuids: servers.map((s) => s.uuid),
    });
    setModalOpen(true);
  };

  const openEditModal = (r: RouteItem) => {
    const out = outboundDetailMap.get(r.target_outbound_tag ?? 'direct') ?? null;
    const allowedSet = out ? new Set(out.node_uuids) : null;
    const initialNodes =
      r.node_uuids && r.node_uuids.length > 0
        ? allowedSet
          ? r.node_uuids.filter((u) => allowedSet.has(u))
          : [...r.node_uuids]
        : out
          ? [...out.node_uuids]
          : servers.map((s) => s.uuid);
    const effectiveNodes =
      initialNodes.length > 0
        ? initialNodes
        : out
          ? [...out.node_uuids]
          : servers.map((s) => s.uuid);
    const effectiveNodeSet = new Set(effectiveNodes);
    setDraft({
      id: r.id,
      name: r.name ?? '',
      priority: r.priority,
      enabled: r.enabled,
      node_uuids: effectiveNodes,
      sources: (r.sources ?? []).filter((src) => {
        const inb = inboundLookup.get(src.inbound_id);
        return inb ? effectiveNodeSet.has(inb.node_uuid) : true;
      }),
      domainsText: (r.domains ?? []).join('\n'),
      ipsText: (r.ips ?? []).join('\n'),
      ports: r.ports ?? '',
      network: r.network ?? '',
      protocols: [...(r.protocols ?? [])],
      target_outbound_tag: r.target_outbound_tag ?? 'direct',
      failover_policy: r.failover_policy ?? 'none',
      backup_outbound_tag: r.backup_outbound_tag ?? '',
    });
    setModalOpen(true);
  };

  const toggleNode = (uuid: string) => {
    setDraft((prev) => {
      const nextNodes = prev.node_uuids.includes(uuid)
        ? prev.node_uuids.filter((u) => u !== uuid)
        : [...prev.node_uuids, uuid];
      const nextSet = new Set(nextNodes);
      return {
        ...prev,
        node_uuids: nextNodes,
        sources: prev.sources.filter((src) => {
          const inb = inboundLookup.get(src.inbound_id);
          return inb ? nextSet.has(inb.node_uuid) : true;
        }),
      };
    });
  };

  const handleSourcesChange = (keys: string[]) => {
    const nextSources: RouteSourceRef[] = [];
    for (const key of keys) {
      const [inbId, rawVid] = key.split('::');
      if (!inbId) continue;
      const inb = inboundLookup.get(inbId);
      const vid = rawVid !== undefined ? Number(rawVid) : null;
      const validVid = vid !== null && Number.isFinite(vid) ? vid : null;
      const virt = validVid !== null ? inb?.virtual_inbounds.find((v) => v.id === validVid) : null;
      nextSources.push({
        inbound_id: inbId,
        inbound_name: inb?.name,
        virtual_inbound_id: validVid,
        virtual_inbound_name: virt?.name,
        core: inb?.core,
      });
    }
    setDraft((prev) => ({ ...prev, sources: nextSources }));
  };

  const handleSaveRoute = async () => {
    if (crossCoreCheck.hasConflict) {
      setErrorState(new Error(crossCoreCheck.message));
      return;
    }
    if (draft.node_uuids.length === 0) {
      setErrorState(new Error('请至少选择一个生效节点'));
      return;
    }
    setErrorState(null);
    setNotice(null);
    try {
      await upsertRouteMutation.mutateAsync({
        id: draft.id,
        name: (draft.name ?? '').trim() || `规则 #${draft.priority}`,
        priority: draft.priority,
        enabled: draft.enabled,
        node_uuids: draft.node_uuids,
        sources: draft.sources,
        domains: draft.domainsText
          .split(/[\n,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        ips: draft.ipsText
          .split(/[\n,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        ports: (draft.ports ?? '').trim(),
        network: draft.network,
        protocols: draft.protocols,
        target_outbound_tag: draft.target_outbound_tag,
        failover_policy: draft.failover_policy,
        backup_outbound_tag: draft.failover_policy === 'failover' ? draft.backup_outbound_tag : '',
      });
      setModalOpen(false);
      setNotice('路由规则已保存并触发关联节点配置下发');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveGeo = async () => {
    setErrorState(null);
    try {
      await saveGeoMutation.mutateAsync({ ...effectiveGeo, strict_parity: true });
      setGeoDraft(null);
      setNotice('GeoData 规则源配置已保存 (strict_parity: true)');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRefreshGeo = async () => {
    setErrorState(null);
    try {
      const res = await refreshGeoMutation.mutateAsync();
      setGeoDraft(null);
      setNotice(`GeoData manifest 检查完成${res.tag ? `：当前版本 ${res.tag}` : ''}`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleExportShadowrocketList = async () => {
    setErrorState(null);
    try {
      const text = await exportShadowrocketMutation.mutateAsync('ruleset');
      const lineCount = text
        .split('\n')
        .filter((l) => l.trim().length > 0 && !l.trim().startsWith('#')).length;
      const ok = await copyText(text);
      if (ok) {
        setNotice(`已从后端导出并复制 ✓ Shadowrocket 规则清单（共 ${lineCount} 条 RULE-SET）`);
      } else {
        setNotice(`已导出 Shadowrocket 规则清单（共 ${lineCount} 条，剪贴板受限）`);
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRunHitTest = async (overrideTarget?: string) => {
    const tgt = (overrideTarget ?? testTarget).trim();
    if (!tgt) return;
    if (overrideTarget) setTestTarget(overrideTarget);
    setErrorState(null);
    try {
      const nodeId = testNode || servers[0]?.uuid || '';
      const nodeInbounds = inbounds.filter((i) => !nodeId || i.node_uuid === nodeId);
      let inbId = nodeInbounds[0]?.id || inbounds[0]?.id || '';
      let virtualInboundId: number | null | undefined = undefined;
      if (testInbound) {
        const [parsedInb, parsedVid] = testInbound.split('::');
        inbId = parsedInb || '';
        if (parsedVid) {
          const vidNum = Number(parsedVid);
          if (Number.isFinite(vidNum)) {
            virtualInboundId = vidNum;
          }
        }
      }
      const res = await hitTestMutation.mutateAsync({
        node_uuid: nodeId,
        inbound_id: inbId,
        ...(virtualInboundId !== undefined ? { virtual_inbound_id: virtualInboundId } : {}),
        user_id: testUser || undefined,
        target: tgt,
        port: testPort,
        network: testNet,
      });
      setTestResult(res);
    } catch (err) {
      setErrorState(err);
    }
  };

  const fullGeoCatalog = useMemo(
    () =>
      effectiveGeo.catalog && effectiveGeo.catalog.length > 0
        ? effectiveGeo.catalog
        : BUILTIN_GEO_RULES,
    [effectiveGeo.catalog],
  );

  const geositeSelectOptions = useMemo<ComboboxOption[]>(
    () =>
      fullGeoCatalog
        .filter((g) => g.kind === 'geosite')
        .map((g) => ({
          value: `geosite:${g.code}`,
          label: `geosite:${g.code}`,
          description: g.label,
          keywords: `${g.code} ${g.label} ${g.category}`,
        })),
    [fullGeoCatalog],
  );

  const geoipSelectOptions = useMemo<ComboboxOption[]>(
    () => [
      ...fullGeoCatalog
        .filter((g) => g.kind === 'geoip')
        .map((g) => ({
          value: `geoip:${g.code}`,
          label: `geoip:${g.code}`,
          description: g.label,
          keywords: `${g.code} ${g.label} ${g.category}`,
        })),
      ...COMMON_IP_PRESETS,
    ],
    [fullGeoCatalog],
  );

  const sourceSelectOptions = useMemo<ComboboxOption[]>(() => {
    const showNodePrefix = draft.node_uuids.length > 1;
    return eligibleInbounds.flatMap((inb) => {
      const srvName = serverNameMap.get(inb.node_uuid) ?? '';
      const prefix = showNodePrefix && srvName ? `${srvName} · ` : '';
      const baseOpt: ComboboxOption = {
        value: encodeSourceKey(inb.id, null),
        label: `${prefix}${inb.name}`,
        badge: inb.core,
        description: `${srvName ? `${srvName} · ` : ''}${inb.protocol} :${inb.port}`,
        keywords: `${srvName} ${inb.name} ${inb.core} ${inb.protocol} ${inb.port}`,
      };
      const virtOpts: ComboboxOption[] = inb.virtual_inbounds.map((v) => ({
        value: encodeSourceKey(inb.id, v.id),
        label: `${prefix}${inb.name} [${v.name}]`,
        badge: `虚拟 · ${inb.core}`,
        description: `${srvName ? `${srvName} · ` : ''}虚拟入站 #${v.id} · :${inb.port}`,
        keywords: `${srvName} ${inb.name} ${v.name} ${inb.core} ${inb.protocol} ${inb.port}`,
      }));
      return [baseOpt, ...virtOpts];
    });
  }, [eligibleInbounds, draft.node_uuids.length, serverNameMap]);

  const selectedSourceKeys = useMemo(
    () => draft.sources.map((s) => encodeSourceKey(s.inbound_id, s.virtual_inbound_id)),
    [draft.sources],
  );

  const resolveSourceTagLabel = (key: string): string => {
    const [inbId, rawVid] = key.split('::');
    const inb = inbId ? inboundLookup.get(inbId) : undefined;
    const matchedRef = draft.sources.find(
      (s) => encodeSourceKey(s.inbound_id, s.virtual_inbound_id) === key,
    );
    const baseName = matchedRef?.inbound_name || inb?.name || inbId || key;
    const srvName = inb ? serverNameMap.get(inb.node_uuid) ?? '' : '';
    const prefix = draft.node_uuids.length > 1 && srvName ? `${srvName} · ` : '';
    if (rawVid !== undefined) {
      const vidNum = Number(rawVid);
      const virtName =
        matchedRef?.virtual_inbound_name ||
        inb?.virtual_inbounds.find((v) => v.id === vidNum)?.name ||
        `#${rawVid}`;
      return `${prefix}${baseName} [${virtName}]`;
    }
    return `${prefix}${baseName}`;
  };

  const domainTokens = useMemo(() => parseRuleTokenList(draft.domainsText), [draft.domainsText]);
  const ipTokens = useMemo(() => parseRuleTokenList(draft.ipsText), [draft.ipsText]);

  const setDomainTokens = (next: string[]) => {
    setDraft((prev) => ({ ...prev, domainsText: next.join('\n') }));
  };

  const setIpTokens = (next: string[]) => {
    setDraft((prev) => ({ ...prev, ipsText: next.join('\n') }));
  };

  const testerEligibleInbounds = useMemo(() => {
    const activeNode = testNode || servers[0]?.uuid || '';
    if (!activeNode) return inbounds;
    const filtered = inbounds.filter((i) => i.node_uuid === activeNode);
    return filtered.length > 0 ? filtered : inbounds;
  }, [inbounds, testNode, servers]);

  const geoCatalogOptions = useMemo<ComboboxOption[]>(
    () =>
      fullGeoCatalog.map((item) => ({
        value: `${item.kind}:${item.code}`,
        label: `${item.kind}:${item.code}`,
        description: item.label,
        badge: item.kind === 'geosite' ? 'GeoSite' : 'GeoIP',
        keywords: `${item.kind} ${item.code} ${item.label} ${item.category}`,
      })),
    [fullGeoCatalog],
  );

  const geositeCount = useMemo(
    () => fullGeoCatalog.filter((g) => g.kind === 'geosite').length,
    [fullGeoCatalog],
  );
  const geoipCount = useMemo(
    () => fullGeoCatalog.filter((g) => g.kind === 'geoip').length,
    [fullGeoCatalog],
  );

  const activeGeoEntry = useMemo(() => {
    if (selectedRuleToken) {
      const found = fullGeoCatalog.find((g) => `${g.kind}:${g.code}` === selectedRuleToken);
      if (found) return found;
    }
    return fullGeoCatalog[0] ?? null;
  }, [selectedRuleToken, fullGeoCatalog]);

  const ruleContentQuery = useGeoRuleContent(
    tab === 'geodata' ? (activeGeoEntry?.kind ?? null) : null,
    tab === 'geodata' ? (activeGeoEntry?.code ?? null) : null,
    ruleContentSearch,
    ruleContentPage * RULE_CONTENT_PAGE_SIZE,
    RULE_CONTENT_PAGE_SIZE,
  );

  const handleSelectGeoRule = (token: string) => {
    setSelectedRuleToken(token);
    setRuleContentSearch('');
    setRuleContentPage(0);
  };

  const handleCopyRulePage = async () => {
    const items = ruleContentQuery.data?.items ?? [];
    if (items.length === 0) return;
    const text = items.map((it) => `${it.type}:${it.value}`).join('\n');
    const ok = await copyText(text);
    setNotice(
      ok
        ? `已复制 ${ruleContentQuery.data?.token} 当前页 ${items.length} 条规则 ✓`
        : '剪贴板写入受限，请手动选中复制',
    );
  };

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'rules', label: '路由规则', badge: String(routes.length + routeGroups.length) },
          { key: 'geodata', label: 'GeoData 规则源' },
          { key: 'tester', label: '路由命中测试' },
        ]}
        active={tab}
        onChange={setTab}
      />

      <FeedbackBanner
        error={errorState || routesQuery.error || routeGroupsQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Route Rules */}
      {tab === 'rules' && (
        <div className="space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold tracking-tight">
                路由规则列表（按 Priority 升序匹配 · 支持虚拟入站指定落地）
              </h2>
              <p className="text-xs text-muted-foreground mt-0.5">
                按住行首手柄拖拽调整匹配优先级（越小越先）；同规则内非空条件为 AND 关系，保存自动校验跨内核兼容性
              </p>
            </div>
            <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-2 text-xs w-full lg:w-auto">
              <div className="relative w-full sm:w-48">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="搜索备注 / 域名 / 出站..."
                  className="bg-card pl-8"
                />
              </div>
              <div className="grid grid-cols-2 sm:flex sm:items-center gap-2">
                <AppSelect
                  value={nodeFilter}
                  onValueChange={setNodeFilter}
                  ariaLabel="按节点筛选路由"
                  className="w-full sm:w-36"
                  options={[
                    { value: 'all', label: '全部节点' },
                    ...servers.map((s) => ({ value: s.uuid, label: s.name })),
                  ]}
                />
                <Button onClick={() => openNewModal()} className="w-full sm:w-auto">
                  <Plus className="h-3.5 w-3.5" />
                  新建路由规则
                </Button>
              </div>
            </div>
          </div>

          {routesQuery.isLoading || routeGroupsQuery.isLoading ? (
            <LoadingBar text="正在加载路由规则..." />
          ) : filteredRoutes.length === 0 && filteredRouteGroups.length === 0 ? (
            <EmptyState
              title="暂无匹配的路由规则"
              description="未命中规则的流量默认走 direct；点击「新建路由规则」或前往「网络拓扑画布」编排分流策略"
              action={
                <div className="flex items-center gap-2">
                  <Button variant="outline" onClick={() => navigate('/topology')}>
                    <GitBranch className="h-3.5 w-3.5" />
                    前往拓扑画布
                  </Button>
                  <Button onClick={() => openNewModal()}>
                    <Plus className="h-3.5 w-3.5" />
                    新建路由规则
                  </Button>
                </div>
              }
            />
          ) : (
            <div className="space-y-4">
            {/* Canvas Virtual Route Groups (1:1 Bound Switchboards & Direct Links) */}
            {filteredRouteGroups.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <GitBranch className="h-3.5 w-3.5 text-violet-500" />
                    <span className="text-xs font-semibold text-foreground">
                      画布虚拟路由组（{filteredRouteGroups.length}）
                    </span>
                    <span className="text-[11px] text-muted-foreground">
                      在「网络拓扑画布」新建的虚拟分流开关板、全局前置规则与专线直通路由
                    </span>
                  </div>
                  <Button variant="outline" size="xs" onClick={() => navigate('/topology')}>
                    <ExternalLink className="h-3 w-3" />
                    前往画布连线
                  </Button>
                </div>

                <Card className="overflow-hidden">
                  <Table className="min-w-[960px]">
                    <TableHeader>
                      <TableRow className="hover:bg-transparent">
                        <TableHead className="px-3 w-48">路由组名称</TableHead>
                        <TableHead className="px-3 w-64">绑定入口（入站 / 虚拟入站）</TableHead>
                        <TableHead className="px-3">有序分流规则</TableHead>
                        <TableHead className="px-3 w-36">兜底出口 (Final)</TableHead>
                        <TableHead className="px-4 w-32 text-right">操作</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredRouteGroups.map((g) => {
                        const isDirectPass = g.name.startsWith('直通 · ') && g.rules.length === 0;
                        return (
                          <TableRow key={g.id} className="align-top">
                            <TableCell className="py-3 px-3">
                              <div className="flex items-center gap-1.5 flex-wrap">
                                <span className="font-medium text-foreground">{g.name}</span>
                                {g.is_global_base ? (
                                  <Pill variant="primary" className="text-[10px]">
                                    全局前置
                                  </Pill>
                                ) : isDirectPass ? (
                                  <Pill variant="success" className="text-[10px]">
                                    专线直通
                                  </Pill>
                                ) : (
                                  <Pill variant="muted" className="text-[10px]">
                                    分流开关板
                                  </Pill>
                                )}
                              </div>
                              {g.description && (
                                <div className="text-[11px] text-muted-foreground mt-0.5">
                                  {g.description}
                                </div>
                              )}
                              {!g.is_global_base && g.inherit_global_base && (
                                <div className="text-[10px] text-violet-500 mt-1">
                                  自动继承全局前置规则
                                </div>
                              )}
                            </TableCell>
                            <TableCell className="py-3 px-3">
                              {g.is_global_base ? (
                                <span className="text-[11px] text-muted-foreground">
                                  所有启用继承的开关板生效
                                </span>
                              ) : g.bindings.length === 0 ? (
                                <span className="text-[11px] text-amber-500">
                                  未绑定入口（前往画布拖线绑定）
                                </span>
                              ) : (
                                <div className="flex flex-wrap gap-1">
                                  {g.bindings.map((b, bi) => {
                                    const { inboundName, virtualName } = resolveSourceLabels(b);
                                    const inb = inboundLookup.get(b.inbound_id);
                                    const srvName = inb ? serverNameMap.get(inb.node_uuid) : '';
                                    return (
                                      <Pill
                                        key={`${b.inbound_id}-${b.virtual_inbound_id ?? 'p'}-${bi}`}
                                        variant={virtualName ? 'primary' : 'muted'}
                                        className="font-mono text-[10.5px]"
                                      >
                                        {srvName ? `${srvName} · ` : ''}
                                        {inboundName}
                                        {virtualName ? ` [${virtualName}]` : ''}
                                      </Pill>
                                    );
                                  })}
                                </div>
                              )}
                            </TableCell>
                            <TableCell className="py-3 px-3">
                              {g.rules.length === 0 ? (
                                <span className="text-[11px] text-muted-foreground">
                                  无条件规则（全流量走 Final 兜底出口）
                                </span>
                              ) : (
                                <div className="space-y-1.5">
                                  {g.rules.map((rule) => {
                                    const conds = [
                                      ...(rule.domains ?? []),
                                      ...(rule.ips ?? []),
                                      rule.ports ? `port:${rule.ports}` : '',
                                    ].filter(Boolean);
                                    return (
                                      <div
                                        key={rule.id}
                                        className="flex flex-wrap items-center gap-1.5 text-[11px]"
                                      >
                                        <span className="font-mono text-[10px] text-muted-foreground">
                                          #{rule.priority}
                                        </span>
                                        <span className="font-medium text-foreground">
                                          {rule.name}
                                        </span>
                                        {conds.slice(0, 3).map((c) => (
                                          <Pill key={c} variant="muted" className="font-mono text-[10px]">
                                            {c}
                                          </Pill>
                                        ))}
                                        {conds.length > 3 && (
                                          <span className="text-[10px] text-muted-foreground">
                                            +{conds.length - 3}
                                          </span>
                                        )}
                                        <span className="text-muted-foreground">→</span>
                                        <Pill
                                          variant={
                                            rule.target_outbound_tag === 'block'
                                              ? 'error'
                                              : rule.target_outbound_tag === 'direct'
                                                ? 'success'
                                                : 'primary'
                                          }
                                          className="font-mono text-[10px]"
                                        >
                                          {rule.target_outbound_tag}
                                        </Pill>
                                      </div>
                                    );
                                  })}
                                </div>
                              )}
                            </TableCell>
                            <TableCell className="py-3 px-3">
                              <Pill
                                variant={
                                  g.final_outbound_tag === 'block'
                                    ? 'error'
                                    : g.final_outbound_tag === 'direct'
                                      ? 'success'
                                      : 'primary'
                                }
                                className="font-mono text-[11px]"
                              >
                                {g.final_outbound_tag || 'direct'}
                              </Pill>
                            </TableCell>
                            <TableCell className="py-3 px-4 text-right whitespace-nowrap">
                              <div className="inline-flex items-center justify-end gap-1">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() => navigate('/topology')}
                                  title="前往拓扑画布编辑与拖线"
                                >
                                  <ExternalLink className="h-3 w-3" />
                                  画布
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  onClick={() => {
                                    void confirmAction({
                                      title: '删除虚拟路由组',
                                      description: `确认删除虚拟路由组「${g.name}」？关联入站将解除绑定并同步下发节点。`,
                                      confirmText: '删除',
                                    }).then((ok) => {
                                      if (!ok) return;
                                      deleteRouteGroupMutation.mutate(g.id, {
                                        onSuccess: () =>
                                          setNotice(`虚拟路由组「${g.name}」已删除`),
                                        onError: (err) => setErrorState(err),
                                      });
                                    });
                                  }}
                                  title="删除虚拟路由组"
                                  aria-label={`删除虚拟路由组 ${g.name}`}
                                  className="text-muted-foreground hover:text-destructive hover:bg-destructive/10"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </Card>
              </div>
            )}

            {filteredRoutes.length > 0 && (
            <>
            <Card className="hidden md:block overflow-hidden">
              <Table className="min-w-[1040px]">
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="px-3 w-24" title="按住手柄拖拽调整优先级">
                      优先级
                    </TableHead>
                    <TableHead className="px-3 w-40">规则备注</TableHead>
                    <TableHead className="px-3">适用节点</TableHead>
                    <TableHead className="px-3">源入站 / 虚拟入站</TableHead>
                    <TableHead className="px-3">匹配条件（AND）</TableHead>
                    <TableHead className="px-3">目标出站</TableHead>
                    <TableHead className="px-3 w-16 text-center">启用</TableHead>
                    <TableHead className="px-4 text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredRoutes.map((r) => {
                    const isSystem = Boolean(r.system_managed);
                    const isDragging = dragRouteId === r.id;
                    const isDragOver = !isSystem && dragOverRouteId === r.id && dragRouteId !== r.id;
                    const nodeNames = r.node_uuids
                      .map((uid) => serverNameMap.get(uid) || uid)
                      .filter(Boolean);
                    return (
                    <TableRow
                      key={r.id}
                      draggable={!isSystem && !reorderRoutesMutation.isPending}
                      onDragStart={(e) => {
                        if (isSystem) {
                          e.preventDefault();
                          return;
                        }
                        setDragRouteId(r.id);
                        e.dataTransfer.effectAllowed = 'move';
                        e.dataTransfer.setData('text/plain', r.id);
                      }}
                      onDragOver={(e) => {
                        if (isSystem) return;
                        e.preventDefault();
                        e.dataTransfer.dropEffect = 'move';
                        if (dragOverRouteId !== r.id) setDragOverRouteId(r.id);
                      }}
                      onDragLeave={() => {
                        if (dragOverRouteId === r.id) setDragOverRouteId(null);
                      }}
                      onDrop={(e) => {
                        if (isSystem) return;
                        e.preventDefault();
                        const srcId = dragRouteId || e.dataTransfer.getData('text/plain');
                        handleDropReorderRoute(srcId, r.id);
                      }}
                      onDragEnd={() => {
                        setDragRouteId(null);
                        setDragOverRouteId(null);
                      }}
                      className={`group ${r.enabled ? '' : 'opacity-55'} ${
                        isSystem ? 'bg-amber-500/[0.04]' : ''
                      } ${isDragging ? 'opacity-40' : ''} ${
                        isDragOver ? 'ring-2 ring-inset ring-ring bg-accent/60' : ''
                      }`}
                    >
                      <TableCell className="py-3 px-3 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {isSystem ? (
                            <span
                              className="inline-flex items-center justify-center p-1 rounded text-amber-600 dark:text-amber-400"
                              title="系统托管路由，优先级固定置顶，不可拖拽"
                            >
                              <Lock className="h-3.5 w-3.5" />
                            </span>
                          ) : (
                            <span
                              className="inline-flex items-center justify-center cursor-grab active:cursor-grabbing p-1 rounded text-muted-foreground hover:bg-accent hover:text-foreground transition"
                              title="按住拖拽调整优先级"
                            >
                              <GripVertical className="h-3.5 w-3.5" />
                            </span>
                          )}
                          <span className="font-mono tabular-nums text-muted-foreground">
                            #{r.priority}
                          </span>
                        </div>
                      </TableCell>
                      <TableCell className="py-3 px-3 max-w-[220px]">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="font-medium text-foreground truncate" title={r.name}>
                            {r.name}
                          </span>
                          {isSystem && (
                            <Pill variant="warning" className="shrink-0">
                              系统托管
                            </Pill>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="py-3 px-3">
                        {nodeNames.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {nodeNames.map((n) => (
                              <Pill key={n} variant="muted">
                                {n}
                              </Pill>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">全部节点</span>
                        )}
                      </TableCell>
                      <TableCell className="py-3 px-3">
                        {r.sources.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {r.sources.map((src, i) => {
                              const resolved = resolveSourceLabels(src);
                              return (
                                <Pill
                                  key={`${src.inbound_id}-${src.virtual_inbound_id ?? 'p'}-${i}`}
                                  variant="primary"
                                >
                                  {resolved.inboundName}
                                  {resolved.virtualName ? ` [${resolved.virtualName}]` : ''}
                                </Pill>
                              );
                            })}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">全部入站</span>
                        )}
                      </TableCell>
                      <TableCell className="py-3 px-3">
                        <div className="flex flex-wrap gap-1">
                          {r.user_names && r.user_names.length > 0 && (
                            <span className="px-1.5 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/25 text-emerald-700 dark:text-emerald-300 font-mono">
                              user: {r.user_names.join(', ')}
                            </span>
                          )}
                          {r.domains.length > 0 && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono">
                              domain: {r.domains.join(', ')}
                            </span>
                          )}
                          {r.ips.length > 0 && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono">
                              ip: {r.ips.join(', ')}
                            </span>
                          )}
                          {r.ports && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono">
                              port: {r.ports}
                            </span>
                          )}
                          {r.network && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono">
                              net: {r.network}
                            </span>
                          )}
                          {r.protocols.length > 0 && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono">
                              proto: {r.protocols.join(', ')}
                            </span>
                          )}
                          {r.domains.length === 0 &&
                            r.ips.length === 0 &&
                            !r.ports &&
                            !r.network &&
                            r.protocols.length === 0 &&
                            !(r.user_names && r.user_names.length > 0) && (
                              <span className="text-muted-foreground">
                                全部流量
                              </span>
                            )}
                        </div>
                      </TableCell>
                      <TableCell className="py-3 px-3 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <Pill
                            variant={
                              r.target_outbound_tag === 'block'
                                ? 'error'
                                : r.target_outbound_tag === 'direct'
                                  ? 'success'
                                  : 'primary'
                            }
                          >
                            {r.target_outbound_tag}
                          </Pill>
                          {r.failover_policy === 'failover' && r.backup_outbound_tag && (
                            <span title={`故障备用出站：${r.backup_outbound_tag}`}>
                              <Pill variant="muted">备: {r.backup_outbound_tag}</Pill>
                            </span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="py-3 px-3 text-center whitespace-nowrap">
                        <Switch
                          checked={r.enabled}
                          disabled={isSystem}
                          onChange={(next) => {
                            if (isSystem) return;
                            upsertRouteMutation.mutate(
                              { ...r, enabled: next },
                              { onError: (err) => setErrorState(err) },
                            );
                          }}
                          ariaLabel={`切换路由 ${r.name}`}
                        />
                      </TableCell>
                      <TableCell className="py-3 px-4 text-right whitespace-nowrap">
                        {isSystem ? (
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => navigate('/settings-cf?tab=security')}
                            title="系统托管路由不可在此编辑，前往「系统设置 → 账号与访问安全」修改"
                          >
                            <ExternalLink className="h-3 w-3" />
                            <span>去开关设置</span>
                          </Button>
                        ) : (
                          <div className="inline-flex items-center justify-end gap-1">
                            <Button
                              variant="ghost"
                              size="icon"
                              onClick={() => openEditModal(r)}
                              title="编辑路由规则"
                              aria-label={`编辑路由规则 ${r.name}`}
                            >
                              <Pencil className="h-3.5 w-3.5" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              onClick={() => {
                                void confirmAction({
                                  title: '删除路由规则',
                                  description: `确认删除路由规则「${r.name}」？`,
                                  confirmText: '删除',
                                }).then((ok) => {
                                  if (!ok) return;
                                  deleteRouteMutation.mutate(r.id, {
                                    onSuccess: () => setNotice(`路由规则「${r.name}」已删除`),
                                    onError: (err) => setErrorState(err),
                                  });
                                });
                              }}
                              title="删除路由规则"
                              aria-label={`删除路由规则 ${r.name}`}
                              className="text-muted-foreground hover:text-destructive hover:bg-destructive/10"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        )}
                      </TableCell>
                    </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </Card>

            {/* Mobile Route Card List */}
            <div className="md:hidden space-y-2.5">
              {filteredRoutes.map((r, idx) => {
                const isSystem = Boolean(r.system_managed);
                const nodeNames = r.node_uuids
                  .map((uid) => serverNameMap.get(uid) || uid)
                  .filter(Boolean);
                const hasMatchCond =
                  (r.user_names?.length ?? 0) > 0 ||
                  r.domains.length > 0 ||
                  r.ips.length > 0 ||
                  Boolean(r.ports) ||
                  Boolean(r.network) ||
                  r.protocols.length > 0;

                return (
                  <Card
                    key={r.id}
                    className={`p-3.5 space-y-3 ${r.enabled ? '' : 'opacity-60'} ${
                      isSystem ? 'border-amber-500/35 bg-amber-500/[0.03]' : ''
                    }`}
                  >
                    {/* Header */}
                    <div className="flex items-start justify-between gap-2.5">
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="shrink-0 px-1.5 py-0.5 rounded bg-muted border border-border font-mono text-[11px] tabular-nums text-muted-foreground inline-flex items-center gap-1">
                            {isSystem && <Lock className="h-3 w-3 text-amber-600 dark:text-amber-400" />}
                            #{r.priority}
                          </span>
                          <span className="font-semibold text-sm text-foreground truncate">
                            {r.name}
                          </span>
                          {isSystem && (
                            <Pill variant="warning" className="shrink-0">
                              系统托管
                            </Pill>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Pill
                            variant={
                              r.target_outbound_tag === 'block'
                                ? 'error'
                                : r.target_outbound_tag === 'direct'
                                  ? 'success'
                                  : 'primary'
                            }
                          >
                            → {r.target_outbound_tag}
                          </Pill>
                          {r.failover_policy === 'failover' && r.backup_outbound_tag && (
                            <Pill variant="muted">备: {r.backup_outbound_tag}</Pill>
                          )}
                        </div>
                      </div>
                      <div className="shrink-0 pt-0.5">
                        <Switch
                          checked={r.enabled}
                          disabled={isSystem}
                          onChange={(next) => {
                            if (isSystem) return;
                            upsertRouteMutation.mutate(
                              { ...r, enabled: next },
                              { onError: (err) => setErrorState(err) },
                            );
                          }}
                          ariaLabel={`切换路由 ${r.name}`}
                        />
                      </div>
                    </div>

                    {/* Body */}
                    <div className="space-y-2 pt-2.5 border-t border-border text-[11px]">
                      <div className="space-y-1">
                        <div className="text-muted-foreground">适用节点</div>
                        {nodeNames.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {nodeNames.map((n) => (
                              <Pill key={n} variant="muted">
                                {n}
                              </Pill>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">全部节点</span>
                        )}
                      </div>

                      <div className="space-y-1">
                        <div className="text-muted-foreground">源入站 / 虚拟入站</div>
                        {r.sources.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {r.sources.map((src, i) => {
                              const resolved = resolveSourceLabels(src);
                              return (
                                <Pill
                                  key={`${src.inbound_id}-${src.virtual_inbound_id ?? 'p'}-${i}`}
                                  variant="primary"
                                >
                                  {resolved.inboundName}
                                  {resolved.virtualName ? ` [${resolved.virtualName}]` : ''}
                                </Pill>
                              );
                            })}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">全部入站</span>
                        )}
                      </div>

                      <div className="space-y-1">
                        <div className="text-muted-foreground">匹配条件（AND）</div>
                        <div className="flex flex-wrap gap-1">
                          {r.user_names && r.user_names.length > 0 && (
                            <span className="px-1.5 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/25 text-emerald-700 dark:text-emerald-300 font-mono break-all">
                              user: {r.user_names.join(', ')}
                            </span>
                          )}
                          {r.domains.length > 0 && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono break-all">
                              domain: {r.domains.join(', ')}
                            </span>
                          )}
                          {r.ips.length > 0 && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono break-all">
                              ip: {r.ips.join(', ')}
                            </span>
                          )}
                          {r.ports && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono break-all">
                              port: {r.ports}
                            </span>
                          )}
                          {r.network && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono">
                              net: {r.network}
                            </span>
                          )}
                          {r.protocols.length > 0 && (
                            <span className="px-1.5 py-0.5 rounded-md bg-muted/60 border border-border font-mono">
                              proto: {r.protocols.join(', ')}
                            </span>
                          )}
                          {!hasMatchCond && (
                            <span className="text-muted-foreground">全部流量</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Footer Action Bar */}
                    <div className="pt-2.5 border-t border-border flex flex-wrap items-center justify-between gap-2">
                      {isSystem ? (
                        <div className="flex items-center justify-between w-full gap-2">
                          <span className="text-[11px] text-muted-foreground">
                            系统托管只读规则，请在安全开关处编辑
                          </span>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => navigate('/settings-cf?tab=security')}
                          >
                            <ExternalLink className="h-3.5 w-3.5" />
                            <span>去开关设置</span>
                          </Button>
                        </div>
                      ) : (
                        <>
                          <div className="inline-flex items-center gap-1">
                            <Button
                              variant="outline"
                              size="icon"
                              className="h-8 w-8"
                              disabled={
                                idx === 0 ||
                                Boolean(filteredRoutes[idx - 1]?.system_managed) ||
                                reorderRoutesMutation.isPending
                              }
                              onClick={() => handleStepReorderRoute(idx, -1)}
                              aria-label={`提高优先级 ${r.name}`}
                              title="提高优先级"
                            >
                              <ArrowUp className="h-3.5 w-3.5" />
                            </Button>
                            <Button
                              variant="outline"
                              size="icon"
                              className="h-8 w-8"
                              disabled={
                                idx === filteredRoutes.length - 1 ||
                                Boolean(filteredRoutes[idx + 1]?.system_managed) ||
                                reorderRoutesMutation.isPending
                              }
                              onClick={() => handleStepReorderRoute(idx, 1)}
                              aria-label={`降低优先级 ${r.name}`}
                              title="降低优先级"
                            >
                              <ArrowDown className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => openEditModal(r)}
                            >
                              <Pencil className="h-3.5 w-3.5" />
                              编辑
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => {
                                void confirmAction({
                                  title: '删除路由规则',
                                  description: `确认删除路由规则「${r.name}」？`,
                                  confirmText: '删除',
                                }).then((ok) => {
                                  if (!ok) return;
                                  deleteRouteMutation.mutate(r.id, {
                                    onSuccess: () => setNotice(`路由规则「${r.name}」已删除`),
                                    onError: (err) => setErrorState(err),
                                  });
                                });
                              }}
                              className="text-destructive border-destructive/30 hover:text-destructive hover:bg-destructive/10"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              删除
                            </Button>
                          </div>
                        </>
                      )}
                    </div>
                  </Card>
                );
              })}
            </div>
            </>
            )}
            </div>
          )}

          {/* Bottom 3-Item Guardrail Strip (1:1 Prototype L740-744) */}
          <Card className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
            <span>
              🔀 <strong className="text-foreground">默认兜底</strong>：未命中上方任何规则的流量自动走{' '}
              <code className="font-mono">direct</code>（直连）
            </span>
            <span>
              🛡️ <strong className="text-foreground">跨内核强校验</strong>：
              <code className="font-mono">Xray</code> 源入站禁止路由至{' '}
              <code className="font-mono">AnyTLS / HY2 / TUIC</code> 出站
            </span>
            <span>
              📦 <strong className="text-foreground">规则集来源</strong>：直接引用「GeoData 规则源」中的{' '}
              <code className="font-mono">geosite:*</code> / <code className="font-mono">geoip:*</code>
            </span>
          </Card>
        </div>
      )}

      {/* TAB 2: GeoData Source Config & Built-in Catalog */}
      {tab === 'geodata' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <Card className="lg:col-span-7 p-4 sm:p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold tracking-tight">
                    GeoData 单一规则源配置（geo-rules）
                  </h3>
                  <p className="text-muted-foreground mt-0.5">
                    面板每 30 分钟检测 <code className="font-mono">manifest.json</code> 变更并扇出推送至各节点（带 SHA256 严格校验）
                  </p>
                </div>
                <Pill variant="success">strict_parity: true</Pill>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-muted-foreground">GitHub 仓库（owner/repo）</span>
                  <Input
                    value={effectiveGeo.repo}
                    onChange={(e) => setGeoDraft({ ...effectiveGeo, repo: e.target.value })}
                    className="font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-muted-foreground">发布分支（branch）</span>
                  <Input
                    value={effectiveGeo.branch}
                    onChange={(e) => setGeoDraft({ ...effectiveGeo, branch: e.target.value })}
                    className="font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-muted-foreground">路径前缀（path_prefix，可选）</span>
                  <Input
                    value={effectiveGeo.path_prefix}
                    onChange={(e) => setGeoDraft({ ...effectiveGeo, path_prefix: e.target.value })}
                    placeholder="留空表示仓库根目录"
                    className="font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-muted-foreground">定时检查周期（小时，0=仅手动）</span>
                  <NumberInput
                    min={0}
                    max={720}
                    value={effectiveGeo.refresh_interval_hours}
                    onChange={(v) =>
                      setGeoDraft({
                        ...effectiveGeo,
                        refresh_interval_hours: v,
                      })
                    }
                    className={NUMBER_INPUT_CLASS}
                  />
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <span className="text-muted-foreground flex flex-wrap items-center justify-between gap-2">
                    <span>下载镜像模板（mirror_base_url）</span>
                    <span className="flex items-center gap-1.5 text-[11px]">
                      <button
                        type="button"
                        onClick={() =>
                          setGeoDraft({
                            ...effectiveGeo,
                            mirror_base_url: 'https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}',
                          })
                        }
                        className="text-foreground underline-offset-2 hover:underline font-medium"
                      >
                        jsDelivr CDN
                      </button>
                      <span className="text-border">|</span>
                      <button
                        type="button"
                        onClick={() =>
                          setGeoDraft({
                            ...effectiveGeo,
                            mirror_base_url: 'https://raw.githubusercontent.com/{repo}/{branch}/{path}',
                          })
                        }
                        className="text-foreground underline-offset-2 hover:underline font-medium"
                      >
                        GitHub Raw
                      </button>
                      <span className="text-border">|</span>
                      <button
                        type="button"
                        onClick={() =>
                          setGeoDraft({
                            ...effectiveGeo,
                            mirror_base_url:
                              'https://ghproxy.net/https://raw.githubusercontent.com/{repo}/{branch}/{path}',
                          })
                        }
                        className="text-foreground underline-offset-2 hover:underline font-medium"
                      >
                        自定义反代
                      </button>
                    </span>
                  </span>
                  <Input
                    value={effectiveGeo.mirror_base_url}
                    onChange={(e) =>
                      setGeoDraft({ ...effectiveGeo, mirror_base_url: e.target.value })
                    }
                    className="font-mono"
                  />
                  <div className="text-[11px] text-muted-foreground">
                    支持占位符 <code className="font-mono">{'{repo}'}</code> /{' '}
                    <code className="font-mono">{'{branch}'}</code> /{' '}
                    <code className="font-mono">{'{path}'}</code>
                    ，自动同时供主控、Agent 与客户端订阅使用
                  </div>
                </label>
              </div>
              <div className="pt-3 border-t border-border flex flex-wrap items-center justify-between gap-2">
                <span className="text-muted-foreground">
                  {effectiveGeo.last_checked_at
                    ? `上次检查：${effectiveGeo.last_checked_at}`
                    : '保存后将按周期检查 manifest.json 变更'}
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="outline"
                    disabled={refreshGeoMutation.isPending}
                    onClick={() => void handleRefreshGeo()}
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${refreshGeoMutation.isPending ? 'animate-spin' : ''}`}
                    />
                    立即检查更新
                  </Button>
                  <Button
                    disabled={saveGeoMutation.isPending}
                    onClick={() => void handleSaveGeo()}
                  >
                    {saveGeoMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    保存规则源
                  </Button>
                </div>
              </div>
            </Card>

            <Card className="lg:col-span-5 p-4 sm:p-5 space-y-3.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold tracking-tight">当前规则快照 &amp; 四端产物</h3>
                <div className="flex items-center gap-1.5">
                  {effectiveGeo.last_sha256 && (
                    <span className="text-[10px] font-mono text-muted-foreground">
                      sha256:{effectiveGeo.last_sha256.slice(0, 8)}
                    </span>
                  )}
                  <Pill variant="primary" className="font-mono">
                    {effectiveGeo.last_tag || '待同步'}
                  </Pill>
                </div>
              </div>
              <div className="space-y-2">
                <div className="p-3 rounded-lg bg-muted/40 border border-border flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">sing-box 二进制规则集</div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      srs/{'{geosite,geoip}'}/*.srs
                    </div>
                  </div>
                  <Pill variant="success">SHA256 严格校验</Pill>
                </div>
                <div className="p-3 rounded-lg bg-muted/40 border border-border flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">Xray GeoData 数据文件</div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      dat/geosite.dat · geoip.dat
                    </div>
                  </div>
                  <Pill variant="success">SHA256 一致</Pill>
                </div>
                <div className="p-3 rounded-lg bg-muted/40 border border-border flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">MaxMind Country.mmdb</div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      含 PRIVATE + ISO 国家码
                    </div>
                  </div>
                  <Pill variant="success">Mihomo / 订阅共用</Pill>
                </div>
                <div className="p-3 rounded-lg bg-muted/40 border border-border flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">Shadowrocket 规则清单</div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      shadowrocket/*.list · domainset
                    </div>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={exportShadowrocketMutation.isPending}
                    onClick={() => void handleExportShadowrocketList()}
                  >
                    <Copy className="h-3 w-3" />
                    {exportShadowrocketMutation.isPending ? '导出中...' : '导出并复制清单'}
                  </Button>
                </div>
              </div>
            </Card>
          </div>

          <Card className="p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold tracking-tight">规则集内容浏览器</h3>
                <p className="text-muted-foreground mt-0.5">
                  来自当前 <code className="font-mono">manifest.json</code> · 共 {geositeCount} 个 Geosite + {geoipCount} 个 GeoIP 规则集，通过下方下拉框选择查看具体条目
                </p>
              </div>
              <div className="w-full sm:w-80">
                <SearchableSelect
                  value={activeGeoEntry ? `${activeGeoEntry.kind}:${activeGeoEntry.code}` : ''}
                  onChange={handleSelectGeoRule}
                  options={geoCatalogOptions}
                  ariaLabel="选择要查看的 GeoData 规则集"
                  placeholder="选择规则集查看内容..."
                  searchPlaceholder="搜索规则名或说明（如 netbird / openai / cn）..."
                  emptyText="未找到匹配的规则集"
                />
              </div>
            </div>

            {activeGeoEntry && (
              <div className="rounded-xl border border-border bg-muted/25 overflow-hidden">
                <div className="px-4 py-3 border-b border-border bg-card flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <Pill variant={activeGeoEntry.kind === 'geosite' ? 'primary' : 'warning'} className="font-mono">
                      {activeGeoEntry.kind}:{activeGeoEntry.code}
                    </Pill>
                    <span className="font-semibold text-foreground">{activeGeoEntry.label}</span>
                    {ruleContentQuery.data && (
                      <>
                        <Pill variant={ruleContentQuery.data.source === 'srs' ? 'success' : 'muted'}>
                          {ruleContentQuery.data.source === 'srs' ? '已同步 .srs' : '内置基线'}
                        </Pill>
                        <span className="text-[11px] text-muted-foreground tabular-nums">
                          共 {ruleContentQuery.data.total.toLocaleString()} 条
                          {ruleContentSearch.trim() &&
                            ` · 命中 ${ruleContentQuery.data.filtered.toLocaleString()} 条`}
                        </span>
                      </>
                    )}
                  </div>
                  <div className="flex flex-col sm:flex-row sm:items-center gap-2 w-full sm:w-auto">
                    <div className="relative w-full sm:w-52">
                      <Search className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
                      <Input
                        value={ruleContentSearch}
                        onChange={(e) => {
                          setRuleContentSearch(e.target.value);
                          setRuleContentPage(0);
                        }}
                        placeholder="搜索当前规则集内容..."
                        className="pl-8 font-mono"
                      />
                    </div>
                    <Button
                      variant="outline"
                      size="sm"
                      className="w-full sm:w-auto shrink-0"
                      disabled={!ruleContentQuery.data?.items.length}
                      onClick={() => void handleCopyRulePage()}
                    >
                      <Copy className="h-3 w-3" />
                      <span>复制当前页</span>
                    </Button>
                  </div>
                </div>

                {ruleContentQuery.data && Object.keys(ruleContentQuery.data.type_counts).length > 0 && (
                  <div className="px-4 py-2 border-b border-border bg-muted/35 flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                    <span>条目构成：</span>
                    {Object.entries(ruleContentQuery.data.type_counts).map(([t, cnt]) => {
                      const meta = RULE_ITEM_TYPE_META[t] ?? { label: t.toUpperCase(), tone: 'muted' as const };
                      return (
                        <span
                          key={t}
                          className="inline-flex items-center gap-1 rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[10px]"
                        >
                          <span className="text-foreground">{meta.label}</span>
                          <span className="text-muted-foreground tabular-nums">{cnt.toLocaleString()}</span>
                        </span>
                      );
                    })}
                  </div>
                )}

                {ruleContentQuery.isLoading ? (
                  <div className="p-6">
                    <LoadingBar text={`正在加载 ${activeGeoEntry.kind}:${activeGeoEntry.code} 规则内容...`} />
                  </div>
                ) : ruleContentQuery.error ? (
                  <div className="p-4">
                    <FeedbackBanner error={ruleContentQuery.error} />
                  </div>
                ) : !ruleContentQuery.data || ruleContentQuery.data.items.length === 0 ? (
                  <div className="py-8 px-4 text-center text-muted-foreground">
                    {ruleContentSearch.trim()
                      ? `未找到包含「${ruleContentSearch.trim()}」的规则条目`
                      : '该规则集暂无可展示条目；请先点击上方「立即检查更新」拉取最新规则快照'}
                  </div>
                ) : (
                  <>
                    <div className="max-h-[360px] overflow-y-auto scrollbar-thin bg-card">
                      <div className="hidden md:block">
                        <Table className="min-w-[480px]">
                          <TableHeader>
                            <TableRow className="hover:bg-transparent">
                              <TableHead className="w-16 px-4">#</TableHead>
                              <TableHead className="w-36 px-4">匹配类型</TableHead>
                              <TableHead className="px-4">规则内容</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {ruleContentQuery.data.items.map((entry, idx) => {
                              const meta = RULE_ITEM_TYPE_META[entry.type] ?? {
                                label: entry.type.toUpperCase(),
                                tone: 'muted' as const,
                              };
                              const rowNum = ruleContentQuery.data.offset + idx + 1;
                              return (
                                <TableRow key={`${entry.type}:${entry.value}:${rowNum}`}>
                                  <TableCell className="py-1.5 px-4 font-mono text-[11px] text-muted-foreground tabular-nums">
                                    {rowNum}
                                  </TableCell>
                                  <TableCell className="py-1.5 px-4 whitespace-nowrap">
                                    <Pill variant={meta.tone} className="font-mono text-[10px]">
                                      {meta.label}
                                    </Pill>
                                  </TableCell>
                                  <TableCell className="py-1.5 px-4 font-mono text-foreground break-all select-all">
                                    {entry.value}
                                  </TableCell>
                                </TableRow>
                              );
                            })}
                          </TableBody>
                        </Table>
                      </div>

                      {/* Mobile Compact GeoRule Row List */}
                      <div className="md:hidden divide-y divide-border">
                        {ruleContentQuery.data.items.map((entry, idx) => {
                          const meta = RULE_ITEM_TYPE_META[entry.type] ?? {
                            label: entry.type.toUpperCase(),
                            tone: 'muted' as const,
                          };
                          const rowNum = ruleContentQuery.data.offset + idx + 1;
                          return (
                            <div
                              key={`${entry.type}:${entry.value}:${rowNum}`}
                              className="px-3.5 py-2 space-y-1"
                            >
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                                  #{rowNum}
                                </span>
                                <Pill variant={meta.tone} className="font-mono text-[10px]">
                                  {meta.label}
                                </Pill>
                              </div>
                              <div className="font-mono text-xs text-foreground break-all select-all">
                                {entry.value}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    {(() => {
                      const totalFiltered = ruleContentQuery.data.filtered;
                      const totalPages = Math.max(1, Math.ceil(totalFiltered / RULE_CONTENT_PAGE_SIZE));
                      const from = ruleContentQuery.data.offset + 1;
                      const to = ruleContentQuery.data.offset + ruleContentQuery.data.items.length;
                      return (
                        <div className="px-4 py-2.5 border-t border-border bg-muted/35 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                          <span className="tabular-nums">
                            显示第 {from.toLocaleString()} – {to.toLocaleString()} 条，共 {totalFiltered.toLocaleString()} 条
                          </span>
                          {totalPages > 1 && (
                            <div className="flex items-center gap-1.5">
                              <Button
                                variant="outline"
                                size="xs"
                                disabled={ruleContentPage <= 0}
                                onClick={() => setRuleContentPage((p) => Math.max(0, p - 1))}
                              >
                                <ChevronLeft className="h-3 w-3" />
                                <span>上一页</span>
                              </Button>
                              <span className="px-1.5 font-mono tabular-nums text-foreground">
                                {ruleContentPage + 1} / {totalPages}
                              </span>
                              <Button
                                variant="outline"
                                size="xs"
                                disabled={ruleContentPage + 1 >= totalPages}
                                onClick={() => setRuleContentPage((p) => Math.min(totalPages - 1, p + 1))}
                              >
                                <span>下一页</span>
                                <ChevronRight className="h-3 w-3" />
                              </Button>
                            </div>
                          )}
                        </div>
                      );
                    })()}
                  </>
                )}
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 3: .srs Route Hit Tester */}
      {tab === 'tester' && (
        <Card className="p-4 sm:p-5 space-y-4">
          <div>
            <h2 className="text-sm font-semibold tracking-tight">
              路由命中测试器（内置 .srs 二进制求值器 + 目标节点模拟）
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">
              支持按源入站与用户授权联合校验，完整展示逐条规则命中轨迹与最终出站
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5 text-xs">
            <div className="space-y-1.5 min-w-0">
              <span className="block text-muted-foreground">目标节点</span>
              <AppSelect
                value={testNode}
                onValueChange={(nextNode) => {
                  setTestNode(nextNode);
                  setTestInbound('');
                }}
                ariaLabel="选择测试目标节点"
                className="bg-card"
                options={[
                  { value: '', label: servers[0] ? `自动首节点 (${servers[0].name})` : '自动首节点' },
                  ...servers.map((s) => ({ value: s.uuid, label: s.name })),
                ]}
              />
            </div>
            <div className="space-y-1.5 min-w-0">
              <span className="block text-muted-foreground">源入站 / 虚拟入站</span>
              <AppSelect
                value={testInbound}
                onValueChange={setTestInbound}
                ariaLabel="选择测试源入站"
                className="bg-card"
                options={[
                  {
                    value: '',
                    label: testerEligibleInbounds[0]
                      ? `自动首入站 (${testerEligibleInbounds[0].name})`
                      : '自动首入站',
                  },
                  ...testerEligibleInbounds.flatMap((i) => [
                    { value: i.id, label: `${i.name} (${i.core})` },
                    ...i.virtual_inbounds.map((v) => ({
                      value: `${i.id}::${v.id}`,
                      label: `${i.name} [${v.name}] (${i.core})`,
                    })),
                  ]),
                ]}
              />
            </div>
            <div className="space-y-1.5 min-w-0">
              <span className="block text-muted-foreground">检查用户（可选）</span>
              <AppSelect
                value={testUser}
                onValueChange={setTestUser}
                ariaLabel="选择测试用户"
                className="bg-card"
                options={[
                  { value: '', label: '不限用户' },
                  ...users.map((u) => ({ value: u.id, label: u.username })),
                ]}
              />
            </div>
            <div className="space-y-1.5 min-w-0">
              <span className="block text-muted-foreground">测试目标域名 / IP</span>
              <Input
                value={testTarget}
                onChange={(e) => setTestTarget(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleRunHitTest();
                }}
                placeholder="如 api.openai.com 或 1.1.1.1"
                className="font-mono"
              />
            </div>
            <div className="grid grid-cols-2 gap-2.5 min-w-0">
              <div className="space-y-1.5 min-w-0">
                <span className="block text-muted-foreground">目标端口</span>
                <NumberInput
                  min={1}
                  max={65535}
                  value={testPort}
                  onChange={(v) => setTestPort(v)}
                  className={NUMBER_INPUT_CLASS}
                />
              </div>
              <div className="space-y-1.5 min-w-0">
                <span className="block text-muted-foreground">协议</span>
                <AppSelect
                  value={testNet}
                  onValueChange={(v) => setTestNet(v as 'tcp' | 'udp')}
                  ariaLabel="选择测试传输协议"
                  className="bg-card"
                  options={[
                    { value: 'tcp', label: 'TCP' },
                    { value: 'udp', label: 'UDP' },
                  ]}
                />
              </div>
            </div>
            <div className="flex items-end min-w-0">
              <Button
                className="w-full"
                disabled={hitTestMutation.isPending}
                onClick={() => void handleRunHitTest()}
              >
                {hitTestMutation.isPending ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                <span>{hitTestMutation.isPending ? '测试中...' : '执行路由测试'}</span>
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="text-muted-foreground py-1">快捷目标：</span>
            {['ppemby.com', 'api.openai.com', 'baidu.com', 'google.com', '192.168.1.1'].map(
              (chip) => (
                <Button
                  key={chip}
                  variant="outline"
                  size="xs"
                  onClick={() => void handleRunHitTest(chip)}
                  className="font-mono"
                >
                  {chip}
                </Button>
              ),
            )}
          </div>

          {testResult && (
            <div className="p-4 rounded-xl bg-muted/35 border border-border space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-muted-foreground">最终出站：</span>
                  <Pill variant="success" className="font-mono">
                    {testResult.final_outbound}
                  </Pill>
                  {testResult.matched_rule_name ? (
                    <span className="text-muted-foreground">
                      命中规则：<strong className="text-foreground">{testResult.matched_rule_name}</strong>
                    </span>
                  ) : (
                    <span className="text-muted-foreground">未命中自定义规则（走默认兜底）</span>
                  )}
                </div>
                {testResult.user_authorized !== null && (
                  <Pill variant={testResult.user_authorized ? 'success' : 'error'}>
                    {testResult.user_authorized ? '用户已授权' : '用户未授权该入站'}
                  </Pill>
                )}
              </div>

              {testResult.dns_ips.length > 0 && (
                <div className="text-[11px] font-mono text-muted-foreground break-all">
                  DNS 解析：{testResult.dns_ips.join(', ')}
                </div>
              )}

              {testResult.warnings.map((w, idx) => (
                <div key={idx} className="p-2.5 rounded-lg soft-warning-box text-[11px] break-words">
                  ⚠️ {w}
                </div>
              ))}

              <div className="rounded-lg border border-border bg-card overflow-hidden">
                <div className="hidden md:block">
                  <Table className="min-w-[560px]">
                    <TableHeader>
                      <TableRow className="hover:bg-transparent">
                        <TableHead className="w-16">优先级</TableHead>
                        <TableHead className="w-40">规则名称</TableHead>
                        <TableHead>匹配详情</TableHead>
                        <TableHead className="w-20 text-right">结果</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {testResult.trace.length === 0 ? (
                        <TableRow className="hover:bg-transparent">
                          <TableCell colSpan={4} className="py-6 text-center text-muted-foreground">
                            该节点暂无启用中的自定义路由规则，流量将直接走默认兜底出站{' '}
                            <code className="font-mono text-foreground">{testResult.final_outbound}</code>
                          </TableCell>
                        </TableRow>
                      ) : (
                        testResult.trace.map((step) => (
                          <TableRow key={step.rule_id}>
                            <TableCell className="font-mono text-muted-foreground whitespace-nowrap">
                              P{step.priority}
                            </TableCell>
                            <TableCell className="font-medium text-foreground break-words">
                              {step.rule_name}
                            </TableCell>
                            <TableCell className="text-muted-foreground whitespace-normal break-words leading-relaxed">
                              {step.reason || '—'}
                            </TableCell>
                            <TableCell className="text-right whitespace-nowrap">
                              <Pill variant={step.matched ? 'success' : 'muted'}>
                                {step.matched ? 'HIT' : 'SKIP'}
                              </Pill>
                            </TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </div>

                {/* Mobile Trace Cards */}
                <div className="md:hidden divide-y divide-border">
                  {testResult.trace.length === 0 ? (
                    <div className="py-6 px-4 text-center text-muted-foreground">
                      该节点暂无启用中的自定义路由规则，流量将直接走默认兜底出站{' '}
                      <code className="font-mono text-foreground">{testResult.final_outbound}</code>
                    </div>
                  ) : (
                    testResult.trace.map((step) => (
                      <div key={step.rule_id} className="p-3 space-y-1.5">
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0 flex-1">
                            <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">
                              P{step.priority}
                            </span>
                            <span className="font-medium text-foreground break-words">
                              {step.rule_name}
                            </span>
                          </div>
                          <Pill variant={step.matched ? 'success' : 'muted'} className="shrink-0">
                            {step.matched ? 'HIT' : 'SKIP'}
                          </Pill>
                        </div>
                        <div className="text-[11px] text-muted-foreground break-words leading-relaxed">
                          {step.reason || '—'}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}
        </Card>
      )}

      {/* Route Rule Modal (.modal-lg) */}
      <Modal
        open={modalOpen}
        size="lg"
        title={draft.id ? `编辑路由规则 · ${draft.name}` : '新建路由规则'}
        subtitle="同规则内非空条件取 AND 关系 · 支持 Xray 原生 Hysteria2 及按需跨内核透明桥接"
        onClose={() => setModalOpen(false)}
        footerLeft={
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
            {crossCoreCheck.needsBridge ? (
              <Pill variant="primary">自动跨内核桥接</Pill>
            ) : draft.node_uuids.length === 0 ? (
              <Pill variant="warning">请选择至少 1 台节点</Pill>
            ) : (
              <Pill variant="success">配置校验通过</Pill>
            )}
            <span className="truncate">
              {draft.node_uuids.length} 台节点 →{' '}
              <code className="font-mono text-foreground">{draft.target_outbound_tag}</code>
              {' · '}
              {domainTokens.length +
                ipTokens.length +
                (draft.ports.trim() ? 1 : 0) +
                (draft.network ? 1 : 0)}{' '}
              项条件
            </span>
          </div>
        }
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button variant="outline" onClick={() => setModalOpen(false)}>
              取消
            </Button>
            <Button
              disabled={
                upsertRouteMutation.isPending ||
                draft.node_uuids.length === 0
              }
              onClick={() => void handleSaveRoute()}
            >
              {upsertRouteMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {upsertRouteMutation.isPending ? '保存中...' : '保存路由规则'}
            </Button>
          </div>
        }
      >
        {crossCoreCheck.needsBridge && (
          <div className="p-3 rounded-xl border border-primary/30 bg-primary/5 text-foreground space-y-1">
            <div className="font-semibold flex items-center gap-1.5 text-primary">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              <span>{crossCoreCheck.message}</span>
            </div>
            <div className="text-[11px] text-muted-foreground">{crossCoreCheck.suggestion}</div>
          </div>
        )}

        {/* Section 1: Identity & Target Action */}
        <div className="p-4 rounded-xl border border-border bg-muted/30 space-y-3.5">
          <div className="flex items-center justify-between gap-3 pb-2.5 border-b border-border">
            <div>
              <div className="font-semibold text-foreground">基础信息与转发动作</div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                列表按优先级升序匹配（支持拖拽重排），命中后转发至目标出站
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <span className="text-[11px] text-muted-foreground">启用规则</span>
              <Switch
                checked={draft.enabled}
                onChange={(next) => setDraft({ ...draft, enabled: next })}
                ariaLabel="启用路由规则"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
            <label className="space-y-1 sm:col-span-9">
              <span className="block text-muted-foreground">
                规则备注 <span className="text-[var(--error)]">*</span>
              </span>
              <Input
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                placeholder="例如：芝加哥家宽分流 AI / 国内直连"
              />
            </label>
            <label className="space-y-1 sm:col-span-3">
              <span className="block text-muted-foreground">优先级（越小越先）</span>
              <NumberInput
                min={0}
                value={draft.priority}
                onChange={(v) => setDraft({ ...draft, priority: v })}
                className={NUMBER_INPUT_CLASS}
              />
            </label>

            <div className="space-y-1 sm:col-span-5">
              <span className="block text-muted-foreground">
                目标出站 <span className="text-[var(--error)]">*</span>
              </span>
              <AppSelect
                value={draft.target_outbound_tag}
                ariaLabel="选择目标出站"
                className="bg-card"
                onValueChange={(nextTag) => {
                  const nextOut = outboundDetailMap.get(nextTag) ?? null;
                  setDraft((prev) => {
                    const nextNodes = nextOut
                      ? [...nextOut.node_uuids]
                      : prev.node_uuids.length > 0
                        ? prev.node_uuids
                        : servers.map((s) => s.uuid);
                    const allowed = new Set(nextNodes);
                    return {
                      ...prev,
                      target_outbound_tag: nextTag,
                      node_uuids: nextNodes,
                      sources: prev.sources.filter((src) => {
                        const inb = inboundLookup.get(src.inbound_id);
                        return inb ? allowed.has(inb.node_uuid) : true;
                      }),
                    };
                  });
                }}
                options={[
                  { value: 'direct', label: 'direct（内置直连）' },
                  { value: 'block', label: 'block（内置拦截）' },
                  ...outbounds.map((o) => ({ value: o.tag, label: `${o.tag} (${o.protocol})` })),
                ]}
              />
            </div>

            <div className="space-y-1 sm:col-span-3">
              <span className="block text-muted-foreground">故障备用策略</span>
              <AppSelect
                value={draft.failover_policy}
                ariaLabel="选择故障备用策略"
                className="bg-card"
                onValueChange={(val) => {
                  const next = val as 'none' | 'failover';
                  setDraft((prev) => ({
                    ...prev,
                    failover_policy: next,
                    backup_outbound_tag:
                      next === 'failover' ? prev.backup_outbound_tag || 'direct' : '',
                  }));
                }}
                options={[
                  { value: 'none', label: '无备用' },
                  { value: 'failover', label: '异常切换备用' },
                ]}
              />
            </div>

            <div className="space-y-1 sm:col-span-4">
              <span className="block text-muted-foreground">备用出站</span>
              <AppSelect
                value={draft.failover_policy === 'failover' ? draft.backup_outbound_tag : ''}
                disabled={draft.failover_policy !== 'failover'}
                placeholder="启用故障备用后可选"
                ariaLabel="选择备用出站"
                className="bg-card"
                onValueChange={(val) => setDraft({ ...draft, backup_outbound_tag: val })}
                options={
                  draft.failover_policy === 'failover'
                    ? [
                        { value: 'direct', label: 'direct（内置直连）' },
                        ...outbounds.map((o) => ({
                          value: o.tag,
                          label: `${o.tag} (${o.protocol})`,
                        })),
                      ]
                    : [{ value: '', label: '未启用备用' }]
                }
              />
            </div>
          </div>
        </div>

        {/* Section 2: Scope (Nodes + Source Inbounds) */}
        <div className="p-4 rounded-xl border border-border bg-muted/30 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-border">
            <div>
              <div className="font-semibold text-foreground">生效范围（节点与源入站）</div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                {selectedTargetOutbound
                  ? `仅显示已绑定出站「${selectedTargetOutbound.tag}」的服务器节点`
                  : '选择下发该规则的服务器，并可进一步限定仅对特定入站 / 虚拟入站生效'}
              </div>
            </div>
            <Pill variant="muted" className="tabular-nums">
              节点 {draft.node_uuids.length}/{eligibleServers.length} · 源入站{' '}
              {selectedSourceKeys.length > 0 ? `${selectedSourceKeys.length} 项` : '全部'}
            </Pill>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">
                生效节点 <span className="text-[var(--error)]">*</span>
              </span>
              {eligibleServers.length > 1 && (
                <div className="flex items-center gap-2 text-[11px]">
                  <button
                    type="button"
                    onClick={() =>
                      setDraft((prev) => ({
                        ...prev,
                        node_uuids: eligibleServers.map((s) => s.uuid),
                      }))
                    }
                    className="text-primary hover:underline"
                  >
                    全选
                  </button>
                  <span className="text-border">|</span>
                  <button
                    type="button"
                    onClick={() =>
                      setDraft((prev) => ({
                        ...prev,
                        node_uuids: [],
                        sources: [],
                      }))
                    }
                    className="text-muted-foreground hover:text-foreground hover:underline"
                  >
                    清空
                  </button>
                </div>
              )}
            </div>
            {eligibleServers.length === 0 ? (
              <div className="p-2.5 rounded-lg soft-warning-box text-[11px] text-[var(--warning)]">
                当前出站尚未绑定任何服务器，请先前往「出站管理」绑定节点。
              </div>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {eligibleServers.map((s) => {
                  const checked = draft.node_uuids.includes(s.uuid);
                  return (
                    <button
                      key={s.uuid}
                      type="button"
                      onClick={() => toggleNode(s.uuid)}
                      className={`px-2.5 py-1 rounded-md border text-[11px] transition ${
                        checked
                          ? 'pill-primary font-medium'
                          : 'border-border bg-card text-foreground hover:bg-accent'
                      }`}
                    >
                      {checked ? '✓ ' : '+ '}
                      {s.name}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div className="space-y-1.5 pt-2 border-t border-border">
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">
                匹配源入站 / 虚拟入站（留空表示匹配已选节点的全部入站）
              </span>
              <span className="text-[11px] text-muted-foreground tabular-nums">
                可选 {sourceSelectOptions.length} 项
              </span>
            </div>
            <MultiCombobox
              values={selectedSourceKeys}
              onChange={handleSourcesChange}
              options={sourceSelectOptions}
              disabled={draft.node_uuids.length === 0}
              ariaLabel="搜索选择匹配源入站或虚拟入站"
              placeholder={
                draft.node_uuids.length === 0
                  ? '请先在上方选择至少一台节点'
                  : '留空匹配全部入站，点击可搜索选择指定入站 / 虚拟入站...'
              }
              emptyText="已选节点暂无匹配的入站配置（留空仍可匹配后续新增入站）"
              footerHint="支持按节点名、入站名、虚拟入站名或内核搜索多选"
              resolveTagLabel={resolveSourceTagLabel}
              tagTone="primary"
            />
          </div>
        </div>

        {/* Section 3: Match Conditions (AND) */}
        <div className="p-4 rounded-xl border border-border bg-muted/30 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-border">
            <div>
              <div className="font-semibold text-foreground">流量匹配条件</div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                多项非空条件之间为 AND（同时满足）；全部留空则匹配所选源入站的全部流量
              </div>
            </div>
            <Pill variant="primary">AND 组合</Pill>
          </div>

          <div className="space-y-3">
            {/* Domain Conditions (Full Width for roomy inline tags) */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">域名条件（GeoSite / 自定义域名）</span>
                {domainTokens.length > 0 && (
                  <span className="text-[11px] text-muted-foreground tabular-nums">
                    已选 {domainTokens.length} 项
                  </span>
                )}
              </div>
              <MultiCombobox
                values={domainTokens}
                onChange={setDomainTokens}
                options={geositeSelectOptions}
                creatable
                mono
                tagTone="primary"
                ariaLabel="选择或输入域名条件"
                placeholder="搜索 geosite:* 预设，或输入 domain:example.com / full:a.com / keyword:gpt 按回车添加..."
                emptyText="未命中预设规则，按回车直接作为自定义域名条件添加"
                footerHint="支持搜索 GeoSite 预设，或输入自定义域名按 Enter / 逗号添加"
              />
            </div>

            {/* IP Conditions (Full Width for roomy CIDR/GeoIP tags) */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">IP 条件（GeoIP / CIDR 网段）</span>
                {ipTokens.length > 0 && (
                  <span className="text-[11px] text-muted-foreground tabular-nums">
                    已选 {ipTokens.length} 项
                  </span>
                )}
              </div>
              <MultiCombobox
                values={ipTokens}
                onChange={setIpTokens}
                options={geoipSelectOptions}
                creatable
                mono
                tagTone="warning"
                ariaLabel="选择或输入 IP 条件"
                placeholder="搜索 geoip:* / 私有网段，或输入自定义 CIDR（如 10.0.0.0/8）按回车添加..."
                emptyText="未命中预设规则，按回车直接作为自定义 CIDR 添加"
                footerHint="支持搜索 GeoIP / 内网段预设，或输入自定义 CIDR 按 Enter / 逗号添加"
              />
            </div>

            {/* Port + Network side by side */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-0.5">
              <label className="space-y-1.5">
                <span className="block text-muted-foreground">目标端口（可选）</span>
                <Input
                  value={draft.ports}
                  onChange={(e) => setDraft({ ...draft, ports: e.target.value })}
                  placeholder="留空不限，如 80,443 或 8000-8080"
                  className="font-mono"
                />
              </label>

              <div className="space-y-1.5">
                <span className="block text-muted-foreground">传输网络</span>
                <AppSelect
                  value={draft.network}
                  onValueChange={(val) => setDraft({ ...draft, network: val })}
                  ariaLabel="选择传输网络"
                  className="bg-card"
                  options={[
                    { value: '', label: '不限（TCP + UDP）' },
                    { value: 'tcp', label: '仅 TCP' },
                    { value: 'udp', label: '仅 UDP' },
                  ]}
                />
              </div>
            </div>
          </div>
        </div>
      </Modal>
    </section>
  );
}
