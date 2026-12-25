import {
  Activity,
  Check,
  Globe,
  Loader2,
  Pencil,
  Play,
  Plus,
  Search,
  Server,
  Trash2,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { confirmAction } from '@/components/ui/confirm-dialog';
import { Input, Label } from '@/components/ui/input';
import { AppSelect, type SelectOption } from '@/components/ui/select';
import { SegmentedTabs } from '@/components/ui/tabs';
import {
  useDeleteMonitorTargetMutation,
  useMonitorTargets,
  useRunPingMutation,
  useRunTracerouteMutation,
  useServers,
  useUpdateMonitorBindingsMutation,
  useUpsertMonitorTargetMutation,
} from '../api/endpoints';
import type { MonitorTargetItem, TracerouteHopItem, TracerouteProbeResult } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { NumberInput } from '../components/ui/NumberInput';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { searchZstaticTargets } from '../lib/zstaticcdn';

type MonitorKind = 'latency' | 'return_route';
type ViewMode = 'server' | 'target';

const NUMBER_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70';

const EXPECTED_ROUTE_PRESETS = [
  'CN2 GIA',
  'CN2 GT',
  '163',
  '9929',
  '4837',
  'CUG VIP',
  'CUG 优化',
  'CMIN2',
  'CMI',
  'CMNET',
] as const;

const MULTI_CITY_RETURN_ROUTE_PRESETS: ReadonlyArray<{
  name: string;
  target: string;
  isp: 'telecom' | 'unicom' | 'mobile';
  ip_version: 4 | 6;
}> = [
  { name: '北京电信', target: 'bj-ct-v4.ip.zstaticcdn.com', isp: 'telecom', ip_version: 4 },
  { name: '上海电信', target: 'sh-ct-v4.ip.zstaticcdn.com', isp: 'telecom', ip_version: 4 },
  { name: '北京联通', target: 'bj-cu-v4.ip.zstaticcdn.com', isp: 'unicom', ip_version: 4 },
  { name: '上海联通', target: 'sh-cu-v4.ip.zstaticcdn.com', isp: 'unicom', ip_version: 4 },
  { name: '广州联通', target: 'gz-cu-v4.ip.zstaticcdn.com', isp: 'unicom', ip_version: 4 },
  { name: '北京移动', target: 'bj-cm-v4.ip.zstaticcdn.com', isp: 'mobile', ip_version: 4 },
  { name: '上海移动', target: 'sh-cm-v4.ip.zstaticcdn.com', isp: 'mobile', ip_version: 4 },
];

const LATENCY_MODE_OPTIONS: readonly SelectOption[] = [
  { value: 'tcping', label: 'tcping（推荐，绕过禁 ICMP）' },
  { value: 'icmp', label: 'icmp (Ping)' },
  { value: 'httping', label: 'httping' },
];

const RETURN_ROUTE_MODE_OPTIONS: readonly SelectOption[] = [
  { value: 'traceroute', label: 'traceroute (ICMP/ICMPv6)' },
];

const IP_VERSION_OPTIONS: readonly SelectOption[] = [
  { value: '4', label: 'IPv4' },
  { value: '6', label: 'IPv6' },
];

const ISP_OPTIONS: readonly SelectOption[] = [
  { value: 'telecom', label: '中国电信 (telecom)' },
  { value: 'unicom', label: '中国联通 (unicom)' },
  { value: 'mobile', label: '中国移动 (mobile)' },
  { value: 'other', label: '其他 / BGP (other)' },
];

function regionFlag(region?: string): string {
  const raw = (region || '').trim();
  if (!raw) return '🌐';
  // If already starts with a flag emoji (surrogate pair)
  if (/^[\u{1F1E6}-\u{1F1FF}]{2}/u.test(raw)) {
    return raw.split(/\s+/)[0] ?? '🌐';
  }
  const code = raw.slice(0, 2).toUpperCase();
  if (/^[A-Z]{2}$/.test(code)) {
    return String.fromCodePoint(
      0x1f1e6 + (code.charCodeAt(0) - 65),
      0x1f1e6 + (code.charCodeAt(1) - 65),
    );
  }
  return '🌐';
}

function rttToneClass(rttMs?: number, lossPct?: number): string {
  if (lossPct !== undefined && lossPct >= 100) {
    return 'bg-destructive/10 text-[var(--error)] border-destructive/25';
  }
  if (rttMs === undefined || rttMs <= 0) {
    return 'bg-muted/60 text-muted-foreground border-border';
  }
  if (rttMs < 80) {
    return 'bg-emerald-500/10 text-[var(--success)] border-emerald-500/25';
  }
  if (rttMs < 180) {
    return 'bg-primary/10 text-primary border-primary/20';
  }
  return 'bg-amber-500/10 text-[var(--warning)] border-amber-500/25';
}

function matchesExpectedRoute(detectedRoute: string, expectedRoute?: string): boolean {
  const expected = expectedRoute?.trim();
  if (!expected) return true;
  return detectedRoute.trim().toLowerCase() === expected.toLowerCase();
}

function formatMetricPill(
  kind: MonitorKind,
  reading?: {
    avg_rtt_ms?: number;
    loss_pct?: number;
    current_route?: string;
    route_state?: string;
  },
  expectedRoute?: string,
): { text: string; tone: string } {
  if (kind === 'return_route') {
    const route = reading?.current_route?.trim();
    if (!route) {
      return {
        text: '待探测',
        tone: 'bg-muted/60 text-muted-foreground border-border',
      };
    }
    if (route.toUpperCase() === 'UNKNOWN') {
      return {
        text: 'UNKNOWN',
        tone: 'bg-muted/60 text-muted-foreground border-border',
      };
    }
    const matched = matchesExpectedRoute(route, expectedRoute);
    if (reading?.route_state === 'observing' || reading?.route_state === 'switched' || !matched) {
      return {
        text: route,
        tone: 'bg-amber-500/10 text-[var(--warning)] border-amber-500/25',
      };
    }
    return {
      text: route,
      tone: 'bg-emerald-500/10 text-[var(--success)] border-emerald-500/25',
    };
  }
  if (reading?.loss_pct !== undefined && reading.loss_pct >= 100) {
    return { text: '不可达', tone: rttToneClass(undefined, reading.loss_pct) };
  }
  if (reading?.avg_rtt_ms !== undefined && reading.avg_rtt_ms > 0) {
    return {
      text: `${reading.avg_rtt_ms.toFixed(1)} ms`,
      tone: rttToneClass(reading.avg_rtt_ms, reading.loss_pct),
    };
  }
  return {
    text: '待采集',
    tone: 'bg-muted/60 text-muted-foreground border-border',
  };
}

function formatHopAttribution(hop: TracerouteHopItem): string {
  const asn = hop.asn?.trim();
  const org = hop.org?.trim();
  if (asn && org) return `${asn} · ${org}`;
  if (asn) return asn;
  if (org) {
    const src =
      hop.asn_source === 'builtin_org'
        ? '离线归属'
        : (hop.asn_source?.trim() || 'RDAP').toUpperCase();
    return `${src} · ${org}`;
  }
  return '--';
}

function formatConfidenceLabel(confidence?: TracerouteProbeResult['confidence']): string {
  if (confidence === 'high') return '高置信';
  if (confidence === 'partial') return '部分线索';
  if (confidence === 'none') return '无有效线索';
  return '';
}

function routeResultPillVariant(
  result: TracerouteProbeResult,
  expectedRoute?: string,
): 'success' | 'warning' | 'muted' {
  const route = result.detected_route?.trim();
  if (!route || route.toUpperCase() === 'UNKNOWN' || result.confidence === 'none') {
    return 'muted';
  }
  if (result.confidence === 'partial') {
    return 'warning';
  }
  if (result.confidence === 'high') {
    return matchesExpectedRoute(route, expectedRoute) ? 'success' : 'warning';
  }
  return 'muted';
}

function formatProtocolBadge(protocolUsed?: string): string | null {
  const p = protocolUsed?.trim().toLowerCase();
  if (p === 'icmp+tcp') return 'ICMP+TCP';
  if (p === 'tcp') return 'TCP';
  if (p === 'icmp') return 'ICMP';
  return null;
}

function formatPacketSizeBadge(result: TracerouteProbeResult): string | null {
  if (result.protocol_used?.trim().toLowerCase() === 'tcp') return null;
  const size = result.packet_size_used;
  if (!size || size <= 0) return null;
  return size >= 1000 ? `大包 ${size}B` : `小包 ${size}B`;
}

function extractTraceStats(result: TracerouteProbeResult): {
  route: string;
  validHops: number;
  lastRttMs: number | null;
  maxRttMs: number | null;
} {
  const hops = Array.isArray(result.hops) ? result.hops : [];
  const valid = hops.filter((h) => Boolean(h.ip));
  let lastRttMs: number | null = null;
  let maxRttMs: number | null = null;
  for (const h of valid) {
    if (h.rtt_ms !== undefined && h.rtt_ms > 0) {
      lastRttMs = h.rtt_ms;
      if (maxRttMs === null || h.rtt_ms > maxRttMs) {
        maxRttMs = h.rtt_ms;
      }
    }
  }
  return {
    route: result.detected_route?.trim() || 'UNKNOWN',
    validHops: valid.length,
    lastRttMs,
    maxRttMs,
  };
}

export function comparePacketSizeResults(
  small: TracerouteProbeResult,
  large: TracerouteProbeResult,
): {
  kind: 'route_changed' | 'large_loss' | 'match' | 'neutral';
  message: string;
  smallStats: ReturnType<typeof extractTraceStats>;
  largeStats: ReturnType<typeof extractTraceStats>;
} {
  const smallStats = extractTraceStats(small);
  const largeStats = extractTraceStats(large);

  const smallFailed =
    Boolean(small.error?.trim()) && (!small.reached || smallStats.validHops === 0);
  const largeFailed =
    Boolean(large.error?.trim()) && (!large.reached || largeStats.validHops === 0);
  if (smallFailed || largeFailed) {
    return {
      kind: 'neutral',
      message: '其中一次探测失败，无法判定大小包差异',
      smallStats,
      largeStats,
    };
  }

  const sRoute = smallStats.route;
  const lRoute = largeStats.route;
  const sExplicit = sRoute !== '' && sRoute.toUpperCase() !== 'UNKNOWN';
  const lExplicit = lRoute !== '' && lRoute.toUpperCase() !== 'UNKNOWN';

  if (sExplicit && lExplicit && sRoute.toLowerCase() !== lRoute.toLowerCase()) {
    return {
      kind: 'route_changed',
      message: `疑似小包优化/大包绕路（小包 ${sRoute} vs 大包 ${lRoute}）`,
      smallStats,
      largeStats,
    };
  }

  const smallProto = small.protocol_used?.trim().toLowerCase() ?? '';
  const largeProto = large.protocol_used?.trim().toLowerCase() ?? '';
  const protocolMismatch = smallProto.includes('tcp') && largeProto === 'icmp';
  const hopDrop = smallStats.validHops - largeStats.validHops;

  if ((small.reached && !large.reached) || hopDrop >= 3) {
    if (protocolMismatch && hopDrop < 3) {
      return {
        kind: 'neutral',
        message: '小包与大包探测协议不同（目标可能禁 ICMP Echo），仅凭可达性无法判定大包丢包',
        smallStats,
        largeStats,
      };
    }
    return {
      kind: 'large_loss',
      message: `疑似大包 QoS/限速丢包（小包 ${smallStats.validHops} 跳${small.reached ? '可达' : '未达'} vs 大包 ${largeStats.validHops} 跳${large.reached ? '可达' : '未达'}）`,
      smallStats,
      largeStats,
    };
  }
  if (
    small.confidence === 'high' &&
    large.confidence === 'high' &&
    sExplicit &&
    lExplicit &&
    sRoute.toLowerCase() === lRoute.toLowerCase()
  ) {
    return {
      kind: 'match',
      message: `大小包线路一致（${sRoute}）`,
      smallStats,
      largeStats,
    };
  }
  return {
    kind: 'neutral',
    message: '大小包结果已采集，请结合下方跳点核对',
    smallStats,
    largeStats,
  };
}

interface TargetDraft {
  id?: string;
  kind: MonitorKind;
  name: string;
  target: string;
  mode: MonitorTargetItem['mode'];
  ip_version: 4 | 6;
  isp: string;
  expected_route: string;
  default_on: boolean;
  apply_to_new: boolean;
  interval_sec: number;
}

export function MonitorPage() {
  const [kind, setKind] = useState<MonitorKind>('latency');
  const [viewMode, setViewMode] = useState<ViewMode>('server');
  const [modalOpen, setModalOpen] = useState(false);
  const [zQuery, setZQuery] = useState('');
  const [draft, setDraft] = useState<TargetDraft>({
    kind: 'latency',
    name: '',
    target: '',
    mode: 'tcping',
    ip_version: 4,
    isp: 'telecom',
    expected_route: 'CN2 GIA',
    default_on: true,
    apply_to_new: false,
    interval_sec: 60,
  });
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const serversQuery = useServers();
  const targetsQuery = useMonitorTargets(kind);
  const upsertMutation = useUpsertMonitorTargetMutation();
  const deleteMutation = useDeleteMonitorTargetMutation();
  const bindMutation = useUpdateMonitorBindingsMutation();
  const pingMutation = useRunPingMutation();
  const traceMutation = useRunTracerouteMutation();
  const [probingKey, setProbingKey] = useState<string | null>(null);
  const [traceModal, setTraceModal] = useState<{
    target: MonitorTargetItem;
    serverUuid: string;
    serverName: string;
    targetName: string;
    targetAddr: string;
    expectedRoute?: string;
    result: TracerouteProbeResult;
    smallResult?: TracerouteProbeResult;
    largeResult?: TracerouteProbeResult;
    reprobingMode?: 'small' | 'large' | 'tcp' | null;
  } | null>(null);

  const expectedRouteOptions = useMemo<SelectOption[]>(() => {
    const base = EXPECTED_ROUTE_PRESETS.map((r) => ({ value: r, label: r }));
    if (draft.expected_route && !base.some((o) => o.value === draft.expected_route)) {
      return [...base, { value: draft.expected_route, label: draft.expected_route }];
    }
    return base;
  }, [draft.expected_route]);

  const handleInstantProbe = async (
    target: MonitorTargetItem,
    serverUuid: string,
    serverName: string,
  ) => {
    const key = `${serverUuid}:${target.id}`;
    setProbingKey(key);
    setErrorState(null);
    setNotice(null);
    try {
      if (target.kind === 'return_route' || target.mode === 'traceroute') {
        const res = await traceMutation.mutateAsync({
          node_uuid: serverUuid,
          target_id: target.id,
          target: target.target,
          ip_version: target.ip_version,
          isp: target.isp,
          expected_route: target.expected_route,
          max_hops: 30,
          timeout_ms: 900,
          protocol: 'auto',
          packet_size: 0,
        });
        const hops = Array.isArray(res.hops) ? res.hops : [];
        const detectedRoute = res.detected_route?.trim();
        const reason = res.reason?.trim();
        const hasConclusion = Boolean(detectedRoute || reason);
        if (hops.length > 0 || !res.error || hasConclusion) {
          setTraceModal({
            target,
            serverUuid,
            serverName,
            targetName: target.name,
            targetAddr: target.target,
            expectedRoute: target.expected_route || undefined,
            result: res,
            smallResult: res,
            reprobingMode: null,
          });
        }
        if (res.error && hops.length === 0) {
          setErrorState(new Error(`${serverName} → ${target.name} 路由探测失败：${res.error}`));
        } else {
          const hopIps = hops
            .filter((h) => h.ip)
            .slice(0, 6)
            .map((h) => `#${h.ttl} ${h.ip}${h.rtt_ms ? `(${h.rtt_ms.toFixed(1)}ms)` : ''}`)
            .join(' → ');
          const confLabel = formatConfidenceLabel(res.confidence);
          const detectedParts: string[] = [];
          if (detectedRoute) {
            detectedParts.push(`识别：${detectedRoute}${confLabel ? `（${confLabel}）` : ''}`);
          } else if (confLabel) {
            detectedParts.push(`置信度：${confLabel}`);
          }
          if (reason) {
            detectedParts.push(reason);
          }
          const conclusionText = detectedParts.length > 0 ? ` · ${detectedParts.join(' · ')}` : '';
          setNotice(
            `${serverName} → ${target.name} Traceroute ${res.reached ? '已到达' : '未到达'}（${hops.length} 跳）${conclusionText}${hopIps ? `: ${hopIps}` : ''}`,
          );
        }
      } else {
        const res = await pingMutation.mutateAsync({
          node_uuid: serverUuid,
          target_id: target.id,
          target: target.target,
          mode: target.mode,
          timeout_sec: 3,
          count: 3,
        });
        if (!res.ok) {
          setNotice(
            `${serverName} → ${target.name} (${target.mode}) 探测失败：丢包 ${res.loss_pct.toFixed(0)}%${res.error ? ` (${res.error})` : ''}`,
          );
        } else {
          setNotice(
            `${serverName} → ${target.name} (${target.mode})：平均 ${res.avg_rtt_ms.toFixed(1)}ms（最小 ${res.min_rtt_ms.toFixed(1)}ms / 最大 ${res.max_rtt_ms.toFixed(1)}ms · 丢包 ${res.loss_pct.toFixed(0)}%）`,
          );
        }
      }
    } catch (err) {
      setErrorState(err);
    } finally {
      setProbingKey(null);
    }
  };

  const handleModalReprobe = async (mode: 'small' | 'large' | 'tcp') => {
    if (!traceModal || traceModal.reprobingMode) return;
    const { target, serverUuid, serverName } = traceModal;
    setErrorState(null);
    setTraceModal((prev) => (prev ? { ...prev, reprobingMode: mode } : null));
    try {
      // Diagnostic comparison reprobes omit target_id so return_route_states is never polluted.
      const res = await traceMutation.mutateAsync({
        node_uuid: serverUuid,
        target: target.target,
        ip_version: target.ip_version,
        isp: target.isp,
        expected_route: target.expected_route,
        max_hops: 30,
        timeout_ms: 900,
        ...(mode === 'small'
          ? { protocol: 'auto' as const, packet_size: 0 }
          : mode === 'large'
            ? { protocol: 'icmp' as const, packet_size: 1400 }
            : { protocol: 'tcp' as const, port: 80 }),
      });
      setTraceModal((prev) => {
        if (!prev || prev.serverUuid !== serverUuid || prev.target.id !== target.id) return prev;
        return {
          ...prev,
          result: res,
          smallResult: mode === 'small' ? res : prev.smallResult,
          largeResult: mode === 'large' ? res : prev.largeResult,
          reprobingMode: null,
        };
      });
      if (res.error && (!Array.isArray(res.hops) || res.hops.length === 0)) {
        setErrorState(
          new Error(
            `${serverName} → ${target.name} ${mode === 'large' ? '大包 1400B' : mode === 'tcp' ? 'TCP 80' : '小包'}重测失败：${res.error}`,
          ),
        );
      }
    } catch (err) {
      setErrorState(err);
      setTraceModal((prev) => (prev ? { ...prev, reprobingMode: null } : null));
    }
  };

  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const targets = useMemo(() => targetsQuery.data ?? [], [targetsQuery.data]);

  const zSuggestions = useMemo(() => searchZstaticTargets(zQuery, { limit: 8 }), [zQuery]);

  const openNew = () => {
    setDraft({
      kind,
      name: '',
      target: '',
      mode: kind === 'latency' ? 'tcping' : 'traceroute',
      ip_version: 4,
      isp: 'telecom',
      expected_route: kind === 'return_route' ? 'CN2 GIA' : '',
      default_on: kind === 'latency',
      apply_to_new: kind === 'return_route',
      interval_sec: kind === 'return_route' ? 180 : 60,
    });
    setZQuery('');
    setModalOpen(true);
  };

  const openEdit = (t: MonitorTargetItem) => {
    setDraft({
      id: t.id,
      kind: t.kind,
      name: t.name,
      target: t.target,
      mode: t.mode,
      ip_version: t.ip_version,
      isp: t.isp,
      expected_route: t.expected_route,
      default_on: t.default_on,
      apply_to_new: t.apply_to_new,
      interval_sec: t.interval_sec,
    });
    setZQuery('');
    setModalOpen(true);
  };

  const handleToggleBinding = async (target: MonitorTargetItem, serverUuid: string) => {
    setErrorState(null);
    const exists = target.bound_node_uuids.includes(serverUuid);
    const nextNodes = exists
      ? target.bound_node_uuids.filter((u) => u !== serverUuid)
      : [...target.bound_node_uuids, serverUuid];
    try {
      await bindMutation.mutateAsync({
        target_id: target.id,
        node_uuids: nextNodes,
        cn_reachability_nodes: target.cn_reachability_nodes,
      });
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleToggleCnReachability = async (target: MonitorTargetItem, serverUuid: string) => {
    setErrorState(null);
    const curCn = target.cn_reachability_nodes ?? [];
    const exists = curCn.includes(serverUuid);
    const nextCn = exists ? curCn.filter((u) => u !== serverUuid) : [...curCn, serverUuid];
    const nextNodes = target.bound_node_uuids.includes(serverUuid)
      ? target.bound_node_uuids
      : [...target.bound_node_uuids, serverUuid];
    try {
      await bindMutation.mutateAsync({
        target_id: target.id,
        node_uuids: nextNodes,
        cn_reachability_nodes: nextCn,
      });
      setNotice(
        exists
          ? `已取消「${target.name}」的大陆可达性联合判定`
          : `已开启「${target.name}」的大陆可达性联合判定`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleBatchServer = async (serverUuid: string, selectAll: boolean) => {
    setErrorState(null);
    try {
      await Promise.all(
        targets.map((t) => {
          const has = t.bound_node_uuids.includes(serverUuid);
          if (selectAll && !has) {
            return bindMutation.mutateAsync({
              target_id: t.id,
              node_uuids: [...t.bound_node_uuids, serverUuid],
              cn_reachability_nodes: t.cn_reachability_nodes ?? [],
            });
          }
          if (!selectAll && has) {
            return bindMutation.mutateAsync({
              target_id: t.id,
              node_uuids: t.bound_node_uuids.filter((u) => u !== serverUuid),
              cn_reachability_nodes: (t.cn_reachability_nodes ?? []).filter(
                (u) => u !== serverUuid,
              ),
            });
          }
          return Promise.resolve();
        }),
      );
      setNotice(selectAll ? '已为该服务器全选监听目标' : '已清空该服务器监听目标');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleBatchTarget = async (target: MonitorTargetItem, selectAll: boolean) => {
    setErrorState(null);
    try {
      await bindMutation.mutateAsync({
        target_id: target.id,
        node_uuids: selectAll ? servers.map((s) => s.uuid) : [],
        cn_reachability_nodes: selectAll ? (target.cn_reachability_nodes ?? []) : [],
      });
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveTarget = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      await upsertMutation.mutateAsync({
        id: draft.id,
        kind: draft.kind,
        name: draft.name.trim(),
        target: draft.target.trim(),
        mode: draft.mode,
        ip_version: draft.ip_version,
        isp: draft.isp,
        expected_route: draft.expected_route,
        default_on: draft.default_on,
        apply_to_new: draft.apply_to_new,
        interval_sec: draft.interval_sec,
      });
      setModalOpen(false);
      setNotice(`监控目标「${draft.name}」已保存并保留原服务器绑定`);
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'latency', label: '延迟监控' },
          { key: 'return_route', label: '回程线路监控' },
        ]}
        active={kind}
        onChange={setKind}
        right={
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 w-full sm:w-auto">
            <SegmentedTabs
              value={viewMode}
              onValueChange={setViewMode}
              listClassName="grid w-full grid-cols-2 sm:inline-flex sm:w-auto"
              tabs={[
                { key: 'server', label: '服务器视图', icon: <Server className="h-3.5 w-3.5" /> },
                { key: 'target', label: '监控节点视图', icon: <Globe className="h-3.5 w-3.5" /> },
              ]}
            />
            <Button onClick={openNew} className="w-full sm:w-auto justify-center">
              <Plus className="h-3.5 w-3.5" />
              <span>新增监控目标</span>
            </Button>
          </div>
        }
      />

      <FeedbackBanner
        error={errorState || targetsQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* Compact Meta Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-0.5 text-xs text-muted-foreground">
        <span className="inline-flex items-center gap-1.5">
          <Activity className="h-3.5 w-3.5 shrink-0 text-primary" />
          {kind === 'latency'
            ? '勾选切换每台服务器的监控目标，变更后自动通过 WSS 下发探针'
            : '追踪每台服务器的回程线路与期望基准，切线与恢复各仅通知 1 次'}
        </span>
        <div className="inline-flex items-center gap-2 text-[11px] tabular-nums">
          <span className="rounded-md border border-border bg-card px-2 py-0.5 font-medium text-foreground">
            {targets.length} 个{kind === 'latency' ? '延迟' : '回程'}目标
          </span>
          <span className="rounded-md border border-border bg-card px-2 py-0.5 font-medium text-foreground">
            {servers.length} 台服务器
          </span>
        </div>
      </div>

      {targetsQuery.isLoading ? (
        <LoadingBar text="正在加载监控绑定配置..." />
      ) : targets.length === 0 ? (
        <EmptyState
          title="暂无监控目标"
          description="点击右上角「新增监控目标」，支持中文检索 zstaticcdn.com 快速填入三网测试节点"
          action={
            <Button onClick={openNew}>
              <Plus className="h-3.5 w-3.5" />
              <span>新增监控目标</span>
            </Button>
          }
        />
      ) : viewMode === 'server' ? (
        /* Server View: Compact 3-4 Column Cards */
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4 gap-3">
          {servers.map((srv) => {
            const flag = regionFlag(srv.region_override || srv.region);
            const boundCount = targets.filter((t) => t.bound_node_uuids.includes(srv.uuid)).length;
            return (
              <Card key={srv.uuid} className="overflow-hidden flex flex-col min-w-0">
                <div className="px-3.5 py-2.5 border-b border-border bg-muted/20 flex items-center justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="font-semibold text-[13px] text-foreground truncate">
                        {flag} {srv.name}
                      </span>
                      <span
                        className={`h-2 w-2 rounded-full shrink-0 ${
                          srv.online ? 'bg-[var(--success)]' : 'bg-[var(--error)]'
                        }`}
                        title={srv.online ? '在线' : '离线'}
                      />
                    </div>
                    <div className="text-[11px] font-mono text-muted-foreground mt-0.5 truncate tabular-nums">
                      {srv.ipv4 || srv.uuid.slice(0, 8)} · {boundCount}/{targets.length}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={() => void handleBatchServer(srv.uuid, true)}
                      className="bg-card h-7 sm:h-6 px-2.5 sm:px-2"
                    >
                      全选
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      onClick={() => void handleBatchServer(srv.uuid, false)}
                      className="h-7 sm:h-6 px-2 text-muted-foreground hover:text-foreground"
                    >
                      清空
                    </Button>
                  </div>
                </div>

                <div className="divide-y divide-border/60">
                  {targets.map((t) => {
                    const bound = t.bound_node_uuids.includes(srv.uuid);
                    const reading = t.node_metrics?.[srv.uuid];
                    const probeKey = `${srv.uuid}:${t.id}`;
                    const metric = formatMetricPill(kind, reading, t.expected_route);
                    const cnEnabled = (t.cn_reachability_nodes ?? []).includes(srv.uuid);

                    return (
                      <div
                        key={t.id}
                        className={`px-3.5 py-2 flex flex-wrap items-center justify-between gap-x-2 gap-y-1.5 transition-colors ${
                          bound ? 'hover:bg-muted/25' : 'bg-muted/10 opacity-75 hover:opacity-100'
                        }`}
                      >
                        <div className="flex min-w-[140px] flex-1 items-center gap-2">
                          <Checkbox
                            checked={bound}
                            onCheckedChange={() => void handleToggleBinding(t, srv.uuid)}
                            aria-label={`切换 ${srv.name} 监听 ${t.name}`}
                          />
                          <div
                            className="min-w-0 flex-1 cursor-pointer"
                            onClick={() => void handleToggleBinding(t, srv.uuid)}
                          >
                            <div className="flex items-center gap-1 min-w-0">
                              <span
                                className={`text-xs font-medium truncate ${
                                  bound ? 'text-foreground' : 'text-muted-foreground'
                                }`}
                              >
                                {t.name}
                              </span>
                              {kind === 'return_route' && t.expected_route && (
                                <span className="rounded bg-muted px-1 py-0 text-[10px] text-muted-foreground shrink-0">
                                  {t.expected_route}
                                </span>
                              )}
                            </div>
                            <div
                              className="text-[10px] font-mono text-muted-foreground/80 truncate"
                              title={t.target}
                            >
                              {t.target}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-center gap-1 shrink-0 ml-auto">
                          {bound && (
                            <span
                              title={metric.text}
                              className={`inline-block max-w-[160px] truncate rounded-md border px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums ${metric.tone}`}
                            >
                              {metric.text}
                            </span>
                          )}
                          {bound && kind === 'return_route' && (
                            <button
                              type="button"
                              onClick={() => void handleToggleCnReachability(t, srv.uuid)}
                              title="切换大陆可达性联合判定"
                              className={`inline-flex items-center gap-0.5 rounded-md border px-2 py-1 sm:px-1.5 sm:py-0.5 text-[10px] font-medium transition-colors ${
                                cnEnabled
                                  ? 'border-emerald-500/30 bg-emerald-500/10 text-[var(--success)]'
                                  : 'border-border bg-card text-muted-foreground hover:text-foreground'
                              }`}
                            >
                              <span>大陆</span>
                              {cnEnabled && <Check className="h-2.5 w-2.5" />}
                            </button>
                          )}
                          {bound && srv.online && (
                            <Button
                              variant="ghost"
                              size="icon"
                              disabled={probingKey === probeKey}
                              onClick={() => void handleInstantProbe(t, srv.uuid, srv.name)}
                              title="立即执行一次探测"
                              className="h-8 w-8 text-muted-foreground hover:text-primary"
                            >
                              {probingKey === probeKey ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              ) : (
                                <Play className="h-3.5 w-3.5" />
                              )}
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            size="icon"
                            onClick={() => openEdit(t)}
                            title={`编辑目标 ${t.name}`}
                            className="h-8 w-8 text-muted-foreground hover:text-foreground"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </Card>
            );
          })}
        </div>
      ) : (
        /* Target Node View: Compact 3-4 Column Cards */
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4 gap-3">
          {targets.map((t) => (
            <Card key={t.id} className="overflow-hidden flex flex-col min-w-0">
              <div className="px-3.5 py-2.5 border-b border-border bg-muted/20 flex items-start justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="font-semibold text-[13px] text-foreground truncate">
                      {t.name}
                    </span>
                    <Pill variant="muted" className="text-[10px] font-mono px-1.5 py-0">
                      {t.interval_sec}s · v{t.ip_version}
                    </Pill>
                    {t.expected_route && (
                      <Pill variant="success" className="text-[10px] px-1.5 py-0">
                        {t.expected_route}
                      </Pill>
                    )}
                  </div>
                  <div
                    className="font-mono text-[10px] text-muted-foreground mt-0.5 truncate"
                    title={t.target}
                  >
                    {t.target}
                  </div>
                </div>
                <div className="flex items-center gap-0.5 shrink-0">
                  <Button
                    variant="outline"
                    size="xs"
                    onClick={() => void handleBatchTarget(t, true)}
                    className="bg-card h-7 sm:h-6 px-2.5 sm:px-2"
                  >
                    全选
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    onClick={() => openEdit(t)}
                    title={`编辑目标 ${t.name}`}
                    className="h-8 w-8 text-muted-foreground hover:text-foreground"
                  >
                    <Pencil className="h-3.5 w-3.5" />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    onClick={() => {
                      void confirmAction({
                        title: '移除监控目标',
                        description: `确认移除监控目标「${t.name}」？`,
                        confirmText: '移除',
                      }).then((ok) => {
                        if (!ok) return;
                        deleteMutation.mutate(t.id, {
                          onSuccess: () => setNotice(`监控目标「${t.name}」已移除`),
                          onError: (err) => setErrorState(err),
                        });
                      });
                    }}
                    title={`删除目标 ${t.name}`}
                    className="h-8 w-8 text-muted-foreground hover:text-[var(--error)] hover:bg-destructive/10"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>

              <div className="divide-y divide-border/60">
                {servers.map((srv) => {
                  const flag = regionFlag(srv.region_override || srv.region);
                  const bound = t.bound_node_uuids.includes(srv.uuid);
                  const reading = t.node_metrics?.[srv.uuid];
                  const probeKey = `${srv.uuid}:${t.id}`;
                  const metric = formatMetricPill(kind, reading, t.expected_route);
                  const cnEnabled = (t.cn_reachability_nodes ?? []).includes(srv.uuid);

                  return (
                    <div
                      key={srv.uuid}
                      className={`px-3.5 py-2 flex flex-wrap items-center justify-between gap-x-2 gap-y-1.5 transition-colors ${
                        bound ? 'hover:bg-muted/25' : 'bg-muted/10 opacity-75 hover:opacity-100'
                      }`}
                    >
                      <div className="flex min-w-[140px] flex-1 items-center gap-2">
                        <Checkbox
                          checked={bound}
                          onCheckedChange={() => void handleToggleBinding(t, srv.uuid)}
                          aria-label={`切换 ${srv.name} 绑定 ${t.name}`}
                        />
                        <div
                          className="min-w-0 flex-1 cursor-pointer"
                          onClick={() => void handleToggleBinding(t, srv.uuid)}
                        >
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span
                              className={`text-xs font-medium truncate ${
                                bound ? 'text-foreground' : 'text-muted-foreground'
                              }`}
                            >
                              {flag} {srv.name}
                            </span>
                            <span
                              className={`h-1.5 w-1.5 rounded-full shrink-0 ${
                                srv.online ? 'bg-[var(--success)]' : 'bg-[var(--error)]'
                              }`}
                            />
                          </div>
                          <div className="text-[10px] font-mono text-muted-foreground/80 truncate">
                            {srv.ipv4 || srv.uuid.slice(0, 8)}
                          </div>
                        </div>
                      </div>

                      <div className="flex items-center gap-1 shrink-0 ml-auto">
                        {bound && (
                          <span
                            title={metric.text}
                            className={`inline-block max-w-[160px] truncate rounded-md border px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums ${metric.tone}`}
                          >
                            {metric.text}
                          </span>
                        )}
                        {bound && kind === 'return_route' && (
                          <button
                            type="button"
                            onClick={() => void handleToggleCnReachability(t, srv.uuid)}
                            title="切换大陆可达性联合判定"
                            className={`inline-flex items-center gap-0.5 rounded-md border px-2 py-1 sm:px-1.5 sm:py-0.5 text-[10px] font-medium transition-colors ${
                              cnEnabled
                                ? 'border-emerald-500/30 bg-emerald-500/10 text-[var(--success)]'
                                : 'border-border bg-card text-muted-foreground hover:text-foreground'
                            }`}
                          >
                            <span>大陆</span>
                            {cnEnabled && <Check className="h-2.5 w-2.5" />}
                          </button>
                        )}
                        {bound && srv.online && (
                          <Button
                            variant="ghost"
                            size="icon"
                            disabled={probingKey === probeKey}
                            onClick={() => void handleInstantProbe(t, srv.uuid, srv.name)}
                            title="立即执行一次探测"
                            className="h-8 w-8 text-muted-foreground hover:text-primary"
                          >
                            {probingKey === probeKey ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Play className="h-3.5 w-3.5" />
                            )}
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </Card>
          ))}
        </div>
      )}

      {/* Target Editor Modal (.modal-md) */}
      <Modal
        open={modalOpen}
        size="md"
        title={draft.id ? `编辑监控目标 · ${draft.name}` : '新增监控目标'}
        subtitle={
          draft.id
            ? '修改监控目标的展示名称、探测地址、协议模式与采集间隔'
            : '内置 zstaticcdn.com 全国 31 省 × 三网双栈中文检索（输「北京电信」秒出 bj-ct-v4.ip.zstaticcdn.com:80）'
        }
        onClose={() => setModalOpen(false)}
        footer={
          <div className="w-full flex items-center justify-end gap-2">
            <Button variant="outline" onClick={() => setModalOpen(false)}>
              取消
            </Button>
            <Button
              disabled={upsertMutation.isPending || !draft.name.trim() || !draft.target.trim()}
              onClick={() => void handleSaveTarget()}
            >
              保存监控目标
            </Button>
          </div>
        }
      >
        {!draft.id && (
          <div className="p-3.5 rounded-xl bg-muted/40 border border-border space-y-2.5">
            {draft.kind === 'return_route' && (
              <div className="space-y-1.5">
                <div className="text-[11px] font-medium text-muted-foreground">
                  多城市推荐目标快捷预设（点击填入，不自动创建）
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {MULTI_CITY_RETURN_ROUTE_PRESETS.map((preset) => (
                    <button
                      key={preset.target}
                      type="button"
                      onClick={() =>
                        setDraft((prev) => ({
                          ...prev,
                          name: preset.name,
                          target: preset.target,
                          isp: preset.isp,
                          ip_version: preset.ip_version,
                          mode: 'traceroute',
                        }))
                      }
                      className="rounded-md border border-border bg-card px-2 py-1 text-[11px] font-medium text-foreground hover:border-primary/50 hover:text-primary transition-colors"
                    >
                      {preset.name}
                    </button>
                  ))}
                </div>
              </div>
            )}
            <div className="font-semibold flex items-center gap-1.5">
              <Globe className="h-3.5 w-3.5 text-muted-foreground" />
              <span>zstaticcdn.com 全国 31 省市三网一键检索</span>
            </div>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                type="text"
                value={zQuery}
                onChange={(e) => setZQuery(e.target.value)}
                placeholder="输入省市+运营商，如「北京电信」「上海联通」「深圳移动 v6」..."
                className="pl-8"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-36 overflow-y-auto scrollbar-thin">
              {zSuggestions.map((item) => (
                <button
                  key={item.key}
                  type="button"
                  onClick={() =>
                    setDraft((prev) => ({
                      ...prev,
                      name: item.label,
                      target: item.target,
                      mode: prev.kind === 'latency' ? item.recommendedMode : 'traceroute',
                      ip_version: item.ipVersion,
                      isp: item.isp,
                    }))
                  }
                  className="p-2 rounded-lg border border-border bg-card hover:border-foreground/40 text-left transition-colors"
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="font-semibold">{item.label}</span>
                    <Pill variant="primary" className="text-[10px] px-1.5 py-0">
                      tcping :80
                    </Pill>
                  </div>
                  <div className="font-mono text-[10px] text-muted-foreground truncate mt-0.5">
                    {item.target}
                  </div>
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">目标展示名称 *</Label>
            <Input
              type="text"
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              placeholder="北京电信"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">探测地址 (Host / IP:Port) *</Label>
            <Input
              type="text"
              value={draft.target}
              onChange={(e) => setDraft({ ...draft, target: e.target.value })}
              placeholder="bj-ct-v4.ip.zstaticcdn.com:80"
              className="font-mono"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">探测模式</Label>
            <AppSelect
              value={draft.mode}
              onValueChange={(v) => setDraft({ ...draft, mode: v as MonitorTargetItem['mode'] })}
              options={draft.kind === 'latency' ? LATENCY_MODE_OPTIONS : RETURN_ROUTE_MODE_OPTIONS}
              ariaLabel="探测模式"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">探测间隔 (秒)</Label>
            <NumberInput
              min={15}
              value={draft.interval_sec}
              onChange={(v) => setDraft({ ...draft, interval_sec: v })}
              className={`${NUMBER_INPUT_CLASS} font-mono`}
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">IP 协议栈 (ip_version)</Label>
            <AppSelect
              value={String(draft.ip_version)}
              onValueChange={(v) => setDraft({ ...draft, ip_version: Number(v) === 6 ? 6 : 4 })}
              options={IP_VERSION_OPTIONS}
              ariaLabel="IP 协议栈"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">运营商标签 (isp)</Label>
            <AppSelect
              value={draft.isp}
              onValueChange={(v) => setDraft({ ...draft, isp: v })}
              options={ISP_OPTIONS}
              ariaLabel="运营商标签"
            />
          </div>
          {draft.kind === 'return_route' && (
            <div className="space-y-1.5 sm:col-span-2">
              <Label className="text-muted-foreground">期望基准回程线路</Label>
              <AppSelect
                value={draft.expected_route}
                onValueChange={(v) => setDraft({ ...draft, expected_route: v })}
                options={expectedRouteOptions}
                ariaLabel="期望基准回程线路"
              />
            </div>
          )}
          <div className="sm:col-span-2 flex items-center justify-between p-3 rounded-lg bg-muted/40 border border-border">
            <span>新接入服务器自动挂载此目标</span>
            <Switch
              checked={draft.kind === 'latency' ? draft.default_on : draft.apply_to_new}
              onChange={(next) =>
                draft.kind === 'latency'
                  ? setDraft({ ...draft, default_on: next })
                  : setDraft({ ...draft, apply_to_new: next })
              }
              ariaLabel="新节点自动挂载"
            />
          </div>
        </div>
      </Modal>

      {/* Traceroute Result Modal: Desktop Table + Native Mobile Hop Cards */}
      <Modal
        open={Boolean(traceModal)}
        size="lg"
        title={
          traceModal ? `路由追踪结果 · ${traceModal.serverName} → ${traceModal.targetName}` : ''
        }
        subtitle={traceModal?.targetAddr}
        onClose={() => setTraceModal(null)}
        footer={
          <div className="w-full flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                variant="outline"
                size="sm"
                disabled={!traceModal || Boolean(traceModal.reprobingMode)}
                onClick={() => void handleModalReprobe('small')}
              >
                {traceModal?.reprobingMode === 'small' && (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                )}
                <span>小包重测</span>
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={!traceModal || Boolean(traceModal.reprobingMode)}
                onClick={() => void handleModalReprobe('large')}
              >
                {traceModal?.reprobingMode === 'large' && (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                )}
                <span>大包 1400B 对比</span>
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={!traceModal || Boolean(traceModal.reprobingMode)}
                onClick={() => void handleModalReprobe('tcp')}
              >
                {traceModal?.reprobingMode === 'tcp' && (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                )}
                <span>纯 TCP 80</span>
              </Button>
            </div>
            <Button variant="outline" onClick={() => setTraceModal(null)}>
              关闭
            </Button>
          </div>
        }
      >
        {traceModal &&
          (() => {
            const modalHops = Array.isArray(traceModal.result.hops) ? traceModal.result.hops : [];
            const detectedRoute = traceModal.result.detected_route?.trim();
            const confidence = traceModal.result.confidence;
            const reason = traceModal.result.reason?.trim();
            const badgeVariant = routeResultPillVariant(
              traceModal.result,
              traceModal.expectedRoute,
            );
            const showDetectedBadge = Boolean(detectedRoute || confidence === 'none');
            const detectedLabel = detectedRoute || 'UNKNOWN';
            const detectedBadgeText =
              confidence === 'partial' && detectedLabel.toUpperCase() !== 'UNKNOWN'
                ? `识别：${detectedLabel}（仅部分线索）`
                : `识别：${detectedLabel}`;
            const protocolBadge = formatProtocolBadge(traceModal.result.protocol_used);
            const packetSizeBadge = formatPacketSizeBadge(traceModal.result);
            const comparison =
              traceModal.smallResult && traceModal.largeResult
                ? comparePacketSizeResults(traceModal.smallResult, traceModal.largeResult)
                : null;
            const isViewingSmall = traceModal.result === traceModal.smallResult;
            const isViewingLarge = traceModal.result === traceModal.largeResult;

            return (
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2 text-[11px]">
                    <Pill variant={traceModal.result.reached ? 'success' : 'warning'}>
                      {traceModal.result.reached ? '已到达目标' : '未到达目标'}
                    </Pill>
                    {protocolBadge && <Pill variant="primary">{protocolBadge}</Pill>}
                    {packetSizeBadge && (
                      <Pill
                        variant={
                          (traceModal.result.packet_size_used ?? 0) >= 1000 ? 'warning' : 'muted'
                        }
                        className="tabular-nums"
                      >
                        {packetSizeBadge}
                      </Pill>
                    )}
                    <Pill variant="muted" className="tabular-nums">
                      共 {modalHops.length} 跳
                    </Pill>
                    {showDetectedBadge && <Pill variant={badgeVariant}>{detectedBadgeText}</Pill>}
                    {traceModal.expectedRoute && (
                      <Pill variant="primary">期望线路：{traceModal.expectedRoute}</Pill>
                    )}
                    {traceModal.result.error && (
                      <span className="text-[var(--error)] break-words">
                        {traceModal.result.error}
                      </span>
                    )}
                  </div>
                  {reason && (
                    <div className="text-[11px] text-muted-foreground leading-relaxed break-words">
                      {reason}
                    </div>
                  )}
                </div>

                {comparison && traceModal.smallResult && traceModal.largeResult && (
                  <div className="rounded-xl border border-border bg-muted/25 p-3 space-y-2.5">
                    <div
                      className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-medium ${
                        comparison.kind === 'route_changed'
                          ? 'border-destructive/30 bg-destructive/10 text-[var(--error)]'
                          : comparison.kind === 'large_loss'
                            ? 'border-amber-500/30 bg-amber-500/10 text-[var(--warning)]'
                            : comparison.kind === 'match'
                              ? 'border-emerald-500/30 bg-emerald-500/10 text-[var(--success)]'
                              : 'border-border bg-card text-muted-foreground'
                      }`}
                    >
                      {comparison.message}
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <div
                        className={`rounded-lg border p-2.5 space-y-1.5 transition-colors ${
                          isViewingSmall ? 'border-primary/50 bg-card' : 'border-border bg-card/60'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[11px] font-semibold text-foreground">
                            小包结果
                            {traceModal.smallResult.packet_size_used
                              ? ` (${traceModal.smallResult.packet_size_used}B)`
                              : ''}
                          </span>
                          <Button
                            variant={isViewingSmall ? 'default' : 'outline'}
                            size="xs"
                            onClick={() =>
                              setTraceModal((prev) =>
                                prev?.smallResult ? { ...prev, result: prev.smallResult } : prev,
                              )
                            }
                          >
                            查看小包
                          </Button>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground font-mono tabular-nums">
                          <span>线路：{comparison.smallStats.route}</span>
                          <span>
                            置信度：
                            {formatConfidenceLabel(traceModal.smallResult.confidence) || '--'}
                          </span>
                          <span>{traceModal.smallResult.reached ? '可达' : '未达'}</span>
                          <span>有效 {comparison.smallStats.validHops} 跳</span>
                          <span>
                            末跳/最大：
                            {comparison.smallStats.lastRttMs !== null
                              ? `${comparison.smallStats.lastRttMs.toFixed(1)}ms`
                              : '--'}
                            /
                            {comparison.smallStats.maxRttMs !== null
                              ? `${comparison.smallStats.maxRttMs.toFixed(1)}ms`
                              : '--'}
                          </span>
                        </div>
                      </div>
                      <div
                        className={`rounded-lg border p-2.5 space-y-1.5 transition-colors ${
                          isViewingLarge ? 'border-primary/50 bg-card' : 'border-border bg-card/60'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[11px] font-semibold text-foreground">
                            大包结果
                            {traceModal.largeResult.packet_size_used &&
                            traceModal.largeResult.packet_size_used > 0
                              ? ` (${traceModal.largeResult.packet_size_used}B)`
                              : ''}
                          </span>
                          <Button
                            variant={isViewingLarge ? 'default' : 'outline'}
                            size="xs"
                            onClick={() =>
                              setTraceModal((prev) =>
                                prev?.largeResult ? { ...prev, result: prev.largeResult } : prev,
                              )
                            }
                          >
                            查看大包
                          </Button>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground font-mono tabular-nums">
                          <span>线路：{comparison.largeStats.route}</span>
                          <span>
                            置信度：
                            {formatConfidenceLabel(traceModal.largeResult.confidence) || '--'}
                          </span>
                          <span>{traceModal.largeResult.reached ? '可达' : '未达'}</span>
                          <span>有效 {comparison.largeStats.validHops} 跳</span>
                          <span>
                            末跳/最大：
                            {comparison.largeStats.lastRttMs !== null
                              ? `${comparison.largeStats.lastRttMs.toFixed(1)}ms`
                              : '--'}
                            /
                            {comparison.largeStats.maxRttMs !== null
                              ? `${comparison.largeStats.maxRttMs.toFixed(1)}ms`
                              : '--'}
                          </span>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {modalHops.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-border bg-muted/25 px-4 py-8 text-center text-xs text-muted-foreground">
                    {traceModal.result.error
                      ? '本次探测未返回任何有效跳点，请查看上方错误说明与识别结论。'
                      : '本次探测未收到任何有效跳点响应（可能全超时或目标主机禁 ICMP）。'}
                  </div>
                ) : (
                  <>
                    <div className="hidden md:block overflow-hidden rounded-xl border border-border">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="px-3 w-16">跳数</TableHead>
                            <TableHead className="px-3">IP 地址</TableHead>
                            <TableHead className="px-3 w-28">时延</TableHead>
                            <TableHead className="px-3">ASN / 归属</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {modalHops.map((hop) => (
                            <TableRow key={hop.ttl}>
                              <TableCell className="px-3 font-mono tabular-nums text-muted-foreground">
                                #{hop.ttl}
                              </TableCell>
                              <TableCell className="px-3 font-mono text-foreground">
                                {hop.ip || '* (超时)'}
                              </TableCell>
                              <TableCell className="px-3 font-mono tabular-nums">
                                {hop.rtt_ms !== undefined && hop.rtt_ms > 0
                                  ? `${hop.rtt_ms.toFixed(1)} ms`
                                  : '--'}
                              </TableCell>
                              <TableCell className="px-3 text-muted-foreground">
                                {formatHopAttribution(hop)}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>

                    <div className="md:hidden space-y-2">
                      {modalHops.map((hop) => {
                        const attribution = formatHopAttribution(hop);
                        return (
                          <div
                            key={hop.ttl}
                            className="p-2.5 rounded-xl border border-border bg-muted/35 space-y-1"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <Pill
                                  variant="muted"
                                  className="font-mono text-[10px] px-1.5 py-0 shrink-0"
                                >
                                  #{hop.ttl}
                                </Pill>
                                <span className="font-mono font-medium text-foreground break-all">
                                  {hop.ip || '* (超时)'}
                                </span>
                              </div>
                              <span className="font-mono text-[11px] tabular-nums text-muted-foreground shrink-0">
                                {hop.rtt_ms !== undefined && hop.rtt_ms > 0
                                  ? `${hop.rtt_ms.toFixed(1)} ms`
                                  : '--'}
                              </span>
                            </div>
                            {attribution !== '--' && (
                              <div className="text-[11px] text-muted-foreground break-words pl-1">
                                {attribution}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </>
                )}
              </div>
            );
          })()}
      </Modal>
    </section>
  );
}
