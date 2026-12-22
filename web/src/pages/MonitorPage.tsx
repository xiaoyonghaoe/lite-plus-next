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
import { Card } from '@/components/ui/card';
import { Input, Label } from '@/components/ui/input';
import { AppSelect, type SelectOption } from '@/components/ui/select';
import {
  useDeleteMonitorTargetMutation,
  useMonitorTargets,
  useRunPingMutation,
  useRunTracerouteMutation,
  useServers,
  useUpdateMonitorBindingsMutation,
  useUpsertMonitorTargetMutation,
} from '../api/endpoints';
import type { MonitorTargetItem } from '../api/types';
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
          max_hops: 20,
          timeout_ms: 800,
        });
        const hops = Array.isArray(res.hops) ? res.hops : [];
        if (res.error && hops.length === 0) {
          setNotice(`${serverName} → ${target.name} 路由探测失败：${res.error}`);
        } else {
          const hopIps = hops
            .filter((h) => h.ip)
            .slice(0, 6)
            .map((h) => `#${h.ttl} ${h.ip}${h.rtt_ms ? `(${h.rtt_ms.toFixed(1)}ms)` : ''}`)
            .join(' → ');
          setNotice(
            `${serverName} → ${target.name} Traceroute ${res.reached ? '已到达' : '未到达'}（${hops.length} 跳）${hopIps ? `: ${hopIps}` : ''}`,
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
          { key: 'latency', label: '延迟监控 (TCPing / Ping)' },
          { key: 'return_route', label: '回程线路监控' },
        ]}
        active={kind}
        onChange={setKind}
        right={
          <>
            <div className="inline-flex items-center gap-1 rounded-lg bg-muted p-1 border border-border/60">
              <button
                type="button"
                onClick={() => setViewMode('server')}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-all ${
                  viewMode === 'server'
                    ? 'bg-card text-foreground shadow-sm'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                <Server className="h-3.5 w-3.5" />
                <span>服务器视图</span>
              </button>
              <button
                type="button"
                onClick={() => setViewMode('target')}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-all ${
                  viewMode === 'target'
                    ? 'bg-card text-foreground shadow-sm'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                <Globe className="h-3.5 w-3.5" />
                <span>监控节点视图</span>
              </button>
            </div>
            <Button onClick={openNew}>
              <Plus className="h-3.5 w-3.5" />
              <span>新增监控目标</span>
            </Button>
          </>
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

      {/* Top Summary Strip with plain primary counter */}
      <Card className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="inline-flex items-center gap-1.5 text-muted-foreground">
          <Activity className="h-3.5 w-3.5 shrink-0 text-foreground" />
          {kind === 'latency' ? (
            <span>
              <strong className="text-foreground">监听绑定配置</strong>：点击标签即时切换哪些服务器监听哪些延迟目标（变更自动通过 WSS 下发探针）
            </span>
          ) : (
            <span>
              <strong className="text-foreground">回程任务配置</strong>：配置每台服务器需要追踪的回程目标与期望线路（切线仅通知 1 次、恢复通知 1 次）
            </span>
          )}
        </span>
        <span className="text-[11px] font-medium text-foreground tabular-nums">
          {targets.length} 个{kind === 'latency' ? '延迟' : '回程'}目标 · {servers.length} 台服务器
        </span>
      </Card>

      {targetsQuery.isLoading ? (
        <LoadingBar text="正在加载监控绑定配置..." />
      ) : targets.length === 0 ? (
        <EmptyState
          title="暂无监控目标"
          description="点击右上角「新增监控目标」，支持中文检索 zstaticcdn.com（例如输入「北京电信」自动带出 bj-ct-v4.ip.zstaticcdn.com:80）"
          action={
            <Button onClick={openNew}>
              <Plus className="h-3.5 w-3.5" />
              <span>新增监控目标</span>
            </Button>
          }
        />
      ) : viewMode === 'server' ? (
        /* Server View: Card Header + Unified Split-Chips (preserving live RTT/route & instant probe) */
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {servers.map((srv) => {
            const flag = regionFlag(srv.region_override || srv.region);
            const boundCount = targets.filter((t) => t.bound_node_uuids.includes(srv.uuid)).length;
            return (
              <Card key={srv.uuid} className="p-4 space-y-3">
                <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-border">
                  <div className="min-w-0">
                    <div className="font-semibold text-sm truncate flex items-center gap-1.5">
                      <span>
                        {flag} {srv.name}
                      </span>
                      <span
                        className={`w-2 h-2 rounded-full shrink-0 ${
                          srv.online ? 'bg-[var(--success)]' : 'bg-[var(--error)]'
                        }`}
                        title={srv.online ? '在线' : '离线'}
                      />
                    </div>
                    <div className="text-[11px] font-mono text-muted-foreground mt-0.5 tabular-nums">
                      {srv.ipv4 || srv.uuid.slice(0, 8)} · 已监听 {boundCount}/{targets.length} 个目标
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <Button
                      variant="ghost"
                      size="xs"
                      onClick={() => void handleBatchServer(srv.uuid, true)}
                      className="text-foreground"
                    >
                      全选
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      onClick={() => void handleBatchServer(srv.uuid, false)}
                    >
                      清空
                    </Button>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  {targets.map((t) => {
                    const bound = t.bound_node_uuids.includes(srv.uuid);
                    const reading = t.node_metrics?.[srv.uuid];
                    const probeKey = `${srv.uuid}:${t.id}`;
                    const metricBadge = reading?.current_route
                      ? `· ${reading.current_route}`
                      : reading?.avg_rtt_ms !== undefined && reading.avg_rtt_ms > 0
                        ? `· ${reading.avg_rtt_ms.toFixed(1)}ms`
                        : reading?.loss_pct !== undefined && reading.loss_pct >= 100
                          ? '· 不可达'
                          : '';
                    return (
                      <div
                        key={t.id}
                        className={`inline-flex items-center rounded-lg border overflow-hidden transition-colors ${
                          bound
                            ? 'pill-primary font-medium'
                            : 'border-border bg-muted/40 text-muted-foreground hover:border-foreground/30 hover:text-foreground'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => void handleToggleBinding(t, srv.uuid)}
                          title={t.target}
                          className="px-2.5 py-1.5 flex items-center gap-1.5 tabular-nums"
                        >
                          {bound ? (
                            <Check className="h-3 w-3 shrink-0" />
                          ) : (
                            <Plus className="h-3 w-3 shrink-0" />
                          )}
                          <span>{t.name}</span>
                          <span className="font-mono text-[10px] opacity-70 uppercase">
                            {t.mode}
                          </span>
                          {metricBadge && (
                            <span className="font-mono text-[10px] opacity-95">{metricBadge}</span>
                          )}
                        </button>
                        {bound && kind === 'return_route' && (
                          <button
                            type="button"
                            onClick={() => void handleToggleCnReachability(t, srv.uuid)}
                            title="切换大陆可达性联合判定"
                            className={`px-1.5 py-1.5 border-l border-current/15 text-[10px] inline-flex items-center gap-0.5 ${
                              (t.cn_reachability_nodes ?? []).includes(srv.uuid)
                                ? 'font-semibold text-[var(--success)]'
                                : 'opacity-65 hover:opacity-100'
                            }`}
                          >
                            <span>大陆可达</span>
                            {(t.cn_reachability_nodes ?? []).includes(srv.uuid) && (
                              <Check className="h-2.5 w-2.5" />
                            )}
                          </button>
                        )}
                        {bound && srv.online && (
                          <button
                            type="button"
                            disabled={probingKey === probeKey}
                            onClick={() => void handleInstantProbe(t, srv.uuid, srv.name)}
                            title="立即执行一次探测"
                            className="px-1.5 py-1.5 border-l border-current/15 opacity-75 hover:opacity-100 disabled:opacity-40 inline-flex items-center"
                          >
                            {probingKey === probeKey ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <Play className="h-3 w-3" />
                            )}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => openEdit(t)}
                          title={`编辑 / 改名目标 ${t.name}`}
                          className="px-1.5 py-1.5 border-l border-current/15 opacity-70 hover:opacity-100 inline-flex items-center"
                        >
                          <Pencil className="h-3 w-3" />
                        </button>
                      </div>
                    );
                  })}
                </div>
              </Card>
            );
          })}
        </div>
      ) : (
        /* Target Node View */
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {targets.map((t) => (
            <Card key={t.id} className="p-4 space-y-3">
              <div className="flex items-start justify-between gap-2 pb-2.5 border-b border-border">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="font-semibold text-sm">{t.name}</span>
                    <Pill variant="primary" className="text-[10px] font-mono uppercase px-1.5 py-0">
                      {t.mode} · {t.interval_sec}s
                    </Pill>
                    <Pill variant="muted" className="text-[10px] font-mono px-1.5 py-0">
                      IPv{t.ip_version}
                    </Pill>
                    {t.expected_route && (
                      <Pill variant="success" className="text-[10px] px-1.5 py-0">
                        期望: {t.expected_route}
                      </Pill>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-muted-foreground mt-0.5 truncate">
                    {t.target}
                  </div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => void handleBatchTarget(t, true)}
                    className="text-foreground"
                  >
                    全选
                  </Button>
                  <Button variant="ghost" size="xs" onClick={() => openEdit(t)}>
                    <Pencil className="h-3 w-3" />
                    <span>编辑</span>
                  </Button>
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => {
                      if (window.confirm(`确认移除监控目标「${t.name}」？`)) {
                        deleteMutation.mutate(t.id, {
                          onSuccess: () => setNotice(`监控目标「${t.name}」已移除`),
                          onError: (err) => setErrorState(err),
                        });
                      }
                    }}
                    className="text-[var(--error)] hover:text-[var(--error)] hover:bg-destructive/10"
                  >
                    <Trash2 className="h-3 w-3" />
                    <span>删除</span>
                  </Button>
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                {servers.map((srv) => {
                  const flag = regionFlag(srv.region_override || srv.region);
                  const bound = t.bound_node_uuids.includes(srv.uuid);
                  const reading = t.node_metrics?.[srv.uuid];
                  const probeKey = `${srv.uuid}:${t.id}`;
                  const metricBadge = reading?.current_route
                    ? `· ${reading.current_route}`
                    : reading?.avg_rtt_ms !== undefined && reading.avg_rtt_ms > 0
                      ? `· ${reading.avg_rtt_ms.toFixed(1)}ms`
                      : reading?.loss_pct !== undefined && reading.loss_pct >= 100
                        ? '· 不可达'
                        : '';
                  return (
                    <div
                      key={srv.uuid}
                      className={`inline-flex items-center rounded-lg border overflow-hidden transition-colors ${
                        bound
                          ? 'pill-primary font-medium'
                          : 'border-border bg-muted/40 text-muted-foreground hover:border-foreground/30 hover:text-foreground'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => void handleToggleBinding(t, srv.uuid)}
                        className="px-2.5 py-1.5 flex items-center gap-1.5 tabular-nums"
                      >
                        {bound ? (
                          <Check className="h-3 w-3 shrink-0" />
                        ) : (
                          <Plus className="h-3 w-3 shrink-0" />
                        )}
                        <span>
                          {flag} {srv.name}
                        </span>
                        {metricBadge && (
                          <span className="font-mono text-[10px] opacity-95">{metricBadge}</span>
                        )}
                      </button>
                      {bound && kind === 'return_route' && (
                        <button
                          type="button"
                          onClick={() => void handleToggleCnReachability(t, srv.uuid)}
                          title="切换大陆可达性联合判定"
                          className={`px-1.5 py-1.5 border-l border-current/15 text-[10px] inline-flex items-center gap-0.5 ${
                            (t.cn_reachability_nodes ?? []).includes(srv.uuid)
                              ? 'font-semibold text-[var(--success)]'
                              : 'opacity-65 hover:opacity-100'
                          }`}
                        >
                          <span>大陆可达</span>
                          {(t.cn_reachability_nodes ?? []).includes(srv.uuid) && (
                            <Check className="h-2.5 w-2.5" />
                          )}
                        </button>
                      )}
                      {bound && srv.online && (
                        <button
                          type="button"
                          disabled={probingKey === probeKey}
                          onClick={() => void handleInstantProbe(t, srv.uuid, srv.name)}
                          title="立即执行一次探测"
                          className="px-1.5 py-1.5 border-l border-current/15 opacity-75 hover:opacity-100 disabled:opacity-40 inline-flex items-center"
                        >
                          {probingKey === probeKey ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Play className="h-3 w-3" />
                          )}
                        </button>
                      )}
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
    </section>
  );
}
