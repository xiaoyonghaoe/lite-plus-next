import { useQuery } from '@tanstack/react-query';
import {
  LayoutGrid,
  List,
  Loader2,
  LogIn,
  Moon,
  Sun,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useMe } from '@/api/auth';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { DonutRing } from '@/components/ui/SvgCharts';
import { formatBytes, formatSpeed } from '@/lib/format';
import { useTheme } from '@/lib/theme';

interface PublicProbeInfo {
  sitename: string;
  description: string;
  theme: string;
}

interface SanitizedLatencyItem {
  id: string;
  name: string;
  rtt_ms: number | null;
  loss_pct: number;
  bars_1h?: string[];
}

interface SanitizedRouteItem {
  isp: string;
  route: string;
  ok: boolean;
}

interface SanitizedProbeLiveNode {
  uuid: string;
  name: string;
  region: string;
  os: string;
  arch: string;
  online: boolean;
  last_seen_at: string;
  cpu_pct: number;
  mem_pct: number;
  swap_pct: number;
  disk_pct: number;
  load_1: number;
  net_up_bps: number;
  net_down_bps: number;
  total_up_bytes: number;
  total_down_bytes: number;
  month_used_bytes: number;
  month_limit_bytes: number;
  traffic_reset_day?: number;
  latency_targets?: SanitizedLatencyItem[];
  return_routes?: SanitizedRouteItem[];
}

interface SanitizedProbeMetaNode {
  uuid: string;
  name: string;
  tags?: string;
  weight: number;
  region: string;
  public_remark?: string;
  bandwidth_text: string;
  os: string;
  arch: string;
  cpu_cores: number;
  mem_total_bytes: number;
  disk_total_bytes: number;
}

interface AggregateHistoryPoint {
  ts: string;
  up_bps: number;
  down_bps: number;
}

interface PublicApiPayload {
  data?: Partial<PublicProbeInfo>;
  meta?: {
    site_title?: string;
    theme?: string;
    updated_at?: string;
    nodes?: SanitizedProbeMetaNode[];
  } | null;
  live?: {
    updated_at?: string;
    nodes?: SanitizedProbeLiveNode[];
  } | null;
  history?: {
    updated_at?: string;
    aggregate?: AggregateHistoryPoint[];
  } | null;
}

async function fetchPublicProbeData(): Promise<PublicApiPayload> {
  const res = await fetch('/api/public', { cache: 'no-store' });
  if (!res.ok) {
    throw new Error(`加载探针数据失败 (HTTP ${res.status})`);
  }
  return (await res.json()) as PublicApiPayload;
}

function regionFlag(region?: string): string {
  const code = (region || '').trim().slice(0, 2).toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return '🌐';
  return String.fromCodePoint(
    0x1f1e6 + (code.charCodeAt(0) - 65),
    0x1f1e6 + (code.charCodeAt(1) - 65),
  );
}

function splitSpeedParts(bps: number): { val: string; unit: string } {
  const s = formatSpeed(bps);
  const idx = s.indexOf(' ');
  if (idx === -1) return { val: s, unit: '' };
  return { val: s.slice(0, idx), unit: s.slice(idx + 1) };
}

function calcDaysUntilReset(resetDay?: number): number {
  if (!resetDay || resetDay <= 0) return 0;
  const now = new Date();
  const y = now.getFullYear();
  const m = now.getMonth();
  let next = new Date(y, m, Math.min(resetDay, new Date(y, m + 1, 0).getDate()));
  if (next.getTime() <= now.getTime()) {
    next = new Date(y, m + 1, Math.min(resetDay, new Date(y, m + 2, 0).getDate()));
  }
  return Math.max(1, Math.ceil((next.getTime() - now.getTime()) / 86_400_000));
}

function buildHeroCurvePaths(points: AggregateHistoryPoint[]) {
  if (points.length < 2) return null;
  const maxVal = Math.max(1, ...points.map((p) => Math.max(p.up_bps || 0, p.down_bps || 0)));
  const build = (vals: number[]) => {
    const coords = vals.map((v, i) => {
      const x = (i / (vals.length - 1)) * 600;
      const y = 76 - (v / maxVal) * 64;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    const line = `M ${coords.join(' L ')}`;
    const area = `${line} L 600,82 L 0,82 Z`;
    return { line, area };
  };
  const down = build(points.map((p) => p.down_bps || 0));
  const up = build(points.map((p) => p.up_bps || 0));
  return {
    downLine: down.line,
    downArea: down.area,
    upLine: up.line,
    upArea: up.area,
  };
}

export function PublicProbePage() {
  const navigate = useNavigate();
  const { darkMode, toggleDarkMode } = useTheme();
  const meQuery = useMe(true);
  const isLoggedIn = Boolean(meQuery.data);

  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<'default' | 'online' | 'cpu' | 'latency' | 'traffic'>(
    'default',
  );
  const [layout, setLayout] = useState<'grid' | 'list'>('grid');
  const [detailNode, setDetailNode] = useState<SanitizedProbeLiveNode | null>(null);

  const probeQuery = useQuery({
    queryKey: ['public', 'probe', 'full'],
    queryFn: fetchPublicProbeData,
    refetchInterval: 5000,
    retry: 1,
  });

  const siteTitle =
    probeQuery.data?.data?.sitename || probeQuery.data?.meta?.site_title || 'Lite-Plus Next';
  const activeTheme = probeQuery.data?.data?.theme || probeQuery.data?.meta?.theme || 'default';
  const liveNodes = useMemo(
    () => probeQuery.data?.live?.nodes ?? [],
    [probeQuery.data?.live?.nodes],
  );
  const metaNodeMap = useMemo(
    () => new Map((probeQuery.data?.meta?.nodes ?? []).map((n) => [n.uuid, n])),
    [probeQuery.data?.meta?.nodes],
  );
  const aggregatePoints = useMemo(
    () => probeQuery.data?.history?.aggregate ?? [],
    [probeQuery.data?.history?.aggregate],
  );

  const heroChartPaths = useMemo(
    () => buildHeroCurvePaths(aggregatePoints),
    [aggregatePoints],
  );

  const visibleNodes = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = liveNodes.filter((n) => {
      if (!q) return true;
      const meta = metaNodeMap.get(n.uuid);
      return (
        n.name.toLowerCase().includes(q) ||
        (n.region || '').toLowerCase().includes(q) ||
        (meta?.tags || '').toLowerCase().includes(q) ||
        (meta?.public_remark || '').toLowerCase().includes(q)
      );
    });
    const avgLatency = (n: SanitizedProbeLiveNode) => {
      const vals = (n.latency_targets ?? [])
        .map((t) => t.rtt_ms)
        .filter((v): v is number => typeof v === 'number' && v > 0);
      return vals.length > 0 ? vals.reduce((a, b) => a + b, 0) / vals.length : 9999;
    };
    const sorted = [...list];
    if (sortBy === 'online') {
      sorted.sort((a, b) => Number(b.online) - Number(a.online));
    } else if (sortBy === 'cpu') {
      sorted.sort((a, b) => (b.cpu_pct ?? 0) - (a.cpu_pct ?? 0));
    } else if (sortBy === 'latency') {
      sorted.sort((a, b) => avgLatency(a) - avgLatency(b));
    } else if (sortBy === 'traffic') {
      const ratio = (x: SanitizedProbeLiveNode) =>
        x.month_limit_bytes > 0 ? x.month_used_bytes / x.month_limit_bytes : 0;
      sorted.sort((a, b) => ratio(b) - ratio(a));
    }
    return sorted;
  }, [liveNodes, metaNodeMap, search, sortBy]);

  const total = liveNodes.length;
  const online = liveNodes.filter((n) => n.online).length;
  const onlinePct = total > 0 ? Math.round((online / total) * 100) : 0;
  const regionCount = new Set(liveNodes.map((n) => (n.region || 'Global').toUpperCase())).size;
  const displayOutBytes = liveNodes.reduce((s, n) => s + (n.total_up_bytes ?? 0), 0);
  const displayInBytes = liveNodes.reduce((s, n) => s + (n.total_down_bytes ?? 0), 0);
  const totalSpeedUp = liveNodes.reduce((s, n) => s + (n.net_up_bps ?? 0), 0);
  const totalSpeedDown = liveNodes.reduce((s, n) => s + (n.net_down_bps ?? 0), 0);
  const syncClock = probeQuery.data?.live?.updated_at
    ? new Date(probeQuery.data.live.updated_at).toLocaleTimeString('zh-CN', {
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
      })
    : '--:--';

  // If a custom Komari theme is active, perform a full-page load to `/` so the backend
  // serves the Komari theme natively at root `/` with zero iframe nesting!
  useEffect(() => {
    if (activeTheme !== 'default') {
      const guardKey = 'lpn_native_probe_reload';
      if (window.location.pathname !== '/' || sessionStorage.getItem(guardKey) !== activeTheme) {
        try {
          sessionStorage.setItem(guardKey, activeTheme);
        } catch {
          // ignore storage restrictions
        }
        window.location.replace('/');
      }
    }
  }, [activeTheme]);

  if (activeTheme !== 'default') {
    return (
      <div className="min-h-[100dvh] flex items-center justify-center gap-2 bg-background text-muted-foreground text-xs">
        <Loader2 className="h-4 w-4 animate-spin" />
        <span>正在切换至 {activeTheme} 探针主题...</span>
      </div>
    );
  }

  const detailMeta = detailNode ? metaNodeMap.get(detailNode.uuid) : undefined;

  return (
    <div className="min-h-[100dvh] bg-background text-foreground flex flex-col">
      {/* Lite-Plus Top Header Bar (matches CfEdgePreviewPage 1:1 + Top-Right Login Button) */}
      <header className="sticky top-0 z-30 bg-card/95 backdrop-blur border-b border-border">
        <div className="max-w-7xl mx-auto px-3.5 sm:px-6 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 sm:gap-3">
          <div className="flex items-center justify-between sm:justify-start gap-2.5 sm:gap-3 min-w-0">
            <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
              <div className="grid grid-cols-2 gap-0.5 w-6 h-6 shrink-0">
                <span className="rounded-[3px] bg-[var(--foreground)]" />
                <span className="rounded-[3px] bg-[var(--success)]" />
                <span className="rounded-[3px] bg-[var(--error)]" />
                <span className="rounded-[3px] bg-[var(--primary)]" />
              </div>
              <div className="text-sm font-bold tracking-tight flex items-center gap-2 flex-wrap min-w-0">
                <span className="truncate">{siteTitle}</span>
                <Pill variant="success" className="font-normal">
                  实时探针
                </Pill>
              </div>
            </div>

            {/* Mobile right controls */}
            <div className="flex sm:hidden items-center gap-1.5 shrink-0">
              <Button
                variant="outline"
                size="icon"
                onClick={toggleDarkMode}
                title="切换深色/浅色主题"
                aria-label="切换深色/浅色主题"
                className="h-8 w-8"
              >
                {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              </Button>
              <Button
                size="sm"
                onClick={() => navigate(isLoggedIn ? '/dashboard' : '/login')}
                className="h-8"
              >
                <LogIn className="h-3.5 w-3.5" />
                <span>{isLoggedIn ? '后台' : '登录'}</span>
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs w-full sm:w-auto">
            <Input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索服务器名称 / 地区..."
              className="w-full sm:w-52"
            />
            <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-border bg-card text-muted-foreground tabular-nums">
              <span className="w-1.5 h-1.5 rounded-full bg-[var(--success)]" />
              <span>已同步 {syncClock}</span>
            </span>
            <div className="hidden sm:flex items-center gap-2 shrink-0">
              <Button
                variant="outline"
                size="icon"
                onClick={toggleDarkMode}
                title="切换深色/浅色主题"
                aria-label="切换深色/浅色主题"
                className="h-8 w-8"
              >
                {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              </Button>
              <Button
                size="sm"
                onClick={() => navigate(isLoggedIn ? '/dashboard' : '/login')}
                className="h-8"
              >
                <LogIn className="h-3.5 w-3.5" />
                <span>{isLoggedIn ? '进入后台' : '登录'}</span>
              </Button>
            </div>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto p-3.5 sm:p-6 space-y-4 sm:space-y-5 text-xs">
        {/* Hero Card: SYSTEM HEALTH + LIVE TRAFFIC (1:1 Lite-Plus CfEdgePreviewPage) */}
        <div className="cf-hero-card rounded-2xl p-4 sm:p-5 grid grid-cols-1 lg:grid-cols-12 gap-5 sm:gap-6 items-center">
          {/* Left: SYSTEM HEALTH */}
          <div className="lg:col-span-5 lg:border-r border-[var(--border)] lg:pr-6 space-y-3.5 sm:space-y-4 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--success)]">
                  <span className="w-2 h-2 rounded-full bg-[var(--success)]" />
                  <span>SYSTEM HEALTH</span>
                </div>
                <div className="text-base sm:text-lg font-bold mt-0.5">全球运行态势</div>
              </div>
              <span className="text-xs text-[var(--muted-foreground)] tabular-nums shrink-0">
                分布 {regionCount} 个区域
              </span>
            </div>

            <div className="flex items-center gap-3.5 sm:gap-5">
              <DonutRing percent={onlinePct} label="在线率" />
              <div className="grid grid-cols-3 gap-2 sm:gap-4 flex-1 text-center sm:text-left tabular-nums min-w-0">
                <div>
                  <div className="text-[11px] sm:text-xs text-[var(--muted-foreground)]">服务器</div>
                  <div className="text-xl sm:text-2xl font-bold mt-0.5">{total}</div>
                </div>
                <div>
                  <div className="text-[11px] sm:text-xs text-[var(--muted-foreground)]">在线</div>
                  <div className="text-xl sm:text-2xl font-bold mt-0.5 text-[var(--success)]">
                    {online}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] sm:text-xs text-[var(--muted-foreground)]">离线</div>
                  <div className="text-xl sm:text-2xl font-bold mt-0.5 text-[var(--error)]">
                    {total - online}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Right: LIVE TRAFFIC + Gradient-Filled Dual Curve SVG */}
          <div className="lg:col-span-7 space-y-3 min-w-0">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2.5 sm:gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--primary)]">
                  <span className="w-2 h-2 rounded-full bg-[var(--primary)]" />
                  <span>LIVE TRAFFIC</span>
                </div>
                <div className="mt-1 flex flex-wrap items-baseline gap-x-4 gap-y-1 tabular-nums">
                  <div>
                    <span className="text-xl sm:text-2xl font-bold">
                      {formatBytes(displayOutBytes)}
                    </span>
                    <span className="text-xs text-[var(--success)] ml-1 font-medium">上传</span>
                  </div>
                  <div>
                    <span className="text-xl sm:text-2xl font-bold">
                      {formatBytes(displayInBytes)}
                    </span>
                    <span className="text-xs text-[var(--primary)] ml-1 font-medium">下载</span>
                  </div>
                </div>
              </div>
              <div className="text-left sm:text-right tabular-nums shrink-0">
                <div className="text-[11px] text-[var(--muted-foreground)]">当前速率（聚合）</div>
                <div className="text-xs font-semibold mt-0.5">
                  <span className="text-[var(--success)]">↑ {formatSpeed(totalSpeedUp)}</span>
                  <span className="text-[var(--muted-foreground)] mx-1">·</span>
                  <span className="text-[var(--primary)]">↓ {formatSpeed(totalSpeedDown)}</span>
                </div>
              </div>
            </div>

            <div className="w-full h-24 rounded-xl bg-[var(--background)]/60 border border-[var(--card-border)] px-2 pt-2 overflow-hidden">
              {heroChartPaths ? (
                <svg viewBox="0 0 600 84" className="w-full h-full" preserveAspectRatio="none">
                  <defs>
                    <linearGradient id="pubDownGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="var(--primary)" stopOpacity="0.24" />
                      <stop offset="100%" stopColor="var(--primary)" stopOpacity="0" />
                    </linearGradient>
                    <linearGradient id="pubUpGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="var(--success)" stopOpacity="0.22" />
                      <stop offset="100%" stopColor="var(--success)" stopOpacity="0" />
                    </linearGradient>
                  </defs>
                  <line
                    x1="0"
                    y1="22"
                    x2="600"
                    y2="22"
                    stroke="var(--border)"
                    strokeDasharray="3 4"
                    strokeWidth="1"
                  />
                  <line
                    x1="0"
                    y1="54"
                    x2="600"
                    y2="54"
                    stroke="var(--border)"
                    strokeDasharray="3 4"
                    strokeWidth="1"
                  />
                  <path d={heroChartPaths.downArea} fill="url(#pubDownGrad)" />
                  <path
                    d={heroChartPaths.downLine}
                    fill="none"
                    stroke="var(--primary)"
                    strokeWidth="2.2"
                  />
                  <path d={heroChartPaths.upArea} fill="url(#pubUpGrad)" />
                  <path
                    d={heroChartPaths.upLine}
                    fill="none"
                    stroke="var(--success)"
                    strokeWidth="2.2"
                  />
                </svg>
              ) : (
                <div className="w-full h-full flex items-center justify-center text-[11px] text-[var(--muted-foreground)]">
                  今日暂无小时级聚合流量采样
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Dedicated Filter & Sort Bar below Hero Card */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 sm:gap-3">
          <div className="flex items-baseline gap-2">
            <span className="text-sm font-bold">全部服务器</span>
            <span className="text-xs text-[var(--muted-foreground)] tabular-nums">
              {visibleNodes.length} 台
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <AppSelect
              value={sortBy}
              onValueChange={(v) => setSortBy(v as typeof sortBy)}
              ariaLabel="服务器排序方式"
              className="flex-1 sm:flex-none sm:w-40 min-w-[130px]"
              options={[
                { value: 'default', label: '默认排序' },
                { value: 'online', label: '在线优先' },
                { value: 'cpu', label: 'CPU 从高到低' },
                { value: 'latency', label: '延迟从低到高' },
                { value: 'traffic', label: '流量使用率从高到低' },
              ]}
            />
            <div className="inline-flex items-center rounded-lg bg-muted p-0.5 border border-border/60 shrink-0">
              <button
                type="button"
                onClick={() => setLayout('grid')}
                className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs transition ${
                  layout === 'grid'
                    ? 'bg-card text-foreground shadow-sm font-medium'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                <LayoutGrid className="h-3 w-3" />
                <span>卡片</span>
              </button>
              <button
                type="button"
                onClick={() => setLayout('list')}
                className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs transition ${
                  layout === 'list'
                    ? 'bg-card text-foreground shadow-sm font-medium'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                <List className="h-3 w-3" />
                <span>列表</span>
              </button>
            </div>
          </div>
        </div>

        {/* Server Cards / Compact List */}
        {probeQuery.isLoading ? (
          <div className="py-16 flex items-center justify-center gap-2 text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" />
            <span>正在加载节点探针数据...</span>
          </div>
        ) : visibleNodes.length === 0 ? (
          <div className="p-8 text-center rounded-xl bg-[var(--card)] border border-[var(--card-border)] text-[var(--muted-foreground)]">
            {total === 0 ? '暂无公开可见节点' : '没有匹配的服务器'}
          </div>
        ) : layout === 'list' ? (
          <div className="space-y-2 text-xs">
            {visibleNodes.map((s) => {
              const used = s.month_used_bytes ?? 0;
              const limit = s.month_limit_bytes ?? 0;
              const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
              const regionCode = (s.region || 'GL').slice(0, 2).toUpperCase();
              return (
                <div
                  key={s.uuid}
                  onClick={() => setDetailNode(s)}
                  className={`cf-card-hover cursor-pointer p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 sm:gap-3 transition ${
                    s.online ? '' : 'opacity-75'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2.5 min-w-0 sm:min-w-[160px]">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="px-1.5 py-0.5 rounded pill-primary font-mono font-semibold text-[11px] shrink-0">
                        {regionCode}
                      </span>
                      <div className="min-w-0">
                        <div className="font-semibold text-sm truncate">{s.name}</div>
                        <div className="text-[11px] text-[var(--muted-foreground)] truncate">
                          {s.os || 'Linux'} · {s.arch || 'amd64'}
                        </div>
                      </div>
                    </div>
                    <span
                      className={`sm:hidden px-2 py-0.5 rounded-full shrink-0 ${
                        s.online ? 'pill-success' : 'pill-error'
                      }`}
                    >
                      {s.online ? '● 在线' : '● 离线'}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 tabular-nums">
                    <span>
                      CPU <strong>{(s.cpu_pct ?? 0).toFixed(1)}%</strong>
                    </span>
                    <span>
                      MEM <strong>{(s.mem_pct ?? 0).toFixed(1)}%</strong>
                    </span>
                    <span>
                      DISK <strong>{(s.disk_pct ?? 0).toFixed(1)}%</strong>
                    </span>
                    <span className="text-[var(--success)]">↑ {formatSpeed(s.net_up_bps ?? 0)}</span>
                    <span className="text-[var(--primary)]">
                      ↓ {formatSpeed(s.net_down_bps ?? 0)}
                    </span>
                    <span className="text-[var(--muted-foreground)]">
                      {formatBytes(used)} / {limit > 0 ? `${formatBytes(limit)} (${pct}%)` : '不限'}
                    </span>
                    <span
                      className={`hidden sm:inline-block px-2 py-0.5 rounded-full ${
                        s.online ? 'pill-success' : 'pill-error'
                      }`}
                    >
                      {s.online ? '● 在线' : '● 离线'}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5 sm:gap-5 text-xs">
            {visibleNodes.map((s) => {
              const cpu = s.cpu_pct ?? 0;
              const mem = s.mem_pct ?? 0;
              const disk = s.disk_pct ?? 0;
              const load = s.load_1 ?? 0;
              const flag = regionFlag(s.region);
              const upParts = splitSpeedParts(s.net_up_bps ?? 0);
              const downParts = splitSpeedParts(s.net_down_bps ?? 0);
              const usedBytes = s.month_used_bytes ?? 0;
              const limitBytes = s.month_limit_bytes ?? 0;
              const pctRaw = limitBytes > 0 ? (usedBytes / limitBytes) * 100 : 0;
              const pctBar = Math.min(100, Math.max(2, pctRaw));
              const resetDays = calcDaysUntilReset(s.traffic_reset_day);
              const latencyRows = s.latency_targets ?? [];
              const meta = metaNodeMap.get(s.uuid);

              return (
                <div
                  key={s.uuid}
                  onClick={() => setDetailNode(s)}
                  className={`cf-card-hover cursor-pointer p-4 sm:p-5 rounded-2xl bg-[var(--card)] border border-[var(--card-border)] flex flex-col justify-between gap-4 transition min-w-0 ${
                    s.online ? '' : 'opacity-75'
                  }`}
                >
                  <div className="space-y-4">
                    {/* 1. Header */}
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-3 min-w-0">
                        <span className="text-2xl leading-none shrink-0">{flag}</span>
                        <div className="min-w-0">
                          <div className="font-bold text-[15px] tracking-tight truncate">
                            {s.name}
                          </div>
                          <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5 truncate">
                            {s.os || 'Linux'} · {s.arch || 'amd64'}
                            {meta?.bandwidth_text ? ` · ${meta.bandwidth_text}` : ''}
                          </div>
                        </div>
                      </div>
                      <span
                        className={`shrink-0 inline-flex items-center gap-1.5 text-xs font-medium ${
                          s.online ? 'text-[var(--success)]' : 'text-[var(--error)]'
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            s.online ? 'bg-[var(--success)]' : 'bg-[var(--error)]'
                          }`}
                        />
                        <span>{s.online ? '在线' : '离线'}</span>
                      </span>
                    </div>

                    {/* 2. Borderless 2-Col Hero Speed Block */}
                    <div className="grid grid-cols-2 gap-3 sm:gap-4 pt-1">
                      <div className="min-w-0">
                        <div className="text-[11px] font-medium text-[var(--primary)]">↑ 上传</div>
                        <div className="mt-1 flex items-baseline gap-1 tabular-nums">
                          <span className="text-xl sm:text-2xl font-bold tracking-tight truncate">
                            {upParts.val}
                          </span>
                          <span className="text-[11px] text-[var(--muted-foreground)] shrink-0">
                            {upParts.unit}
                          </span>
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] mt-1 tabular-nums truncate">
                          累计 {formatBytes(s.total_up_bytes ?? 0)}
                        </div>
                      </div>
                      <div className="min-w-0">
                        <div className="text-[11px] font-medium text-[var(--success)]">↓ 下载</div>
                        <div className="mt-1 flex items-baseline gap-1 tabular-nums">
                          <span className="text-xl sm:text-2xl font-bold tracking-tight truncate">
                            {downParts.val}
                          </span>
                          <span className="text-[11px] text-[var(--muted-foreground)] shrink-0">
                            {downParts.unit}
                          </span>
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] mt-1 tabular-nums truncate">
                          累计 {formatBytes(s.total_down_bytes ?? 0)}
                        </div>
                      </div>
                    </div>

                    {/* 3. 2×2 Colored Resource Grid */}
                    <div className="grid grid-cols-2 gap-x-5 gap-y-3 pt-1">
                      <div>
                        <div className="flex items-baseline justify-between">
                          <span className="text-[var(--muted-foreground)]">CPU</span>
                          <span className="tabular-nums font-bold text-sm">
                            {cpu.toFixed(1)}{' '}
                            <span className="text-[11px] font-normal text-[var(--muted-foreground)]">
                              %
                            </span>
                          </span>
                        </div>
                        <div className="mt-1.5 h-[5px] rounded-full bg-[var(--border)] overflow-hidden">
                          <div
                            className="h-full rounded-full"
                            style={{ width: `${Math.max(3, cpu)}%`, background: 'var(--primary)' }}
                          />
                        </div>
                      </div>
                      <div>
                        <div className="flex items-baseline justify-between">
                          <span className="text-[var(--muted-foreground)]">内存</span>
                          <span className="tabular-nums font-bold text-sm">
                            {mem.toFixed(1)}{' '}
                            <span className="text-[11px] font-normal text-[var(--muted-foreground)]">
                              %
                            </span>
                          </span>
                        </div>
                        <div className="mt-1.5 h-[5px] rounded-full bg-[var(--border)] overflow-hidden">
                          <div
                            className="h-full rounded-full"
                            style={{ width: `${Math.max(3, mem)}%`, background: '#8b5cf6' }}
                          />
                        </div>
                      </div>
                      <div>
                        <div className="flex items-baseline justify-between">
                          <span className="text-[var(--muted-foreground)]">存储</span>
                          <span className="tabular-nums font-bold text-sm">
                            {disk.toFixed(1)}{' '}
                            <span className="text-[11px] font-normal text-[var(--muted-foreground)]">
                              %
                            </span>
                          </span>
                        </div>
                        <div className="mt-1.5 h-[5px] rounded-full bg-[var(--border)] overflow-hidden">
                          <div
                            className="h-full rounded-full"
                            style={{ width: `${Math.max(3, disk)}%`, background: '#f59e0b' }}
                          />
                        </div>
                      </div>
                      <div>
                        <div className="flex items-baseline justify-between">
                          <span className="text-[var(--muted-foreground)]">负载</span>
                          <span className="tabular-nums font-bold text-sm">{load.toFixed(2)}</span>
                        </div>
                        <div className="mt-1.5 h-[5px] rounded-full bg-[var(--border)] overflow-hidden">
                          <div
                            className="h-full rounded-full"
                            style={{
                              width: `${Math.min(100, Math.round(load * 50))}%`,
                              background: 'var(--success)',
                            }}
                          />
                        </div>
                      </div>
                    </div>

                    {/* 4. Network Quality */}
                    <div className="space-y-2 pt-1">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-[var(--foreground)]">网络质量</span>
                        <span className="text-[11px] text-[var(--muted-foreground)]">实时探测</span>
                      </div>
                      <div className="rounded-xl border border-[var(--card-border)] bg-[var(--content)]/45 divide-y divide-[var(--card-border)] overflow-hidden">
                        {latencyRows.length === 0 ? (
                          <div className="px-3 py-4 text-center text-[11px] text-[var(--muted-foreground)]">
                            未绑定延迟监控目标
                          </div>
                        ) : (
                          latencyRows.map((row) => {
                            const hasRtt = s.online && typeof row.rtt_ms === 'number' && row.rtt_ms > 0;
                            const reachPct = Math.max(0, Math.min(100, 100 - (row.loss_pct ?? 0)));
                            const rttColor = !hasRtt
                              ? 'text-[var(--muted-foreground)]'
                              : row.rtt_ms! <= 60
                                ? 'text-[var(--success)]'
                                : row.rtt_ms! <= 190
                                  ? 'text-[#ea8c15]'
                                  : 'text-[var(--error)]';
                            const accentColor = !s.online
                              ? 'var(--border)'
                              : (row.loss_pct ?? 0) >= 50
                                ? 'var(--error)'
                                : (row.loss_pct ?? 0) > 0
                                  ? '#f59e0b'
                                  : 'var(--success)';
                            return (
                              <div
                                key={row.id}
                                className="px-3 py-2 flex items-center justify-between gap-2"
                              >
                                <div className="flex items-center gap-2.5 min-w-0 flex-1">
                                  <span
                                    className="w-[3px] h-7 rounded-full shrink-0"
                                    style={{ background: accentColor }}
                                  />
                                  <div className="min-w-0 flex-1">
                                    <div className="flex items-center justify-between gap-2">
                                      <span className="font-medium text-[var(--foreground)] truncate">
                                        {row.name}
                                      </span>
                                      <span className="text-[10px] text-[var(--muted-foreground)] tabular-nums shrink-0">
                                        {hasRtt ? `丢包 ${(row.loss_pct ?? 0).toFixed(0)}%` : '暂无样本'}
                                      </span>
                                    </div>
                                    <div className="mt-1 h-1.5 rounded-full bg-[var(--border)] overflow-hidden">
                                      <div
                                        className="h-full rounded-full"
                                        style={{
                                          width: hasRtt ? `${reachPct}%` : '0%',
                                          background: accentColor,
                                        }}
                                      />
                                    </div>
                                  </div>
                                </div>
                                <div className="shrink-0 tabular-nums text-right">
                                  {hasRtt ? (
                                    <>
                                      <span className={`text-sm font-bold ${rttColor}`}>
                                        {row.rtt_ms!.toFixed(2)}
                                      </span>
                                      <span className="text-[11px] text-[var(--muted-foreground)] ml-0.5">
                                        ms
                                      </span>
                                    </>
                                  ) : (
                                    <span className="text-xs text-[var(--muted-foreground)]">
                                      -- ms
                                    </span>
                                  )}
                                </div>
                              </div>
                            );
                          })
                        )}
                      </div>
                    </div>
                  </div>

                  {/* 5. Monthly Traffic & Footer */}
                  <div className="space-y-3 pt-3 border-t border-[var(--card-border)]">
                    <div className="space-y-1.5">
                      <div className="flex items-baseline justify-between tabular-nums">
                        <div>
                          <span className="font-bold text-sm">{formatBytes(usedBytes)}</span>
                          <span className="text-[var(--muted-foreground)]">
                            {' '}
                            / {limitBytes > 0 ? formatBytes(limitBytes) : '不限'}
                          </span>
                        </div>
                        <span className="font-bold text-[var(--primary)]">
                          {limitBytes > 0 ? `${pctRaw.toFixed(2)}%` : '∞'}
                        </span>
                      </div>
                      <div className="h-[5px] rounded-full bg-[var(--border)] overflow-hidden">
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${limitBytes > 0 ? pctBar : 18}%`,
                            background: 'var(--primary)',
                          }}
                        />
                      </div>
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="text-[var(--muted-foreground)]">已用流量</span>
                        <span className="text-[#ea8c15] font-medium">
                          {resetDays > 0 ? `${resetDays} 天后重置` : '周期不重置'}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </main>

      {/* Node Detail Modal */}
      <Modal
        open={Boolean(detailNode)}
        size="md"
        title={detailNode ? `${regionFlag(detailNode.region)} ${detailNode.name}` : ''}
        subtitle={
          detailNode
            ? `${detailNode.os || 'Linux'} · ${detailNode.arch || 'amd64'}${
                detailMeta?.bandwidth_text ? ` · ${detailMeta.bandwidth_text}` : ''
              }`
            : undefined
        }
        onClose={() => setDetailNode(null)}
        footer={
          <Button variant="outline" onClick={() => setDetailNode(null)}>
            关闭
          </Button>
        }
      >
        {detailNode && (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 tabular-nums">
              <div className="rounded-lg border border-border bg-muted/30 p-2.5">
                <div className="text-[11px] text-muted-foreground">CPU</div>
                <div className="text-base font-bold mt-0.5">{(detailNode.cpu_pct ?? 0).toFixed(1)}%</div>
              </div>
              <div className="rounded-lg border border-border bg-muted/30 p-2.5">
                <div className="text-[11px] text-muted-foreground">内存</div>
                <div className="text-base font-bold mt-0.5">{(detailNode.mem_pct ?? 0).toFixed(1)}%</div>
              </div>
              <div className="rounded-lg border border-border bg-muted/30 p-2.5">
                <div className="text-[11px] text-muted-foreground">存储</div>
                <div className="text-base font-bold mt-0.5">{(detailNode.disk_pct ?? 0).toFixed(1)}%</div>
              </div>
              <div className="rounded-lg border border-border bg-muted/30 p-2.5">
                <div className="text-[11px] text-muted-foreground">负载</div>
                <div className="text-base font-bold mt-0.5">{(detailNode.load_1 ?? 0).toFixed(2)}</div>
              </div>
            </div>

            <div className="rounded-xl border border-border bg-muted/25 p-3 space-y-1.5 tabular-nums">
              <div className="flex justify-between">
                <span className="text-muted-foreground">实时速率</span>
                <span className="font-mono">
                  ↑ {formatSpeed(detailNode.net_up_bps ?? 0)} · ↓ {formatSpeed(detailNode.net_down_bps ?? 0)}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">本月流量</span>
                <span className="font-mono">
                  {formatBytes(detailNode.month_used_bytes ?? 0)} /{' '}
                  {detailNode.month_limit_bytes > 0 ? formatBytes(detailNode.month_limit_bytes) : '不限'}
                </span>
              </div>
              {detailMeta && detailMeta.cpu_cores > 0 && (
                <div className="flex justify-between">
                  <span className="text-muted-foreground">硬件规格</span>
                  <span className="font-mono">
                    {detailMeta.cpu_cores}C · {formatBytes(detailMeta.mem_total_bytes)} RAM ·{' '}
                    {formatBytes(detailMeta.disk_total_bytes)} Disk
                  </span>
                </div>
              )}
              {detailMeta?.public_remark && (
                <div className="flex justify-between gap-2">
                  <span className="text-muted-foreground shrink-0">节点备注</span>
                  <span className="text-right">{detailMeta.public_remark}</span>
                </div>
              )}
            </div>

            {(detailNode.return_routes?.length ?? 0) > 0 && (
              <div className="space-y-2">
                <div className="font-semibold">三网回程线路</div>
                <div className="flex flex-wrap gap-1.5">
                  {detailNode.return_routes!.map((r, idx) => (
                    <Pill key={`${r.isp}-${idx}`} variant={r.ok ? 'success' : 'warning'}>
                      {r.isp}: {r.route}
                    </Pill>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
