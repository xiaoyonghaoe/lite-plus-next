import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Globe,
  Loader2,
  LogIn,
  Moon,
  Search,
  Server,
  Sun,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { formatBytes, formatSpeed } from '@/lib/format';
import { useTheme } from '@/lib/theme';

interface PublicProbeInfo {
  sitename: string;
  description: string;
  theme: string;
}

interface KomariNodeMeta {
  uuid: string;
  name: string;
  region?: string;
  os?: string;
  arch?: string;
  cpu_cores?: number;
  mem_total?: number;
  disk_total?: number;
  weight?: number;
  tags?: string;
  public_remark?: string;
  traffic_limit?: number;
}

interface KomariNodeStatus {
  online?: boolean;
  cpu?: number;
  ram?: number;
  ram_total?: number;
  disk?: number;
  disk_total?: number;
  load?: number;
  net_in?: number;
  net_out?: number;
  net_total_up?: number;
  net_total_down?: number;
  uptime?: number;
  time?: string;
}

interface PublicProbeSnapshot {
  info: PublicProbeInfo;
  nodes: KomariNodeMeta[];
  statusMap: Record<string, KomariNodeStatus>;
}

async function fetchPublicProbeSnapshot(): Promise<PublicProbeSnapshot> {
  const res = await fetch('/api/rpc2', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify([
      { jsonrpc: '2.0', id: 1, method: 'common:getPublicInfo' },
      { jsonrpc: '2.0', id: 2, method: 'common:getNodes' },
      { jsonrpc: '2.0', id: 3, method: 'common:getNodesLatestStatus' },
    ]),
  });
  if (!res.ok) {
    throw new Error(`加载探针数据失败 (HTTP ${res.status})`);
  }
  const batch = (await res.json()) as Array<{ id: number; result?: unknown }>;
  const byId = new Map(batch.map((item) => [item.id, item.result]));
  const rawInfo = (byId.get(1) ?? {}) as Partial<PublicProbeInfo>;
  const rawNodes = (byId.get(2) ?? {}) as Record<string, KomariNodeMeta>;
  const rawStatus = (byId.get(3) ?? {}) as Record<string, KomariNodeStatus>;
  const nodes = Object.values(rawNodes).sort(
    (a, b) => (a.weight ?? 0) - (b.weight ?? 0) || a.name.localeCompare(b.name),
  );
  return {
    info: {
      sitename: rawInfo.sitename || 'Lite-Plus Next',
      description: rawInfo.description || '实时节点状态监控',
      theme: rawInfo.theme || 'default',
    },
    nodes,
    statusMap: rawStatus,
  };
}

function regionFlag(region?: string): string {
  const code = (region || '').trim().slice(0, 2).toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return region || '🌐';
  const flag = String.fromCodePoint(
    0x1f1e6 + (code.charCodeAt(0) - 65),
    0x1f1e6 + (code.charCodeAt(1) - 65),
  );
  return `${flag} ${code}`;
}

function formatUptimeShort(sec?: number): string {
  if (!sec || sec <= 0) return '--';
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  if (days > 0) return `${days}天 ${hours}小时`;
  const mins = Math.floor((sec % 3600) / 60);
  return hours > 0 ? `${hours}小时 ${mins}分` : `${mins}分钟`;
}

function barColor(pct: number): string {
  if (pct >= 85) return 'var(--error)';
  if (pct >= 65) return 'var(--warning)';
  return 'var(--primary)';
}

export function PublicProbePage() {
  const navigate = useNavigate();
  const { darkMode, toggleDarkMode } = useTheme();
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<'default' | 'online' | 'cpu' | 'mem'>('default');

  const probeQuery = useQuery({
    queryKey: ['public', 'probe', 'snapshot'],
    queryFn: fetchPublicProbeSnapshot,
    refetchInterval: 5000,
    retry: 1,
  });

  const info = probeQuery.data?.info;
  const activeTheme = info?.theme || 'default';
  const nodes = useMemo(() => probeQuery.data?.nodes ?? [], [probeQuery.data?.nodes]);
  const statusMap = useMemo(
    () => probeQuery.data?.statusMap ?? {},
    [probeQuery.data?.statusMap],
  );

  const stats = useMemo(() => {
    let online = 0;
    let totalUpBps = 0;
    let totalDownBps = 0;
    let totalUpBytes = 0;
    let totalDownBytes = 0;
    const regions = new Set<string>();
    for (const n of nodes) {
      if (n.region) regions.add(n.region.toUpperCase());
      const st = statusMap[n.uuid];
      if (st?.online) online += 1;
      totalUpBps += st?.net_out ?? 0;
      totalDownBps += st?.net_in ?? 0;
      totalUpBytes += st?.net_total_up ?? 0;
      totalDownBytes += st?.net_total_down ?? 0;
    }
    const total = nodes.length;
    const pct = total > 0 ? Math.round((online * 100) / total) : 0;
    return {
      total,
      online,
      offline: total - online,
      pct,
      regionCount: regions.size,
      totalUpBps,
      totalDownBps,
      totalUpBytes,
      totalDownBytes,
    };
  }, [nodes, statusMap]);

  const visibleNodes = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? nodes.filter(
          (n) =>
            n.name.toLowerCase().includes(q) ||
            (n.region || '').toLowerCase().includes(q) ||
            (n.tags || '').toLowerCase().includes(q) ||
            (n.public_remark || '').toLowerCase().includes(q),
        )
      : [...nodes];
    if (sortBy === 'online') {
      list.sort((a, b) => Number(Boolean(statusMap[b.uuid]?.online)) - Number(Boolean(statusMap[a.uuid]?.online)));
    } else if (sortBy === 'cpu') {
      list.sort((a, b) => (statusMap[b.uuid]?.cpu ?? 0) - (statusMap[a.uuid]?.cpu ?? 0));
    } else if (sortBy === 'mem') {
      list.sort((a, b) => {
        const sa = statusMap[a.uuid];
        const sb = statusMap[b.uuid];
        const pa = sa?.ram_total ? (sa.ram ?? 0) / sa.ram_total : 0;
        const pb = sb?.ram_total ? (sb.ram ?? 0) / sb.ram_total : 0;
        return pb - pa;
      });
    }
    return list;
  }, [nodes, statusMap, search, sortBy]);

  // If a custom Komari theme is enabled on the panel, render it full-screen with a top-right Login button
  if (activeTheme !== 'default') {
    return (
      <div className="fixed inset-0 w-full h-[100dvh] bg-background">
        <div className="fixed top-3 right-3 z-50 flex items-center gap-1.5">
          <Button
            size="sm"
            onClick={() => navigate('/login')}
            className="shadow-md backdrop-blur-md bg-primary/95 hover:bg-primary"
          >
            <LogIn className="h-3.5 w-3.5" />
            <span>登录</span>
          </Button>
        </div>
        <iframe
          key={activeTheme}
          src="/probe"
          title={`${info?.sitename || 'Lite-Plus Next'} · 探针`}
          className="w-full h-full border-0 bg-background"
        />
      </div>
    );
  }

  const ringCircumference = 2 * Math.PI * 38;
  const ringOffset = ringCircumference * (1 - stats.pct / 100);

  return (
    <div className="min-h-[100dvh] bg-background text-foreground flex flex-col">
      {/* Sticky Top Header with Login Button in Top-Right */}
      <header className="sticky top-0 z-30 border-b border-border bg-card/90 backdrop-blur">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="grid grid-cols-2 gap-0.5 w-5 h-5 shrink-0">
              <span className="rounded-[2px] bg-foreground" />
              <span className="rounded-[2px] bg-[var(--success)]" />
              <span className="rounded-[2px] bg-[var(--error)]" />
              <span className="rounded-[2px] bg-primary" />
            </div>
            <span className="font-bold text-sm sm:text-base tracking-tight truncate">
              {info?.sitename || 'Lite-Plus Next'}
            </span>
            <Pill variant="success" className="hidden sm:inline-flex">
              实时探针
            </Pill>
          </div>

          <div className="flex items-center gap-2 shrink-0">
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
            <Button size="sm" onClick={() => navigate('/login')} className="h-8">
              <LogIn className="h-3.5 w-3.5" />
              <span>登录</span>
            </Button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-5 sm:py-6 space-y-5 text-xs">
        {/* Hero Overview Card */}
        <Card className="p-4 sm:p-5 grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
          <div className="lg:col-span-5 lg:border-r border-border lg:pr-5 flex items-center gap-4">
            <div className="relative w-24 h-24 shrink-0">
              <svg viewBox="0 0 96 96" className="w-full h-full -rotate-90">
                <circle
                  cx="48"
                  cy="48"
                  r="38"
                  fill="none"
                  stroke="var(--border)"
                  strokeWidth="8"
                />
                <circle
                  cx="48"
                  cy="48"
                  r="38"
                  fill="none"
                  stroke="var(--success)"
                  strokeWidth="8"
                  strokeLinecap="round"
                  strokeDasharray={ringCircumference}
                  strokeDashoffset={ringOffset}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center tabular-nums">
                <span className="text-lg font-bold">{stats.pct}%</span>
                <span className="text-[10px] text-muted-foreground">在线率</span>
              </div>
            </div>
            <div className="space-y-2 flex-1 min-w-0">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--success)]">
                <Activity className="h-3.5 w-3.5" />
                <span>SYSTEM HEALTH</span>
              </div>
              <div className="grid grid-cols-3 gap-2 tabular-nums">
                <div>
                  <div className="text-[11px] text-muted-foreground">总节点</div>
                  <div className="text-lg font-bold">{stats.total}</div>
                </div>
                <div>
                  <div className="text-[11px] text-muted-foreground">在线</div>
                  <div className="text-lg font-bold text-[var(--success)]">{stats.online}</div>
                </div>
                <div>
                  <div className="text-[11px] text-muted-foreground">离线</div>
                  <div className="text-lg font-bold text-[var(--error)]">{stats.offline}</div>
                </div>
              </div>
              <div className="text-[11px] text-muted-foreground flex items-center gap-1">
                <Globe className="h-3 w-3" />
                <span>覆盖 {stats.regionCount} 个地区 · 每 5 秒自动刷新</span>
              </div>
            </div>
          </div>

          <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-3 tabular-nums">
            <div className="rounded-xl border border-border bg-muted/30 p-3.5 space-y-1.5">
              <div className="text-[11px] text-muted-foreground">当前聚合网络速率</div>
              <div className="flex items-center justify-between gap-2 text-sm font-semibold">
                <span className="inline-flex items-center gap-1 text-[var(--success)]">
                  <ArrowUp className="h-3.5 w-3.5" />
                  {formatSpeed(stats.totalUpBps)}
                </span>
                <span className="inline-flex items-center gap-1 text-primary">
                  <ArrowDown className="h-3.5 w-3.5" />
                  {formatSpeed(stats.totalDownBps)}
                </span>
              </div>
            </div>
            <div className="rounded-xl border border-border bg-muted/30 p-3.5 space-y-1.5">
              <div className="text-[11px] text-muted-foreground">累计收发流量</div>
              <div className="flex items-center justify-between gap-2 text-sm font-semibold">
                <span>↑ {formatBytes(stats.totalUpBytes)}</span>
                <span>↓ {formatBytes(stats.totalDownBytes)}</span>
              </div>
            </div>
          </div>
        </Card>

        {/* Filter & Sort Toolbar */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-muted-foreground" />
            <span className="font-semibold text-sm">节点列表</span>
            <span className="text-muted-foreground tabular-nums">({visibleNodes.length} 台)</span>
          </div>
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
            <div className="relative w-full sm:w-56">
              <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索节点名称 / 地区..."
                className="pl-8"
              />
            </div>
            <div className="w-full sm:w-36">
              <AppSelect
                value={sortBy}
                onValueChange={(v) => setSortBy(v as typeof sortBy)}
                options={[
                  { value: 'default', label: '默认排序' },
                  { value: 'online', label: '在线优先' },
                  { value: 'cpu', label: 'CPU 从高到低' },
                  { value: 'mem', label: '内存从高到低' },
                ]}
                ariaLabel="节点排序"
              />
            </div>
          </div>
        </div>

        {/* Node Grid */}
        {probeQuery.isLoading ? (
          <div className="py-16 flex items-center justify-center gap-2 text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" />
            <span>正在加载节点探针数据...</span>
          </div>
        ) : visibleNodes.length === 0 ? (
          <Card className="p-10 text-center text-muted-foreground">
            {nodes.length === 0 ? '暂无公开节点' : '没有匹配的节点'}
          </Card>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5">
            {visibleNodes.map((n) => {
              const st = statusMap[n.uuid] ?? {};
              const online = Boolean(st.online);
              const cpuPct = Math.min(100, Math.max(0, Math.round(st.cpu ?? 0)));
              const memTotal = st.ram_total || n.mem_total || 0;
              const memPct =
                memTotal > 0
                  ? Math.min(100, Math.round(((st.ram ?? 0) * 100) / memTotal))
                  : 0;
              const diskTotal = st.disk_total || n.disk_total || 0;
              const diskPct =
                diskTotal > 0
                  ? Math.min(100, Math.round(((st.disk ?? 0) * 100) / diskTotal))
                  : 0;

              return (
                <Card key={n.uuid} className="p-4 space-y-3 hover:border-primary/40 transition-colors">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2 w-2 rounded-full shrink-0 ${
                            online ? 'bg-[var(--success)]' : 'bg-[var(--error)]'
                          }`}
                        />
                        <span className="font-semibold text-sm truncate">{n.name}</span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                        <span>{regionFlag(n.region)}</span>
                        {n.os && <span>· {n.os}</span>}
                        {n.arch && <span>· {n.arch}</span>}
                      </div>
                    </div>
                    <Pill variant={online ? 'success' : 'error'}>
                      {online ? '在线' : '离线'}
                    </Pill>
                  </div>

                  <div className="grid grid-cols-2 gap-2 rounded-lg bg-muted/40 px-2.5 py-2 tabular-nums">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-muted-foreground">↑ 上行</span>
                      <span className="font-mono font-medium">{formatSpeed(st.net_out ?? 0)}</span>
                    </div>
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-muted-foreground">↓ 下行</span>
                      <span className="font-mono font-medium">{formatSpeed(st.net_in ?? 0)}</span>
                    </div>
                  </div>

                  <div className="space-y-2 tabular-nums">
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="text-muted-foreground">
                          CPU {n.cpu_cores ? `(${n.cpu_cores}C)` : ''}
                        </span>
                        <span className="font-mono">{cpuPct}%</span>
                      </div>
                      <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                        <div
                          className="h-full rounded-full transition-all"
                          style={{ width: `${cpuPct}%`, background: barColor(cpuPct) }}
                        />
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="text-muted-foreground">内存</span>
                        <span className="font-mono">
                          {memPct}% · {formatBytes(st.ram ?? 0)} / {formatBytes(memTotal)}
                        </span>
                      </div>
                      <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                        <div
                          className="h-full rounded-full transition-all"
                          style={{ width: `${memPct}%`, background: barColor(memPct) }}
                        />
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="text-muted-foreground">磁盘</span>
                        <span className="font-mono">
                          {diskPct}% · {formatBytes(st.disk ?? 0)} / {formatBytes(diskTotal)}
                        </span>
                      </div>
                      <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                        <div
                          className="h-full rounded-full transition-all"
                          style={{ width: `${diskPct}%`, background: barColor(diskPct) }}
                        />
                      </div>
                    </div>
                  </div>

                  <div className="pt-2 border-t border-border/60 flex items-center justify-between gap-2 text-[11px] text-muted-foreground tabular-nums">
                    <span>负载 {(st.load ?? 0).toFixed(2)}</span>
                    <span>在线 {formatUptimeShort(st.uptime)}</span>
                  </div>
                </Card>
              );
            })}
          </div>
        )}
      </main>
    </div>
  );
}
