import { useMemo, useState } from 'react';
import {
  useProxyUsers,
  useServers,
  useStatsOverview,
  useToggleStatsMutation,
} from '../api/endpoints';
import { EmptyState, FeedbackBanner, LoadingBar } from '../components/ui/Feedback';
import { StackedTrafficBarChart } from '../components/ui/SvgCharts';
import { Switch } from '../components/ui/Switch';
import { formatBytes, formatDateTime } from '../lib/format';

const SEG_COLORS = ['#2563eb', '#14b8a6', '#f59e0b', '#8b5cf6', '#ec4899', '#64748b'] as const;

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function formatYmdSlash(d: Date): string {
  return `${d.getFullYear()}/${pad2(d.getMonth() + 1)}/${pad2(d.getDate())}`;
}

function formatLocalDateTimeInput(d: Date): string {
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

export function StatsPage() {
  const usersQuery = useProxyUsers();
  const serversQuery = useServers();
  const toggleStatsMutation = useToggleStatsMutation();

  const [now, setNow] = useState(() => new Date());
  const defaultEnd = useMemo(() => formatLocalDateTimeInput(now), [now]);
  const defaultStart = useMemo(
    () => formatLocalDateTimeInput(new Date(now.getTime() - 2 * 3600 * 1000)),
    [now],
  );

  const [usageRange, setUsageRange] = useState<'7d' | '3d' | '1d'>('7d');
  const [domainWindow, setDomainWindow] = useState<'30m' | '24h' | '7d' | 'custom'>('30m');
  const [userId, setUserId] = useState('');
  const [nodeUuid, setNodeUuid] = useState('');
  const [domainSearch, setDomainSearch] = useState('');
  const [customStart, setCustomStart] = useState(defaultStart);
  const [customEnd, setCustomEnd] = useState(defaultEnd);
  const [appliedCustomRange, setAppliedCustomRange] = useState({
    start: defaultStart,
    end: defaultEnd,
  });
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const customFromIso = useMemo(() => {
    if (domainWindow !== 'custom' || !appliedCustomRange.start) return undefined;
    const d = new Date(appliedCustomRange.start);
    return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
  }, [domainWindow, appliedCustomRange.start]);

  const customToIso = useMemo(() => {
    if (domainWindow !== 'custom' || !appliedCustomRange.end) return undefined;
    const d = new Date(appliedCustomRange.end);
    return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
  }, [domainWindow, appliedCustomRange.end]);

  const statsQuery = useStatsOverview({
    usageRange,
    domainWindow,
    userId: userId || undefined,
    nodeUuid: nodeUuid || undefined,
    domainSearch: domainSearch.trim() || undefined,
    from: customFromIso,
    to: customToIso,
  });

  const stats = statsQuery.data;
  const users = usersQuery.data ?? [];
  const servers = serversQuery.data ?? [];

  const nodeUsage = useMemo(() => stats?.node_usage ?? [], [stats]);
  const totalUp = useMemo(() => nodeUsage.reduce((s, r) => s + r.upload_bytes, 0), [nodeUsage]);
  const totalDown = useMemo(() => nodeUsage.reduce((s, r) => s + r.download_bytes, 0), [nodeUsage]);
  const totalBytes = totalUp + totalDown;
  const activeNodeCount = useMemo(
    () =>
      new Set(
        nodeUsage
          .filter((r) => r.upload_bytes + r.download_bytes > 0)
          .map((r) => r.node_uuid),
      ).size,
    [nodeUsage],
  );

  const sortedUsage = useMemo(
    () =>
      [...nodeUsage].sort(
        (a, b) => b.upload_bytes + b.download_bytes - (a.upload_bytes + a.download_bytes),
      ),
    [nodeUsage],
  );

  const buckets = useMemo(() => stats?.time_buckets ?? [], [stats]);
  const topDomains = useMemo(() => stats?.top_domains ?? [], [stats]);
  const maxHeatCell = useMemo(() => {
    let m = 0;
    for (const d of topDomains) {
      for (const b of d.bucket_bytes) {
        if (b > m) m = b;
      }
    }
    return m;
  }, [topDomains]);

  const granularityLabel =
    stats?.domain_granularity === '5m'
      ? '5分钟'
      : stats?.domain_granularity === '30m'
        ? '30分钟'
        : stats?.domain_granularity === '1d'
          ? '1天'
          : domainWindow === '30m'
            ? '5分钟'
            : domainWindow === '24h'
              ? '30分钟'
              : '1天';

  const usageRangeDays = usageRange === '7d' ? 7 : usageRange === '3d' ? 3 : 1;
  const rangeHeaderText = useMemo(() => {
    if (domainWindow === '30m') {
      const start = new Date(now.getTime() - 30 * 60 * 1000);
      return `${formatYmdSlash(now)} ${pad2(start.getHours())}:${pad2(start.getMinutes())} — ${pad2(now.getHours())}:${pad2(now.getMinutes())}`;
    }
    if (domainWindow === '24h') {
      const start = new Date(now.getTime() - 24 * 3600 * 1000);
      return `${formatYmdSlash(start)} ${pad2(start.getHours())}:${pad2(start.getMinutes())} — ${formatYmdSlash(now)} ${pad2(now.getHours())}:${pad2(now.getMinutes())}`;
    }
    if (domainWindow === '7d') {
      const start = new Date(now.getTime() - 6 * 86400 * 1000);
      return `${formatYmdSlash(start)} — ${formatYmdSlash(now)}`;
    }
    const s = appliedCustomRange.start.replace('T', ' ').replace(/-/g, '/');
    const e = appliedCustomRange.end.replace('T', ' ').replace(/-/g, '/');
    return `${s} — ${e}`;
  }, [domainWindow, now, appliedCustomRange]);

  const rangeSelectLabels = useMemo(() => {
    const endStr = formatYmdSlash(now);
    const d7 = formatYmdSlash(new Date(now.getTime() - 6 * 86400 * 1000));
    const d3 = formatYmdSlash(new Date(now.getTime() - 2 * 86400 * 1000));
    return {
      '7d': `最近7天 [${d7} — ${endStr}]`,
      '3d': `最近3天 [${d3} — ${endStr}]`,
      '1d': `最近1天 [${endStr} — ${endStr}]`,
    };
  }, [now]);

  const statsEnabled = stats?.stats_enabled ?? true;

  return (
    <section className="space-y-4 text-xs">
      {/* Top Header */}
      <div className="flex flex-wrap items-start md:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">流量概览</h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            查看当前用户的节点用量与域名流量分布。
          </p>
        </div>
        <div className="flex flex-col items-start md:items-end gap-1 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-lg border border-[var(--border)] bg-[var(--card)]">
              <span className="text-[var(--muted-foreground)]">统计开关</span>
              <Switch
                checked={statsEnabled}
                onChange={(next) =>
                  toggleStatsMutation.mutate(next, {
                    onSuccess: () => {
                      setErrorState(null);
                      setNotice(next ? '已开启全局流量统计采集' : '已关闭全局流量统计采集');
                    },
                    onError: (err) => setErrorState(err),
                  })
                }
                ariaLabel="全局流量统计开关"
              />
              <span
                className={`px-2 py-0.5 rounded-full text-[11px] ${
                  statsEnabled ? 'pill-success' : 'pill-muted'
                }`}
              >
                {statsEnabled ? '已开启' : '已关闭'}
              </span>
            </div>
            <select
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="">当前用户：全部用户</option>
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  当前用户：{u.username}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => {
                setNow(new Date());
                void statsQuery.refetch();
              }}
              className="px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)] inline-flex items-center gap-1.5"
            >
              <span>↻</span>
              <span>刷新</span>
            </button>
          </div>
          <span className="text-[11px] text-[var(--muted-foreground)] tabular-nums">
            更新于 {formatDateTime(stats?.updated_at)}
          </span>
        </div>
      </div>

      <FeedbackBanner
        error={errorState || statsQuery.error || toggleStatsMutation.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* Section 1: 节点用量统计 */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold">节点用量统计</h3>
          <div className="flex items-center gap-2 text-xs">
            <span className="text-[var(--muted-foreground)]">统计范围</span>
            <select
              value={usageRange}
              onChange={(e) => setUsageRange(e.target.value as '7d' | '3d' | '1d')}
              className="px-2.5 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)] tabular-nums"
            >
              <option value="7d">{rangeSelectLabels['7d']}</option>
              <option value="3d">{rangeSelectLabels['3d']}</option>
              <option value="1d">{rangeSelectLabels['1d']}</option>
            </select>
          </div>
        </div>

        {/* 4-Column KPI Strip */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 p-3.5 rounded-xl border border-[var(--card-border)] bg-[var(--content)]/60">
          <div>
            <div className="text-[11px] text-[var(--muted-foreground)]">
              近{usageRangeDays}天总流量
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">{formatBytes(totalBytes)}</div>
          </div>
          <div className="md:border-l md:border-[var(--card-border)] md:pl-4">
            <div className="text-[11px] text-[var(--muted-foreground)] inline-flex items-center gap-1">
              <span style={{ color: '#2563eb' }}>↓</span>下载流量
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">{formatBytes(totalDown)}</div>
          </div>
          <div className="md:border-l md:border-[var(--card-border)] md:pl-4">
            <div className="text-[11px] text-[var(--muted-foreground)] inline-flex items-center gap-1">
              <span style={{ color: '#14b8a6' }}>↑</span>上传流量
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">{formatBytes(totalUp)}</div>
          </div>
          <div className="md:border-l md:border-[var(--card-border)] md:pl-4 flex items-end justify-between gap-2">
            <div>
              <div className="text-[11px] text-[var(--muted-foreground)]">有流量节点</div>
              <div className="mt-1 text-xl font-bold tabular-nums">
                {activeNodeCount}{' '}
                <span className="text-xs font-normal text-[var(--muted-foreground)]">个</span>
              </div>
            </div>
            <span className="hidden lg:inline text-[11px] text-[var(--muted-foreground)]">
              流量 = 上传 + 下载
            </span>
          </div>
        </div>

        {/* Node Distribution Split: Left Segmented Bar + Legend | Right Table */}
        <div className="space-y-2.5">
          <div className="text-xs font-bold">节点流量分布</div>
          {statsQuery.isLoading ? (
            <LoadingBar text="正在统计节点流量..." />
          ) : sortedUsage.length === 0 ? (
            <EmptyState
              title="暂无节点用量记录"
              description="开启全局统计并产生代理流量后将在此展示入站与虚拟入站明细"
            />
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
              {/* Left 4 Cols: Segmented Bar + Legend */}
              <div className="lg:col-span-4 space-y-3">
                <div className="flex w-full h-3.5 rounded-md overflow-hidden bg-[var(--content)] border border-[var(--card-border)]">
                  {sortedUsage.map((row, idx) => {
                    const rowTot = row.upload_bytes + row.download_bytes;
                    const pct = totalBytes > 0 ? (rowTot / totalBytes) * 100 : 0;
                    const color = SEG_COLORS[idx % SEG_COLORS.length];
                    return (
                      <div
                        key={`${row.inbound_id}-${row.virtual_inbound_id ?? 'p'}`}
                        style={{
                          width: `${pct}%`,
                          background: color,
                        }}
                        title={`${row.inbound_name}${
                          row.virtual_inbound_name ? ` [${row.virtual_inbound_name}]` : ''
                        }: ${pct.toFixed(1)}%`}
                      />
                    );
                  })}
                </div>
                <div className="space-y-2 text-xs">
                  {sortedUsage.slice(0, 6).map((row, idx) => {
                    const rowTot = row.upload_bytes + row.download_bytes;
                    const pct = totalBytes > 0 ? (rowTot / totalBytes) * 100 : 0;
                    const color = SEG_COLORS[idx % SEG_COLORS.length];
                    return (
                      <div
                        key={`${row.inbound_id}-${row.virtual_inbound_id ?? 'p'}`}
                        className="flex items-center justify-between gap-2"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className="w-2 h-2 rounded-full shrink-0"
                            style={{ background: color }}
                          />
                          <span className="truncate">
                            {row.inbound_name}
                            {row.virtual_inbound_name ? ` [${row.virtual_inbound_name}]` : ''}
                          </span>
                        </div>
                        <span className="text-[var(--muted-foreground)] tabular-nums shrink-0">
                          {pct.toFixed(1)}%
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Right 8 Cols: Node Usage Table */}
              <div className="lg:col-span-8 rounded-xl border border-[var(--card-border)] overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left border-collapse min-w-[500px]">
                    <thead>
                      <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                        <th className="py-2.5 px-3.5 font-medium">节点名称</th>
                        <th className="py-2.5 px-3 font-medium text-right">上传</th>
                        <th className="py-2.5 px-3 font-medium text-right">下载</th>
                        <th className="py-2.5 px-3 font-medium text-right">总流量 ↓</th>
                        <th className="py-2.5 px-3.5 font-medium text-right">占比</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--card-border)]">
                      {sortedUsage.map((row, idx) => {
                        const rowTot = row.upload_bytes + row.download_bytes;
                        const pct = totalBytes > 0 ? (rowTot / totalBytes) * 100 : 0;
                        const color = SEG_COLORS[idx % SEG_COLORS.length];
                        return (
                          <tr
                            key={`${row.inbound_id}-${row.virtual_inbound_id ?? 'p'}`}
                            className="hover:bg-[var(--content)]/60 transition"
                          >
                            <td className="py-2.5 px-3.5 font-medium whitespace-nowrap">
                              <div className="inline-flex items-center gap-2">
                                <span
                                  className="w-2 h-2 rounded-full shrink-0"
                                  style={{ background: color }}
                                />
                                <span>
                                  {row.inbound_name}
                                  {row.virtual_inbound_name ? ` [${row.virtual_inbound_name}]` : ''}
                                </span>
                                <span className="text-[11px] font-normal text-[var(--muted-foreground)]">
                                  ({row.node_name})
                                </span>
                              </div>
                            </td>
                            <td className="py-2.5 px-3 text-right tabular-nums whitespace-nowrap">
                              {formatBytes(row.upload_bytes)}
                            </td>
                            <td className="py-2.5 px-3 text-right tabular-nums whitespace-nowrap">
                              {formatBytes(row.download_bytes)}
                            </td>
                            <td className="py-2.5 px-3 text-right font-semibold tabular-nums whitespace-nowrap">
                              {formatBytes(rowTot)}
                            </td>
                            <td className="py-2.5 px-3.5 text-right tabular-nums whitespace-nowrap">
                              <div className="inline-flex items-center justify-end gap-2">
                                <span>{pct.toFixed(1)}%</span>
                                <span className="w-16 h-1.5 rounded-full bg-[var(--content)] overflow-hidden inline-block">
                                  <span
                                    className="block h-full rounded-full"
                                    style={{
                                      width: `${Math.min(pct, 100)}%`,
                                      background: color,
                                    }}
                                  />
                                </span>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                      <tr className="bg-[var(--content)]/50 font-bold">
                        <td className="py-2.5 px-3.5">合计</td>
                        <td className="py-2.5 px-3 text-right tabular-nums">
                          {formatBytes(totalUp)}
                        </td>
                        <td className="py-2.5 px-3 text-right tabular-nums">
                          {formatBytes(totalDown)}
                        </td>
                        <td className="py-2.5 px-3 text-right tabular-nums">
                          {formatBytes(totalBytes)}
                        </td>
                        <td className="py-2.5 px-3.5 text-right tabular-nums">100%</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Section 2: 域名流量分析 */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] p-4 space-y-3.5">
        {/* Header + Node & Search Filters */}
        <div className="flex flex-wrap items-start md:items-center justify-between gap-3">
          <div className="flex flex-wrap items-baseline gap-2">
            <h3 className="text-sm font-bold">域名流量分析</h3>
            <span className="text-[11px] text-[var(--muted-foreground)]">
              按主域名合并子域名 · 仅保留最近7天。
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={nodeUuid}
              onChange={(e) => setNodeUuid(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="">全部节点</option>
              {servers.map((s) => (
                <option key={s.uuid} value={s.uuid}>
                  {s.name}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={domainSearch}
              onChange={(e) => setDomainSearch(e.target.value)}
              placeholder="🔍 搜索已收录主域名"
              className="w-48 px-3 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)]"
            />
          </div>
        </div>

        {/* Time Window Selector + Date Range + Granularity Pill */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="inline-flex rounded-lg border border-[var(--border)] overflow-hidden bg-[var(--content)]">
              {(
                [
                  ['30m', '最近30分钟'],
                  ['24h', '最近24小时'],
                  ['7d', '最近7天'],
                  ['custom', '自定义'],
                ] as const
              ).map(([w, label]) => (
                <button
                  key={w}
                  type="button"
                  onClick={() => setDomainWindow(w)}
                  className={`px-3 py-1.5 border-l first:border-l-0 border-[var(--border)] transition ${
                    domainWindow === w
                      ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-semibold'
                      : 'text-[var(--muted-foreground)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="text-[var(--muted-foreground)] tabular-nums">{rangeHeaderText}</span>
          </div>
          <span className="px-2.5 py-1 rounded-full pill-primary text-[11px] font-semibold">
            当前粒度：{granularityLabel}
          </span>
        </div>

        {/* Custom Range Picker */}
        {domainWindow === 'custom' && (
          <div className="flex flex-wrap items-center gap-2.5 p-2.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] text-xs">
            <label className="inline-flex items-center gap-1.5">
              <span className="text-[var(--muted-foreground)]">开始时间</span>
              <input
                type="datetime-local"
                value={customStart}
                onChange={(e) => setCustomStart(e.target.value)}
                className="px-2 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)] tabular-nums"
              />
            </label>
            <label className="inline-flex items-center gap-1.5">
              <span className="text-[var(--muted-foreground)]">结束时间</span>
              <input
                type="datetime-local"
                value={customEnd}
                onChange={(e) => setCustomEnd(e.target.value)}
                className="px-2 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)] tabular-nums"
              />
            </label>
            <button
              type="button"
              onClick={() => {
                setAppliedCustomRange({ start: customStart, end: customEnd });
                void statsQuery.refetch();
              }}
              className="px-3 py-1 rounded-md bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              应用范围
            </button>
          </div>
        )}

        {/* 3-Tier Auto-Aggregation Notice */}
        <div className="flex flex-wrap items-center gap-1.5 px-3 py-2 rounded-lg bg-[var(--content)]/70 border border-[var(--card-border)] text-[11px] text-[var(--muted-foreground)]">
          <span>按记录年龄自动聚合：</span>
          <span className="px-2 py-0.5 rounded-full border border-[var(--border)] bg-[var(--card)] text-[var(--foreground)]">
            30分钟内: 5分钟
          </span>
          <span className="px-2 py-0.5 rounded-full border border-[var(--border)] bg-[var(--card)] text-[var(--foreground)]">
            30分钟—1天: 30分钟
          </span>
          <span className="px-2 py-0.5 rounded-full border border-[var(--border)] bg-[var(--card)] text-[var(--foreground)]">
            1天—7天: 1天
          </span>
          <span>（保留最近7天数据，超过7天的记录自动清理，不提供更早的历史数据。）</span>
        </div>

        {/* Time-Bucket Stacked Bar Chart */}
        <div className="p-3.5 rounded-xl border border-[var(--card-border)] space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-bold">时段总流量</span>
            <div className="flex items-center gap-3 text-[11px] text-[var(--muted-foreground)]">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm" style={{ background: '#2563eb' }} />
                下载
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm" style={{ background: '#14b8a6' }} />
                上传
              </span>
            </div>
          </div>
          <StackedTrafficBarChart
            buckets={buckets.map((b) => ({
              label: b.label,
              downBytes: b.download_bytes,
              upBytes: b.upload_bytes,
            }))}
            className="w-full h-48"
          />
        </div>

        {/* Top 20 Root Domain Heatmap Matrix Table (Left 2 + Right 3 Frozen Columns) */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-baseline gap-2">
              <span className="text-xs font-bold">主域名流量 Top 20</span>
              <span className="text-[11px] text-[var(--muted-foreground)]">
                按当前时间范围总流量降序。
              </span>
            </div>
            <div className="flex items-center gap-1 text-[11px] text-[var(--muted-foreground)]">
              <span>时段流量热力：低</span>
              <span
                className="w-3 h-3 rounded-sm border border-[var(--border)]"
                style={{ background: 'rgba(37,99,235,0.10)' }}
              />
              <span
                className="w-3 h-3 rounded-sm border border-[var(--border)]"
                style={{ background: 'rgba(37,99,235,0.22)' }}
              />
              <span
                className="w-3 h-3 rounded-sm border border-[var(--border)]"
                style={{ background: 'rgba(37,99,235,0.40)' }}
              />
              <span
                className="w-3 h-3 rounded-sm border border-[var(--border)]"
                style={{ background: 'rgba(37,99,235,0.62)' }}
              />
              <span>高</span>
            </div>
          </div>

          <div className="rounded-xl border border-[var(--card-border)] overflow-x-auto scrollbar-thin">
            <table className="w-full text-xs text-left border-separate border-spacing-0 tabular-nums">
              <thead>
                <tr className="text-[var(--muted-foreground)]">
                  <th className="sticky left-0 z-20 bg-[var(--content)] py-2.5 px-3 text-center border-b border-[var(--border)] w-12">
                    排名
                  </th>
                  <th className="sticky left-12 z-20 bg-[var(--content)] py-2.5 px-3 text-left border-b border-r border-[var(--border)] min-w-[165px]">
                    主域名
                  </th>
                  {buckets.map((b, idx) => (
                    <th
                      key={b.bucket_start ?? `${b.label}-${idx}`}
                      className="bg-[var(--content)] py-2.5 px-3 text-right border-b border-[var(--border)] min-w-[78px]"
                    >
                      {b.label}
                    </th>
                  ))}
                  <th className="sticky right-[172px] z-20 bg-[var(--content)] py-2.5 px-3 text-right border-b border-l border-[var(--border)] min-w-[82px]">
                    上传
                  </th>
                  <th className="sticky right-[86px] z-20 bg-[var(--content)] py-2.5 px-3 text-right border-b border-[var(--border)] min-w-[86px]">
                    下载
                  </th>
                  <th className="sticky right-0 z-20 bg-[var(--content)] py-2.5 px-3 text-right border-b border-[var(--border)] min-w-[86px]">
                    总流量 ↓
                  </th>
                </tr>
              </thead>
              <tbody>
                {topDomains.length === 0 ? (
                  <tr>
                    <td
                      colSpan={buckets.length + 5}
                      className="py-10 text-center text-[var(--muted-foreground)]"
                    >
                      {statsEnabled
                        ? '当前筛选条件下暂无域名流量数据'
                        : '统计已关闭，开启右上角开关后自动采集'}
                    </td>
                  </tr>
                ) : (
                  topDomains.slice(0, 20).map((row, rowIdx) => (
                    <tr key={row.root_domain}>
                      <td className="sticky left-0 z-10 bg-[var(--card)] py-2 px-3 text-center text-[var(--muted-foreground)] border-b border-[var(--card-border)]">
                        {String(row.rank || rowIdx + 1).padStart(2, '0')}
                      </td>
                      <td className="sticky left-12 z-10 bg-[var(--card)] py-2 px-3 font-mono font-semibold border-b border-r border-[var(--card-border)] whitespace-nowrap">
                        {row.root_domain}
                      </td>
                      {row.bucket_bytes.map((val, idx) => {
                        const heatBg =
                          val > 0 && maxHeatCell > 0
                            ? `rgba(37,99,235,${(0.08 + (val / maxHeatCell) * 0.52).toFixed(2)})`
                            : 'transparent';
                        return (
                          <td
                            key={idx}
                            title={val > 0 ? formatBytes(val) : '0 B'}
                            style={{ background: heatBg }}
                            className={`py-2 px-3 text-right border-b border-[var(--card-border)] whitespace-nowrap ${
                              val > 0
                                ? 'text-[var(--foreground)]'
                                : 'text-[var(--muted-foreground)]/50'
                            }`}
                          >
                            {val > 0 ? formatBytes(val) : '—'}
                          </td>
                        );
                      })}
                      <td className="sticky right-[172px] z-10 bg-[var(--card)] py-2 px-3 text-right border-b border-l border-[var(--card-border)] whitespace-nowrap">
                        {formatBytes(row.upload_bytes)}
                      </td>
                      <td className="sticky right-[86px] z-10 bg-[var(--card)] py-2 px-3 text-right border-b border-[var(--card-border)] whitespace-nowrap">
                        {formatBytes(row.download_bytes)}
                      </td>
                      <td className="sticky right-0 z-10 bg-[var(--card)] py-2 px-3 text-right font-bold border-b border-[var(--card-border)] whitespace-nowrap">
                        {formatBytes(row.total_bytes)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted-foreground)]">
            <span>显示前20个主域名 · 按总流量排序</span>
            <span>数据仅保留7天，过期自动清理。</span>
          </div>
        </div>
      </div>
    </section>
  );
}
