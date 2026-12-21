import { useMemo, useState } from 'react';
import {
  useProxyUsers,
  useServers,
  useStatsOverview,
  useToggleStatsMutation,
} from '../api/endpoints';
import { EmptyState, FeedbackBanner, LoadingBar } from '../components/ui/Feedback';
import { Pill } from '../components/ui/Pill';
import { StackedTrafficBarChart } from '../components/ui/SvgCharts';
import { Switch } from '../components/ui/Switch';
import { formatBytes, formatDateTime } from '../lib/format';

const SEG_COLORS = ['#2563eb', '#14b8a6', '#f59e0b', '#8b5cf6', '#ec4899', '#64748b'] as const;

export function StatsPage() {
  const usersQuery = useProxyUsers();
  const serversQuery = useServers();
  const toggleStatsMutation = useToggleStatsMutation();

  const [usageRange, setUsageRange] = useState<'7d' | '3d' | '1d'>('7d');
  const [domainWindow, setDomainWindow] = useState<'30m' | '24h' | '7d' | 'custom'>('30m');
  const [userId, setUserId] = useState('');
  const [nodeUuid, setNodeUuid] = useState('');
  const [domainSearch, setDomainSearch] = useState('');
  const [customStart, setCustomStart] = useState('');
  const [customEnd, setCustomEnd] = useState('');

  const statsQuery = useStatsOverview({
    usageRange,
    domainWindow,
    userId: userId || undefined,
    nodeUuid: nodeUuid || undefined,
    domainSearch: domainSearch.trim() || undefined,
  });

  const stats = statsQuery.data;
  const users = usersQuery.data ?? [];
  const servers = serversQuery.data ?? [];

  const nodeUsage = useMemo(() => stats?.node_usage ?? [], [stats]);
  const totalUp = useMemo(() => nodeUsage.reduce((s, r) => s + r.upload_bytes, 0), [nodeUsage]);
  const totalDown = useMemo(() => nodeUsage.reduce((s, r) => s + r.download_bytes, 0), [nodeUsage]);
  const totalBytes = totalUp + totalDown;
  const activeNodeCount = useMemo(
    () => new Set(nodeUsage.filter((r) => r.upload_bytes + r.download_bytes > 0).map((r) => r.node_uuid)).size,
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
    let m = 1;
    for (const d of topDomains) {
      for (const b of d.bucket_bytes) {
        if (b > m) m = b;
      }
    }
    return m;
  }, [topDomains]);

  const granularityLabel =
    stats?.domain_granularity === '5m'
      ? '5 分钟'
      : stats?.domain_granularity === '30m'
        ? '30 分钟'
        : stats?.domain_granularity === '1d'
          ? '1 天'
          : domainWindow === '30m'
            ? '5 分钟'
            : domainWindow === '24h'
              ? '30 分钟'
              : '1 天';

  return (
    <section className="space-y-4 text-xs">
      {/* Top Header */}
      <div className="flex flex-wrap items-start md:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">流量概览 · 节点用量 · 主域名热力图</h2>
          <p className="text-[var(--muted-foreground)] mt-0.5">
            关闭全局统计开关时 Agent 侧零锁零开销 · 自动 3 级滚动聚合（5m / 30m / 1d），保留最近 7 天
          </p>
        </div>
        <div className="flex flex-col items-start md:items-end gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-lg border border-[var(--border)] bg-[var(--card)]">
              <span className="text-[var(--muted-foreground)]">统计开关</span>
              <Switch
                checked={stats?.stats_enabled ?? true}
                onChange={(next) => toggleStatsMutation.mutate(next)}
                ariaLabel="全局流量统计开关"
              />
              <Pill variant={(stats?.stats_enabled ?? true) ? 'success' : 'muted'}>
                {(stats?.stats_enabled ?? true) ? '已开启' : '已关闭'}
              </Pill>
            </div>
            <select
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
            >
              <option value="">当前用户：全部用户</option>
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  用户：{u.username}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => void statsQuery.refetch()}
              className="px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
            >
              ↻ 刷新
            </button>
          </div>
          <span className="text-[11px] text-[var(--muted-foreground)] tabular-nums">
            更新于 {formatDateTime(stats?.updated_at)}
          </span>
        </div>
      </div>

      <FeedbackBanner error={statsQuery.error || toggleStatsMutation.error} />

      {/* Section 1: Node Usage Statistics */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold">节点用量统计</h3>
          <div className="flex items-center gap-2">
            <span className="text-[var(--muted-foreground)]">统计范围</span>
            <select
              value={usageRange}
              onChange={(e) => setUsageRange(e.target.value as '7d' | '3d' | '1d')}
              className="px-2.5 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            >
              <option value="7d">最近 7 天</option>
              <option value="3d">最近 3 天</option>
              <option value="1d">最近 1 天</option>
            </select>
          </div>
        </div>

        {/* 4 KPI Strip */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 p-3.5 rounded-xl border border-[var(--card-border)] bg-[var(--content)]">
          <div>
            <div className="text-[11px] text-[var(--muted-foreground)]">区间总流量</div>
            <div className="mt-1 text-xl font-bold tabular-nums">{formatBytes(totalBytes)}</div>
          </div>
          <div className="md:border-l md:border-[var(--card-border)] md:pl-4">
            <div className="text-[11px] text-[var(--muted-foreground)]">↓ 下载流量</div>
            <div className="mt-1 text-xl font-bold tabular-nums text-[var(--primary)]">
              {formatBytes(totalDown)}
            </div>
          </div>
          <div className="md:border-l md:border-[var(--card-border)] md:pl-4">
            <div className="text-[11px] text-[var(--muted-foreground)]">↑ 上传流量</div>
            <div className="mt-1 text-xl font-bold tabular-nums text-[var(--success)]">
              {formatBytes(totalUp)}
            </div>
          </div>
          <div className="md:border-l md:border-[var(--card-border)] md:pl-4">
            <div className="text-[11px] text-[var(--muted-foreground)]">有流量节点</div>
            <div className="mt-1 text-xl font-bold tabular-nums">{activeNodeCount} 个</div>
          </div>
        </div>

        {statsQuery.isLoading ? (
          <LoadingBar text="正在统计节点流量..." />
        ) : sortedUsage.length === 0 ? (
          <EmptyState title="暂无节点用量记录" description="开启全局统计并产生代理流量后将在此展示入站与虚拟入站明细" />
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <div className="lg:col-span-4 space-y-3">
              <div className="flex w-full h-3.5 rounded-md overflow-hidden bg-[var(--content)] border border-[var(--card-border)]">
                {sortedUsage.map((row, idx) => {
                  const rowTot = row.upload_bytes + row.download_bytes;
                  const pct = totalBytes > 0 ? (rowTot / totalBytes) * 100 : 0;
                  return (
                    <div
                      key={`${row.inbound_id}-${row.virtual_inbound_id ?? 'p'}`}
                      style={{
                        width: `${pct}%`,
                        background: SEG_COLORS[idx % SEG_COLORS.length],
                      }}
                      title={`${row.inbound_name}: ${pct.toFixed(1)}%`}
                    />
                  );
                })}
              </div>
              <div className="space-y-1.5">
                {sortedUsage.slice(0, 6).map((row, idx) => {
                  const rowTot = row.upload_bytes + row.download_bytes;
                  const pct = totalBytes > 0 ? (rowTot / totalBytes) * 100 : 0;
                  return (
                    <div
                      key={`${row.inbound_id}-${row.virtual_inbound_id ?? 'p'}`}
                      className="flex items-center justify-between gap-2"
                    >
                      <span className="inline-flex items-center gap-2 truncate">
                        <span
                          className="w-2.5 h-2.5 rounded-sm shrink-0"
                          style={{ background: SEG_COLORS[idx % SEG_COLORS.length] }}
                        />
                        <span className="truncate">
                          {row.inbound_name}
                          {row.virtual_inbound_name ? ` [${row.virtual_inbound_name}]` : ''}
                        </span>
                      </span>
                      <span className="tabular-nums text-[var(--muted-foreground)] shrink-0">
                        {pct.toFixed(1)}%
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="lg:col-span-8 rounded-xl border border-[var(--card-border)] overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse min-w-[500px] tabular-nums">
                <thead>
                  <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                    <th className="py-2.5 px-3.5 font-medium">节点 / 入站（含虚拟入站）</th>
                    <th className="py-2.5 px-3 font-medium text-right">上传</th>
                    <th className="py-2.5 px-3 font-medium text-right">下载</th>
                    <th className="py-2.5 px-3 font-medium text-right">总流量</th>
                    <th className="py-2.5 px-3.5 font-medium text-right">占比</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--card-border)]">
                  {sortedUsage.map((row) => {
                    const rowTot = row.upload_bytes + row.download_bytes;
                    const pct = totalBytes > 0 ? (rowTot / totalBytes) * 100 : 0;
                    return (
                      <tr key={`${row.inbound_id}-${row.virtual_inbound_id ?? 'p'}`}>
                        <td className="py-2.5 px-3.5">
                          <span className="font-medium">{row.inbound_name}</span>
                          {row.virtual_inbound_name && (
                            <Pill variant="primary" className="ml-1.5 text-[10px] px-1.5 py-0">
                              {row.virtual_inbound_name}
                            </Pill>
                          )}
                          <span className="ml-1.5 text-[11px] text-[var(--muted-foreground)]">
                            ({row.node_name})
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-right">{formatBytes(row.upload_bytes)}</td>
                        <td className="py-2.5 px-3 text-right">{formatBytes(row.download_bytes)}</td>
                        <td className="py-2.5 px-3 text-right font-semibold">{formatBytes(rowTot)}</td>
                        <td className="py-2.5 px-3.5 text-right">{pct.toFixed(1)}%</td>
                      </tr>
                    );
                  })}
                  <tr className="bg-[var(--content)] font-bold">
                    <td className="py-2.5 px-3.5">合计</td>
                    <td className="py-2.5 px-3 text-right">{formatBytes(totalUp)}</td>
                    <td className="py-2.5 px-3 text-right">{formatBytes(totalDown)}</td>
                    <td className="py-2.5 px-3 text-right">{formatBytes(totalBytes)}</td>
                    <td className="py-2.5 px-3.5 text-right">100%</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Section 2: Domain Traffic Analysis */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-baseline gap-2">
            <h3 className="text-sm font-bold">域名流量分析</h3>
            <span className="text-[11px] text-[var(--muted-foreground)]">
              按 eTLD+1 主域名归一化合并 · 仅保留最近 7 天
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={nodeUuid}
              onChange={(e) => setNodeUuid(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--border)]"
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
              placeholder="搜索已收录主域名..."
              className="w-48 px-3 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex rounded-lg border border-[var(--border)] overflow-hidden bg-[var(--content)]">
            {(
              [
                ['30m', '最近 30 分钟'],
                ['24h', '最近 24 小时'],
                ['7d', '最近 7 天'],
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
          <Pill variant="primary">当前 3 级聚合粒度：{granularityLabel}</Pill>
        </div>

        {domainWindow === 'custom' && (
          <div className="flex flex-wrap items-center gap-2.5 p-2.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
            <label className="inline-flex items-center gap-1.5">
              <span className="text-[var(--muted-foreground)]">开始</span>
              <input
                type="datetime-local"
                value={customStart}
                onChange={(e) => setCustomStart(e.target.value)}
                className="px-2 py-1 rounded bg-[var(--card)] border border-[var(--border)]"
              />
            </label>
            <label className="inline-flex items-center gap-1.5">
              <span className="text-[var(--muted-foreground)]">结束</span>
              <input
                type="datetime-local"
                value={customEnd}
                onChange={(e) => setCustomEnd(e.target.value)}
                className="px-2 py-1 rounded bg-[var(--card)] border border-[var(--border)]"
              />
            </label>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-1.5 px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--card-border)] text-[11px] text-[var(--muted-foreground)]">
          <span>3 级滚动聚合：</span>
          <Pill variant="muted">30 分钟内: 5 分钟桶</Pill>
          <Pill variant="muted">30 分钟—1 天: 30 分钟桶</Pill>
          <Pill variant="muted">1 天—7 天: 1 天桶</Pill>
        </div>

        <div className="p-3.5 rounded-xl border border-[var(--card-border)] space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-bold">时段总流量（下载 / 上传堆叠柱状图）</span>
            <div className="flex items-center gap-3 text-[11px] text-[var(--muted-foreground)]">
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-sm bg-[var(--primary)]" />
                下载
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-sm bg-[var(--success)]" />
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
          />
        </div>

        {/* Top-20 Root Domain Heatmap Matrix with Sticky Rank/Domain/Up/Down/Total Columns */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-bold">主域名流量 Top 20 热力矩阵</span>
            <span className="text-[11px] text-[var(--muted-foreground)]">
              左侧排名 / 主域名 / 上传 / 下载 / 总计冻结列
            </span>
          </div>
          {topDomains.length === 0 ? (
            <EmptyState title="暂无主域名热力数据" description="等待 15s 代理流量上报后展示 Top-20 根域名" />
          ) : (
            <div className="rounded-xl border border-[var(--card-border)] overflow-x-auto scrollbar-thin">
              <table className="w-full text-xs text-left border-separate border-spacing-0 tabular-nums">
                <thead>
                  <tr className="text-[var(--muted-foreground)]">
                    <th className="sticky left-0 z-20 bg-[var(--content)] py-2.5 px-2.5 border-b border-[var(--border)] w-10">
                      #
                    </th>
                    <th className="sticky left-10 z-20 bg-[var(--content)] py-2.5 px-3 border-b border-[var(--border)] min-w-[140px]">
                      主域名
                    </th>
                    <th className="sticky left-[180px] z-20 bg-[var(--content)] py-2.5 px-2.5 border-b border-[var(--border)] text-right min-w-[72px]">
                      上传
                    </th>
                    <th className="sticky left-[252px] z-20 bg-[var(--content)] py-2.5 px-2.5 border-b border-[var(--border)] text-right min-w-[72px]">
                      下载
                    </th>
                    <th className="sticky left-[324px] z-20 bg-[var(--content)] py-2.5 px-2.5 border-b border-r border-[var(--border)] text-right min-w-[76px]">
                      总计
                    </th>
                    {buckets.map((b) => (
                      <th
                        key={b.label}
                        className="py-2.5 px-2 border-b border-[var(--border)] text-center font-normal text-[10px] min-w-[54px]"
                      >
                        {b.label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {topDomains.slice(0, 20).map((row) => (
                    <tr key={row.root_domain} className="hover:bg-[var(--content)]">
                      <td className="sticky left-0 z-10 bg-[var(--card)] py-2 px-2.5 border-b border-[var(--card-border)] font-mono">
                        {row.rank}
                      </td>
                      <td className="sticky left-10 z-10 bg-[var(--card)] py-2 px-3 border-b border-[var(--card-border)] font-mono font-medium">
                        {row.root_domain}
                      </td>
                      <td className="sticky left-[180px] z-10 bg-[var(--card)] py-2 px-2.5 border-b border-[var(--card-border)] text-right">
                        {formatBytes(row.upload_bytes)}
                      </td>
                      <td className="sticky left-[252px] z-10 bg-[var(--card)] py-2 px-2.5 border-b border-[var(--card-border)] text-right">
                        {formatBytes(row.download_bytes)}
                      </td>
                      <td className="sticky left-[324px] z-10 bg-[var(--card)] py-2 px-2.5 border-b border-r border-[var(--card-border)] text-right font-semibold">
                        {formatBytes(row.total_bytes)}
                      </td>
                      {row.bucket_bytes.map((val, idx) => {
                        const alpha = val > 0 ? Math.min(0.75, 0.08 + (val / maxHeatCell) * 0.67) : 0;
                        return (
                          <td
                            key={idx}
                            title={formatBytes(val)}
                            style={{ background: alpha > 0 ? `rgba(37, 99, 235, ${alpha.toFixed(2)})` : undefined }}
                            className="py-2 px-1.5 border-b border-[var(--card-border)] text-center text-[10px]"
                          >
                            {val > 0 ? formatBytes(val) : '·'}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
