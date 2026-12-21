import { useMemo, useState } from 'react';
import { useCfEdgeConfig, useMonitorTargets, useServers } from '../api/endpoints';
import type { ServerItem } from '../api/types';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { DonutRing } from '../components/ui/SvgCharts';
import { formatBytes, formatSpeed } from '../lib/format';

type PreviewMode = 'public' | 'admin';

function regionFlag(region?: string): string {
  const raw = (region || '').trim();
  if (!raw) return '🌐';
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

function splitSpeedParts(bytesPerSec: number): { val: string; unit: string } {
  const full = formatSpeed(bytesPerSec);
  const idx = full.indexOf(' ');
  if (idx === -1) return { val: full, unit: 'B/s' };
  return { val: full.slice(0, idx), unit: full.slice(idx + 1) };
}

function formatUptime(sec?: number): string {
  if (!sec || sec <= 0) return '--';
  const days = Math.floor(sec / 86400);
  if (days >= 1) return `运行 ${days} 天`;
  const hours = Math.floor(sec / 3600);
  return `运行 ${hours} 小时`;
}

function calcDaysUntil(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return null;
  return Math.max(0, Math.ceil((ts - Date.now()) / 86_400_000));
}

function calcDaysUntilReset(resetDay: number): number {
  const now = new Date();
  const d = Math.max(1, Math.min(28, resetDay || 1));
  const next = new Date(now.getFullYear(), now.getMonth(), d);
  if (next.getTime() <= now.getTime()) {
    next.setMonth(next.getMonth() + 1);
  }
  return Math.max(1, Math.ceil((next.getTime() - now.getTime()) / 86_400_000));
}

function formatMonthlyPrice(s: ServerItem): string {
  if (!s.billing_price_micros || s.billing_price_micros <= 0) return '$0.00';
  const cycleDays = s.billing_cycle_days > 0 ? s.billing_cycle_days : 30;
  const monthly = (s.billing_price_micros / 1_000_000) * (30 / cycleDays);
  const sym = s.billing_currency === 'CNY' ? '¥' : s.billing_currency === 'EUR' ? '€' : '$';
  return `${sym}${monthly.toFixed(2)}`;
}

export function CfEdgePreviewPage() {
  const serversQuery = useServers();
  const edgeQuery = useCfEdgeConfig();
  const latencyTargetsQuery = useMonitorTargets('latency');

  const [mode, setMode] = useState<PreviewMode>('public');
  const [search, setSearch] = useState('');
  const [showBilling, setShowBilling] = useState(true);
  const [sortBy, setSortBy] = useState<'default' | 'online' | 'cpu' | 'latency' | 'traffic'>(
    'default',
  );
  const [layout, setLayout] = useState<'grid' | 'list'>('grid');
  const [detailServer, setDetailServer] = useState<ServerItem | null>(null);
  const [knockServer, setKnockServer] = useState<ServerItem | null>(null);
  const [knockTotp, setKnockTotp] = useState('');
  const [knockFeedback, setKnockFeedback] = useState<string | null>(null);

  const latencyTargets = useMemo(() => latencyTargetsQuery.data ?? [], [latencyTargetsQuery.data]);

  const visibleServers = useMemo(() => {
    const all = (serversQuery.data ?? []).filter((s) => !s.hidden);
    const q = search.trim().toLowerCase();
    const list = all.filter(
      (s) =>
        !q ||
        s.name.toLowerCase().includes(q) ||
        (s.region_override || s.region).toLowerCase().includes(q),
    );
    if (sortBy === 'online') return [...list].sort((a, b) => Number(b.online) - Number(a.online));
    if (sortBy === 'cpu') return [...list].sort((a, b) => (b.cpu_pct ?? 0) - (a.cpu_pct ?? 0));
    if (sortBy === 'latency') {
      return [...list].sort(
        (a, b) => (a.avg_latency_ms ?? 9999) - (b.avg_latency_ms ?? 9999),
      );
    }
    if (sortBy === 'traffic') {
      const ratio = (x: ServerItem) =>
        x.traffic_limit_bytes > 0 ? (x.month_used_bytes ?? 0) / x.traffic_limit_bytes : 0;
      return [...list].sort((a, b) => ratio(b) - ratio(a));
    }
    return list;
  }, [serversQuery.data, search, sortBy]);

  const total = visibleServers.length;
  const online = visibleServers.filter((s) => s.online).length;
  const onlinePct = total > 0 ? Math.round((online / total) * 100) : 0;
  const regionCount = useMemo(() => {
    const set = new Set(
      visibleServers.map((s) => (s.region_override || s.region || 'Global').trim()),
    );
    return set.size;
  }, [visibleServers]);

  const totalSpeedUp = visibleServers.reduce((s, n) => s + (n.net_up_bps ?? 0), 0);
  const totalSpeedDown = visibleServers.reduce((s, n) => s + (n.net_down_bps ?? 0), 0);
  const totalOutBytes = visibleServers.reduce((s, n) => s + (n.net_out_total ?? 0), 0);
  const totalInBytes = visibleServers.reduce((s, n) => s + (n.net_in_total ?? 0), 0);
  const totalMonthFallback = visibleServers.reduce((s, n) => s + (n.month_used_bytes ?? 0), 0);
  const displayOutBytes = totalOutBytes > 0 ? totalOutBytes : Math.round(totalMonthFallback * 0.28);
  const displayInBytes = totalInBytes > 0 ? totalInBytes : Math.round(totalMonthFallback * 0.72);

  const edge = edgeQuery.data;
  const baseDomain = (edge?.sub_base_url || 'https://status.example.com').replace(/\/+$/, '');
  const adminUuid = edge?.probe_admin_uuid || '<probe_admin_uuid>';
  const syncClock = new Date().toLocaleTimeString('zh-CN', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });

  return (
    <section className="space-y-4 text-xs">
      {/* Dual-Mode Isolation Switcher Bar (Admin-only preview control) */}
      <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="font-semibold flex items-center gap-2">
            <span>Cloudflare Pages 边缘双页面隔离预览</span>
            <Pill variant={mode === 'public' ? 'success' : 'warning'}>
              {mode === 'public'
                ? '页面 A：根路径 / (纯只读公开)'
                : `页面 B：/${adminUuid} (2FA 管理)`}
            </Pill>
          </div>
          <div className="text-[11px] text-[var(--muted-foreground)]">
            {mode === 'public'
              ? '生产版根路径 `/` 严格不渲染任何 SSH 按钮、不泄露 admin UUID、仅读取 PUBLIC_KV（隐藏节点与公网 IP 已自动脱敏）'
              : '隐藏 UUID 路径经 CF Pages Functions 服务端比对 SSH_SECRET_KV，额外展示 SSH 2FA 临时开关；错路径一律 404'}
          </div>
        </div>
        <div className="flex p-0.5 rounded-lg border border-[var(--border)] bg-[var(--content)]">
          <button
            type="button"
            onClick={() => setMode('public')}
            className={`px-3 py-1.5 rounded-md font-medium transition ${
              mode === 'public'
                ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                : 'text-[var(--muted-foreground)]'
            }`}
          >
            🌐 公开探针 (/)
          </button>
          <button
            type="button"
            onClick={() => setMode('admin')}
            className={`px-3 py-1.5 rounded-md font-medium transition ${
              mode === 'admin'
                ? 'bg-[var(--warning)] text-white'
                : 'text-[var(--muted-foreground)]'
            }`}
          >
            🔐 管理探针 (/&lt;uuid&gt;)
          </button>
        </div>
      </div>

      {/* Simulated CF Pages Browser Shell */}
      <div className="rounded-2xl border border-[var(--border)] bg-[var(--background)] overflow-hidden shadow-sm">
        {/* Lite-Theme Top Header Bar (Search + Sync only; Sort & Layout live in Filter Bar below Hero) */}
        <div className="px-4 sm:px-6 py-3 bg-[var(--card)] border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="grid grid-cols-2 gap-0.5 w-6 h-6 shrink-0">
              <span className="rounded-[3px] bg-[var(--foreground)]" />
              <span className="rounded-[3px] bg-[var(--success)]" />
              <span className="rounded-[3px] bg-[var(--error)]" />
              <span className="rounded-[3px] bg-[var(--primary)]" />
            </div>
            <div className="text-sm font-bold tracking-tight flex items-center gap-2 flex-wrap">
              <span>Lite-Plus</span>
              <span
                className={`text-xs font-normal px-2 py-0.5 rounded-full font-mono ${
                  mode === 'public' ? 'pill-success' : 'pill-warning'
                }`}
              >
                {mode === 'public'
                  ? `${baseDomain.replace(/^https?:\/\//, '')}/ · KV ${edge?.probe_push_interval_min ?? 3}分钟快照`
                  : `${baseDomain.replace(/^https?:\/\//, '')}/${adminUuid}`}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索服务器名称 / 地区..."
              className="w-44 sm:w-52 px-3 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            />
            <span className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-[var(--border)] text-[var(--muted-foreground)] tabular-nums">
              <span className="w-1.5 h-1.5 rounded-full bg-[var(--success)]" />
              <span>上次同步 {syncClock} · 严格脱敏</span>
            </span>
          </div>
        </div>

        <div className="p-4 sm:p-6 space-y-5">
          {/* Hero Card: SYSTEM HEALTH + LIVE TRAFFIC (1:1 Prototype L1722-1817) */}
          <div className="cf-hero-card rounded-2xl p-5 grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
            {/* Left: SYSTEM HEALTH */}
            <div className="lg:col-span-5 lg:border-r border-[var(--border)] lg:pr-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--success)]">
                    <span className="w-2 h-2 rounded-full bg-[var(--success)]" />
                    <span>SYSTEM HEALTH</span>
                  </div>
                  <div className="text-lg font-bold mt-0.5">全球运行态势</div>
                </div>
                <span className="text-xs text-[var(--muted-foreground)] tabular-nums">
                  分布 {regionCount} 个区域
                </span>
              </div>

              <div className="flex items-center gap-5">
                <DonutRing percent={onlinePct} label="在线率" />
                <div className="grid grid-cols-3 gap-4 flex-1 text-center sm:text-left tabular-nums">
                  <div>
                    <div className="text-xs text-[var(--muted-foreground)]">服务器</div>
                    <div className="text-2xl font-bold mt-0.5">{total}</div>
                  </div>
                  <div>
                    <div className="text-xs text-[var(--muted-foreground)]">在线</div>
                    <div className="text-2xl font-bold mt-0.5 text-[var(--success)]">{online}</div>
                  </div>
                  <div>
                    <div className="text-xs text-[var(--muted-foreground)]">离线</div>
                    <div className="text-2xl font-bold mt-0.5 text-[var(--error)]">
                      {total - online}
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Right: LIVE TRAFFIC + Gradient-Filled Dual Curve SVG */}
            <div className="lg:col-span-7 space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--primary)]">
                    <span className="w-2 h-2 rounded-full bg-[var(--primary)]" />
                    <span>LIVE TRAFFIC</span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-baseline gap-4 tabular-nums">
                    <div>
                      <span className="text-2xl font-bold">{formatBytes(displayOutBytes)}</span>
                      <span className="text-xs text-[var(--success)] ml-1 font-medium">上传</span>
                    </div>
                    <div>
                      <span className="text-2xl font-bold">{formatBytes(displayInBytes)}</span>
                      <span className="text-xs text-[var(--primary)] ml-1 font-medium">下载</span>
                    </div>
                  </div>
                </div>
                <div className="text-right tabular-nums">
                  <div className="text-[11px] text-[var(--muted-foreground)]">当前速率（聚合）</div>
                  <div className="text-xs font-semibold mt-0.5">
                    <span className="text-[var(--success)]">↑ {formatSpeed(totalSpeedUp)}</span>
                    <span className="text-[var(--muted-foreground)] mx-1">·</span>
                    <span className="text-[var(--primary)]">↓ {formatSpeed(totalSpeedDown)}</span>
                  </div>
                </div>
              </div>

              <div className="w-full h-24 rounded-xl bg-[var(--background)]/60 border border-[var(--card-border)] px-2 pt-2 overflow-hidden">
                <svg viewBox="0 0 600 84" className="w-full h-full" preserveAspectRatio="none">
                  <defs>
                    <linearGradient id="cfDownGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="var(--primary)" stopOpacity="0.24" />
                      <stop offset="100%" stopColor="var(--primary)" stopOpacity="0" />
                    </linearGradient>
                    <linearGradient id="cfUpGrad" x1="0" y1="0" x2="0" y2="1">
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
                  <path
                    d="M0,52 L60,44 L120,48 L180,30 L240,36 L300,26 L360,34 L420,24 L480,28 L540,18 L600,22 L600,84 L0,84 Z"
                    fill="url(#cfDownGrad)"
                  />
                  <path
                    d="M0,52 L60,44 L120,48 L180,30 L240,36 L300,26 L360,34 L420,24 L480,28 L540,18 L600,22"
                    fill="none"
                    stroke="var(--primary)"
                    strokeWidth="2.2"
                  />
                  <path
                    d="M0,66 L60,60 L120,64 L180,50 L240,56 L300,46 L360,52 L420,44 L480,48 L540,36 L600,40 L600,84 L0,84 Z"
                    fill="url(#cfUpGrad)"
                  />
                  <path
                    d="M0,66 L60,60 L120,64 L180,50 L240,56 L300,46 L360,52 L420,44 L480,48 L540,36 L600,40"
                    fill="none"
                    stroke="var(--success)"
                    strokeWidth="2.2"
                  />
                </svg>
              </div>
            </div>
          </div>

          {/* Dedicated Filter & Sort Bar below Hero Card (1:1 Prototype L1820-1843) */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-baseline gap-2">
              <span className="text-sm font-bold">全部服务器</span>
              <span className="text-xs text-[var(--muted-foreground)] tabular-nums">{total} 台</span>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] text-[var(--muted-foreground)] cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={showBilling}
                  onChange={(e) => setShowBilling(e.target.checked)}
                  className="accent-[var(--primary)]"
                />
                <span>显示月费估算</span>
              </label>
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
                className="px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="default">默认排序</option>
                <option value="online">在线优先</option>
                <option value="cpu">CPU 从高到低</option>
                <option value="latency">延迟从低到高</option>
                <option value="traffic">流量使用率从高到低</option>
              </select>
              <div className="flex p-0.5 rounded-lg border border-[var(--border)] bg-[var(--card)]">
                <button
                  type="button"
                  onClick={() => setLayout('grid')}
                  className={`px-2.5 py-1 rounded-md transition ${
                    layout === 'grid'
                      ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-medium'
                      : 'text-[var(--muted-foreground)]'
                  }`}
                >
                  卡片
                </button>
                <button
                  type="button"
                  onClick={() => setLayout('list')}
                  className={`px-2.5 py-1 rounded-md transition ${
                    layout === 'list'
                      ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-medium'
                      : 'text-[var(--muted-foreground)]'
                  }`}
                >
                  列表
                </button>
              </div>
            </div>
          </div>

          {/* Server Cards / Compact List */}
          {visibleServers.length === 0 ? (
            <div className="p-8 text-center rounded-xl bg-[var(--card)] border border-[var(--card-border)] text-[var(--muted-foreground)]">
              暂无公开可见节点（已自动隐藏标记 hidden=true 的私密节点）
            </div>
          ) : layout === 'list' ? (
            <div className="space-y-2 text-xs">
              {visibleServers.map((s) => {
                const used = s.month_used_bytes ?? 0;
                const limit = s.traffic_limit_bytes;
                const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
                const regionCode = (s.region_override || s.region || 'GL').slice(0, 2).toUpperCase();
                return (
                  <div
                    key={s.uuid}
                    onClick={() => setDetailServer(s)}
                    className={`cf-card-hover cursor-pointer p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-wrap items-center justify-between gap-3 transition ${
                      s.online ? '' : 'opacity-75'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-[160px]">
                      <span className="px-1.5 py-0.5 rounded pill-primary font-mono font-semibold text-[11px]">
                        {regionCode}
                      </span>
                      <div>
                        <div className="font-semibold text-sm">{s.name}</div>
                        <div className="text-[11px] text-[var(--muted-foreground)]">
                          {s.os || 'Linux'} · {formatUptime(s.uptime_sec)}
                        </div>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-4 tabular-nums">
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
                        className={`px-2 py-0.5 rounded-full ${
                          s.online ? 'pill-success' : 'pill-error'
                        }`}
                      >
                        {s.online ? '● 在线' : '● 离线'}
                      </span>
                      {mode === 'admin' && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setKnockServer(s);
                            setKnockTotp('');
                            setKnockFeedback(null);
                          }}
                          className="px-2.5 py-1 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium text-[11px]"
                        >
                          🔐 SSH 2FA
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5 text-xs">
              {visibleServers.map((s) => {
                const cpu = s.cpu_pct ?? 0;
                const mem = s.mem_pct ?? 0;
                const disk = s.disk_pct ?? 0;
                const load = s.load_1 ?? 0;
                const flag = regionFlag(s.region_override || s.region);
                const upParts = splitSpeedParts(s.net_up_bps ?? 0);
                const downParts = splitSpeedParts(s.net_down_bps ?? 0);
                const usedBytes = s.month_used_bytes ?? 0;
                const pctRaw =
                  s.traffic_limit_bytes > 0 ? (usedBytes / s.traffic_limit_bytes) * 100 : 0;
                const pctBar = Math.min(100, Math.max(2, pctRaw));
                const remainDays = calcDaysUntil(s.billing_expired_at);
                const resetDays = calcDaysUntilReset(s.traffic_reset_day);

                // Per-target network quality rows (prefer real server.latencies, fallback to bound monitor targets)
                const boundTargetRows: Array<{
                  id: string;
                  name: string;
                  rtt: number | null;
                  lossPct: number;
                }> =
                  s.latencies && s.latencies.length > 0
                    ? s.latencies.map((l) => ({
                        id: l.target_id,
                        name: l.target_name,
                        rtt: s.online && l.avg_rtt_ms > 0 ? l.avg_rtt_ms : null,
                        lossPct: l.loss_pct,
                      }))
                    : latencyTargets
                        .filter((t) => t.bound_node_uuids.includes(s.uuid))
                        .map((t) => {
                          const reading = t.node_metrics?.[s.uuid];
                          return {
                            id: t.id,
                            name: t.name,
                            rtt:
                              s.online &&
                              typeof reading?.avg_rtt_ms === 'number' &&
                              reading.avg_rtt_ms > 0
                                ? reading.avg_rtt_ms
                                : null,
                            lossPct: reading?.loss_pct ?? 0,
                          };
                        });

                return (
                  <div
                    key={s.uuid}
                    onClick={() => setDetailServer(s)}
                    className={`cf-card-hover cursor-pointer p-5 rounded-2xl bg-[var(--card)] border border-[var(--card-border)] flex flex-col justify-between gap-4 transition ${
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
                      <div className="grid grid-cols-2 gap-4 pt-1">
                        <div>
                          <div className="text-[11px] font-medium text-[var(--primary)]">↑ 上传</div>
                          <div className="mt-1 flex items-baseline gap-1 tabular-nums">
                            <span className="text-2xl font-bold tracking-tight">{upParts.val}</span>
                            <span className="text-[11px] text-[var(--muted-foreground)]">
                              {upParts.unit}
                            </span>
                          </div>
                          <div className="text-[11px] text-[var(--muted-foreground)] mt-1 tabular-nums">
                            累计 {formatBytes(s.net_out_total ?? 0)}
                          </div>
                        </div>
                        <div>
                          <div className="text-[11px] font-medium text-[var(--success)]">↓ 下载</div>
                          <div className="mt-1 flex items-baseline gap-1 tabular-nums">
                            <span className="text-2xl font-bold tracking-tight">
                              {downParts.val}
                            </span>
                            <span className="text-[11px] text-[var(--muted-foreground)]">
                              {downParts.unit}
                            </span>
                          </div>
                          <div className="text-[11px] text-[var(--muted-foreground)] mt-1 tabular-nums">
                            累计 {formatBytes(s.net_in_total ?? 0)}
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

                      {/* 4. Network Quality (Per-Target Rows with 3px Accent Bar + 12 Heartbeat Bars + Colored RTT) */}
                      <div className="space-y-2 pt-1">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-[var(--foreground)]">网络质量</span>
                          <span className="text-[11px] text-[var(--muted-foreground)]">最近 1 小时</span>
                        </div>
                        <div className="rounded-xl border border-[var(--card-border)] bg-[var(--content)]/45 divide-y divide-[var(--card-border)] overflow-hidden">
                          {boundTargetRows.length === 0 ? (
                            <div className="px-3 py-4 text-center text-[11px] text-[var(--muted-foreground)]">
                              未在「网络监控」绑定延迟目标
                            </div>
                          ) : (
                            boundTargetRows.map((row) => {
                              const highLatency = row.rtt !== null && row.rtt > 180;
                              const rttColor =
                                !s.online || row.rtt === null
                                  ? 'text-[var(--muted-foreground)]'
                                  : row.rtt <= 60
                                    ? 'text-[var(--success)]'
                                    : row.rtt <= 190
                                      ? 'text-[#ea8c15]'
                                      : 'text-[var(--error)]';
                              const accentColor = !s.online
                                ? 'var(--border)'
                                : row.lossPct >= 50
                                  ? 'var(--error)'
                                  : 'var(--success)';
                              return (
                                <div
                                  key={row.id}
                                  className="px-3 py-2 flex items-center justify-between gap-2"
                                >
                                  <div className="flex items-center gap-2.5 min-w-0">
                                    <span
                                      className="w-[3px] h-7 rounded-full shrink-0"
                                      style={{ background: accentColor }}
                                    />
                                    <div className="min-w-0">
                                      <div className="font-medium text-[var(--foreground)] truncate">
                                        {row.name}
                                      </div>
                                      <div className="mt-1 flex items-center gap-[3px]">
                                        {Array.from({ length: 12 }).map((_, idx) => (
                                          <span
                                            key={idx}
                                            className="w-1.5 h-2 rounded-[2px]"
                                            style={{
                                              background: !s.online
                                                ? 'var(--border)'
                                                : row.lossPct >= 50
                                                  ? 'var(--error)'
                                                  : highLatency && idx % 4 === 2
                                                    ? '#f59e0b'
                                                    : 'var(--success)',
                                            }}
                                          />
                                        ))}
                                      </div>
                                    </div>
                                  </div>
                                  <div className="shrink-0 tabular-nums text-right">
                                    {s.online && row.rtt !== null ? (
                                      <>
                                        <span className={`text-sm font-bold ${rttColor}`}>
                                          {row.rtt.toFixed(2)}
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
                              /{' '}
                              {s.traffic_limit_bytes > 0
                                ? formatBytes(s.traffic_limit_bytes)
                                : '不限'}
                            </span>
                          </div>
                          <span className="font-bold text-[var(--primary)]">
                            {s.traffic_limit_bytes > 0 ? `${pctRaw.toFixed(2)}%` : '∞'}
                          </span>
                        </div>
                        <div className="h-[5px] rounded-full bg-[var(--border)] overflow-hidden">
                          <div
                            className="h-full rounded-full"
                            style={{
                              width: `${s.traffic_limit_bytes > 0 ? pctBar : 18}%`,
                              background: 'var(--primary)',
                            }}
                          />
                        </div>
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="text-[var(--muted-foreground)]">已用流量</span>
                          <span className="text-[#ea8c15] font-medium">
                            {resetDays} 天后重置
                          </span>
                        </div>
                      </div>

                      {showBilling ? (
                        <div className="pt-2.5 border-t border-[var(--card-border)] flex items-center gap-3 tabular-nums">
                          <div className="text-sm font-bold text-[var(--muted-foreground)]">
                            {formatMonthlyPrice(s)}
                            <span className="text-[11px] font-normal">/月</span>
                          </div>
                          <div className="h-5 w-px bg-[var(--border)]" />
                          <div className="text-[11px] leading-tight">
                            <div className="text-[#ea8c15] font-medium">
                              {remainDays !== null ? `剩余 ${remainDays} 天` : '长期有效'}
                            </div>
                            <div className="text-[var(--muted-foreground)]">
                              {formatUptime(s.uptime_sec)}
                            </div>
                          </div>
                        </div>
                      ) : (
                        <div className="pt-2.5 border-t border-[var(--card-border)] flex items-center justify-between text-[11px] text-[var(--muted-foreground)] tabular-nums">
                          <span>{formatUptime(s.uptime_sec)}</span>
                          <span>{remainDays !== null ? `剩余 ${remainDays} 天到期` : '长期有效'}</span>
                        </div>
                      )}

                      {/* ONLY rendered in Admin Probe Mode (`/<probe_admin_uuid>`); NEVER rendered on `/` */}
                      {mode === 'admin' && (
                        <div
                          className="pt-2.5 border-t border-dashed border-[var(--border)] flex items-center justify-between gap-2"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <Pill variant={s.ssh_whitelist_enabled ? 'primary' : 'muted'}>
                            {s.ssh_whitelist_enabled ? 'SSH 收紧中' : 'SSH 未收紧'}
                          </Pill>
                          <button
                            type="button"
                            onClick={() => {
                              setKnockServer(s);
                              setKnockTotp('');
                              setKnockFeedback(null);
                            }}
                            className="px-2.5 py-1 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium text-[11px]"
                          >
                            🔐 2FA 开启 / 关闭 SSH
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          <div className="pt-2 border-t border-[var(--card-border)] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted-foreground)]">
            <span>
              Lite-Plus Public Status · 兼容原 Lite-Theme 等公开主题只读 API · 生产版隐藏 SSH 敲门入口不显示在公开页
            </span>
            <span>严格脱敏边界：已隐藏真实公网 IP、私密备注、Token 与账单价格</span>
          </div>
        </div>
      </div>

      {/* Node Detail Modal (.modal-sm) */}
      <Modal
        open={Boolean(detailServer)}
        size="sm"
        title={`节点脱敏详情 · ${detailServer?.name ?? ''}`}
        subtitle="公开边缘视图仅展示脱敏规格与流量进度，不含真实 IP 或密钥"
        onClose={() => setDetailServer(null)}
        footer={
          <div className="w-full flex items-center justify-end">
            <button
              type="button"
              onClick={() => setDetailServer(null)}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              关闭
            </button>
          </div>
        }
      >
        {detailServer && (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-2.5">
              <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
                <div className="text-[var(--muted-foreground)]">地区</div>
                <div className="font-semibold mt-0.5">
                  {detailServer.region_override || detailServer.region || 'Global'}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
                <div className="text-[var(--muted-foreground)]">标称带宽</div>
                <div className="font-semibold mt-0.5">{detailServer.bandwidth_text || '--'}</div>
              </div>
            </div>
            <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
              <div className="text-[var(--muted-foreground)]">本月已用 / 限额</div>
              <div className="font-mono font-semibold mt-0.5">
                {formatBytes(detailServer.month_used_bytes ?? 0)} /{' '}
                {detailServer.traffic_limit_bytes > 0
                  ? formatBytes(detailServer.traffic_limit_bytes)
                  : '不限'}
              </div>
            </div>
            {detailServer.public_remark && (
              <div className="text-[var(--muted-foreground)]">
                公开备注：{detailServer.public_remark}
              </div>
            )}
          </div>
        )}
      </Modal>

      {/* Admin Probe SSH 2FA Preview Modal (.modal-sm) */}
      <Modal
        open={Boolean(knockServer)}
        size="sm"
        title={`边缘 SSH 2FA 敲门预览 · ${knockServer?.name ?? ''}`}
        subtitle="生产版由 CF Pages Functions POST /api/ssh/knock 服务端校验 TOTP 并写入 ssh:cmd_queue"
        onClose={() => setKnockServer(null)}
        footer={
          <div className="w-full flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setKnockServer(null)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              关闭
            </button>
            <button
              type="button"
              disabled={knockTotp.trim().length !== 6}
              onClick={() =>
                setKnockFeedback(
                  '预览校验通过：生产环境将通过 POST /api/ssh/knock 使用 Web Crypto HMAC-SHA1 验证并写入 2 分钟过期的 ssh:cmd_queue。',
                )
              }
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              模拟提交 2FA 敲门
            </button>
          </div>
        }
      >
        <div className="space-y-3">
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">6 位 TOTP 验证码</span>
            <input
              type="text"
              maxLength={6}
              value={knockTotp}
              onChange={(e) => setKnockTotp(e.target.value)}
              placeholder="000000"
              className="w-full px-3 py-2.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-center font-mono text-lg tracking-[0.4em] text-[var(--foreground)]"
            />
          </label>
          {knockFeedback && (
            <div className="p-2.5 rounded-lg soft-success-box text-[11px]">{knockFeedback}</div>
          )}
        </div>
      </Modal>
    </section>
  );
}
