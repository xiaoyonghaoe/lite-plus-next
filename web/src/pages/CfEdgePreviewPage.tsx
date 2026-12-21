import { useMemo, useState } from 'react';
import { useCfEdgeConfig, useServers } from '../api/endpoints';
import type { ServerItem } from '../api/types';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { DonutRing, DualLineChart } from '../components/ui/SvgCharts';
import { formatBytes, formatSpeed } from '../lib/format';

type PreviewMode = 'public' | 'admin';

export function CfEdgePreviewPage() {
  const serversQuery = useServers();
  const edgeQuery = useCfEdgeConfig();

  const [mode, setMode] = useState<PreviewMode>('public');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<'default' | 'online' | 'cpu' | 'traffic'>('default');
  const [layout, setLayout] = useState<'grid' | 'list'>('grid');
  const [detailServer, setDetailServer] = useState<ServerItem | null>(null);
  const [knockServer, setKnockServer] = useState<ServerItem | null>(null);
  const [knockTotp, setKnockTotp] = useState('');
  const [knockFeedback, setKnockFeedback] = useState<string | null>(null);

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
  const totalSpeedUp = visibleServers.reduce((s, n) => s + (n.net_up_bps ?? 0), 0);
  const totalSpeedDown = visibleServers.reduce((s, n) => s + (n.net_down_bps ?? 0), 0);
  const totalMonthBytes = visibleServers.reduce((s, n) => s + (n.month_used_bytes ?? 0), 0);

  const edge = edgeQuery.data;
  const baseDomain = (edge?.sub_base_url || 'https://status.example.com').replace(/\/+$/, '');
  const adminUuid = edge?.probe_admin_uuid || '<probe_admin_uuid>';

  return (
    <section className="space-y-4 text-xs">
      {/* Dual-Mode Isolation Switcher Bar (Admin-only preview control) */}
      <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="font-semibold flex items-center gap-2">
            <span>Cloudflare Pages 边缘双页面隔离预览</span>
            <Pill variant={mode === 'public' ? 'success' : 'warning'}>
              {mode === 'public' ? '页面 A：根路径 / (纯只读公开)' : `页面 B：/${adminUuid} (2FA 管理)`}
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
        <div className="px-5 py-3 bg-[var(--card)] border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="grid grid-cols-2 gap-0.5 w-6 h-6 shrink-0">
              <span className="rounded-[3px] bg-[var(--foreground)]" />
              <span className="rounded-[3px] bg-[var(--success)]" />
              <span className="rounded-[3px] bg-[var(--error)]" />
              <span className="rounded-[3px] bg-[var(--primary)]" />
            </div>
            <span className="text-sm font-bold">Lite-Plus Edge</span>
            <Pill variant={mode === 'public' ? 'success' : 'warning'} className="font-mono">
              {mode === 'public' ? `${baseDomain}/` : `${baseDomain}/${adminUuid}`}
            </Pill>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索节点 / 地区..."
              className="w-44 px-3 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)]"
            />
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
              className="px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)]"
            >
              <option value="default">默认排序</option>
              <option value="online">在线优先</option>
              <option value="cpu">CPU 优先</option>
              <option value="traffic">流量占比</option>
            </select>
            <div className="flex p-0.5 rounded-lg border border-[var(--border)] bg-[var(--content)]">
              <button
                type="button"
                onClick={() => setLayout('grid')}
                className={`px-2 py-1 rounded ${
                  layout === 'grid'
                    ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                    : 'text-[var(--muted-foreground)]'
                }`}
              >
                卡片
              </button>
              <button
                type="button"
                onClick={() => setLayout('list')}
                className={`px-2 py-1 rounded ${
                  layout === 'list'
                    ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                    : 'text-[var(--muted-foreground)]'
                }`}
              >
                列表
              </button>
            </div>
          </div>
        </div>

        <div className="p-5 space-y-5">
          {/* Hero Health + Live Traffic */}
          <div className="cf-hero-card rounded-2xl p-5 grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
            <div className="lg:col-span-5 lg:border-r border-[var(--border)] lg:pr-6 space-y-3">
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--success)]">
                  SYSTEM HEALTH
                </div>
                <div className="text-lg font-bold mt-0.5">全球运行态势</div>
              </div>
              <div className="flex items-center gap-5">
                <DonutRing percent={onlinePct} label="在线率" />
                <div className="grid grid-cols-3 gap-4 flex-1 tabular-nums">
                  <div>
                    <div className="text-[var(--muted-foreground)]">服务器</div>
                    <div className="text-2xl font-bold mt-0.5">{total}</div>
                  </div>
                  <div>
                    <div className="text-[var(--muted-foreground)]">在线</div>
                    <div className="text-2xl font-bold mt-0.5 text-[var(--success)]">{online}</div>
                  </div>
                  <div>
                    <div className="text-[var(--muted-foreground)]">离线</div>
                    <div className="text-2xl font-bold mt-0.5 text-[var(--error)]">
                      {total - online}
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-7 space-y-2.5">
              <div className="flex flex-wrap items-start justify-between gap-2 tabular-nums">
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--primary)]">
                    LIVE TRAFFIC
                  </div>
                  <div className="mt-1 text-xl font-bold">
                    本月累计 {formatBytes(totalMonthBytes)}
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-[11px] text-[var(--muted-foreground)]">当前聚合速率</div>
                  <div className="font-semibold mt-0.5">
                    <span className="text-[var(--success)]">↑ {formatSpeed(totalSpeedUp)}</span>
                    <span className="mx-1 text-[var(--muted-foreground)]">·</span>
                    <span className="text-[var(--primary)]">↓ {formatSpeed(totalSpeedDown)}</span>
                  </div>
                </div>
              </div>
              <DualLineChart
                labels={['-60m', '-45m', '-30m', '-15m', 'Now']}
                seriesA={[40, 62, 55, 78, Math.max(20, totalSpeedDown / 1024)]}
                seriesB={[18, 28, 22, 34, Math.max(10, totalSpeedUp / 1024)]}
                height={80}
              />
            </div>
          </div>

          {/* Server Grid / List */}
          {visibleServers.length === 0 ? (
            <div className="p-8 text-center rounded-xl bg-[var(--card)] border border-[var(--card-border)] text-[var(--muted-foreground)]">
              暂无公开可见节点（已自动隐藏标记 hidden=true 的私密节点）
            </div>
          ) : (
            <div
              className={
                layout === 'grid'
                  ? 'grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4'
                  : 'space-y-3'
              }
            >
              {visibleServers.map((s) => {
                const cpu = Math.round(s.cpu_pct ?? 0);
                const mem = Math.round(s.mem_pct ?? 0);
                const disk = Math.round(s.disk_pct ?? 0);
                const load = Number(s.load_1 ?? 0);
                return (
                  <div
                    key={s.uuid}
                    onClick={() => setDetailServer(s)}
                    className="cf-card-hover cursor-pointer p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3 transition"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-semibold flex items-center gap-1.5">
                          <span>{s.name}</span>
                          {(s.region_override || s.region) && (
                            <Pill variant="muted">{s.region_override || s.region}</Pill>
                          )}
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                          {s.os || 'Linux'} · {s.arch || 'amd64'} · {s.bandwidth_text || '--'}
                        </div>
                      </div>
                      <span
                        className={`w-2.5 h-2.5 rounded-full mt-1 ${
                          s.online ? 'bg-[var(--success)]' : 'bg-[var(--error)]'
                        }`}
                      />
                    </div>

                    <div className="grid grid-cols-2 gap-2 p-2.5 rounded-lg bg-[var(--content)] tabular-nums">
                      <div>
                        <div className="text-[10px] text-[var(--muted-foreground)]">↑ 上传速率</div>
                        <div className="font-semibold text-[var(--success)]">
                          {formatSpeed(s.net_up_bps ?? 0)}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] text-[var(--muted-foreground)]">↓ 下载速率</div>
                        <div className="font-semibold text-[var(--primary)]">
                          {formatSpeed(s.net_down_bps ?? 0)}
                        </div>
                      </div>
                    </div>

                    {/* 2×2 Resource Bars */}
                    <div className="grid grid-cols-2 gap-2.5 text-[11px] tabular-nums">
                      {[
                        ['CPU', `${cpu}%`, cpu, 'var(--primary)'],
                        ['内存', `${mem}%`, mem, '#9333ea'],
                        ['存储', `${disk}%`, disk, 'var(--warning)'],
                        ['负载', load.toFixed(2), Math.min(100, load * 25), 'var(--success)'],
                      ].map(([label, text, width, color]) => (
                        <div key={String(label)}>
                          <div className="flex justify-between text-[var(--muted-foreground)]">
                            <span>{label}</span>
                            <span>{text}</span>
                          </div>
                          <div className="h-1.5 rounded-full bg-[var(--border)] overflow-hidden mt-1">
                            <div
                              className="h-full rounded-full"
                              style={{ width: `${width}%`, background: String(color) }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>

                    {/* 1h 12-Bar Network Quality Preview */}
                    <div className="pt-2 border-t border-[var(--card-border)] space-y-1">
                      <div className="text-[10px] text-[var(--muted-foreground)]">
                        网络质量 · 最近 1 小时 (12 格心跳)
                      </div>
                      <div className="flex items-center gap-2 text-[11px]">
                        <span className="w-14 truncate text-[var(--muted-foreground)]">三网基准</span>
                        <div className="flex-1 flex gap-0.5">
                          {Array.from({ length: 12 }).map((_, idx) => (
                            <span
                              key={idx}
                              className="flex-1 h-2.5 rounded-sm"
                              style={{ background: s.online ? 'var(--success)' : 'var(--error)' }}
                            />
                          ))}
                        </div>
                        <span className="font-mono tabular-nums text-[var(--muted-foreground)]">
                          {s.online ? '正常' : '离线'}
                        </span>
                      </div>
                    </div>

                    {/* ONLY rendered in Admin Probe Mode (`/<probe_admin_uuid>`); NEVER rendered on `/` */}
                    {mode === 'admin' && (
                      <div
                        className="pt-2 border-t border-dashed border-[var(--border)] flex items-center justify-between gap-2"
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
                );
              })}
            </div>
          )}

          <div className="pt-2 border-t border-[var(--card-border)] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted-foreground)]">
            <span>兼容原 Lite-Theme 只读 API：/api/public · /api/nodes · /api/recent · /api/records/load · /api/records/ping</span>
            <span>严格脱敏边界：已隐藏真实 IP、私密备注、Token 与敏感账单</span>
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
          <button
            type="button"
            onClick={() => setDetailServer(null)}
            className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
          >
            关闭
          </button>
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
          <>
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
          </>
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
              className="w-full px-3 py-2.5 rounded-lg bg-[var(--content)] border border-[var(--border)] text-center font-mono text-lg tracking-[0.4em]"
            />
          </label>
          {knockFeedback && <div className="p-2.5 rounded-lg soft-success-box text-[11px]">{knockFeedback}</div>}
        </div>
      </Modal>
    </section>
  );
}
