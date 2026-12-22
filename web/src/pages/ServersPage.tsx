import { useMemo, useState } from 'react';
import {
  useCalibrateTrafficMutation,
  useDeleteServerMutation,
  useFxRates,
  useResetTrafficCalibrationMutation,
  useRotateAgentTokenMutation,
  useServerInstallCommand,
  useServers,
  useUpsertServerMutation,
} from '../api/endpoints';
import type { ServerItem } from '../api/types';
import { EmptyState, FeedbackBanner, KpiCard, LoadingBar } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import {
  addMonthsClamped,
  billingCycleDaysToMonths,
  convertMicros,
  formatMicros,
  formatYmd,
  MICROS_PER_UNIT,
  parseYmd,
} from '../lib/billing';
import { copyText, formatBytes, formatDateShort, formatSpeed } from '../lib/format';

type EditTab = 'basic' | 'traffic' | 'billing';

interface ServerDraft {
  uuid?: string;
  name: string;
  region: string;
  tags: string;
  ssh_port: number;
  dial_stack: ServerItem['dial_stack'];
  public_remark: string;
  private_remark: string;
  hidden: boolean;
  bandwidth_text: string;
  traffic_limit_gb: string;
  traffic_limit_type: ServerItem['traffic_limit_type'];
  traffic_reset_day: number;
  traffic_reset_time: string;
  traffic_reset_tz: string;
  billing_price: string;
  billing_currency: string;
  billing_cycle_days: number;
  billing_expired_at: string;
  auto_renewal: boolean;
}

const TRAFFIC_TYPE_LABEL: Record<ServerItem['traffic_limit_type'], string> = {
  sum: '双向',
  max: '取大',
  min: '取小',
  up: '仅上行',
  down: '仅下行',
};

function formatBillingCycleLabel(days: number): string {
  if (days <= 0) return '一次性';
  if (days >= 27 && days <= 32) return '月付';
  if (days >= 87 && days <= 95) return '季付';
  if (days >= 175 && days <= 185) return '半年付';
  if (days >= 360 && days <= 370) return '年付';
  if (days >= 720 && days <= 750) return '两年付';
  if (days >= 1080 && days <= 1150) return '三年付';
  return `${days}天`;
}

const EMPTY_DRAFT: ServerDraft = {
  name: '',
  region: '',
  tags: '',
  ssh_port: 22,
  dial_stack: 'dual',
  public_remark: '',
  private_remark: '',
  hidden: false,
  bandwidth_text: '1 Gbps',
  traffic_limit_gb: '1024',
  traffic_limit_type: 'sum',
  traffic_reset_day: 1,
  traffic_reset_time: '00:00',
  traffic_reset_tz: 'Asia/Shanghai',
  billing_price: '0',
  billing_currency: 'USD',
  billing_cycle_days: 30,
  billing_expired_at: '',
  auto_renewal: false,
};

function toDraft(s: ServerItem): ServerDraft {
  return {
    uuid: s.uuid,
    name: s.name,
    region: s.region_override || s.region,
    tags: s.tags,
    ssh_port: s.ssh_port || 22,
    dial_stack: s.dial_stack || 'dual',
    public_remark: s.public_remark,
    private_remark: s.private_remark,
    hidden: s.hidden,
    bandwidth_text: s.bandwidth_text,
    traffic_limit_gb:
      s.traffic_limit_bytes > 0 ? String(Math.round(s.traffic_limit_bytes / 1024 ** 3)) : '0',
    traffic_limit_type: s.traffic_limit_type,
    traffic_reset_day: s.traffic_reset_day,
    traffic_reset_time: (s.traffic_reset_time || '00:00').slice(0, 5),
    traffic_reset_tz: s.traffic_reset_tz || 'Asia/Shanghai',
    billing_price: (s.billing_price_micros / MICROS_PER_UNIT).toFixed(2),
    billing_currency: s.billing_currency || 'USD',
    billing_cycle_days: s.billing_cycle_days ?? 30,
    billing_expired_at: s.billing_expired_at ? s.billing_expired_at.slice(0, 10) : '',
    auto_renewal: s.auto_renewal,
  };
}

export function ServersPage() {
  const serversQuery = useServers();
  const fxQuery = useFxRates();
  const upsertMutation = useUpsertServerMutation();
  const deleteMutation = useDeleteServerMutation();
  const calibrateMutation = useCalibrateTrafficMutation();
  const resetCalibMutation = useResetTrafficCalibrationMutation();
  const rotateMutation = useRotateAgentTokenMutation();

  const [search, setSearch] = useState('');
  const [editOpen, setEditOpen] = useState(false);
  const [editTab, setEditTab] = useState<EditTab>('basic');
  const [draft, setDraft] = useState<ServerDraft>(EMPTY_DRAFT);
  const [calibGb, setCalibGb] = useState('');
  const [calibNote, setCalibNote] = useState('');
  const [installUuid, setInstallUuid] = useState<string | null>(null);
  const [installRawToken, setInstallRawToken] = useState<string | null>(null);
  const [installGraceUntil, setInstallGraceUntil] = useState<string | null>(null);
  const [installPlatform, setInstallPlatform] = useState<'linux' | 'docker'>('linux');
  const [installCopied, setInstallCopied] = useState(false);
  const [installCopyErr, setInstallCopyErr] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const installQuery = useServerInstallCommand(installUuid, installRawToken);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const activeInstallServer = useMemo(
    () => servers.find((s) => s.uuid === installUuid) ?? null,
    [servers, installUuid],
  );
  const fxRates = useMemo(
    () => fxQuery.data?.rates ?? { USD: 1, CNY: 7.25, EUR: 0.92 },
    [fxQuery.data],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return servers;
    return servers.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.ipv4.toLowerCase().includes(q) ||
        s.ipv6.toLowerCase().includes(q) ||
        s.region.toLowerCase().includes(q) ||
        s.region_override.toLowerCase().includes(q) ||
        s.public_remark.toLowerCase().includes(q),
    );
  }, [servers, search]);

  const onlineCount = servers.filter((s) => s.online).length;
  const totalMonthBytes = servers.reduce((acc, s) => acc + (s.month_used_bytes ?? 0), 0);
  const monthlyBillCnyMicros = useMemo(
    () =>
      servers.reduce((acc, s) => {
        if (!s.billing_cycle_days || s.billing_cycle_days <= 0) return acc;
        const months = Math.max(1, billingCycleDaysToMonths(s.billing_cycle_days));
        const perMonthMicros = Math.round(s.billing_price_micros / months);
        return acc + convertMicros(perMonthMicros, s.billing_currency || 'USD', 'CNY', fxRates);
      }, 0),
    [servers, fxRates],
  );

  const openNew = () => {
    setDraft(EMPTY_DRAFT);
    setEditTab('basic');
    setCalibGb('');
    setCalibNote('');
    setEditOpen(true);
  };

  const openEdit = (srv: ServerItem) => {
    setDraft(toDraft(srv));
    setEditTab('basic');
    setCalibGb('');
    setCalibNote('');
    setEditOpen(true);
  };

  const extendDraftExpire = (monthsToAdd: number) => {
    const now = new Date();
    const base =
      (draft.billing_expired_at ? parseYmd(draft.billing_expired_at) : null) ?? {
        year: now.getFullYear(),
        month: now.getMonth() + 1,
        day: now.getDate(),
      };
    const next = addMonthsClamped(base, monthsToAdd);
    setDraft((prev) => ({ ...prev, billing_expired_at: formatYmd(next) }));
  };

  const handleSave = async () => {
    setErrorState(null);
    setNotice(null);
    const limitGb = Number(draft.traffic_limit_gb);
    const priceNum = Number(draft.billing_price);
    try {
      const saved = await upsertMutation.mutateAsync({
        uuid: draft.uuid,
        name: draft.name.trim(),
        region_override: draft.region.trim(),
        tags: draft.tags.trim(),
        ssh_port: Math.max(1, Math.min(65535, Math.floor(draft.ssh_port || 22))),
        dial_stack: draft.dial_stack,
        public_remark: draft.public_remark,
        private_remark: draft.private_remark,
        hidden: draft.hidden,
        bandwidth_text: draft.bandwidth_text.trim(),
        traffic_limit_bytes:
          Number.isFinite(limitGb) && limitGb > 0 ? Math.round(limitGb * 1024 ** 3) : 0,
        traffic_limit_type: draft.traffic_limit_type,
        traffic_reset_day: Math.max(0, Math.min(31, Math.floor(draft.traffic_reset_day))),
        traffic_reset_time: draft.traffic_reset_time.trim() || '00:00',
        traffic_reset_tz: draft.traffic_reset_tz.trim() || 'Asia/Shanghai',
        billing_price_micros:
          Number.isFinite(priceNum) && priceNum > 0 ? Math.round(priceNum * MICROS_PER_UNIT) : 0,
        billing_currency: draft.billing_currency.toUpperCase(),
        billing_cycle_days: Math.max(0, Math.floor(draft.billing_cycle_days)),
        billing_expired_at: draft.billing_expired_at
          ? `${draft.billing_expired_at}T00:00:00Z`
          : draft.uuid
            ? ''
            : null,
        auto_renewal: draft.auto_renewal,
      });
      setEditOpen(false);
      if (!draft.uuid && saved.uuid) {
        setInstallUuid(saved.uuid);
        setInstallRawToken(saved.agent_token ?? null);
        setInstallGraceUntil(saved.previous_token_expires_at ?? null);
        setNotice(`服务器「${draft.name}」已创建，已携带一次性 Agent Token 打开部署命令`);
      } else {
        setNotice(`服务器「${draft.name}」已更新`);
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleResetCalibration = async () => {
    if (!draft.uuid) return;
    setErrorState(null);
    setNotice(null);
    try {
      await resetCalibMutation.mutateAsync(draft.uuid);
      setCalibGb('');
      setCalibNote('');
      setNotice('已清除本周期人工校准差额，恢复原始计量数据');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleCalibrate = async () => {
    if (!draft.uuid) return;
    const targetGb = Number(calibGb);
    if (!Number.isFinite(targetGb) || targetGb < 0) return;
    setErrorState(null);
    try {
      await calibrateMutation.mutateAsync({
        uuid: draft.uuid,
        target_bytes: Math.round(targetGb * 1024 ** 3),
        note: calibNote.trim() || '面板人工校准',
      });
      setCalibGb('');
      setCalibNote('');
      setNotice('已写入非破坏性流量校准调整行');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleDelete = async (srv: ServerItem) => {
    if (!window.confirm(`确认删除服务器「${srv.name}」？关联入站、监控与防护配置将级联清理。`)) {
      return;
    }
    setErrorState(null);
    try {
      await deleteMutation.mutateAsync(srv.uuid);
      setNotice(`服务器「${srv.name}」已删除`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRotateToken = async () => {
    if (!installUuid) return;
    setErrorState(null);
    try {
      const res = await rotateMutation.mutateAsync(installUuid);
      setInstallRawToken(res.agent_token ?? null);
      setInstallGraceUntil(res.previous_token_expires_at ?? null);
      setNotice(
        '已轮换 Agent Token：旧 Token 自动进入 24 小时宽限期，下方命令已自动填入新一次性明文 Token',
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">
            服务器管理 · 探针接入 · SSH 端口 · 带宽流量 · 账单到期
          </h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            统一录入各 VPS 的 SSH 端口（联动防火墙 SSH 规则）、带宽、月流量配额与重置时刻、到期时间与账单周期（联动成本中心）
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索服务器名称 / IP..."
            className="w-48 px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
          />
          <button
            type="button"
            onClick={openNew}
            className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition"
          >
            + 添加服务器
          </button>
        </div>
      </div>

      <FeedbackBanner
        error={errorState || serversQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* Top 3 Compact KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
        <KpiCard
          label="服务器总数 / 在线"
          value={
            <span>
              {servers.length}{' '}
              <span className="text-xs font-normal text-[var(--success)]">/ {onlineCount} 在线</span>
            </span>
          }
        />
        <KpiCard label="本月全网总流量" value={formatBytes(totalMonthBytes)} />
        <KpiCard
          label="月度账单折合"
          value={formatMicros(monthlyBillCnyMicros, 'CNY')}
          accent="primary"
        />
      </div>

      {/* Strict 5-Column Server Table */}
      {serversQuery.isLoading ? (
        <LoadingBar text="正在加载服务器列表..." />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="暂无服务器"
          description="点击右上角「+ 添加服务器」生成非 root lite-agent 探针安装命令"
          action={
            <button
              type="button"
              onClick={openNew}
              className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              + 添加服务器
            </button>
          }
        />
      ) : (
        <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse min-w-[740px]">
              <thead>
                <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                  <th className="py-3 px-4 font-medium">服务器</th>
                  <th className="py-3 px-4 font-medium">状态 / 负载</th>
                  <th className="py-3 px-4 font-medium">带宽 / 月流量</th>
                  <th className="py-3 px-4 font-medium">到期 / 账单</th>
                  <th className="py-3 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--card-border)]">
                {filtered.map((s) => {
                  const used = s.month_used_bytes ?? 0;
                  const effLimit = s.traffic_limit_bytes > 0 ? s.traffic_limit_bytes : 0;
                  const pct =
                    effLimit > 0 ? Math.min(100, Math.round((used / effLimit) * 100)) : 0;
                  const barColor =
                    pct >= 85 ? 'var(--error)' : pct >= 65 ? 'var(--warning)' : 'var(--primary)';
                  const resetTxt =
                    s.traffic_reset_day > 0 ? `每月 ${s.traffic_reset_day} 日重置` : '不重置';
                  const regionText = s.region_override || s.region;

                  const ramDetail =
                    (s.mem_total_bytes ?? 0) > 0
                      ? `RAM ${formatBytes(s.mem_used_bytes ?? 0)}/${formatBytes(s.mem_total_bytes ?? 0)}`
                      : null;
                  const diskDetail =
                    (s.disk_total_bytes ?? 0) > 0
                      ? `盘 ${formatBytes(s.disk_used_bytes ?? 0)}/${formatBytes(s.disk_total_bytes ?? 0)}`
                      : null;
                  const loadDetail = [
                    ramDetail,
                    diskDetail,
                    `Load ${(s.load_1 ?? 0).toFixed(2)}`,
                    (s.avg_latency_ms ?? 0) > 0
                      ? `延迟 ${(s.avg_latency_ms ?? 0).toFixed(1)}ms`
                      : null,
                  ]
                    .filter(Boolean)
                    .join(' · ');

                  return (
                    <tr key={s.uuid} className="hover:bg-[var(--content)] transition">
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <span className="font-medium">
                            {regionText ? `${regionText} ` : ''}
                            {s.name}
                          </span>
                          {s.hidden && (
                            <span className="px-1.5 py-0.5 rounded pill-warning text-[10px]">
                              隐藏
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] font-mono text-[var(--muted-foreground)] mt-0.5">
                          {s.ipv4 || '待探针上报'}
                          {s.ipv6 ? ` · ${s.ipv6}` : ''}
                        </div>
                      </td>

                      <td className="py-3.5 px-4 whitespace-nowrap" title={loadDetail}>
                        <div className="flex items-center gap-1.5 tabular-nums">
                          <span
                            className={`w-2 h-2 rounded-full ${
                              s.online ? 'bg-[var(--success)]' : 'bg-[var(--muted-foreground)]'
                            }`}
                          />
                          <span
                            className={
                              s.online
                                ? 'text-[var(--success)] font-medium'
                                : 'text-[var(--muted-foreground)]'
                            }
                          >
                            {s.online ? '在线' : '待接入'}
                          </span>
                          {s.online && (
                            <span className="text-[11px] text-[var(--muted-foreground)]">
                              · Load {(s.load_1 ?? 0).toFixed(2)}
                              {(s.avg_latency_ms ?? 0) > 0
                                ? ` · ${(s.avg_latency_ms ?? 0).toFixed(1)}ms`
                                : ''}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] tabular-nums mt-0.5">
                          CPU {(s.cpu_pct ?? 0).toFixed(1)}% · 内存 {Math.round(s.mem_pct ?? 0)}%
                          {(s.disk_pct ?? 0) > 0 ? ` · 磁盘 ${Math.round(s.disk_pct ?? 0)}%` : ''}
                        </div>
                      </td>

                      <td className="py-3.5 px-4 min-w-[200px]">
                        <div className="flex items-center justify-between gap-2 tabular-nums">
                          <span>
                            {formatBytes(used)} / {effLimit > 0 ? formatBytes(effLimit) : '不限'}
                          </span>
                          <span className="text-[11px] font-mono text-[var(--muted-foreground)]">
                            {s.bandwidth_text || '--'}
                          </span>
                        </div>
                        <div className="h-1.5 rounded-full bg-[var(--border)] overflow-hidden mt-1.5">
                          <div
                            className="h-full rounded-full"
                            style={{
                              width: `${effLimit > 0 ? pct : used > 0 ? 12 : 0}%`,
                              background: barColor,
                            }}
                          />
                        </div>
                        <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--muted-foreground)] tabular-nums mt-1">
                          <span>
                            {resetTxt} · {TRAFFIC_TYPE_LABEL[s.traffic_limit_type] ?? '双向'}
                          </span>
                          {s.online && (
                            <span className="whitespace-nowrap">
                              ↑ {formatSpeed(s.net_up_bps ?? 0)} · ↓ {formatSpeed(s.net_down_bps ?? 0)}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <div className="tabular-nums font-medium">
                          {formatDateShort(s.billing_expired_at)}
                          {s.auto_renewal && (
                            <span className="ml-1 px-1.5 py-0.5 rounded pill-success text-[10px]">
                              自动续
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] tabular-nums mt-0.5">
                          {s.billing_price_micros > 0
                            ? `${formatMicros(s.billing_price_micros, s.billing_currency)} / ${formatBillingCycleLabel(s.billing_cycle_days)}`
                            : '未设置价格'}
                        </div>
                      </td>

                      <td className="py-3.5 px-4 text-right whitespace-nowrap space-x-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setInstallUuid(s.uuid);
                            setInstallRawToken(null);
                            setInstallGraceUntil(s.previous_token_expires_at ?? null);
                          }}
                          className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)]"
                        >
                          部署
                        </button>
                        <button
                          type="button"
                          onClick={() => openEdit(s)}
                          className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                        >
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDelete(s)}
                          className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
                        >
                          删除
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Fixed-Height 3-Tab Server Edit Modal (.modal-lg) */}
      <Modal
        open={editOpen}
        size="lg"
        title={draft.uuid ? `编辑服务器 · ${draft.name}` : '添加新服务器'}
        subtitle="SSH 端口自动同步至「防火墙管理 → SSH 开放规则」· 账单周期自动同步至「成本中心」"
        onClose={() => setEditOpen(false)}
        tabs={
          <>
            {(
              [
                ['basic', '基础与 SSH 端口'],
                ['traffic', '带宽与流量重置'],
                ['billing', '到期时间与账单周期'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setEditTab(k)}
                className={`px-3.5 py-2 -mb-px border-b-2 transition ${
                  editTab === k
                    ? 'border-[var(--primary)] text-[var(--primary)] font-semibold'
                    : 'border-transparent text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                }`}
              >
                {label}
              </button>
            ))}
          </>
        }
        footer={
          <>
            <button
              type="button"
              onClick={() => setEditOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={upsertMutation.isPending || !draft.name.trim()}
              onClick={() => void handleSave()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              {upsertMutation.isPending ? '保存中...' : '保存服务器信息'}
            </button>
          </>
        }
      >
        {editTab === 'basic' && (
          <div className="space-y-3.5">
            <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
              <div className="font-semibold">服务器标识与 SSH 端口</div>
              <div className="grid grid-cols-1 sm:grid-cols-6 gap-3">
                <label className="sm:col-span-3 space-y-1">
                  <span className="text-[var(--muted-foreground)]">服务器名称 *</span>
                  <input
                    type="text"
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                    placeholder="如：美国 -p"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  />
                </label>
                <label className="sm:col-span-3 space-y-1">
                  <span className="text-[var(--muted-foreground)]">国家 / 地区码</span>
                  <input
                    type="text"
                    value={draft.region}
                    onChange={(e) => setDraft({ ...draft, region: e.target.value })}
                    placeholder="US / JP / HK / SG"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  />
                </label>
                <label className="sm:col-span-3 space-y-1">
                  <span className="text-[var(--muted-foreground)]">SSH 端口（手动登记）</span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={draft.ssh_port}
                    onChange={(e) => setDraft({ ...draft, ssh_port: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono tabular-nums text-[var(--foreground)]"
                  />
                </label>
                <label className="sm:col-span-3 space-y-1">
                  <span className="text-[var(--muted-foreground)]">出站 IP 栈策略</span>
                  <select
                    value={draft.dial_stack}
                    onChange={(e) =>
                      setDraft({ ...draft, dial_stack: e.target.value as ServerItem['dial_stack'] })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value="dual">dual（双栈默认）</option>
                    <option value="ipv4">ipv4（仅 IPv4）</option>
                    <option value="ipv6">ipv6（仅 IPv6）</option>
                    <option value="prefer_ipv4">prefer_ipv4</option>
                    <option value="prefer_ipv6">prefer_ipv6</option>
                  </select>
                </label>
              </div>
              <div className="text-[11px] text-[var(--muted-foreground)]">
                保存后自动同步至「防火墙管理 → SSH 开放规则」；新添加并部署探针的服务器默认
                <strong>关闭</strong> SSH 白名单收紧，防失联。
              </div>
            </div>

            <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
              <div className="font-semibold">标签与公开脱敏备注</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">标签（分号分隔）</span>
                  <input
                    type="text"
                    value={draft.tags}
                    onChange={(e) => setDraft({ ...draft, tags: e.target.value })}
                    placeholder="CN2;中转"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">公开备注（展示于 CF 探针墙）</span>
                  <input
                    type="text"
                    value={draft.public_remark}
                    onChange={(e) => setDraft({ ...draft, public_remark: e.target.value })}
                    placeholder="如：CN2 GIA 三网优化"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  />
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <span className="text-[var(--muted-foreground)]">
                    私密备注（仅主控后台可见，绝不推送到 CF）
                  </span>
                  <input
                    type="text"
                    value={draft.private_remark}
                    onChange={(e) => setDraft({ ...draft, private_remark: e.target.value })}
                    placeholder="如：机房账号或工单备注"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  />
                </label>
              </div>
              <div className="flex items-center justify-between pt-2 border-t border-[var(--card-border)]">
                <div>
                  <div className="font-medium">在公开探针墙隐藏该服务器</div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    开启后不写入 CF KV 公开探针快照，仅主控后台可见
                  </div>
                </div>
                <Switch
                  checked={draft.hidden}
                  onChange={(next) => setDraft({ ...draft, hidden: next })}
                  ariaLabel="公开探针墙隐藏"
                />
              </div>
            </div>
          </div>
        )}

        {editTab === 'traffic' && (
          <div className="space-y-3.5">
            <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
              <div className="font-semibold">标称带宽与月度流量配额</div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">标称带宽</span>
                  <input
                    type="text"
                    value={draft.bandwidth_text}
                    onChange={(e) => setDraft({ ...draft, bandwidth_text: e.target.value })}
                    placeholder="如 1 Gbps 或 500 Mbps"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">月流量上限（GiB，0=不限）</span>
                  <input
                    type="number"
                    min={0}
                    value={draft.traffic_limit_gb}
                    onChange={(e) => setDraft({ ...draft, traffic_limit_gb: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">流量计费口径</span>
                  <select
                    value={draft.traffic_limit_type}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        traffic_limit_type: e.target.value as ServerItem['traffic_limit_type'],
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value="sum">双向合计 (上行 + 下行)</option>
                    <option value="max">单向取大 (Max)</option>
                    <option value="up">仅计上行 (Up)</option>
                    <option value="down">仅计下行 (Down)</option>
                    <option value="min">单向取小 (Min)</option>
                  </select>
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className="text-[var(--muted-foreground)]">快捷流量：</span>
                {(
                  [
                    ['0', '不限'],
                    ['500', '500 GiB'],
                    ['1024', '1 TiB'],
                    ['2048', '2 TiB'],
                    ['5120', '5 TiB'],
                  ] as const
                ).map(([val, lbl]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setDraft({ ...draft, traffic_limit_gb: val })}
                    className="px-2 py-0.5 rounded border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
                  >
                    {lbl}
                  </button>
                ))}
              </div>
            </div>

            <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
              <div className="font-semibold">流量重置时间与非破坏性校准</div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">每月重置日（1~31，0=不重置）</span>
                  <input
                    type="number"
                    min={0}
                    max={31}
                    value={draft.traffic_reset_day}
                    onChange={(e) => setDraft({ ...draft, traffic_reset_day: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">重置时刻</span>
                  <input
                    type="time"
                    value={draft.traffic_reset_time}
                    onChange={(e) => setDraft({ ...draft, traffic_reset_time: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">重置时区</span>
                  <select
                    value={draft.traffic_reset_tz}
                    onChange={(e) => setDraft({ ...draft, traffic_reset_tz: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value="Asia/Shanghai">Asia/Shanghai (UTC+8)</option>
                    <option value="UTC">UTC (格林威治)</option>
                    <option value="America/Los_Angeles">America/Los_Angeles</option>
                  </select>
                </label>
              </div>

              {draft.uuid && (
                <div className="pt-2.5 border-t border-[var(--card-border)] space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-medium">流量校准（GiB · 按服务商后台填）</div>
                    <button
                      type="button"
                      disabled={resetCalibMutation.isPending}
                      onClick={() => void handleResetCalibration()}
                      className="text-[11px] text-[var(--primary)] hover:underline disabled:opacity-50"
                    >
                      恢复原始计量
                    </button>
                  </div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    流量校准采用非破坏性差额记录（正差额计入今日，负差额逐日倒扣并保证净值 ≥ 0），不篡改原始采集指标。
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <input
                      type="number"
                      min={0}
                      step="0.1"
                      value={calibGb}
                      onChange={(e) => setCalibGb(e.target.value)}
                      placeholder="目标当前周期流量 (GiB)"
                      className="px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                    />
                    <input
                      type="text"
                      value={calibNote}
                      onChange={(e) => setCalibNote(e.target.value)}
                      placeholder="校准备注（如对齐厂商面板）"
                      className="px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)]"
                    />
                    <button
                      type="button"
                      disabled={!calibGb || calibrateMutation.isPending}
                      onClick={() => void handleCalibrate()}
                      className="px-3 py-2 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium hover:bg-[var(--primary-soft)] disabled:opacity-50"
                    >
                      提交校准
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {editTab === 'billing' && (
          <div className="space-y-3.5">
            <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
              <div className="font-semibold">账单周期与到期时间（自动同步成本中心）</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">到期时间（留空为永久）</span>
                  <input
                    type="date"
                    value={draft.billing_expired_at}
                    onChange={(e) => setDraft({ ...draft, billing_expired_at: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">账单周期</span>
                  <select
                    value={draft.billing_cycle_days}
                    onChange={(e) =>
                      setDraft({ ...draft, billing_cycle_days: Number(e.target.value) })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value={30}>月付 (Monthly · 30 天)</option>
                    <option value={90}>季付 (Quarterly · 90 天)</option>
                    <option value={180}>半年付 (Semi-Annual · 180 天)</option>
                    <option value={365}>年付 (Annual · 365 天)</option>
                    <option value={730}>两年付 (730 天)</option>
                    <option value={1095}>三年付 (1095 天)</option>
                    <option value={0}>一次性 / 永久</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">周期续费金额</span>
                  <input
                    type="number"
                    min={0}
                    step="0.01"
                    value={draft.billing_price}
                    onChange={(e) => setDraft({ ...draft, billing_price: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">结算币种</span>
                  <select
                    value={draft.billing_currency}
                    onChange={(e) => setDraft({ ...draft, billing_currency: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value="USD">USD ($)</option>
                    <option value="CNY">CNY (¥)</option>
                    <option value="EUR">EUR (€)</option>
                    <option value="GBP">GBP (£)</option>
                    <option value="HKD">HKD</option>
                    <option value="CAD">CAD</option>
                  </select>
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className="text-[var(--muted-foreground)]">快捷顺延到期：</span>
                <button
                  type="button"
                  onClick={() => extendDraftExpire(1)}
                  className="px-2 py-0.5 rounded border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
                >
                  +1 个月
                </button>
                <button
                  type="button"
                  onClick={() => extendDraftExpire(3)}
                  className="px-2 py-0.5 rounded border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
                >
                  +1 季度
                </button>
                <button
                  type="button"
                  onClick={() => extendDraftExpire(12)}
                  className="px-2 py-0.5 rounded border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
                >
                  +1 年
                </button>
              </div>
              <div className="flex items-center justify-between pt-2.5 border-t border-[var(--card-border)]">
                <div>
                  <div className="font-medium">自动续费标记（Auto Renewal）</div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    仅对当前在线且周期大于 0 的服务器在到期后自动推进并记入成本中心流水
                  </div>
                </div>
                <Switch
                  checked={draft.auto_renewal}
                  onChange={(next) => setDraft({ ...draft, auto_renewal: next })}
                  ariaLabel="在线自动续费"
                />
              </div>
            </div>
          </div>
        )}
      </Modal>

      {/* One-Click Agent Install & 24h Token Rotation Modal (.modal-md) */}
      <Modal
        open={Boolean(installUuid)}
        size="md"
        title="一键部署非 root Agent 探针"
        subtitle="专用 lite-agent 沙箱 · 仅 CAP_NET_ADMIN / CAP_NET_RAW / CAP_NET_BIND_SERVICE · 24h Token 宽限轮换"
        onClose={() => {
          setInstallUuid(null);
          setInstallRawToken(null);
          setInstallGraceUntil(null);
        }}
        footer={
          <>
            <button
              type="button"
              disabled={rotateMutation.isPending}
              onClick={() => void handleRotateToken()}
              className="px-3.5 py-2 rounded-lg border border-[var(--warning)] text-[var(--warning)] font-medium"
            >
              {rotateMutation.isPending ? '轮换中...' : '🔄 轮换 Token (24h 宽限)'}
            </button>
            <button
              type="button"
              onClick={() => {
                setInstallUuid(null);
                setInstallRawToken(null);
                setInstallGraceUntil(null);
              }}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              完成
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setInstallPlatform('linux')}
                className={`px-3 py-1.5 rounded-lg border ${
                  installPlatform === 'linux'
                    ? 'border-[var(--primary)] bg-[var(--primary-soft)] text-[var(--primary)] font-medium'
                    : 'border-[var(--border)]'
                }`}
              >
                Linux (systemd)
              </button>
              <button
                type="button"
                onClick={() => setInstallPlatform('docker')}
                className={`px-3 py-1.5 rounded-lg border ${
                  installPlatform === 'docker'
                    ? 'border-[var(--primary)] bg-[var(--primary-soft)] text-[var(--primary)] font-medium'
                    : 'border-[var(--border)]'
                }`}
              >
                Docker
              </button>
            </div>
            {(installGraceUntil ||
              installQuery.data?.previous_token_expires_at ||
              activeInstallServer?.previous_token_expires_at) && (
              <Pill variant="warning">
                旧 Token 宽限至{' '}
                {formatDateShort(
                  installGraceUntil ||
                    installQuery.data?.previous_token_expires_at ||
                    activeInstallServer?.previous_token_expires_at,
                )}
              </Pill>
            )}
          </div>

          <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--border)] space-y-2">
            <div className="flex items-center justify-between text-[11px] text-[var(--muted-foreground)]">
              <span>当前 Token: {installQuery.data?.token_masked ?? '••••••••'}</span>
              <button
                type="button"
                disabled={
                  !(installPlatform === 'linux'
                    ? installQuery.data?.linux_cmd
                    : installQuery.data?.docker_cmd)
                }
                onClick={() => {
                  const cmd =
                    installPlatform === 'linux'
                      ? installQuery.data?.linux_cmd
                      : installQuery.data?.docker_cmd;
                  if (cmd) {
                    void copyText(cmd).then((ok) => {
                      if (ok) {
                        setInstallCopyErr(null);
                        setInstallCopied(true);
                        setNotice('已复制安装命令 ✓');
                        window.setTimeout(() => setInstallCopied(false), 1600);
                      } else {
                        setInstallCopyErr('浏览器阻止了剪贴板写入，请直接选中下方命令手动复制');
                      }
                    });
                  }
                }}
                className="text-[var(--primary)] font-medium hover:underline disabled:opacity-40"
              >
                {installCopied ? '已复制 ✓' : '复制命令'}
              </button>
            </div>
            {installCopyErr && (
              <div className="text-[11px] text-[var(--error)]">{installCopyErr}</div>
            )}
            <pre className="p-3 rounded-lg bg-[var(--card)] border border-[var(--card-border)] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap break-all text-[var(--code-foreground)]">
              {installQuery.isLoading
                ? '正在生成一键安装命令...'
                : installQuery.error
                  ? '获取安装命令失败，请检查面板连接后重试'
                  : installPlatform === 'linux'
                    ? installQuery.data?.linux_cmd || '暂无 Linux 安装命令'
                    : installQuery.data?.docker_cmd || '暂无 Docker 安装命令'}
            </pre>
            {!installRawToken && (
              <div className="text-[11px] text-[var(--warning)]">
                提示：旧节点明文 Token 仅在创建或轮换时展示一次；若需即贴即用的完整命令，请点击左下角「轮换 Token (24h 宽限)」。
              </div>
            )}
          </div>
          <div className="p-3 rounded-lg soft-success-box text-[11px]">
            安全保证：新部署探针默认 <strong>ssh_whitelist_enabled = OFF</strong>，不会立即锁死 SSH；Agent 沙箱全程非 root 运行且绝不下发任何 Cloudflare API Token。
          </div>
        </div>
      </Modal>
    </section>
  );
}
