import { useMemo, useState } from 'react';
import {
  useCalibrateTrafficMutation,
  useDeleteServerMutation,
  useFxRates,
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
  billingCycleDaysToMonths,
  convertMicros,
  formatMicros,
  MICROS_PER_UNIT,
} from '../lib/billing';
import { copyToClipboard, formatBytes, formatDateShort, formatSpeed } from '../lib/format';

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
  billing_price: string;
  billing_currency: string;
  billing_cycle_days: number;
  billing_expired_at: string;
  auto_renewal: boolean;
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
    traffic_limit_gb: s.traffic_limit_bytes > 0 ? String(Math.round(s.traffic_limit_bytes / 1024 ** 3)) : '0',
    traffic_limit_type: s.traffic_limit_type,
    traffic_reset_day: s.traffic_reset_day,
    billing_price: (s.billing_price_micros / MICROS_PER_UNIT).toFixed(2),
    billing_currency: s.billing_currency || 'USD',
    billing_cycle_days: s.billing_cycle_days || 30,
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
  const rotateMutation = useRotateAgentTokenMutation();

  const [search, setSearch] = useState('');
  const [editOpen, setEditOpen] = useState(false);
  const [editTab, setEditTab] = useState<EditTab>('basic');
  const [draft, setDraft] = useState<ServerDraft>(EMPTY_DRAFT);
  const [calibGb, setCalibGb] = useState('');
  const [calibNote, setCalibNote] = useState('');
  const [installUuid, setInstallUuid] = useState<string | null>(null);
  const [installPlatform, setInstallPlatform] = useState<'linux' | 'docker'>('linux');
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const installQuery = useServerInstallCommand(installUuid);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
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
        s.region.toLowerCase().includes(q),
    );
  }, [servers, search]);

  const onlineCount = servers.filter((s) => s.online).length;
  const totalMonthBytes = servers.reduce((acc, s) => acc + (s.month_used_bytes ?? 0), 0);
  const monthlyBillCnyMicros = useMemo(
    () =>
      servers.reduce((acc, s) => {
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

  const handleSave = async () => {
    setErrorState(null);
    setNotice(null);
    const limitGb = Number(draft.traffic_limit_gb);
    const priceNum = Number(draft.billing_price);
    try {
      await upsertMutation.mutateAsync({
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
        traffic_limit_bytes: Number.isFinite(limitGb) && limitGb > 0 ? Math.round(limitGb * 1024 ** 3) : 0,
        traffic_limit_type: draft.traffic_limit_type,
        traffic_reset_day: Math.max(0, Math.min(31, Math.floor(draft.traffic_reset_day))),
        billing_price_micros:
          Number.isFinite(priceNum) && priceNum > 0 ? Math.round(priceNum * MICROS_PER_UNIT) : 0,
        billing_currency: draft.billing_currency.toUpperCase(),
        billing_cycle_days: Math.max(0, Math.floor(draft.billing_cycle_days)),
        billing_expired_at: draft.billing_expired_at ? `${draft.billing_expired_at}T00:00:00Z` : null,
        auto_renewal: draft.auto_renewal,
      });
      setEditOpen(false);
      setNotice(draft.uuid ? `服务器「${draft.name}」已更新` : `服务器「${draft.name}」已创建`);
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
      await rotateMutation.mutateAsync(installUuid);
      setNotice('已轮换 Agent Token：旧 Token 自动进入 24 小时宽限期，新 Token 首次连入后自动清除旧凭据');
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">服务器管理 · 探针接入 · 带宽流量 · 账单到期</h2>
          <p className="text-[var(--muted-foreground)] mt-0.5">
            无服务器分组 · SSH 端口在编辑弹框内配置并与防火墙 SSH 规则双向同步 · 新部署探针默认关闭 SSH 收紧
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索服务器名称 / IP / 地区..."
            className="w-52 px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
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
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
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

      {/* Strict 5-Column Server Table (NO SSH port col, NO group tag, NO calibration badge) */}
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
                  const pct =
                    s.traffic_limit_bytes > 0
                      ? Math.min(100, Math.round((used / s.traffic_limit_bytes) * 100))
                      : 0;
                  return (
                    <tr key={s.uuid} className="hover:bg-[var(--content)] transition">
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold">{s.name}</span>
                          {s.region_override || s.region ? (
                            <Pill variant="muted">{s.region_override || s.region}</Pill>
                          ) : null}
                          {s.hidden && <Pill variant="warning">隐藏</Pill>}
                        </div>
                        <div className="font-mono text-[11px] text-[var(--muted-foreground)] mt-0.5">
                          {s.ipv4 || '等待探针上报 IP'}
                          {s.ipv6 ? ` · ${s.ipv6}` : ''}
                        </div>
                      </td>
                      <td className="py-3 px-4 tabular-nums">
                        <div className="flex items-center gap-2 flex-wrap">
                          <Pill variant={s.online ? 'success' : 'error'}>
                            {s.online ? '在线' : '离线'}
                          </Pill>
                          <span className="text-[var(--foreground)] font-medium">
                            CPU {(s.cpu_pct ?? 0).toFixed(1)}% · 内存 {Math.round(s.mem_pct ?? 0)}% · 磁盘{' '}
                            {Math.round(s.disk_pct ?? 0)}%
                          </span>
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                          {(s.mem_total_bytes ?? 0) > 0 && (
                            <span>
                              RAM {formatBytes(s.mem_used_bytes ?? 0)}/{formatBytes(s.mem_total_bytes ?? 0)} ·{' '}
                            </span>
                          )}
                          {(s.disk_total_bytes ?? 0) > 0 && (
                            <span>
                              盘 {formatBytes(s.disk_used_bytes ?? 0)}/{formatBytes(s.disk_total_bytes ?? 0)} ·{' '}
                            </span>
                          )}
                          Load {(s.load_1 ?? 0).toFixed(2)}
                          {(s.avg_latency_ms ?? 0) > 0 && (
                            <span> · 延迟 {(s.avg_latency_ms ?? 0).toFixed(1)}ms</span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-4 tabular-nums">
                        <div className="font-medium">
                          {s.bandwidth_text || '--'} · {formatBytes(used)}
                          {s.traffic_limit_bytes > 0 ? ` / ${formatBytes(s.traffic_limit_bytes)}` : ' / 不限'}
                        </div>
                        <div className="w-36 h-1.5 rounded-full bg-[var(--border)] overflow-hidden mt-1">
                          <div
                            className="h-full bg-[var(--primary)]"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                        {s.online && (
                          <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                            <span className="text-[var(--success)]">↑ {formatSpeed(s.net_up_bps ?? 0)}</span>
                            {' · '}
                            <span className="text-[var(--primary)]">↓ {formatSpeed(s.net_down_bps ?? 0)}</span>
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 tabular-nums">
                        <div className="font-medium">
                          {formatDateShort(s.billing_expired_at)}
                          {s.auto_renewal && (
                            <Pill variant="primary" className="ml-1.5 text-[10px] px-1.5 py-0">
                              自动续费
                            </Pill>
                          )}
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                          {s.billing_price_micros > 0
                            ? `${formatMicros(s.billing_price_micros, s.billing_currency)} / ${s.billing_cycle_days}天`
                            : '未设置价格'}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                        <button
                          type="button"
                          onClick={() => setInstallUuid(s.uuid)}
                          className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)]"
                        >
                          部署命令
                        </button>
                        <button
                          type="button"
                          onClick={() => openEdit(s)}
                          className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                        >
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDelete(s)}
                          className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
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
        title={draft.uuid ? `编辑服务器 · ${draft.name}` : '添加服务器'}
        subtitle="基础与 SSH 端口 · 带宽流量与校准 · 账单到期（全系统无服务器分组）"
        onClose={() => setEditOpen(false)}
        tabs={
          <div className="flex items-center gap-1.5">
            {(
              [
                ['basic', '① 基础与 SSH 端口'],
                ['traffic', '② 带宽 · 重置 · 流量校准'],
                ['billing', '③ 到期时间与账单周期'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setEditTab(k)}
                className={`px-3 py-1.5 rounded-lg font-medium transition ${
                  editTab === k
                    ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                    : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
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
              {upsertMutation.isPending ? '保存中...' : '保存服务器配置'}
            </button>
          </>
        }
      >
        {editTab === 'basic' && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">服务器名称 *</span>
              <input
                type="text"
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                placeholder="例如 美国-洛杉矶"
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">地区代码 / 覆写</span>
              <input
                type="text"
                value={draft.region}
                onChange={(e) => setDraft({ ...draft, region: e.target.value })}
                placeholder="US / JP / HK / SG"
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">SSH 端口（与防火墙 Tab 2 双向同步）</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={draft.ssh_port}
                onChange={(e) => setDraft({ ...draft, ssh_port: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">出站 IP 栈策略</span>
              <select
                value={draft.dial_stack}
                onChange={(e) =>
                  setDraft({ ...draft, dial_stack: e.target.value as ServerItem['dial_stack'] })
                }
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="dual">dual（双栈默认）</option>
                <option value="ipv4">ipv4（仅 IPv4）</option>
                <option value="ipv6">ipv6（仅 IPv6）</option>
                <option value="prefer_ipv4">prefer_ipv4</option>
                <option value="prefer_ipv6">prefer_ipv6</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">标签（分号分隔）</span>
              <input
                type="text"
                value={draft.tags}
                onChange={(e) => setDraft({ ...draft, tags: e.target.value })}
                placeholder="CN2;中转"
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              />
            </label>
            <div className="flex items-center justify-between p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
              <div>
                <div className="font-medium">公开探针墙隐藏</div>
                <div className="text-[11px] text-[var(--muted-foreground)]">开启后不推送至 CF PUBLIC_KV</div>
              </div>
              <Switch
                checked={draft.hidden}
                onChange={(next) => setDraft({ ...draft, hidden: next })}
                ariaLabel="公开探针墙隐藏"
              />
            </div>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">公开备注</span>
              <input
                type="text"
                value={draft.public_remark}
                onChange={(e) => setDraft({ ...draft, public_remark: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">私密备注（绝不脱敏外泄）</span>
              <input
                type="text"
                value={draft.private_remark}
                onChange={(e) => setDraft({ ...draft, private_remark: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              />
            </label>
          </div>
        )}

        {editTab === 'traffic' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">标称带宽</span>
                <input
                  type="text"
                  value={draft.bandwidth_text}
                  onChange={(e) => setDraft({ ...draft, bandwidth_text: e.target.value })}
                  placeholder="1 Gbps / 500 Mbps"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">月流量限额 (GiB, 0 = 不限)</span>
                <input
                  type="number"
                  min={0}
                  value={draft.traffic_limit_gb}
                  onChange={(e) => setDraft({ ...draft, traffic_limit_gb: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">计费统计口径</span>
                <select
                  value={draft.traffic_limit_type}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      traffic_limit_type: e.target.value as ServerItem['traffic_limit_type'],
                    })
                  }
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
                >
                  <option value="sum">sum（上传 + 下载，默认）</option>
                  <option value="max">max（取上传/下载较大值）</option>
                  <option value="min">min（取较小值）</option>
                  <option value="up">up（仅计上行）</option>
                  <option value="down">down（仅计下行）</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">每月流量重置日 (1..31)</span>
                <input
                  type="number"
                  min={0}
                  max={31}
                  value={draft.traffic_reset_day}
                  onChange={(e) => setDraft({ ...draft, traffic_reset_day: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>
            </div>

            {draft.uuid && (
              <div className="p-4 rounded-xl bg-[var(--content)] border border-[var(--border)] space-y-3">
                <div>
                  <div className="font-semibold">非破坏性流量校准（写入调整行）</div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    不篡改原始采样与日账本，按差额写入带符号调整行并同步生效于报表与告警
                  </div>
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
        )}

        {editTab === 'billing' && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">周期金额</span>
              <input
                type="number"
                min={0}
                step="0.01"
                value={draft.billing_price}
                onChange={(e) => setDraft({ ...draft, billing_price: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">币种</span>
              <select
                value={draft.billing_currency}
                onChange={(e) => setDraft({ ...draft, billing_currency: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="USD">USD ($)</option>
                <option value="CNY">CNY (¥)</option>
                <option value="EUR">EUR (€)</option>
                <option value="GBP">GBP (£)</option>
                <option value="HKD">HKD</option>
                <option value="CAD">CAD</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">账单周期 (天)</span>
              <select
                value={draft.billing_cycle_days}
                onChange={(e) => setDraft({ ...draft, billing_cycle_days: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value={30}>月付 (30 天)</option>
                <option value={90}>季付 (90 天)</option>
                <option value={180}>半年付 (180 天)</option>
                <option value={365}>年付 (365 天)</option>
                <option value={730}>两年付 (730 天)</option>
                <option value={1095}>三年付 (1095 天)</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">到期日期（留空为永久）</span>
              <input
                type="date"
                value={draft.billing_expired_at}
                onChange={(e) => setDraft({ ...draft, billing_expired_at: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <div className="sm:col-span-2 flex items-center justify-between p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
              <div>
                <div className="font-medium">在线自动续费</div>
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
        )}
      </Modal>

      {/* One-Click Agent Install & 24h Token Rotation Modal (.modal-md) */}
      <Modal
        open={Boolean(installUuid)}
        size="md"
        title="一键部署非 root Agent 探针"
        subtitle="专用 lite-agent 沙箱 · 仅 CAP_NET_ADMIN / CAP_NET_RAW / CAP_NET_BIND_SERVICE · 24h Token 宽限轮换"
        onClose={() => setInstallUuid(null)}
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
              onClick={() => setInstallUuid(null)}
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
            {installQuery.data?.previous_token_expires_at && (
              <Pill variant="warning">
                旧 Token 宽限至 {formatDateShort(installQuery.data.previous_token_expires_at)}
              </Pill>
            )}
          </div>

          <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--border)] space-y-2">
            <div className="flex items-center justify-between text-[11px] text-[var(--muted-foreground)]">
              <span>当前 Token: {installQuery.data?.token_masked ?? '••••••••'}</span>
              <button
                type="button"
                onClick={() => {
                  const cmd =
                    installPlatform === 'linux'
                      ? installQuery.data?.linux_cmd
                      : installQuery.data?.docker_cmd;
                  if (cmd) {
                    void copyToClipboard(cmd).then(() => setNotice('已复制安装命令'));
                  }
                }}
                className="text-[var(--primary)] font-medium hover:underline"
              >
                复制命令
              </button>
            </div>
            <pre className="p-3 rounded-lg bg-[var(--card)] border border-[var(--card-border)] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap break-all text-[var(--code-foreground)]">
              {installQuery.isLoading
                ? '正在生成一键安装命令...'
                : installPlatform === 'linux'
                  ? installQuery.data?.linux_cmd ||
                    `curl -fsSL ${window.location.origin}/install-agent.sh | sudo bash -s -- --panel ${window.location.origin} --uuid ${installUuid}`
                  : installQuery.data?.docker_cmd ||
                    `docker run -d --name lite-agent --restart=always --cap-add=NET_ADMIN --cap-add=NET_RAW -e PANEL_URL=${window.location.origin} -e NODE_UUID=${installUuid} ghcr.io/lite-plus/agent:latest`}
            </pre>
          </div>
          <div className="p-3 rounded-lg soft-success-box text-[11px]">
            安全保证：新部署探针默认 <strong>ssh_whitelist_enabled = OFF</strong>，不会立即锁死 SSH；Agent 沙箱全程非 root 运行且绝不下发任何 Cloudflare API Token。
          </div>
        </div>
      </Modal>
    </section>
  );
}
