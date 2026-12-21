import { useMemo, useState } from 'react';
import {
  useCfEdgeConfig,
  useClearUserIpsMutation,
  useDeleteProxyUserMutation,
  useInbounds,
  useProxyUsers,
  useRotateUserSubTokenMutation,
  useServers,
  useUpsertProxyUserMutation,
  useUserOnlineIps,
} from '../api/endpoints';
import type { ProxyUserItem, UserExtraLinkItem, UserGrantRef } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { copyToClipboard, formatBytes, formatDateShort, formatDateTime } from '../lib/format';

interface UserDraft {
  id?: string;
  username: string;
  status: ProxyUserItem['status'];
  quota_gb: string;
  traffic_reset_day: number;
  expires_at: string;
  rate_limit_mbps: string;
  device_limit: number;
  remark: string;
  grants: UserGrantRef[];
  extra_links: UserExtraLinkItem[];
}

const EMPTY_USER: UserDraft = {
  username: '',
  status: 'active',
  quota_gb: '0',
  traffic_reset_day: 1,
  expires_at: '',
  rate_limit_mbps: '0',
  device_limit: 0,
  remark: '',
  grants: [],
  extra_links: [],
};

function userToDraft(u: ProxyUserItem): UserDraft {
  return {
    id: u.id,
    username: u.username,
    status: u.status,
    quota_gb: u.quota_bytes > 0 ? String(Math.round(u.quota_bytes / 1024 ** 3)) : '0',
    traffic_reset_day: u.traffic_reset_day,
    expires_at: u.expires_at ? u.expires_at.slice(0, 10) : '',
    rate_limit_mbps: u.rate_limit_bps > 0 ? String(Math.round(u.rate_limit_bps / 1_000_000)) : '0',
    device_limit: u.device_limit,
    remark: u.remark,
    grants: [...(u.grants ?? [])],
    extra_links: [...(u.extra_links ?? [])],
  };
}

export function UsersPage() {
  const usersQuery = useProxyUsers();
  const inboundsQuery = useInbounds();
  const serversQuery = useServers();
  const edgeConfigQuery = useCfEdgeConfig();
  const upsertMutation = useUpsertProxyUserMutation();
  const deleteMutation = useDeleteProxyUserMutation();
  const rotateSubMutation = useRotateUserSubTokenMutation();
  const clearIpsMutation = useClearUserIpsMutation();

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [editOpen, setEditOpen] = useState(false);
  const [draft, setDraft] = useState<UserDraft>(EMPTY_USER);
  const [grantUser, setGrantUser] = useState<ProxyUserItem | null>(null);
  const [grantDraft, setGrantDraft] = useState<UserGrantRef[]>([]);
  const [ipUser, setIpUser] = useState<ProxyUserItem | null>(null);
  const [subPreviewUser, setSubPreviewUser] = useState<ProxyUserItem | null>(null);
  const [newExtraKind, setNewExtraKind] = useState<'link' | 'subscription'>('link');
  const [newExtraUrl, setNewExtraUrl] = useState('');
  const [newExtraRemark, setNewExtraRemark] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const onlineIpsQuery = useUserOnlineIps(ipUser?.id ?? null);
  const users = useMemo(() => usersQuery.data ?? [], [usersQuery.data]);
  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);
  const serverNameMap = useMemo(
    () => new Map((serversQuery.data ?? []).map((s) => [s.uuid, s.name])),
    [serversQuery.data],
  );

  const buildSubUrl = (u: ProxyUserItem): string => {
    const token = u.subscription_token || '<token>';
    const edge = edgeConfigQuery.data;
    const base = (edge?.sub_base_url || window.location.origin).replace(/\/+$/, '');
    const subPath = (edge?.sub_path || 's').replace(/^\/+|\/+$/g, '') || 's';
    if (u.subscription_url && /^https?:\/\//i.test(u.subscription_url)) {
      return u.subscription_url;
    }
    if (edge?.sub_base_url || edge?.sub_path) {
      return `${base}/${subPath}/${token}`;
    }
    if (u.subscription_url) {
      return `${window.location.origin}${u.subscription_url.startsWith('/') ? '' : '/'}${u.subscription_url}`;
    }
    return `${base}/${subPath}/${token}`;
  };

  const modalOnlineIps = onlineIpsQuery.data ?? ipUser?.online_ips ?? [];

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter((u) => {
      if (statusFilter !== 'all' && u.status !== statusFilter) return false;
      if (!q) return true;
      return u.username.toLowerCase().includes(q) || u.remark.toLowerCase().includes(q);
    });
  }, [users, search, statusFilter]);

  const activeUsers = users.filter((u) => u.status === 'active').length;
  const totalOnlineIps = users.reduce((s, u) => s + (u.online_ips?.length ?? 0), 0);
  const totalUsedBytes = users.reduce((s, u) => s + u.used_bytes, 0);

  const openNew = () => {
    setDraft(EMPTY_USER);
    setEditOpen(true);
  };

  const openEdit = (u: ProxyUserItem) => {
    setDraft(userToDraft(u));
    setEditOpen(true);
  };

  const openGrantsModal = (u: ProxyUserItem) => {
    setGrantUser(u);
    setGrantDraft([...(u.grants ?? [])]);
  };

  const toggleGrantInList = (
    list: UserGrantRef[],
    inboundId: string,
    virtualId: number | null,
  ): UserGrantRef[] => {
    const exists = list.some(
      (g) => g.inbound_id === inboundId && g.virtual_inbound_id === virtualId,
    );
    return exists
      ? list.filter((g) => !(g.inbound_id === inboundId && g.virtual_inbound_id === virtualId))
      : [...list, { inbound_id: inboundId, virtual_inbound_id: virtualId }];
  };

  const handleSaveUser = async () => {
    setErrorState(null);
    setNotice(null);
    const quotaGb = Number(draft.quota_gb);
    const rateMbps = Number(draft.rate_limit_mbps);
    try {
      await upsertMutation.mutateAsync({
        id: draft.id,
        username: draft.username.trim(),
        status: draft.status,
        quota_bytes: Number.isFinite(quotaGb) && quotaGb > 0 ? Math.round(quotaGb * 1024 ** 3) : 0,
        traffic_reset_day: Math.max(0, Math.min(31, Math.floor(draft.traffic_reset_day))),
        expires_at: draft.expires_at ? `${draft.expires_at}T00:00:00Z` : null,
        rate_limit_bps:
          Number.isFinite(rateMbps) && rateMbps > 0 ? Math.round(rateMbps * 1_000_000) : 0,
        device_limit: Math.max(0, Math.floor(draft.device_limit)),
        remark: draft.remark.trim(),
        grants: draft.grants,
        extra_links: draft.extra_links,
      });
      setEditOpen(false);
      setNotice(`用户「${draft.username}」已保存并触发权密分离凭证与订阅同步`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveGrants = async () => {
    if (!grantUser) return;
    setErrorState(null);
    try {
      await upsertMutation.mutateAsync({ ...grantUser, grants: grantDraft });
      setGrantUser(null);
      setNotice(`用户「${grantUser.username}」授权已更新（取消再勾回保留原密钥不断网）`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRotateSubToken = async (u: ProxyUserItem) => {
    if (
      !window.confirm(
        `确认为用户「${u.username}」轮换订阅 Token？旧订阅链接将立即失效并从 CF KV 移除（仅管理员后台可执行）。`,
      )
    ) {
      return;
    }
    setErrorState(null);
    try {
      const res = await rotateSubMutation.mutateAsync(u.id);
      setNotice(`已轮换「${u.username}」的订阅 Token：${res.subscription_url}`);
      if (subPreviewUser?.id === u.id) {
        setSubPreviewUser({
          ...u,
          subscription_token: res.subscription_token,
          subscription_url: res.subscription_url,
        });
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleAddExtraLink = () => {
    if (!newExtraUrl.trim()) return;
    setDraft((prev) => ({
      ...prev,
      extra_links: [
        ...prev.extra_links,
        {
          id: `tmp_${Date.now()}`,
          kind: newExtraKind,
          url: newExtraUrl.trim(),
          remark: newExtraRemark.trim(),
          name_prefix: newExtraKind === 'subscription' ? newExtraRemark.trim() : '',
          enabled: true,
          expires_at: null,
          last_error: '',
        },
      ],
    }));
    setNewExtraUrl('');
    setNewExtraRemark('');
  };

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">用户管理 · 直接配额上限 · 权密分离 · 在线 IP</h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            已去掉多余的「套餐」概念，直接在用户维度设置流量上限、重置日、限速、设备 IP 上限与到期时间
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索用户名 / 备注..."
            className="w-44 px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
          />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
          >
            <option value="all">全部状态</option>
            <option value="active">仅启用</option>
            <option value="disabled">已禁用</option>
            <option value="expired">已过期</option>
          </select>
          <button
            type="button"
            onClick={openNew}
            className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition"
          >
            + 新建用户
          </button>
        </div>
      </div>

      <FeedbackBanner
        error={errorState || usersQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* User Summary KPIs (1:1 Prototype L908-925) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="text-[var(--muted-foreground)]">用户总数 / 启用</div>
          <div className="mt-1 text-xl font-bold tabular-nums">
            {users.length}{' '}
            <span className="text-xs font-normal text-[var(--success)]">/ {activeUsers} 启用</span>
          </div>
        </div>
        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="text-[var(--muted-foreground)]">当前在线公网 IP</div>
          <div className="mt-1 text-xl font-bold tabular-nums text-[var(--primary)]">
            {totalOnlineIps}
          </div>
        </div>
        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="text-[var(--muted-foreground)]">本月全员已用流量</div>
          <div className="mt-1 text-xl font-bold tabular-nums">
            {formatBytes(totalUsedBytes)}
          </div>
        </div>
        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="text-[var(--muted-foreground)]">跨节点配额防超发</div>
          <div className="mt-1 text-sm font-semibold text-[var(--success)]">
            每 10% 实时同步 ✓
          </div>
        </div>
      </div>

      {usersQuery.isLoading ? (
        <LoadingBar text="正在加载用户列表..." />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="暂无代理用户"
          description="点击「+ 新建用户」直接配置流量上限、入站授权与零模板个人订阅"
        />
      ) : (
        <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse min-w-[820px]">
              <thead>
                <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                  <th className="py-3 px-4 font-medium">用户 / 备注</th>
                  <th className="py-3 px-4 font-medium">状态</th>
                  <th className="py-3 px-4 font-medium">授权入站（含虚拟入站）</th>
                  <th className="py-3 px-4 font-medium">流量用量 / 直接上限</th>
                  <th className="py-3 px-4 font-medium">限速 · IP 上限</th>
                  <th className="py-3 px-4 font-medium">到期时间</th>
                  <th className="py-3 px-4 font-medium">在线 IP</th>
                  <th className="py-3 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--card-border)]">
                {filtered.map((u) => {
                  const pct =
                    u.quota_bytes > 0
                      ? Math.min(100, Math.round((u.used_bytes / u.quota_bytes) * 100))
                      : 0;
                  const barColor =
                    pct >= 90
                      ? 'var(--error)'
                      : pct >= 70
                        ? 'var(--warning)'
                        : 'var(--primary)';
                  return (
                    <tr
                      key={u.id}
                      className={`hover:bg-[var(--content)] transition ${
                        u.status === 'disabled' ? 'opacity-65' : ''
                      }`}
                    >
                      <td className="py-3 px-4">
                        <div className="font-semibold">{u.username}</div>
                        {u.remark && (
                          <div className="text-[var(--muted-foreground)] mt-0.5">{u.remark}</div>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2">
                          <div className="scale-90 origin-left">
                            <Switch
                              checked={u.status === 'active'}
                              onChange={(next) =>
                                upsertMutation.mutate(
                                  {
                                    ...u,
                                    status: next ? 'active' : 'disabled',
                                  },
                                  { onError: (err) => setErrorState(err) },
                                )
                              }
                              ariaLabel={`切换用户 ${u.username}`}
                            />
                          </div>
                          <span
                            className={`px-1.5 py-0.5 rounded-full ${
                              u.status === 'active'
                                ? 'pill-success'
                                : u.status === 'expired'
                                  ? 'pill-error'
                                  : 'pill-muted'
                            }`}
                          >
                            {u.status === 'active'
                              ? '启用'
                              : u.status === 'expired'
                                ? '已过期'
                                : '已禁用'}
                          </span>
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => openGrantsModal(u)}
                          title="点击编辑授权入站"
                          className={`px-2.5 py-1 rounded-full tabular-nums font-medium hover:opacity-85 transition ${
                            u.grants.length > 0 ? 'pill-primary' : 'pill-muted'
                          }`}
                        >
                          {u.grants.length} 个入站 ✎
                        </button>
                      </td>
                      <td className="py-3 px-4 min-w-[160px]">
                        <div className="flex justify-between gap-2 tabular-nums">
                          <span className="font-medium">
                            {formatBytes(u.used_bytes)} /{' '}
                            {u.quota_bytes > 0 ? formatBytes(u.quota_bytes) : '不限'}
                          </span>
                          <span className="text-[var(--muted-foreground)]">
                            {u.traffic_reset_day > 0 ? `每月${u.traffic_reset_day}日重置` : '不重置'}
                          </span>
                        </div>
                        {u.quota_bytes > 0 ? (
                          <div className="mt-1.5 h-1.5 rounded-full bg-[var(--border)] overflow-hidden">
                            <div
                              className="h-full rounded-full"
                              style={{ width: `${pct}%`, background: barColor }}
                            />
                          </div>
                        ) : (
                          <div className="mt-1 text-[11px] text-[var(--success)]">无限流量配额</div>
                        )}
                      </td>
                      <td className="py-3 px-4 tabular-nums text-[var(--muted-foreground)] whitespace-nowrap">
                        {u.rate_limit_bps > 0
                          ? `${Math.round(u.rate_limit_bps / 1_000_000)} Mbps`
                          : '不限速'}{' '}
                        · {u.device_limit > 0 ? `${u.device_limit} IP` : '不限 IP'}
                      </td>
                      <td className="py-3 px-4 tabular-nums whitespace-nowrap">
                        {u.expires_at ? (
                          formatDateShort(u.expires_at)
                        ) : (
                          <span className="text-[var(--success)]">永久有效</span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => setIpUser(u)}
                          className={`px-2 py-0.5 rounded-full tabular-nums ${
                            u.online_ips.length > 0 ? 'pill-primary font-medium' : 'pill-muted'
                          }`}
                        >
                          {u.online_ips.length} 在线
                        </button>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                        <button
                          type="button"
                          onClick={() => setSubPreviewUser(u)}
                          className="px-2 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)]"
                        >
                          订阅
                        </button>
                        <button
                          type="button"
                          onClick={() => openEdit(u)}
                          className="px-2 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                        >
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            if (window.confirm(`确认删除用户「${u.username}」？`)) {
                              deleteMutation.mutate(u.id, {
                                onSuccess: () => setNotice(`用户「${u.username}」已删除`),
                                onError: (err) => setErrorState(err),
                              });
                            }
                          }}
                          className="px-2 py-1 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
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

      {/* User Edit Modal (.modal-lg) */}
      <Modal
        open={editOpen}
        size="lg"
        title={draft.id ? `编辑用户 · ${draft.username}` : '新建用户'}
        subtitle="直接配额上限 · 权密分离 · 支持附加外部单节点或上游远程订阅"
        onClose={() => setEditOpen(false)}
        footer={
          <div className="w-full flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setEditOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={upsertMutation.isPending || !draft.username.trim()}
              onClick={() => void handleSaveUser()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              {upsertMutation.isPending ? '保存中...' : '保存用户'}
            </button>
          </div>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">用户名 *</span>
            <input
              type="text"
              value={draft.username}
              onChange={(e) => setDraft({ ...draft, username: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">备注</span>
            <input
              type="text"
              value={draft.remark}
              onChange={(e) => setDraft({ ...draft, remark: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">直接流量上限 (GiB, 0 = 不限)</span>
            <input
              type="number"
              min={0}
              value={draft.quota_gb}
              onChange={(e) => setDraft({ ...draft, quota_gb: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">
              每月流量重置日 (0=不重置, 1..31月末截断)
            </span>
            <input
              type="number"
              min={0}
              max={31}
              value={draft.traffic_reset_day}
              onChange={(e) => setDraft({ ...draft, traffic_reset_day: Number(e.target.value) })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">带宽限速 (Mbps, 0 = 不限)</span>
            <input
              type="number"
              min={0}
              value={draft.rate_limit_mbps}
              onChange={(e) => setDraft({ ...draft, rate_limit_mbps: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">同时在线 IP 上限 (0 = 不限)</span>
            <input
              type="number"
              min={0}
              value={draft.device_limit}
              onChange={(e) => setDraft({ ...draft, device_limit: Number(e.target.value) })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1 sm:col-span-2">
            <span className="text-[var(--muted-foreground)]">到期日期（留空永久）</span>
            <input
              type="date"
              value={draft.expires_at}
              onChange={(e) => setDraft({ ...draft, expires_at: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
        </div>

        {/* Extra Links (link / subscription) */}
        <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2.5">
          <div className="font-semibold">
            外部扩展链接（单节点 link 或远程订阅 subscription，内置 SSRF 防护）
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
            <select
              value={newExtraKind}
              onChange={(e) => setNewExtraKind(e.target.value as 'link' | 'subscription')}
              className="sm:col-span-3 px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="link">单节点 URI (link)</option>
              <option value="subscription">远程订阅 (subscription)</option>
            </select>
            <input
              type="text"
              value={newExtraUrl}
              onChange={(e) => setNewExtraUrl(e.target.value)}
              placeholder="vless://... 或 https://..."
              className="sm:col-span-5 px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
            <input
              type="text"
              value={newExtraRemark}
              onChange={(e) => setNewExtraRemark(e.target.value)}
              placeholder="备注 / 节点前缀"
              className="sm:col-span-2 px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            />
            <button
              type="button"
              onClick={handleAddExtraLink}
              className="sm:col-span-2 px-2.5 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium"
            >
              + 追加
            </button>
          </div>
          {draft.extra_links.length > 0 && (
            <div className="divide-y divide-[var(--card-border)] rounded-lg border border-[var(--border)] bg-[var(--card)]">
              {draft.extra_links.map((el) => (
                <div key={el.id} className="px-3 py-2 flex items-center justify-between gap-2">
                  <div className="min-w-0 flex items-center gap-2">
                    <Pill variant={el.kind === 'subscription' ? 'primary' : 'muted'}>{el.kind}</Pill>
                    <span className="font-mono truncate">{el.url}</span>
                    {el.remark && (
                      <span className="text-[var(--muted-foreground)]">({el.remark})</span>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      setDraft((prev) => ({
                        ...prev,
                        extra_links: prev.extra_links.filter((x) => x.id !== el.id),
                      }))
                    }
                    className="text-[var(--error)] shrink-0"
                  >
                    移除
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </Modal>

      {/* Grant Count Modal (.modal-lg) */}
      <Modal
        open={Boolean(grantUser)}
        size="lg"
        title={`编辑授权入站 · ${grantUser?.username ?? ''}`}
        subtitle="权密分离：物理入站与各虚拟入站完全独立授权，取消再勾回保留原密钥不断网"
        onClose={() => setGrantUser(null)}
        footer={
          <div className="w-full flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setGrantUser(null)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={upsertMutation.isPending}
              onClick={() => void handleSaveGrants()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              保存授权 ({grantDraft.length})
            </button>
          </div>
        }
      >
        <div className="space-y-2.5">
          {inbounds.map((inb) => {
            const physOn = grantDraft.some(
              (g) => g.inbound_id === inb.id && g.virtual_inbound_id === null,
            );
            return (
              <div
                key={inb.id}
                className="p-3 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2"
              >
                <label className="flex items-center justify-between gap-2 cursor-pointer">
                  <span className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={physOn}
                      onChange={() =>
                        setGrantDraft((prev) => toggleGrantInList(prev, inb.id, null))
                      }
                      className="accent-[var(--primary)]"
                    />
                    <span className="font-semibold">{inb.name}</span>
                    <Pill variant="muted">
                      {inb.protocol.toUpperCase()} :{inb.port}
                    </Pill>
                  </span>
                  <span className={`px-2 py-0.5 rounded ${physOn ? 'pill-success' : 'pill-muted'}`}>
                    {physOn ? '已授权' : '未授权'}
                  </span>
                </label>
                {inb.virtual_inbounds.length > 0 && (
                  <div className="pl-6 flex flex-wrap gap-2">
                    {inb.virtual_inbounds.map((v) => {
                      const vOn = grantDraft.some(
                        (g) => g.inbound_id === inb.id && g.virtual_inbound_id === v.id,
                      );
                      return (
                        <label
                          key={v.id}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-[var(--border)] bg-[var(--card)] cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={vOn}
                            onChange={() =>
                              setGrantDraft((prev) => toggleGrantInList(prev, inb.id, v.id))
                            }
                            className="accent-[var(--primary)]"
                          />
                          <Pill variant="primary" className="text-[10px] px-1.5 py-0">
                            v{v.id}
                          </Pill>
                          <span>{v.name}</span>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </Modal>

      {/* Online IPs Modal (.modal-md) */}
      <Modal
        open={Boolean(ipUser)}
        size="md"
        title={`在线公网 IP · ${ipUser?.username ?? ''}`}
        subtitle="45 秒鲜度窗口实时追踪，支持一键清除并下发 proxy.user.clear_ips"
        onClose={() => setIpUser(null)}
        footer={
          <div className="w-full flex items-center justify-between gap-2">
            <button
              type="button"
              disabled={!ipUser || clearIpsMutation.isPending}
              onClick={() => {
                if (!ipUser) return;
                clearIpsMutation.mutate(ipUser.id, {
                  onSuccess: () => {
                    setNotice(`已清除用户「${ipUser.username}」的在线 IP 记录`);
                    setIpUser(null);
                  },
                  onError: (err) => setErrorState(err),
                });
              }}
              className="px-3.5 py-2 rounded-lg border border-[var(--error)] text-[var(--error)] font-medium"
            >
              一键清除在线 IP
            </button>
            <button
              type="button"
              onClick={() => setIpUser(null)}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              关闭
            </button>
          </div>
        }
      >
        {onlineIpsQuery.isLoading ? (
          <LoadingBar text="正在查询活跃在线 IP..." />
        ) : onlineIpsQuery.error ? (
          <FeedbackBanner error={onlineIpsQuery.error} />
        ) : modalOnlineIps.length === 0 ? (
          <EmptyState title="当前无活跃在线 IP" />
        ) : (
          <div className="divide-y divide-[var(--card-border)] rounded-xl border border-[var(--border)]">
            {modalOnlineIps.map((entry, idx) => (
              <div
                key={`${entry.ip}-${entry.node_uuid}-${idx}`}
                className="px-3.5 py-2.5 flex items-center justify-between"
              >
                <div>
                  <div className="font-mono font-semibold">{entry.ip}</div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    节点：{entry.node_name || serverNameMap.get(entry.node_uuid) || entry.node_uuid}
                  </div>
                </div>
                <span className="text-[11px] text-[var(--muted-foreground)] tabular-nums">
                  {formatDateTime(entry.last_seen_at)}
                </span>
              </div>
            ))}
          </div>
        )}
      </Modal>

      {/* Personal Subscription & Admin-Only Token Rotate Modal (.modal-md) */}
      <Modal
        open={Boolean(subPreviewUser)}
        size="md"
        title={`个人订阅与落地页 · ${subPreviewUser?.username ?? ''}`}
        subtitle="零模板一键多客户端直出 · CF 公开落地页严格纯只读，Token 轮换仅限主控后台"
        onClose={() => setSubPreviewUser(null)}
        footer={
          <div className="w-full flex items-center justify-between gap-2">
            <button
              type="button"
              disabled={!subPreviewUser || rotateSubMutation.isPending}
              onClick={() => subPreviewUser && void handleRotateSubToken(subPreviewUser)}
              className="px-3.5 py-2 rounded-lg border border-[var(--warning)] text-[var(--warning)] font-medium"
            >
              🔄 管理员重置订阅 Token
            </button>
            <button
              type="button"
              onClick={() => setSubPreviewUser(null)}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              完成
            </button>
          </div>
        }
      >
        {subPreviewUser && (
          <div className="space-y-3.5">
            <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--border)] space-y-2">
              <div className="text-[var(--muted-foreground)]">
                通用订阅链接（自动识别 8 级客户端 UA）
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  readOnly
                  value={buildSubUrl(subPreviewUser)}
                  className="flex-1 px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                />
                <button
                  type="button"
                  onClick={() => {
                    const url = buildSubUrl(subPreviewUser);
                    void copyToClipboard(url).then(() => setNotice('已复制通用订阅链接'));
                  }}
                  className="px-3 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
                >
                  复制
                </button>
              </div>
            </div>

            <div className="space-y-2">
              <div className="font-semibold">显式 ?target= 一键客户端直链</div>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {(['mihomo', 'sing-box', 'v2ray', 'surge', 'loon', 'stash'] as const).map((t) => {
                  const base = buildSubUrl(subPreviewUser);
                  const targetUrl = `${base}?target=${t}`;
                  return (
                    <button
                      key={t}
                      type="button"
                      onClick={() =>
                        void copyToClipboard(targetUrl).then(() => setNotice(`已复制 ${t} 直链`))
                      }
                      className="p-2.5 rounded-lg border border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)] text-left"
                    >
                      <div className="font-semibold">{t}</div>
                      <div className="text-[10px] text-[var(--muted-foreground)]">
                        点击复制 ?target={t}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}
      </Modal>
    </section>
  );
}
