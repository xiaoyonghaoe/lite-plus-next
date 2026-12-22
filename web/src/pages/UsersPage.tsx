import { useMemo, useState } from 'react';
import {
  useCfEdgeConfig,
  useClearUserIpsMutation,
  useDeleteProxyUserMutation,
  useInbounds,
  useKickUserMutation,
  useProxyUsers,
  useResetUserUsageMutation,
  useRotateUserCredentialsMutation,
  useRotateUserSubTokenMutation,
  useServers,
  useUpsertProxyUserMutation,
  useUserOnlineIps,
} from '../api/endpoints';
import type { ProxyUserItem, UserExtraLinkItem, UserGrantRef } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { NumberInput } from '../components/ui/NumberInput';
import { Switch } from '../components/ui/Switch';
import { copyText, formatBytes, formatDateShort, formatDateTime } from '../lib/format';

type UserModalTab = 'basic' | 'quota' | 'grants' | 'links';

interface UserDraft {
  id?: string;
  username: string;
  status: ProxyUserItem['status'];
  quota_gb: string;
  used_bytes: number;
  traffic_reset_day: number;
  expires_at: string;
  rate_limit_mbps: string;
  device_limit: number;
  remark: string;
  grants: UserGrantRef[];
  extra_links: UserExtraLinkItem[];
}

interface GrantableOption {
  key: string;
  inbound_id: string;
  virtual_inbound_id: number | null;
  label: string;
  meta: string;
  isVirtual: boolean;
}

const EMPTY_USER: UserDraft = {
  username: '',
  status: 'active',
  quota_gb: '500',
  used_bytes: 0,
  traffic_reset_day: 1,
  expires_at: '',
  rate_limit_mbps: '0',
  device_limit: 3,
  remark: '',
  grants: [],
  extra_links: [],
};

function userToDraft(u: ProxyUserItem): UserDraft {
  return {
    id: u.id,
    username: u.username ?? '',
    status: u.status,
    quota_gb: u.quota_bytes > 0 ? String(Math.round(u.quota_bytes / 1024 ** 3)) : '0',
    used_bytes: u.used_bytes,
    traffic_reset_day: u.traffic_reset_day,
    expires_at: u.expires_at ? u.expires_at.slice(0, 10) : '',
    rate_limit_mbps: u.rate_limit_bps > 0 ? String(Math.round(u.rate_limit_bps / 1_000_000)) : '0',
    device_limit: u.device_limit,
    remark: u.remark ?? '',
    grants: [...(u.grants ?? [])],
    extra_links: (u.extra_links ?? []).map((el) => ({
      ...el,
      url: el.url ?? '',
      remark: el.remark ?? '',
      name_prefix: el.name_prefix ?? '',
      expires_at: el.expires_at ? el.expires_at.slice(0, 10) : null,
    })),
  };
}

function addDaysToDateInput(current: string, days: number): string {
  const today = new Date();
  const base = current && /^\d{4}-\d{2}-\d{2}$/.test(current) ? new Date(`${current}T00:00:00Z`) : today;
  const start = base.getTime() > today.getTime() ? base : today;
  const next = new Date(start.getTime() + days * 24 * 60 * 60 * 1000);
  return next.toISOString().slice(0, 10);
}

export function UsersPage() {
  const usersQuery = useProxyUsers();
  const inboundsQuery = useInbounds();
  const serversQuery = useServers();
  const edgeConfigQuery = useCfEdgeConfig();
  const upsertMutation = useUpsertProxyUserMutation();
  const deleteMutation = useDeleteProxyUserMutation();
  const rotateSubMutation = useRotateUserSubTokenMutation();
  const rotateCredsMutation = useRotateUserCredentialsMutation();
  const resetUsageMutation = useResetUserUsageMutation();
  const kickUserMutation = useKickUserMutation();
  const clearIpsMutation = useClearUserIpsMutation();

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [editOpen, setEditOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<UserModalTab>('basic');
  const [draft, setDraft] = useState<UserDraft>(EMPTY_USER);
  const [modalError, setModalError] = useState<unknown>(null);
  const [modalSuccess, setModalSuccess] = useState<string | null>(null);

  const [grantUser, setGrantUser] = useState<ProxyUserItem | null>(null);
  const [grantDraft, setGrantDraft] = useState<UserGrantRef[]>([]);
  const [grantModalError, setGrantModalError] = useState<unknown>(null);

  const [ipUser, setIpUser] = useState<ProxyUserItem | null>(null);
  const [ipModalError, setIpModalError] = useState<unknown>(null);
  const [subPreviewUser, setSubPreviewUser] = useState<ProxyUserItem | null>(null);
  const [subCopiedKey, setSubCopiedKey] = useState<string | null>(null);
  const [subModalNotice, setSubModalNotice] = useState<string | null>(null);
  const [subModalError, setSubModalError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const onlineIpsQuery = useUserOnlineIps(ipUser?.id ?? null);
  const users = useMemo(() => usersQuery.data ?? [], [usersQuery.data]);
  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);
  const serverNameMap = useMemo(
    () => new Map((serversQuery.data ?? []).map((s) => [s.uuid, s.name])),
    [serversQuery.data],
  );

  // Flattened grantable options (physical inbound + each virtual inbound) matching prototype 1:1
  const grantableOptions = useMemo<GrantableOption[]>(() => {
    const out: GrantableOption[] = [];
    const sorted = [...inbounds].sort((a, b) => a.sort_index - b.sort_index);
    for (const inb of sorted) {
      const nodeName = inb.node_name || serverNameMap.get(inb.node_uuid) || inb.node_uuid;
      out.push({
        key: `${inb.id}::phys`,
        inbound_id: inb.id,
        virtual_inbound_id: null,
        label: `${inb.name}（主入站）`,
        meta: `${nodeName} · ${inb.protocol.toUpperCase()} :${inb.port} · ${inb.security.toUpperCase()}`,
        isVirtual: false,
      });
      for (const v of inb.virtual_inbounds) {
        out.push({
          key: `${inb.id}::v${v.id}`,
          inbound_id: inb.id,
          virtual_inbound_id: v.id,
          label: `${inb.name} [${v.name}]`,
          meta: `虚拟入站 v${v.id} · ${nodeName} · :${inb.port}`,
          isVirtual: true,
        });
      }
    }
    return out;
  }, [inbounds, serverNameMap]);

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

  const handleCopySubValue = async (
    text: string,
    key: string,
    label: string,
    inModal = false,
  ) => {
    const ok = await copyText(text);
    if (ok) {
      setErrorState(null);
      setNotice(`已复制 ${label} ✓`);
      if (inModal) {
        setSubModalError(null);
        setSubModalNotice(`已复制 ${label} ✓`);
      }
      setSubCopiedKey(key);
      window.setTimeout(() => {
        setSubCopiedKey((prev) => (prev === key ? null : prev));
      }, 1600);
    } else {
      const err = new Error('浏览器阻止了剪贴板写入，请手动选中链接复制');
      if (inModal) {
        setSubModalNotice(null);
        setSubModalError(err);
      } else {
        setNotice(null);
        setErrorState(err);
      }
    }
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
    setDraft({
      ...EMPTY_USER,
      grants: [],
      extra_links: [],
    });
    setActiveTab('basic');
    setModalError(null);
    setModalSuccess(null);
    setEditOpen(true);
  };

  const openEdit = (u: ProxyUserItem) => {
    setDraft(userToDraft(u));
    setActiveTab('basic');
    setModalError(null);
    setModalSuccess(null);
    setEditOpen(true);
  };

  const openGrantsModal = (u: ProxyUserItem) => {
    setGrantUser(u);
    setGrantDraft([...(u.grants ?? [])]);
    setGrantModalError(null);
  };

  const hasGrant = (
    list: UserGrantRef[],
    inboundId: string,
    virtualId: number | null,
  ): boolean =>
    list.some((g) => g.inbound_id === inboundId && (g.virtual_inbound_id ?? null) === virtualId);

  const toggleGrantInList = (
    list: UserGrantRef[],
    inboundId: string,
    virtualId: number | null,
  ): UserGrantRef[] => {
    const exists = hasGrant(list, inboundId, virtualId);
    return exists
      ? list.filter(
          (g) => !(g.inbound_id === inboundId && (g.virtual_inbound_id ?? null) === virtualId),
        )
      : [...list, { inbound_id: inboundId, virtual_inbound_id: virtualId }];
  };

  const selectAllDraftGrants = () => {
    setDraft((prev) => ({
      ...prev,
      grants: grantableOptions.map((o) => ({
        inbound_id: o.inbound_id,
        virtual_inbound_id: o.virtual_inbound_id,
      })),
    }));
  };

  const clearDraftGrants = () => {
    setDraft((prev) => ({ ...prev, grants: [] }));
  };

  const handleAddExtraLinkItem = (kind: 'link' | 'subscription') => {
    setDraft((prev) => ({
      ...prev,
      extra_links: [
        ...prev.extra_links,
        {
          id: `tmp_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`,
          kind,
          url: '',
          remark: '',
          name_prefix: '',
          enabled: true,
          expires_at: null,
          last_error: '',
        },
      ],
    }));
  };

  const updateExtraLink = (id: string, patch: Partial<UserExtraLinkItem>) => {
    setDraft((prev) => ({
      ...prev,
      extra_links: prev.extra_links.map((item) => (item.id === id ? { ...item, ...patch } : item)),
    }));
  };

  const removeExtraLink = (id: string) => {
    setDraft((prev) => ({
      ...prev,
      extra_links: prev.extra_links.filter((item) => item.id !== id),
    }));
  };

  const handleSaveUser = async () => {
    setModalError(null);
    setModalSuccess(null);
    setErrorState(null);
    setNotice(null);

    const username = (draft.username ?? '').trim();
    if (!username) {
      setActiveTab('basic');
      setModalError(new Error('请填写「用户名」后再保存'));
      return;
    }

    const quotaGb = Number(draft.quota_gb);
    if (!Number.isFinite(quotaGb) || quotaGb < 0) {
      setActiveTab('quota');
      setModalError(new Error('流量上限必须为大于等于 0 的数字'));
      return;
    }

    const rateMbps = Number(draft.rate_limit_mbps);
    if (!Number.isFinite(rateMbps) || rateMbps < 0) {
      setActiveTab('quota');
      setModalError(new Error('带宽限速必须为大于等于 0 的数字'));
      return;
    }

    const normalizedExtraLinks: UserExtraLinkItem[] = [];
    for (const el of draft.extra_links) {
      const cleanUrl = (el.url ?? '').trim();
      if (!cleanUrl) {
        setActiveTab('links');
        setModalError(new Error('存在未填写地址的外部链接，请补充 URL 或删除该条目'));
        return;
      }
      normalizedExtraLinks.push({
        ...el,
        url: cleanUrl,
        remark: (el.remark ?? '').trim(),
        name_prefix: (el.name_prefix ?? '').trim(),
        expires_at: el.expires_at ? `${el.expires_at.slice(0, 10)}T00:00:00Z` : null,
      });
    }

    try {
      await upsertMutation.mutateAsync({
        id: draft.id,
        username,
        status: draft.status,
        quota_bytes: quotaGb > 0 ? Math.round(quotaGb * 1024 ** 3) : 0,
        traffic_reset_day: Math.max(0, Math.min(31, Math.floor(draft.traffic_reset_day || 0))),
        // Send "" on empty so UpdateUser explicitly clears existing expires_at back to permanent.
        expires_at: draft.expires_at ? `${draft.expires_at}T00:00:00Z` : '',
        rate_limit_bps: rateMbps > 0 ? Math.round(rateMbps * 1_000_000) : 0,
        device_limit: Math.max(0, Math.floor(draft.device_limit || 0)),
        remark: (draft.remark ?? '').trim(),
        grants: draft.grants,
        extra_links: normalizedExtraLinks,
      });
      setEditOpen(false);
      setNotice(
        `用户「${username}」已保存（${quotaGb > 0 ? `上限 ${quotaGb} GB` : '不限流量'} · ${draft.grants.length} 个授权入站）并同步节点 / CF KV`,
      );
    } catch (err) {
      setModalError(err);
    }
  };

  const handleSaveGrants = async () => {
    if (!grantUser) return;
    setGrantModalError(null);
    setErrorState(null);
    try {
      await upsertMutation.mutateAsync({ id: grantUser.id, grants: grantDraft });
      setGrantUser(null);
      setNotice(`用户「${grantUser.username}」授权已更新（取消再勾回保留原密钥不断网）`);
    } catch (err) {
      setGrantModalError(err);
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
      const nextUrl =
        res.subscription_url ||
        buildSubUrl({ ...u, subscription_token: res.subscription_token });
      setNotice(`已轮换「${u.username}」的订阅 Token：${nextUrl}`);
      if (subPreviewUser?.id === u.id) {
        setSubPreviewUser({
          ...u,
          subscription_token: res.subscription_token,
          subscription_url: nextUrl,
        });
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleModalRotateCreds = async () => {
    if (!draft.id) return;
    if (
      !window.confirm(
        `确认为用户「${draft.username}」轮换全部授权入站的独立密钥？所有设备需刷新订阅重新连接。`,
      )
    ) {
      return;
    }
    setModalError(null);
    setModalSuccess(null);
    try {
      const res = await rotateCredsMutation.mutateAsync(draft.id);
      setModalSuccess(`已轮换 ${res.rotated} 条入站独立密钥并下发节点与 CF KV`);
    } catch (err) {
      setModalError(err);
    }
  };

  const handleModalRotateSub = async () => {
    if (!draft.id) return;
    if (
      !window.confirm(
        `确认为用户「${draft.username}」重置 32 位订阅 Token？旧订阅链接将立即失效并从 CF KV 移除。`,
      )
    ) {
      return;
    }
    setModalError(null);
    setModalSuccess(null);
    try {
      const res = await rotateSubMutation.mutateAsync(draft.id);
      setModalSuccess(`已重置订阅 Token（${res.subscription_token.slice(0, 8)}...）并同步 CF KV`);
    } catch (err) {
      setModalError(err);
    }
  };

  const handleModalKickUser = async () => {
    if (!draft.id) return;
    setModalError(null);
    setModalSuccess(null);
    try {
      const res = await kickUserMutation.mutateAsync(draft.id);
      setModalSuccess(`已向 ${res.nodes} 个授权节点下发 proxy.user.revoke 强制踢线`);
    } catch (err) {
      setModalError(err);
    }
  };

  const handleModalResetUsage = async () => {
    if (!draft.id) {
      setDraft((prev) => ({ ...prev, used_bytes: 0 }));
      setModalSuccess('本期已用流量已归零');
      return;
    }
    if (!window.confirm(`确认清零用户「${draft.username}」的本期已用流量？`)) {
      return;
    }
    setModalError(null);
    setModalSuccess(null);
    try {
      await resetUsageMutation.mutateAsync(draft.id);
      setDraft((prev) => ({ ...prev, used_bytes: 0 }));
      setModalSuccess('本期已用流量已清零并同步至所有节点');
    } catch (err) {
      setModalError(err);
    }
  };

  const modalTabs: Array<{ key: UserModalTab; label: string }> = [
    { key: 'basic', label: '基础资料' },
    { key: 'quota', label: '流量与限速' },
    { key: 'grants', label: `入站授权${draft.grants.length > 0 ? ` (${draft.grants.length})` : ''}` },
    {
      key: 'links',
      label: `外部链接${draft.extra_links.length > 0 ? ` (${draft.extra_links.length})` : ''}`,
    },
  ];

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
          action={
            <button
              type="button"
              onClick={openNew}
              className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              + 新建用户
            </button>
          }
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
                                    id: u.id,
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
                          onClick={() =>
                            void handleCopySubValue(
                              buildSubUrl(u),
                              `row:${u.id}`,
                              `用户「${u.username}」订阅链接`,
                              false,
                            )
                          }
                          className="px-2 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)]"
                        >
                          {subCopiedKey === `row:${u.id}` ? '已复制 ✓' : '复制订阅链接'}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setSubModalError(null);
                            setSubModalNotice(null);
                            setSubPreviewUser(u);
                          }}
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

      {/* User Create / Edit Modal (.modal-lg, Fixed-Height 4 Tabs — 1:1 Prototype L3041-3197) */}
      <Modal
        open={editOpen}
        size="lg"
        title={draft.id ? `编辑用户 · ${draft.username}` : '新建用户（直接配置流量上限与权限）'}
        subtitle="直接配置流量上限与限速 · 权密分离独立密钥 · 保留原订阅 Token"
        onClose={() => setEditOpen(false)}
        tabs={
          <div className="flex items-center gap-1 overflow-x-auto whitespace-nowrap text-xs -mb-px">
            {modalTabs.map((t) => {
              const active = activeTab === t.key;
              return (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => setActiveTab(t.key)}
                  className={`px-3.5 py-2 border-b-2 transition whitespace-nowrap ${
                    active
                      ? 'border-[var(--primary)] text-[var(--primary)] font-semibold'
                      : 'border-transparent text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                  }`}
                >
                  {t.label}
                </button>
              );
            })}
          </div>
        }
        footerLeft={
          modalError ? (
            <span className="text-[var(--error)] font-medium">
              ⚠️ {modalError instanceof Error ? modalError.message : '操作失败，请查看上方提示'}
            </span>
          ) : modalSuccess ? (
            <span className="text-[var(--success)]">✓ {modalSuccess}</span>
          ) : (
            <span className="text-[11px] text-[var(--muted-foreground)]">
              已选 {draft.grants.length} 个授权入站 · {draft.extra_links.length} 条外部链接
            </span>
          )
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
              disabled={upsertMutation.isPending}
              onClick={() => void handleSaveUser()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              {upsertMutation.isPending && (
                <span className="inline-block w-3.5 h-3.5 rounded-full border-2 border-current border-t-transparent animate-spin" />
              )}
              {upsertMutation.isPending ? '保存并同步中...' : '保存并同步节点 / CF KV'}
            </button>
          </>
        }
      >
        <FeedbackBanner
          error={modalError}
          success={modalSuccess}
          onDismiss={() => {
            setModalError(null);
            setModalSuccess(null);
          }}
        />

        {/* USER TAB 1: BASIC (1:1 Prototype L3060-3090) */}
        {activeTab === 'basic' && (
          <div className="space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[var(--card-border)]">
              <div>
                <div className="text-sm font-semibold">启用账号</div>
                <div className="text-[var(--muted-foreground)] mt-0.5">
                  禁用后立即向所有授权节点下发 revokeUser 踢线。
                </div>
              </div>
              <Switch
                checked={draft.status === 'active'}
                onChange={(next) =>
                  setDraft((prev) => ({ ...prev, status: next ? 'active' : 'disabled' }))
                }
                ariaLabel="启用账号"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">
                  用户名 <span className="text-[var(--error)]">*</span>
                </span>
                <input
                  type="text"
                  value={draft.username}
                  onChange={(e) => {
                    setDraft({ ...draft, username: e.target.value });
                    if (modalError) setModalError(null);
                  }}
                  placeholder="如：alice / yamin"
                  className="w-full px-3 py-2 rounded-xl bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">备注 / 邮箱</span>
                <input
                  type="text"
                  value={draft.remark}
                  onChange={(e) => setDraft({ ...draft, remark: e.target.value })}
                  placeholder="如：家人 iPhone + Mac"
                  className="w-full px-3 py-2 rounded-xl bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                />
              </label>
            </div>

            <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--border)] space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold">代理凭证管理（权密分离 · 按入站独立密钥）</span>
                <span className="px-2 py-0.5 rounded pill-success shrink-0">UUIDv4 + 独立密钥</span>
              </div>
              <div className="text-[var(--muted-foreground)]">
                每个授权入站拥有独立随机密钥，移除某节点授权时保留原凭证不断网，仅删除入站/用户时外键级联清理，不再依赖旧派生公式。
              </div>
              {draft.id ? (
                <div className="flex flex-wrap gap-2 pt-1">
                  <button
                    type="button"
                    disabled={rotateCredsMutation.isPending}
                    onClick={() => void handleModalRotateCreds()}
                    className="px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)] disabled:opacity-50"
                  >
                    {rotateCredsMutation.isPending ? '轮换中...' : '🔄 轮换全部入站密钥'}
                  </button>
                  <button
                    type="button"
                    disabled={rotateSubMutation.isPending}
                    onClick={() => void handleModalRotateSub()}
                    className="px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--warning)] disabled:opacity-50"
                  >
                    {rotateSubMutation.isPending ? '重置中...' : '🔗 重置订阅链接 Token'}
                  </button>
                  <button
                    type="button"
                    disabled={kickUserMutation.isPending}
                    onClick={() => void handleModalKickUser()}
                    className="px-3 py-1.5 rounded-lg border border-[var(--error)] text-[var(--error)] hover:opacity-85 disabled:opacity-50"
                  >
                    {kickUserMutation.isPending ? '踢线中...' : '⚡ 强制踢线'}
                  </button>
                </div>
              ) : (
                <div className="pt-1 text-[11px] text-[var(--primary)]">
                  ✓ 保存创建后将自动为所选授权入站签发独立 CSPRNG 密钥并生成 32 位个人订阅 Token（请前往「入站授权」标签勾选入站）
                </div>
              )}
            </div>
          </div>
        )}

        {/* USER TAB 2: DIRECT QUOTA & RATE LIMITS (1:1 Prototype L3093-3144) */}
        {activeTab === 'quota' && (
          <div className="space-y-4">
            <div className="p-4 rounded-xl soft-primary-box space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold">直接流量上限（无套餐绑定）</span>
                <span className="tabular-nums text-[var(--muted-foreground)]">
                  本期已用：{formatBytes(draft.used_bytes)}
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">流量上限（GB，填 0 为不限）</span>
                  <input
                    type="number"
                    min={0}
                    value={draft.quota_gb}
                    onChange={(e) => setDraft({ ...draft, quota_gb: e.target.value })}
                    className="w-full px-3 py-2 rounded-xl bg-[var(--card)] border border-[var(--border)] tabular-nums text-sm text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">
                    每月流量重置日（1~31，0 为不重置）
                  </span>
                  <NumberInput
                    min={0}
                    max={31}
                    value={draft.traffic_reset_day}
                    onChange={(v) => setDraft({ ...draft, traffic_reset_day: v })}
                    className="w-full px-3 py-2 rounded-xl bg-[var(--card)] border border-[var(--border)] tabular-nums text-sm text-[var(--foreground)]"
                  />
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[var(--muted-foreground)]">快捷上限：</span>
                {(
                  [
                    ['不限', '0'],
                    ['100 GB', '100'],
                    ['300 GB', '300'],
                    ['500 GB', '500'],
                    ['1 TB', '1024'],
                  ] as const
                ).map(([label, val]) => (
                  <button
                    key={label}
                    type="button"
                    onClick={() => setDraft((prev) => ({ ...prev, quota_gb: val }))}
                    className={`px-2 py-1 rounded-md border bg-[var(--card)] transition ${
                      draft.quota_gb === val
                        ? 'border-[var(--primary)] text-[var(--primary)] font-medium'
                        : 'border-[var(--border)] hover:border-[var(--primary)]'
                    }`}
                  >
                    {label}
                  </button>
                ))}
                <span className="mx-1 text-[var(--border)]">|</span>
                <button
                  type="button"
                  onClick={() =>
                    setDraft((prev) => ({
                      ...prev,
                      quota_gb: String((Number(prev.quota_gb) || 0) + 100),
                    }))
                  }
                  className="px-2 py-1 rounded-md pill-success font-medium hover:opacity-85"
                >
                  +100 GB 临时扩容
                </button>
                <button
                  type="button"
                  disabled={resetUsageMutation.isPending}
                  onClick={() => void handleModalResetUsage()}
                  className="px-2 py-1 rounded-md border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
                >
                  {resetUsageMutation.isPending ? '清零中...' : '清零已用'}
                </button>
              </div>
              <div className="text-[var(--muted-foreground)]">
                按北京时间 00:00 月末截断自动重置；跨节点用量每跨过 10% 实时同步防超发。
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">到期时间（留空永久）</span>
                <input
                  type="date"
                  value={draft.expires_at}
                  onChange={(e) => setDraft({ ...draft, expires_at: e.target.value })}
                  className="w-full px-3 py-2 rounded-xl bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">带宽限速（Mbps，0 不限）</span>
                <input
                  type="number"
                  min={0}
                  value={draft.rate_limit_mbps}
                  onChange={(e) => setDraft({ ...draft, rate_limit_mbps: e.target.value })}
                  className="w-full px-3 py-2 rounded-xl bg-[var(--background)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">同时在线 IP 上限（0 不限）</span>
                <NumberInput
                  min={0}
                  value={draft.device_limit}
                  onChange={(v) => setDraft({ ...draft, device_limit: v })}
                  className="w-full px-3 py-2 rounded-xl bg-[var(--background)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                />
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[var(--muted-foreground)]">快捷续期：</span>
              <button
                type="button"
                onClick={() =>
                  setDraft((prev) => ({
                    ...prev,
                    expires_at: addDaysToDateInput(prev.expires_at, 30),
                  }))
                }
                className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)]"
              >
                +30 天
              </button>
              <button
                type="button"
                onClick={() =>
                  setDraft((prev) => ({
                    ...prev,
                    expires_at: addDaysToDateInput(prev.expires_at, 90),
                  }))
                }
                className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)]"
              >
                +90 天
              </button>
              <button
                type="button"
                onClick={() =>
                  setDraft((prev) => ({
                    ...prev,
                    expires_at: addDaysToDateInput(prev.expires_at, 365),
                  }))
                }
                className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)]"
              >
                +1 年
              </button>
              <button
                type="button"
                onClick={() => setDraft((prev) => ({ ...prev, expires_at: '' }))}
                className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)]"
              >
                设为永久
              </button>
            </div>
          </div>
        )}

        {/* USER TAB 3: INBOUND & VIRTUAL INBOUND GRANTS (1:1 Prototype L3147-3170) */}
        {activeTab === 'grants' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold">
                勾选该用户可访问的入站与虚拟入站（支持中文虚拟标签）
              </span>
              <div className="flex items-center gap-3">
                <span className="text-[var(--muted-foreground)] tabular-nums">
                  已选 {draft.grants.length} / {grantableOptions.length}
                </span>
                <button
                  type="button"
                  onClick={selectAllDraftGrants}
                  className="text-[var(--primary)] hover:underline"
                >
                  全选
                </button>
                <button
                  type="button"
                  onClick={clearDraftGrants}
                  className="text-[var(--muted-foreground)] hover:underline"
                >
                  清空
                </button>
              </div>
            </div>

            {grantableOptions.length === 0 ? (
              <div className="p-6 rounded-xl border border-dashed border-[var(--border)] text-center text-[var(--muted-foreground)]">
                暂无可授权入站，请先前往「入站管理」创建物理入站或虚拟入站
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {grantableOptions.map((opt) => {
                  const checked = hasGrant(draft.grants, opt.inbound_id, opt.virtual_inbound_id);
                  return (
                    <label
                      key={opt.key}
                      className={`p-3 rounded-xl border flex items-center gap-2.5 cursor-pointer transition ${
                        checked
                          ? 'border-[var(--primary)] bg-[color-mix(in_srgb,var(--primary)_6%,var(--content))]'
                          : 'border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)]'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          setDraft((prev) => ({
                            ...prev,
                            grants: toggleGrantInList(
                              prev.grants,
                              opt.inbound_id,
                              opt.virtual_inbound_id,
                            ),
                          }))
                        }
                        className="w-4 h-4 accent-[var(--primary)] shrink-0"
                      />
                      <div className="min-w-0">
                        <div className="font-medium truncate">{opt.label}</div>
                        <div className="text-[var(--muted-foreground)] truncate mt-0.5">
                          {opt.meta}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* USER TAB 4: EXTERNAL LINKS (1:1 Prototype L3173-3186 & L6538-6576) */}
        {activeTab === 'links' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="font-semibold">外部聚合链接（自动合并进该用户的订阅节点）</div>
                <div className="text-[var(--muted-foreground)] mt-0.5">
                  同时支持添加<strong>远程外部订阅链接 (https://...)</strong> 与{' '}
                  <strong>单节点分享链接 (vless/anytls/ss://)</strong>，内置 25 段 SSRF 防护与陈旧降级缓存
                </div>
              </div>
              <div className="flex gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => handleAddExtraLinkItem('subscription')}
                  className="px-2.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90"
                >
                  + 添加订阅链接
                </button>
                <button
                  type="button"
                  onClick={() => handleAddExtraLinkItem('link')}
                  className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)] font-medium"
                >
                  + 添加单节点
                </button>
              </div>
            </div>

            {draft.extra_links.length === 0 ? (
              <div className="p-6 rounded-xl border border-dashed border-[var(--border)] text-center text-[var(--muted-foreground)]">
                暂无外部链接，点击右上角可添加远程订阅链接或单节点分享链接
              </div>
            ) : (
              <div className="space-y-2.5">
                {draft.extra_links.map((it) => {
                  const isSub = it.kind === 'subscription';
                  return (
                    <div
                      key={it.id}
                      className="p-3.5 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <select
                            value={it.kind}
                            onChange={(e) =>
                              updateExtraLink(it.id, {
                                kind: e.target.value as 'link' | 'subscription',
                              })
                            }
                            className="px-2 py-1 rounded-lg bg-[var(--card)] border border-[var(--border)] font-medium text-[var(--foreground)]"
                          >
                            <option value="subscription">🌐 远程订阅链接 (https://)</option>
                            <option value="link">🔗 单节点分享链接</option>
                          </select>
                          <span className={`px-2 py-0.5 rounded ${isSub ? 'pill-primary' : 'pill-muted'}`}>
                            {isSub ? '自动拉取聚合' : '单节点直拼'}
                          </span>
                        </div>
                        <div className="flex items-center gap-2.5">
                          <label className="inline-flex items-center gap-1 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={it.enabled}
                              onChange={(e) =>
                                updateExtraLink(it.id, { enabled: e.target.checked })
                              }
                              className="accent-[var(--primary)]"
                            />
                            启用
                          </label>
                          <button
                            type="button"
                            onClick={() => removeExtraLink(it.id)}
                            className="text-[var(--error)] hover:underline"
                          >
                            删除
                          </button>
                        </div>
                      </div>

                      <input
                        type="text"
                        value={it.url}
                        onChange={(e) => updateExtraLink(it.id, { url: e.target.value })}
                        placeholder={
                          isSub
                            ? 'https://example.com/sub/...'
                            : 'vless:// 或 anytls:// 或 ss://...'
                        }
                        className="w-full px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                      />

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        <label className="space-y-1">
                          <span className="text-[var(--muted-foreground)]">
                            {isSub ? '节点名称前缀 (name_prefix)' : '自定义节点备注 (remark)'}
                          </span>
                          <input
                            type="text"
                            value={isSub ? it.name_prefix : it.remark}
                            onChange={(e) =>
                              updateExtraLink(
                                it.id,
                                isSub
                                  ? { name_prefix: e.target.value }
                                  : { remark: e.target.value },
                              )
                            }
                            placeholder={isSub ? '例如 [备用机场]' : '留空沿用链接原名称'}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="text-[var(--muted-foreground)]">
                            到期时间（可选，过期自动剔除）
                          </span>
                          <input
                            type="date"
                            value={it.expires_at ? it.expires_at.slice(0, 10) : ''}
                            onChange={(e) =>
                              updateExtraLink(it.id, {
                                expires_at: e.target.value || null,
                              })
                            }
                            className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
                          />
                        </label>
                      </div>
                      {it.last_error && (
                        <div className="text-[11px] text-[var(--warning)]">
                          上次拉取异常：{it.last_error}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </Modal>

      {/* Grant Count Quick Modal (.modal-md — 1:1 Prototype L3200-3222) */}
      <Modal
        open={Boolean(grantUser)}
        size="md"
        title={`编辑授权入站 · ${grantUser?.username ?? ''}`}
        subtitle="勾选该用户可访问的物理入站与中文虚拟入站 · 保存即按权密分离自动签发/回收独立密钥"
        onClose={() => setGrantUser(null)}
        footer={
          <div className="w-full flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setGrantUser(null)}
              className="px-3.5 py-1.5 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={upsertMutation.isPending}
              onClick={() => void handleSaveGrants()}
              className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              {upsertMutation.isPending ? '保存中...' : '保存授权并下发节点'}
            </button>
          </div>
        }
      >
        <FeedbackBanner error={grantModalError} onDismiss={() => setGrantModalError(null)} />
        <div className="-mx-6 -mt-5 px-5 py-2.5 border-b border-[var(--card-border)] bg-[var(--content)] flex items-center justify-between">
          <span className="font-medium text-[var(--primary)] tabular-nums">
            已选 {grantDraft.length} / {grantableOptions.length} 个入站
          </span>
          <div className="space-x-2.5">
            <button
              type="button"
              onClick={() =>
                setGrantDraft(
                  grantableOptions.map((o) => ({
                    inbound_id: o.inbound_id,
                    virtual_inbound_id: o.virtual_inbound_id,
                  })),
                )
              }
              className="text-[var(--primary)] hover:underline"
            >
              全选
            </button>
            <button
              type="button"
              onClick={() => setGrantDraft([])}
              className="text-[var(--muted-foreground)] hover:underline"
            >
              清空
            </button>
          </div>
        </div>

        <div className="space-y-2.5">
          {grantableOptions.length === 0 ? (
            <EmptyState title="暂无可授权入站" description="请先在入站管理页面创建入站" />
          ) : (
            grantableOptions.map((opt) => {
              const checked = hasGrant(grantDraft, opt.inbound_id, opt.virtual_inbound_id);
              return (
                <label
                  key={opt.key}
                  className="p-3 rounded-xl border border-[var(--border)] bg-[var(--content)] flex items-center justify-between gap-3 cursor-pointer hover:border-[var(--primary)] transition"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setGrantDraft((prev) =>
                          toggleGrantInList(prev, opt.inbound_id, opt.virtual_inbound_id),
                        )
                      }
                      className="w-4 h-4 accent-[var(--primary)] shrink-0"
                    />
                    <div className="min-w-0">
                      <div className="font-medium truncate">{opt.label}</div>
                      <div className="text-[var(--muted-foreground)] mt-0.5 truncate">
                        {opt.meta}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded shrink-0 ${
                      checked ? 'pill-success' : 'pill-muted'
                    }`}
                  >
                    {checked ? '已授权' : '未授权'}
                  </span>
                </label>
              );
            })
          )}
        </div>
      </Modal>

      {/* Online IPs Modal (.modal-sm — 1:1 Prototype L3225-3240) */}
      <Modal
        open={Boolean(ipUser)}
        size="sm"
        title={`在线公网 IP · ${ipUser?.username ?? ''}`}
        subtitle="45 秒活跃窗口 · 超出同时在线 IP 上限时自动拒绝新连接"
        onClose={() => {
          setIpUser(null);
          setIpModalError(null);
        }}
        footer={
          <div className="w-full flex items-center justify-between gap-2">
            <button
              type="button"
              disabled={!ipUser || clearIpsMutation.isPending}
              onClick={() => {
                if (!ipUser) return;
                setIpModalError(null);
                clearIpsMutation.mutate(ipUser.id, {
                  onSuccess: () => {
                    setNotice(`已清除用户「${ipUser.username}」的在线 IP 记录并踢线`);
                    setIpModalError(null);
                    setIpUser(null);
                  },
                  onError: (err) => setIpModalError(err),
                });
              }}
              className="px-3 py-1.5 rounded-lg border border-[var(--error)] text-[var(--error)] font-medium disabled:opacity-50"
            >
              🧹 清除在线 IP 并踢线
            </button>
            <button
              type="button"
              onClick={() => {
                setIpUser(null);
                setIpModalError(null);
              }}
              className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              关闭
            </button>
          </div>
        }
      >
        {ipModalError ? (
          <div className="mb-3">
            <FeedbackBanner error={ipModalError} onDismiss={() => setIpModalError(null)} />
          </div>
        ) : null}
        {onlineIpsQuery.isLoading ? (
          <LoadingBar text="正在查询活跃在线 IP..." />
        ) : onlineIpsQuery.error ? (
          <FeedbackBanner error={onlineIpsQuery.error} />
        ) : modalOnlineIps.length === 0 ? (
          <EmptyState title="当前无活跃在线公网 IP" />
        ) : (
          <div className="space-y-2.5">
            {modalOnlineIps.map((entry, idx) => (
              <div
                key={`${entry.ip}-${entry.node_uuid}-${idx}`}
                className="p-3 rounded-xl bg-[var(--content)] border border-[var(--border)] flex items-center justify-between gap-2"
              >
                <span className="font-mono font-medium">{entry.ip}</span>
                <span className="text-[var(--muted-foreground)] tabular-nums">
                  {entry.node_name || serverNameMap.get(entry.node_uuid) || entry.node_uuid} ·{' '}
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
        onClose={() => {
          setSubPreviewUser(null);
          setSubModalError(null);
          setSubModalNotice(null);
        }}
        footer={
          <div className="w-full flex items-center justify-between gap-2">
            <button
              type="button"
              disabled={!subPreviewUser || rotateSubMutation.isPending}
              onClick={() => subPreviewUser && void handleRotateSubToken(subPreviewUser)}
              className="px-3.5 py-2 rounded-lg border border-[var(--warning)] text-[var(--warning)] font-medium disabled:opacity-50"
            >
              🔄 管理员重置订阅 Token
            </button>
            <button
              type="button"
              onClick={() => {
                setSubPreviewUser(null);
                setSubModalError(null);
                setSubModalNotice(null);
              }}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              完成
            </button>
          </div>
        }
      >
        {subPreviewUser && (
          <div className="space-y-3.5">
            <FeedbackBanner
              error={subModalError}
              success={subModalNotice}
              onDismiss={() => {
                setSubModalError(null);
                setSubModalNotice(null);
              }}
            />
            <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--border)] space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[var(--muted-foreground)]">
                  通用订阅链接（自动识别 8 级客户端 UA）
                </span>
                <a
                  href={buildSubUrl(subPreviewUser)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-2.5 py-1 rounded-lg border border-[var(--primary)] text-[var(--primary)] bg-[var(--card)] font-medium hover:opacity-85"
                >
                  ↗ 新标签页打开订阅落地页
                </a>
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
                  onClick={() =>
                    void handleCopySubValue(
                      buildSubUrl(subPreviewUser),
                      'modal:universal',
                      '通用订阅链接',
                      true,
                    )
                  }
                  className="shrink-0 px-3 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
                >
                  {subCopiedKey === 'modal:universal' ? '已复制 ✓' : '复制订阅链接'}
                </button>
              </div>
            </div>

            <div className="space-y-2">
              <div className="font-semibold">显式 ?target= 一键客户端直链</div>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {(['mihomo', 'sing-box', 'v2ray', 'surge', 'loon', 'stash'] as const).map((t) => {
                  const base = buildSubUrl(subPreviewUser);
                  const targetUrl = `${base}?target=${t}`;
                  const key = `modal:${t}`;
                  const copied = subCopiedKey === key;
                  return (
                    <button
                      key={t}
                      type="button"
                      onClick={() =>
                        void handleCopySubValue(targetUrl, key, `${t} 直链`, true)
                      }
                      className={`p-2.5 rounded-lg border text-left transition ${
                        copied
                          ? 'border-[var(--success)] bg-[var(--card)]'
                          : 'border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)]'
                      }`}
                    >
                      <div className="font-semibold flex items-center justify-between">
                        <span>{t}</span>
                        {copied && <span className="text-[10px] text-[var(--success)]">已复制 ✓</span>}
                      </div>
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
