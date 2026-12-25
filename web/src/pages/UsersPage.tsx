import {
  ArrowRight,
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  Link2,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
  UserX,
  Wifi,
} from 'lucide-react';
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
} from '@/api/endpoints';
import type { ProxyUserItem, UserExtraLinkItem, UserGrantRef } from '@/api/types';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { confirmAction } from '@/components/ui/confirm-dialog';
import { DatePicker } from '@/components/ui/date-picker';
import { EmptyState, FeedbackBanner, LoadingBar } from '@/components/ui/Feedback';
import { Input, Label } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { NumberInput } from '@/components/ui/NumberInput';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';
import { UnderlineTabs } from '@/components/ui/tabs';
import { copyText, formatBytes, formatDateShort, formatDateTime } from '@/lib/format';

const NUMBER_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs font-mono tabular-nums text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70';

type UserModalTab = 'basic' | 'grants' | 'links';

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
      if (inb.source_type === 'external') {
        out.push({
          key: `${inb.id}::phys`,
          inbound_id: inb.id,
          virtual_inbound_id: null,
          label: `${inb.name}（外部入站 · 仅订阅）`,
          meta: `非托管 · ${inb.protocol.toUpperCase()} ${inb.public_host}:${inb.port} · 无服务端权限控制`,
          isVirtual: false,
        });
        continue;
      }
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
      setActiveTab('basic');
      setModalError(new Error('流量上限必须为大于等于 0 的数字'));
      return;
    }

    const rateMbps = Number(draft.rate_limit_mbps);
    if (!Number.isFinite(rateMbps) || rateMbps < 0) {
      setActiveTab('basic');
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
      !(await confirmAction({
        title: '轮换订阅 Token',
        description: `确认为用户「${u.username}」轮换订阅 Token？旧订阅链接将立即失效并从 CF KV 移除（仅管理员后台可执行）。`,
        confirmText: '确认轮换',
      }))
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
      !(await confirmAction({
        title: '轮换全部入站密钥',
        description: `确认为用户「${draft.username}」轮换全部授权入站的独立密钥？所有设备需刷新订阅重新连接。`,
        confirmText: '确认轮换',
      }))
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
      !(await confirmAction({
        title: '重置订阅 Token',
        description: `确认为用户「${draft.username}」重置 32 位订阅 Token？旧订阅链接将立即失效并从 CF KV 移除。`,
        confirmText: '确认重置',
      }))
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
    if (
      !(await confirmAction({
        title: '清零本期已用流量',
        description: `确认清零用户「${draft.username}」的本期已用流量？`,
        confirmText: '确认清零',
      }))
    ) {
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
    { key: 'basic', label: '基础与配额' },
    { key: 'grants', label: `入站授权${draft.grants.length > 0 ? ` (${draft.grants.length})` : ''}` },
    {
      key: 'links',
      label: `外部链接${draft.extra_links.length > 0 ? ` (${draft.extra_links.length})` : ''}`,
    },
  ];

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-foreground">
            用户管理 · 直接配额上限 · 权密分离 · 在线 IP
          </h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            已去掉多余的「套餐」概念，直接在用户维度设置流量上限、重置日、限速、设备 IP 上限与到期时间
          </p>
        </div>
        <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-2 text-xs w-full sm:w-auto">
          <Input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索用户名 / 备注..."
            className="w-full sm:w-48 bg-card"
          />
          <div className="flex items-center gap-2 w-full sm:w-auto">
            <AppSelect
              value={statusFilter}
              onValueChange={setStatusFilter}
              className="flex-1 sm:flex-none sm:w-28"
              options={[
                { value: 'all', label: '全部状态' },
                { value: 'active', label: '仅启用' },
                { value: 'disabled', label: '已禁用' },
                { value: 'expired', label: '已过期' },
              ]}
            />
            <Button onClick={openNew} className="flex-1 sm:flex-none">
              <Plus className="h-3.5 w-3.5" />
              <span>新建用户</span>
            </Button>
          </div>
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
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5 sm:gap-3 text-xs">
        <Card>
          <CardContent className="p-3 sm:p-4">
            <div className="text-muted-foreground truncate">用户总数 / 启用</div>
            <div className="mt-1 text-lg sm:text-xl font-bold tabular-nums truncate">
              {users.length}{' '}
              <span className="text-xs font-normal text-[var(--success)]">/ {activeUsers} 启用</span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3 sm:p-4">
            <div className="text-muted-foreground truncate">当前在线公网 IP</div>
            <div className="mt-1 text-lg sm:text-xl font-bold tabular-nums text-foreground">
              {totalOnlineIps}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3 sm:p-4">
            <div className="text-muted-foreground truncate">本月全员已用流量</div>
            <div className="mt-1 text-lg sm:text-xl font-bold tabular-nums truncate">
              {formatBytes(totalUsedBytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3 sm:p-4">
            <div className="text-muted-foreground truncate">跨节点配额防超发</div>
            <div className="mt-1 text-xs sm:text-sm font-semibold text-[var(--success)] truncate">
              每 10% 实时同步 ✓
            </div>
          </CardContent>
        </Card>
      </div>

      {usersQuery.isLoading ? (
        <LoadingBar text="正在加载用户列表..." />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="暂无代理用户"
          description="点击「新建用户」直接配置流量上限、入站授权与零模板个人订阅"
          action={
            <Button onClick={openNew}>
              <Plus className="h-3.5 w-3.5" />
              <span>新建用户</span>
            </Button>
          }
        />
      ) : (
        <>
          {/* Mobile User Card List */}
          <div className="md:hidden space-y-2.5">
            {filtered.map((u) => {
              const pct =
                u.quota_bytes > 0
                  ? Math.min(100, Math.round((u.used_bytes / u.quota_bytes) * 100))
                  : 0;
              const barColor =
                pct >= 90 ? 'var(--error)' : pct >= 70 ? 'var(--warning)' : 'var(--primary)';
              return (
                <Card
                  key={u.id}
                  className={`p-3.5 space-y-3 ${u.status === 'disabled' ? 'opacity-65' : ''}`}
                >
                  {/* Card Header: Username + Status/Expiry Pills + Enable Switch */}
                  <div className="flex items-start justify-between gap-2.5">
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="font-semibold text-sm text-foreground truncate">
                          {u.username}
                        </span>
                        <Pill
                          variant={
                            u.status === 'active'
                              ? 'success'
                              : u.status === 'expired'
                                ? 'error'
                                : 'muted'
                          }
                        >
                          {u.status === 'active'
                            ? '启用'
                            : u.status === 'expired'
                              ? '已过期'
                              : '已禁用'}
                        </Pill>
                        <Pill variant={u.expires_at ? 'muted' : 'success'}>
                          {u.expires_at ? `到期 ${formatDateShort(u.expires_at)}` : '永久有效'}
                        </Pill>
                      </div>
                      {u.remark && (
                        <div className="text-[11px] text-muted-foreground truncate">{u.remark}</div>
                      )}
                    </div>
                    <div className="shrink-0 pt-0.5">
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
                  </div>

                  {/* Traffic Progress Bar & Limits */}
                  <div className="rounded-lg bg-muted/40 border border-border/70 p-2.5 space-y-1.5">
                    <div className="flex items-center justify-between gap-2 tabular-nums">
                      <span className="font-medium text-foreground">
                        {formatBytes(u.used_bytes)} /{' '}
                        {u.quota_bytes > 0 ? formatBytes(u.quota_bytes) : '不限'}
                      </span>
                      <span className="text-[11px] text-muted-foreground shrink-0">
                        {u.traffic_reset_day > 0 ? `每月${u.traffic_reset_day}日重置` : '不重置'}
                      </span>
                    </div>
                    {u.quota_bytes > 0 ? (
                      <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                        <div
                          className="h-full rounded-full"
                          style={{ width: `${pct}%`, background: barColor }}
                        />
                      </div>
                    ) : (
                      <div className="text-[11px] text-[var(--success)]">无限流量配额</div>
                    )}
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11px] text-muted-foreground tabular-nums">
                      <Pill variant="muted" className="text-[10px]">
                        {u.rate_limit_bps > 0
                          ? `限速 ${Math.round(u.rate_limit_bps / 1_000_000)} Mbps`
                          : '不限速'}
                      </Pill>
                      <Pill variant="muted" className="text-[10px]">
                        {u.device_limit > 0 ? `上限 ${u.device_limit} IP` : '不限 IP'}
                      </Pill>
                      <Pill
                        variant={u.online_ips.length > 0 ? 'primary' : 'muted'}
                        className="text-[10px]"
                      >
                        在线 {u.online_ips.length} IP
                      </Pill>
                    </div>
                  </div>

                  {/* Authorized Inbounds Summary + Quick Sub Copy */}
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="text-muted-foreground tabular-nums">
                      授权入站：<strong className="text-foreground">{u.grants.length} 个</strong>
                      {u.extra_links.length > 0 ? ` · 外部链接 ${u.extra_links.length} 条` : ''}
                    </span>
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={() =>
                        void handleCopySubValue(
                          buildSubUrl(u),
                          `row:${u.id}`,
                          `用户「${u.username}」订阅链接`,
                          false,
                        )
                      }
                    >
                      {subCopiedKey === `row:${u.id}` ? (
                        <Check className="h-3 w-3 text-[var(--success)]" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      <span>{subCopiedKey === `row:${u.id}` ? '已复制' : '复制订阅'}</span>
                    </Button>
                  </div>

                  {/* Footer Action Bar */}
                  <div className="pt-2.5 border-t border-border/70 flex flex-wrap items-center gap-1.5">
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={() => {
                        setSubModalError(null);
                        setSubModalNotice(null);
                        setSubPreviewUser(u);
                      }}
                    >
                      <Link2 className="h-3 w-3" />
                      <span>订阅详情</span>
                    </Button>
                    <Button
                      variant={u.grants.length > 0 ? 'secondary' : 'outline'}
                      size="xs"
                      onClick={() => openGrantsModal(u)}
                    >
                      <Pencil className="h-3 w-3" />
                      <span>授权入站</span>
                    </Button>
                    <Button
                      variant={u.online_ips.length > 0 ? 'secondary' : 'outline'}
                      size="xs"
                      onClick={() => setIpUser(u)}
                    >
                      <Wifi className="h-3 w-3" />
                      <span>在线IP</span>
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={resetUsageMutation.isPending}
                      onClick={() => {
                        void confirmAction({
                          title: '清零本期已用流量',
                          description: `确认清零用户「${u.username}」的本期已用流量？`,
                          confirmText: '确认清零',
                        }).then((ok) => {
                          if (!ok) return;
                          resetUsageMutation.mutate(u.id, {
                            onSuccess: () =>
                              setNotice(`用户「${u.username}」本期已用流量已清零`),
                            onError: (err) => setErrorState(err),
                          });
                        });
                      }}
                    >
                      <RefreshCw className="h-3 w-3" />
                      <span>重置流量</span>
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={kickUserMutation.isPending}
                      onClick={() => {
                        void confirmAction({
                          title: '强制踢下线',
                          description: `确认为用户「${u.username}」向所有授权节点下发强制踢线？`,
                          confirmText: '确认踢线',
                        }).then((ok) => {
                          if (!ok) return;
                          kickUserMutation.mutate(u.id, {
                            onSuccess: (res) =>
                              setNotice(
                                `已向 ${res.nodes} 个授权节点下发「${u.username}」强制踢线`,
                              ),
                            onError: (err) => setErrorState(err),
                          });
                        });
                      }}
                    >
                      <UserX className="h-3 w-3" />
                      <span>踢下线</span>
                    </Button>
                    <Button variant="outline" size="xs" onClick={() => openEdit(u)}>
                      <Pencil className="h-3 w-3" />
                      <span>编辑</span>
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      className="text-destructive hover:text-destructive hover:bg-destructive/10 ml-auto"
                      onClick={() => {
                        void confirmAction({
                          title: '删除用户',
                          description: `确认删除用户「${u.username}」？`,
                          confirmText: '删除',
                        }).then((ok) => {
                          if (!ok) return;
                          deleteMutation.mutate(u.id, {
                            onSuccess: () => setNotice(`用户「${u.username}」已删除`),
                            onError: (err) => setErrorState(err),
                          });
                        });
                      }}
                    >
                      <Trash2 className="h-3 w-3" />
                      <span>删除</span>
                    </Button>
                  </div>
                </Card>
              );
            })}
          </div>

          {/* Desktop User Table */}
          <Card className="hidden md:block overflow-hidden">
          <Table className="min-w-[820px]">
            <TableHeader>
              <TableRow>
                <TableHead className="px-4">用户 / 备注</TableHead>
                <TableHead className="px-4">状态</TableHead>
                <TableHead className="px-4">授权入站（含虚拟入站）</TableHead>
                <TableHead className="px-4">流量用量 / 直接上限</TableHead>
                <TableHead className="px-4">限速 · IP 上限</TableHead>
                <TableHead className="px-4">到期时间</TableHead>
                <TableHead className="px-4">在线 IP</TableHead>
                <TableHead className="px-4 text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((u) => {
                const pct =
                  u.quota_bytes > 0
                    ? Math.min(100, Math.round((u.used_bytes / u.quota_bytes) * 100))
                    : 0;
                const barColor =
                  pct >= 90 ? 'var(--error)' : pct >= 70 ? 'var(--warning)' : 'var(--primary)';
                return (
                  <TableRow key={u.id} className={u.status === 'disabled' ? 'opacity-65' : ''}>
                    <TableCell className="px-4">
                      <div className="font-semibold text-foreground">{u.username}</div>
                      {u.remark && <div className="text-muted-foreground mt-0.5">{u.remark}</div>}
                    </TableCell>
                    <TableCell className="px-4">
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
                        <Pill
                          variant={
                            u.status === 'active'
                              ? 'success'
                              : u.status === 'expired'
                                ? 'error'
                                : 'muted'
                          }
                        >
                          {u.status === 'active'
                            ? '启用'
                            : u.status === 'expired'
                              ? '已过期'
                              : '已禁用'}
                        </Pill>
                      </div>
                    </TableCell>
                    <TableCell className="px-4">
                      <Button
                        variant={u.grants.length > 0 ? 'secondary' : 'outline'}
                        size="xs"
                        onClick={() => openGrantsModal(u)}
                        title="点击编辑授权入站"
                        className="tabular-nums"
                      >
                        <span>{u.grants.length} 个入站</span>
                        <Pencil className="h-3 w-3 text-muted-foreground" />
                      </Button>
                    </TableCell>
                    <TableCell className="px-4 min-w-[160px]">
                      <div className="flex justify-between gap-2 tabular-nums">
                        <span className="font-medium text-foreground">
                          {formatBytes(u.used_bytes)} /{' '}
                          {u.quota_bytes > 0 ? formatBytes(u.quota_bytes) : '不限'}
                        </span>
                        <span className="text-muted-foreground">
                          {u.traffic_reset_day > 0 ? `每月${u.traffic_reset_day}日重置` : '不重置'}
                        </span>
                      </div>
                      {u.quota_bytes > 0 ? (
                        <div className="mt-1.5 h-1.5 rounded-full bg-muted overflow-hidden">
                          <div
                            className="h-full rounded-full"
                            style={{ width: `${pct}%`, background: barColor }}
                          />
                        </div>
                      ) : (
                        <div className="mt-1 text-[11px] text-[var(--success)]">无限流量配额</div>
                      )}
                    </TableCell>
                    <TableCell className="px-4 tabular-nums text-muted-foreground whitespace-nowrap">
                      {u.rate_limit_bps > 0
                        ? `${Math.round(u.rate_limit_bps / 1_000_000)} Mbps`
                        : '不限速'}{' '}
                      · {u.device_limit > 0 ? `${u.device_limit} IP` : '不限 IP'}
                    </TableCell>
                    <TableCell className="px-4 tabular-nums whitespace-nowrap">
                      {u.expires_at ? (
                        formatDateShort(u.expires_at)
                      ) : (
                        <span className="text-[var(--success)]">永久有效</span>
                      )}
                    </TableCell>
                    <TableCell className="px-4">
                      <Button
                        variant={u.online_ips.length > 0 ? 'secondary' : 'outline'}
                        size="xs"
                        onClick={() => setIpUser(u)}
                        className="tabular-nums"
                      >
                        <Wifi className="h-3 w-3" />
                        <span>{u.online_ips.length} 在线</span>
                      </Button>
                    </TableCell>
                    <TableCell className="px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-1">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() =>
                            void handleCopySubValue(
                              buildSubUrl(u),
                              `row:${u.id}`,
                              `用户「${u.username}」订阅链接`,
                              false,
                            )
                          }
                        >
                          {subCopiedKey === `row:${u.id}` ? (
                            <Check className="h-3 w-3 text-[var(--success)]" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                          <span>{subCopiedKey === `row:${u.id}` ? '已复制' : '复制订阅链接'}</span>
                        </Button>
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => {
                            setSubModalError(null);
                            setSubModalNotice(null);
                            setSubPreviewUser(u);
                          }}
                        >
                          <Link2 className="h-3 w-3" />
                          <span>订阅</span>
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={() => openEdit(u)}
                          title="编辑用户"
                          aria-label={`编辑用户 ${u.username}`}
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="text-destructive hover:text-destructive hover:bg-destructive/10"
                          onClick={() => {
                            void confirmAction({
                              title: '删除用户',
                              description: `确认删除用户「${u.username}」？`,
                              confirmText: '删除',
                            }).then((ok) => {
                              if (!ok) return;
                              deleteMutation.mutate(u.id, {
                                onSuccess: () => setNotice(`用户「${u.username}」已删除`),
                                onError: (err) => setErrorState(err),
                              });
                            });
                          }}
                          title="删除用户"
                          aria-label={`删除用户 ${u.username}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </Card>
        </>
      )}

      {/* User Create / Edit Modal (.modal-lg, Fixed-Height 4 Tabs — 1:1 Prototype L3041-3197) */}
      <Modal
        open={editOpen}
        size="lg"
        title={draft.id ? `编辑用户 · ${draft.username}` : '新建用户（直接配置流量上限与权限）'}
        subtitle="直接配置流量上限与限速 · 权密分离独立密钥 · 保留原订阅 Token"
        onClose={() => setEditOpen(false)}
        tabs={
          <UnderlineTabs
            tabs={modalTabs}
            value={activeTab}
            onValueChange={setActiveTab}
          />
        }
        footerLeft={
          modalError ? (
            <span className="text-[var(--error)] font-medium">
              ⚠️ {modalError instanceof Error ? modalError.message : '操作失败，请查看上方提示'}
            </span>
          ) : modalSuccess ? (
            <span className="text-[var(--success)]">✓ {modalSuccess}</span>
          ) : (
            <span className="text-[11px] text-muted-foreground">
              已选 {draft.grants.length} 个授权入站 · {draft.extra_links.length} 条外部链接
            </span>
          )
        }
        footer={
          <>
            <Button variant="outline" onClick={() => setEditOpen(false)}>
              取消
            </Button>
            <Button disabled={upsertMutation.isPending} onClick={() => void handleSaveUser()}>
              {upsertMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              <span>{upsertMutation.isPending ? '保存并同步中...' : '保存并同步节点 / CF KV'}</span>
            </Button>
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

        {/* USER TAB 1: BASIC + QUOTA & LIMITS */}
        {activeTab === 'basic' && (
          <div className="space-y-3.5">
            {/* Section 1: Account Profile */}
            <div className="rounded-xl border border-border bg-card p-4 space-y-3.5">
              <div className="flex items-center justify-between gap-3 pb-3 border-b border-border/70">
                <div>
                  <div className="text-xs font-semibold text-foreground">基础信息</div>
                  <div className="text-[11px] text-muted-foreground mt-0.5">
                    禁用账号后会立即向所有授权节点下发踢线指令
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-xs text-muted-foreground">
                    {draft.status === 'active' ? '已启用' : '已禁用'}
                  </span>
                  <Switch
                    checked={draft.status === 'active'}
                    onChange={(next) =>
                      setDraft((prev) => ({ ...prev, status: next ? 'active' : 'disabled' }))
                    }
                    ariaLabel="启用账号"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div className="space-y-1.5">
                  <Label>
                    用户名 <span className="text-[var(--error)]">*</span>
                  </Label>
                  <Input
                    type="text"
                    value={draft.username}
                    onChange={(e) => {
                      setDraft({ ...draft, username: e.target.value });
                      if (modalError) setModalError(null);
                    }}
                    placeholder="如：alice / zhangsan"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>备注 / 邮箱</Label>
                  <Input
                    type="text"
                    value={draft.remark}
                    onChange={(e) => setDraft({ ...draft, remark: e.target.value })}
                    placeholder="如：家人 iPhone + Mac"
                  />
                </div>
              </div>
            </div>

            {/* Section 2: Quota, Rate Limits & Expiration */}
            <div className="rounded-xl border border-border bg-muted/25 p-4 space-y-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-border/70">
                <div>
                  <div className="text-xs font-semibold text-foreground">流量配额与限速</div>
                  <div className="text-[11px] text-muted-foreground mt-0.5">
                    数值填 0 表示不限 · 按北京时间 00:00 月末截断自动重置
                  </div>
                </div>
                {draft.id && (
                  <div className="flex items-center gap-2">
                    <span className="inline-flex items-center rounded-md border border-border bg-card px-2 py-0.5 text-[11px] tabular-nums text-muted-foreground">
                      本期已用：{formatBytes(draft.used_bytes)}
                    </span>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={resetUsageMutation.isPending}
                      onClick={() => void handleModalResetUsage()}
                    >
                      {resetUsageMutation.isPending ? '清零中...' : '清零已用'}
                    </Button>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="space-y-1.5">
                  <Label>流量上限</Label>
                  <div className="relative">
                    <NumberInput
                      min={0}
                      allowDecimal
                      value={Number(draft.quota_gb) || 0}
                      onChange={(v) => setDraft({ ...draft, quota_gb: String(v) })}
                      className={`${NUMBER_INPUT_CLASS} bg-card pr-9`}
                    />
                    <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-[11px] text-muted-foreground">
                      GB
                    </span>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label>每月重置日</Label>
                  <div className="relative">
                    <NumberInput
                      min={0}
                      max={31}
                      value={draft.traffic_reset_day}
                      onChange={(v) => setDraft({ ...draft, traffic_reset_day: v })}
                      className={`${NUMBER_INPUT_CLASS} bg-card pr-8`}
                    />
                    <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-[11px] text-muted-foreground">
                      日
                    </span>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label>带宽限速</Label>
                  <div className="relative">
                    <NumberInput
                      min={0}
                      value={Number(draft.rate_limit_mbps) || 0}
                      onChange={(v) => setDraft({ ...draft, rate_limit_mbps: String(v) })}
                      className={`${NUMBER_INPUT_CLASS} bg-card pr-12`}
                    />
                    <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-[11px] text-muted-foreground">
                      Mbps
                    </span>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label>在线 IP 上限</Label>
                  <div className="relative">
                    <NumberInput
                      min={0}
                      value={draft.device_limit}
                      onChange={(v) => setDraft({ ...draft, device_limit: v })}
                      className={`${NUMBER_INPUT_CLASS} bg-card pr-8`}
                    />
                    <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-[11px] text-muted-foreground">
                      个
                    </span>
                  </div>
                </div>
              </div>

              <div className="pt-3 border-t border-border/70 flex flex-col sm:flex-row sm:items-end gap-3">
                <div className="space-y-1.5 sm:w-[220px] shrink-0">
                  <Label>到期时间（留空永久）</Label>
                  <DatePicker
                    value={draft.expires_at}
                    onChange={(v) => setDraft({ ...draft, expires_at: v })}
                    placeholder="留空永久"
                    clearable
                    ariaLabel="到期时间"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-1.5 sm:pb-0.5">
                  <span className="text-[11px] text-muted-foreground mr-0.5">快捷续期：</span>
                  {(
                    [
                      ['+30 天', 30],
                      ['+90 天', 90],
                      ['+1 年', 365],
                    ] as const
                  ).map(([label, days]) => (
                    <Button
                      key={label}
                      variant="outline"
                      size="xs"
                      className="bg-card"
                      onClick={() =>
                        setDraft((prev) => ({
                          ...prev,
                          expires_at: addDaysToDateInput(prev.expires_at, days),
                        }))
                      }
                    >
                      {label}
                    </Button>
                  ))}
                  <Button
                    variant="ghost"
                    size="xs"
                    className="text-muted-foreground hover:text-foreground"
                    onClick={() => setDraft((prev) => ({ ...prev, expires_at: '' }))}
                  >
                    设为永久
                  </Button>
                </div>
              </div>
            </div>

            {/* Section 3: Credentials & Security Actions */}
            {draft.id ? (
              <div className="rounded-xl border border-border bg-muted/35 px-4 py-3 flex flex-wrap items-center justify-between gap-2.5">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-foreground">代理凭证与会话</span>
                    <Pill variant="success">权密分离 · 独立密钥</Pill>
                  </div>
                  <div className="text-[11px] text-muted-foreground mt-0.5">
                    按入站独立签发 CSPRNG 密钥，调整授权不断网
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    className="bg-card"
                    disabled={rotateCredsMutation.isPending}
                    onClick={() => void handleModalRotateCreds()}
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    <span>{rotateCredsMutation.isPending ? '轮换中...' : '轮换密钥'}</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    className="bg-card"
                    disabled={rotateSubMutation.isPending}
                    onClick={() => void handleModalRotateSub()}
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    <span>{rotateSubMutation.isPending ? '重置中...' : '重置订阅 Token'}</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    className="bg-card border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
                    disabled={kickUserMutation.isPending}
                    onClick={() => void handleModalKickUser()}
                  >
                    <UserX className="h-3.5 w-3.5" />
                    <span>{kickUserMutation.isPending ? '踢线中...' : '强制踢线'}</span>
                  </Button>
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-border/80 bg-muted/30 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                <span>
                  保存后将自动为所选授权入站签发独立随机密钥，并生成 32 位个人订阅 Token
                </span>
                <button
                  type="button"
                  onClick={() => setActiveTab('grants')}
                  className="inline-flex items-center gap-1 font-medium text-primary hover:underline shrink-0"
                >
                  <span>前往勾选入站授权</span>
                  <ArrowRight className="h-3 w-3" />
                </button>
              </div>
            )}
          </div>
        )}

        {/* USER TAB 3: INBOUND & VIRTUAL INBOUND GRANTS (1:1 Prototype L3147-3170) */}
        {activeTab === 'grants' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-foreground">
                勾选该用户可访问的入站与虚拟入站（支持中文虚拟标签）
              </span>
              <div className="flex items-center gap-2">
                <span className="text-muted-foreground tabular-nums">
                  已选 {draft.grants.length} / {grantableOptions.length}
                </span>
                <Button variant="link" size="xs" onClick={selectAllDraftGrants}>
                  全选
                </Button>
                <Button
                  variant="link"
                  size="xs"
                  className="text-muted-foreground"
                  onClick={clearDraftGrants}
                >
                  清空
                </Button>
              </div>
            </div>

            {grantableOptions.length === 0 ? (
              <div className="p-6 rounded-xl border border-dashed border-border text-center text-muted-foreground">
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
                          ? 'border-primary bg-primary/5'
                          : 'border-border bg-muted/40 hover:border-foreground/30'
                      }`}
                    >
                      <Checkbox
                        checked={checked}
                        onCheckedChange={() =>
                          setDraft((prev) => ({
                            ...prev,
                            grants: toggleGrantInList(
                              prev.grants,
                              opt.inbound_id,
                              opt.virtual_inbound_id,
                            ),
                          }))
                        }
                      />
                      <div className="min-w-0">
                        <div className="font-medium truncate text-foreground">{opt.label}</div>
                        <div className="text-muted-foreground truncate mt-0.5">{opt.meta}</div>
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
                <div className="font-semibold text-foreground">
                  外部聚合链接（自动合并进该用户的订阅节点）
                </div>
                <div className="text-muted-foreground mt-0.5">
                  同时支持添加<strong>远程外部订阅链接 (https://...)</strong> 与{' '}
                  <strong>单节点分享链接 (vless/anytls/ss://)</strong>，内置 25 段 SSRF 防护与陈旧降级缓存
                </div>
              </div>
              <div className="flex flex-wrap gap-1.5 w-full sm:w-auto shrink-0">
                <Button
                  size="sm"
                  className="flex-1 sm:flex-none"
                  onClick={() => handleAddExtraLinkItem('subscription')}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>添加订阅链接</span>
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  className="flex-1 sm:flex-none"
                  onClick={() => handleAddExtraLinkItem('link')}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>添加单节点</span>
                </Button>
              </div>
            </div>

            {draft.extra_links.length === 0 ? (
              <div className="p-6 rounded-xl border border-dashed border-border text-center text-muted-foreground">
                暂无外部链接，点击右上角可添加远程订阅链接或单节点分享链接
              </div>
            ) : (
              <div className="space-y-2.5">
                {draft.extra_links.map((it) => {
                  const isSub = it.kind === 'subscription';
                  return (
                    <div
                      key={it.id}
                      className="p-3.5 rounded-xl border border-border bg-muted/40 space-y-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
                          <AppSelect
                            value={it.kind}
                            onValueChange={(next) =>
                              updateExtraLink(it.id, {
                                kind: next as 'link' | 'subscription',
                              })
                            }
                            className="w-full sm:w-48"
                            options={[
                              { value: 'subscription', label: '远程订阅链接 (https://)' },
                              { value: 'link', label: '单节点分享链接' },
                            ]}
                          />
                          <Pill variant={isSub ? 'primary' : 'muted'}>
                            {isSub ? '自动拉取聚合' : '单节点直拼'}
                          </Pill>
                        </div>
                        <div className="flex items-center gap-2.5">
                          <label className="inline-flex items-center gap-1.5 cursor-pointer text-foreground">
                            <Checkbox
                              checked={it.enabled}
                              onCheckedChange={(next) =>
                                updateExtraLink(it.id, { enabled: next === true })
                              }
                            />
                            <span>启用</span>
                          </label>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="text-destructive hover:text-destructive hover:bg-destructive/10"
                            onClick={() => removeExtraLink(it.id)}
                            title="删除外部链接"
                            aria-label="删除外部链接"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </div>

                      <Input
                        type="text"
                        value={it.url}
                        onChange={(e) => updateExtraLink(it.id, { url: e.target.value })}
                        placeholder={
                          isSub
                            ? 'https://example.com/sub/...'
                            : 'vless:// 或 anytls:// 或 ss://...'
                        }
                        className="bg-card font-mono"
                      />

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        <div className="space-y-1">
                          <Label className="text-muted-foreground font-normal">
                            {isSub ? '节点名称前缀 (name_prefix)' : '自定义节点备注 (remark)'}
                          </Label>
                          <Input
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
                            className="bg-card"
                          />
                        </div>
                        <div className="space-y-1">
                          <Label className="text-muted-foreground font-normal">
                            到期时间（可选，过期自动剔除）
                          </Label>
                          <DatePicker
                            value={it.expires_at ? it.expires_at.slice(0, 10) : ''}
                            onChange={(v) =>
                              updateExtraLink(it.id, {
                                expires_at: v || null,
                              })
                            }
                            placeholder="可选，留空不过期"
                            clearable
                            ariaLabel="外部链接到期时间"
                            className="bg-card"
                          />
                        </div>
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
          <>
            <Button variant="outline" onClick={() => setGrantUser(null)}>
              取消
            </Button>
            <Button disabled={upsertMutation.isPending} onClick={() => void handleSaveGrants()}>
              {upsertMutation.isPending ? '保存中...' : '保存授权并下发节点'}
            </Button>
          </>
        }
      >
        <FeedbackBanner error={grantModalError} onDismiss={() => setGrantModalError(null)} />
        <div className="-mx-4 -mt-3.5 sm:-mx-5 sm:-mt-4 px-4 sm:px-5 py-2.5 border-b border-border bg-muted/50 flex items-center justify-between">
          <span className="font-medium text-foreground tabular-nums">
            已选 {grantDraft.length} / {grantableOptions.length} 个入站
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="link"
              size="xs"
              onClick={() =>
                setGrantDraft(
                  grantableOptions.map((o) => ({
                    inbound_id: o.inbound_id,
                    virtual_inbound_id: o.virtual_inbound_id,
                  })),
                )
              }
            >
              全选
            </Button>
            <Button
              variant="link"
              size="xs"
              className="text-muted-foreground"
              onClick={() => setGrantDraft([])}
            >
              清空
            </Button>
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
                  className={`p-3 rounded-xl border flex items-center justify-between gap-3 cursor-pointer transition ${
                    checked
                      ? 'border-primary bg-primary/5'
                      : 'border-border bg-muted/40 hover:border-foreground/30'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Checkbox
                      checked={checked}
                      onCheckedChange={() =>
                        setGrantDraft((prev) =>
                          toggleGrantInList(prev, opt.inbound_id, opt.virtual_inbound_id),
                        )
                      }
                    />
                    <div className="min-w-0">
                      <div className="font-medium truncate text-foreground">{opt.label}</div>
                      <div className="text-muted-foreground mt-0.5 truncate">{opt.meta}</div>
                    </div>
                  </div>
                  <Pill variant={checked ? 'success' : 'muted'}>
                    {checked ? '已授权' : '未授权'}
                  </Pill>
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
        footerLeft={
          <Button
            variant="outline"
            size="sm"
            className="w-full sm:w-auto border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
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
          >
            <UserX className="h-3.5 w-3.5" />
            <span>清除在线 IP 并踢线</span>
          </Button>
        }
        footer={
          <Button
            onClick={() => {
              setIpUser(null);
              setIpModalError(null);
            }}
          >
            关闭
          </Button>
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
                className="p-3 rounded-xl bg-muted/50 border border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 sm:gap-2"
              >
                <span className="font-mono font-medium text-foreground break-all">{entry.ip}</span>
                <span className="text-[11px] sm:text-xs text-muted-foreground tabular-nums">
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
        footerLeft={
          <Button
            variant="outline"
            className="w-full sm:w-auto border-[var(--warning)]/50 text-[var(--warning)] hover:bg-[var(--warning)]/10 hover:text-[var(--warning)]"
            disabled={!subPreviewUser || rotateSubMutation.isPending}
            onClick={() => subPreviewUser && void handleRotateSubToken(subPreviewUser)}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>管理员重置订阅 Token</span>
          </Button>
        }
        footer={
          <Button
            onClick={() => {
              setSubPreviewUser(null);
              setSubModalError(null);
              setSubModalNotice(null);
            }}
          >
            完成
          </Button>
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
            <div className="p-3.5 rounded-xl bg-muted/50 border border-border space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-muted-foreground">
                  通用订阅链接（自动识别 8 级客户端 UA）
                </span>
                <Button variant="outline" size="xs" asChild>
                  <a
                    href={buildSubUrl(subPreviewUser)}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    <ExternalLink className="h-3 w-3" />
                    <span>新标签页打开订阅落地页</span>
                  </a>
                </Button>
              </div>
              <div className="flex flex-col sm:flex-row sm:items-center gap-2">
                <div className="flex-1 min-w-0 rounded-md border border-input bg-card px-2.5 py-2 font-mono text-[11px] sm:text-xs text-foreground break-all select-all">
                  {buildSubUrl(subPreviewUser)}
                </div>
                <Button
                  className="w-full sm:w-auto shrink-0"
                  onClick={() =>
                    void handleCopySubValue(
                      buildSubUrl(subPreviewUser),
                      'modal:universal',
                      '通用订阅链接',
                      true,
                    )
                  }
                >
                  {subCopiedKey === 'modal:universal' ? (
                    <Check className="h-3.5 w-3.5" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  <span>{subCopiedKey === 'modal:universal' ? '已复制' : '复制订阅链接'}</span>
                </Button>
              </div>
            </div>

            <div className="space-y-2">
              <div className="font-semibold text-foreground">显式 ?target= 一键客户端直链</div>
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
                      onClick={() => void handleCopySubValue(targetUrl, key, `${t} 直链`, true)}
                      className={`p-2.5 rounded-lg border text-left transition ${
                        copied
                          ? 'border-[var(--success)] bg-card shadow-sm'
                          : 'border-border bg-muted/40 hover:border-foreground/30 hover:bg-card'
                      }`}
                    >
                      <div className="font-semibold flex items-center justify-between text-foreground">
                        <span>{t}</span>
                        {copied && (
                          <span className="inline-flex items-center gap-0.5 text-[10px] text-[var(--success)]">
                            <Check className="h-3 w-3" />
                            <span>已复制</span>
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] text-muted-foreground mt-0.5">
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
