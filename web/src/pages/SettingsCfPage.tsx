import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Check,
  Cloud,
  Copy,
  Database,
  ExternalLink,
  Eye,
  Globe,
  KeyRound,
  Link2,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  Route,
  Shield,
  ShieldCheck,
  Trash2,
  Users,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { MultiCombobox, type ComboboxOption } from '@/components/ui/combobox';
import { confirmAction } from '@/components/ui/confirm-dialog';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { Input, Label, SecretInput } from '@/components/ui/input';
import { NumberInput } from '@/components/ui/NumberInput';
import { AppSelect } from '@/components/ui/select';
import { useMe, useSetPasswordEnabledMutation } from '../api/auth';
import {
  useCfCredentials,
  useCfEdgeConfig,
  useDeleteCfCredentialMutation,
  useDeletePasskeyMutation,
  useGenerateProbeUuidMutation,
  usePanelAccessConfig,
  usePasskeys,
  usePollSshQueueNowMutation,
  useProxyUsers,
  usePushSshTotpMutation,
  useRegisterPasskeyMutation,
  useRenamePasskeyMutation,
  useSaveCfEdgeConfigMutation,
  useSyncSubKvMutation,
  useTotpConfirmMutation,
  useTotpDisableMutation,
  useTotpSetupMutation,
  useUpdatePanelAccessConfigMutation,
  useUpsertCfCredentialMutation,
  useVerifyCfCredentialMutation,
  type TOTPSetupResult,
} from '../api/endpoints';
import type { CfCredentialItem, CfEdgeConfig } from '../api/types';
import { EmptyState, FeedbackBanner, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { QrCodeSvg } from '../components/ui/QrCodeSvg';
import { Switch } from '../components/ui/Switch';
import { copyText, formatDateTime } from '../lib/format';

type SettingsTab = 'dns' | 'kv' | 'ssh2fa' | 'security';

const DEFAULT_EDGE: CfEdgeConfig = {
  probe_enabled: true,
  sub_enabled: true,
  sub_mode: 'cf_kv',
  sub_base_url: '',
  sub_path: 's',
  public_kv_account_id: '',
  public_kv_namespace_id: '',
  has_public_kv_token: false,
  probe_push_interval_min: 3,
  probe_admin_uuid: '',
  ssh_kv_account_id: '',
  ssh_kv_namespace_id: '',
  has_ssh_kv_token: false,
  admin_totp_enabled: false,
  has_ssh_totp_secret: false,
  ssh_totp_synced_at: '',
  ssh_poll_interval_sec: 15,
  ssh_poll_max_daily: 0,
  ssh_poll_today_count: 0,
  ssh_poll_last_at: '',
};

const PROBE_INTERVAL_OPTIONS = [
  { value: '1', label: '每 1 分钟（高频 · ~1,488 写/天，超免费额度）' },
  { value: '3', label: '每 3 分钟（~528 写/天 · 占免费额度 53%）' },
  { value: '5', label: '每 5 分钟（推荐 · ~336 写/天 · 34%）' },
  { value: '10', label: '每 10 分钟（省配额 · ~192 写/天 · 19%）' },
  { value: '15', label: '每 15 分钟（~144 写/天 · 14%）' },
  { value: '30', label: '每 30 分钟（极省 · ~96 写/天 · 10%）' },
];

const VALID_TABS: readonly SettingsTab[] = ['dns', 'kv', 'ssh2fa', 'security'];

const SSH_POLL_INTERVAL_OPTIONS = [
  { value: '0', label: '停用自动轮询（仅手动拉取）' },
  { value: '12', label: '每 12 秒（极速响应，~7,200 次/天）' },
  { value: '15', label: '每 15 秒（默认推荐，~5,760 次/天）' },
  { value: '30', label: '每 30 秒（省配额，~2,880 次/天）' },
  { value: '60', label: '每 60 秒（低频，~1,440 次/天）' },
  { value: '120', label: '每 120 秒（~720 次/天）' },
  { value: '300', label: '每 300 秒（~288 次/天）' },
];

export function SettingsCfPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialTabParam = searchParams.get('tab') as SettingsTab | null;
  const [tab, setTabState] = useState<SettingsTab>(
    initialTabParam && VALID_TABS.includes(initialTabParam) ? initialTabParam : 'dns',
  );

  useEffect(() => {
    const param = searchParams.get('tab') as SettingsTab | null;
    if (param && VALID_TABS.includes(param) && param !== tab) {
      setTabState(param);
    }
  }, [searchParams, tab]);

  const setTab = (next: SettingsTab) => {
    setTabState(next);
    const nextParams = new URLSearchParams(searchParams);
    nextParams.set('tab', next);
    setSearchParams(nextParams, { replace: true });
  };
  const [credOpen, setCredOpen] = useState(false);
  const [showManualCredIds, setShowManualCredIds] = useState(false);
  const [credDraft, setCredDraft] = useState<{
    id?: string;
    name: string;
    root_domain: string;
    zone_id: string;
    account_id: string;
    api_token: string;
  }>({ name: '', root_domain: '', zone_id: '', account_id: '', api_token: '' });

  const [edgeDraft, setEdgeDraft] = useState<CfEdgeConfig | null>(null);
  const [pubKvToken, setPubKvToken] = useState('');
  const [sshKvToken, setSshKvToken] = useState('');
  const [subPreviewOpen, setSubPreviewOpen] = useState(false);
  const [previewUserId, setPreviewUserId] = useState<string>('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [modalCopyErr, setModalCopyErr] = useState<string | null>(null);

  // Admin 2FA & Passkey state
  const [adminTotpSetup, setAdminTotpSetup] = useState<TOTPSetupResult | null>(null);
  const [adminTotpCode, setAdminTotpCode] = useState('');
  const [disableTotpCode, setDisableTotpCode] = useState('');
  const [newPasskeyName, setNewPasskeyName] = useState('');
  const [renamingPasskeyId, setRenamingPasskeyId] = useState<string | null>(null);
  const [renamingPasskeyVal, setRenamingPasskeyVal] = useState('');

  // Panel access control draft
  const [panelAccessDraft, setPanelAccessDraft] = useState<{
    block_public_panel: boolean;
    admin_proxy_only: boolean;
    admin_proxy_user_ids: string[];
    panel_host_override: string;
  } | null>(null);

  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const meQuery = useMe(true);
  const credsQuery = useCfCredentials();
  const edgeQuery = useCfEdgeConfig();
  const panelAccessQuery = usePanelAccessConfig();
  const passkeysQuery = usePasskeys();
  const proxyUsersQuery = useProxyUsers();

  const upsertCredMutation = useUpsertCfCredentialMutation();
  const verifyCredMutation = useVerifyCfCredentialMutation();
  const deleteCredMutation = useDeleteCfCredentialMutation();
  const saveEdgeMutation = useSaveCfEdgeConfigMutation();
  const genProbeUuidMutation = useGenerateProbeUuidMutation();
  const syncSubKvMutation = useSyncSubKvMutation();
  const pushSshTotpMutation = usePushSshTotpMutation();
  const pollSshNowMutation = usePollSshQueueNowMutation();
  const updatePanelAccessMutation = useUpdatePanelAccessConfigMutation();
  const registerPasskeyMutation = useRegisterPasskeyMutation();
  const renamePasskeyMutation = useRenamePasskeyMutation();
  const deletePasskeyMutation = useDeletePasskeyMutation();
  const setPasswordEnabledMutation = useSetPasswordEnabledMutation();
  const totpSetupMutation = useTotpSetupMutation();
  const totpConfirmMutation = useTotpConfirmMutation();
  const totpDisableMutation = useTotpDisableMutation();

  const creds = useMemo(() => credsQuery.data ?? [], [credsQuery.data]);
  const edge = edgeDraft ?? edgeQuery.data ?? DEFAULT_EDGE;
  const panelAccess = panelAccessQuery.data;
  const effectivePanelAccess = panelAccessDraft ?? {
    block_public_panel: panelAccess?.block_public_panel ?? false,
    admin_proxy_only: panelAccess?.admin_proxy_only ?? false,
    admin_proxy_user_ids: panelAccess?.admin_proxy_user_ids ?? [],
    panel_host_override: panelAccess?.panel_host_override ?? '',
  };
  const passkeys = passkeysQuery.data ?? [];
  const allProxyUsers = useMemo(() => proxyUsersQuery.data ?? [], [proxyUsersQuery.data]);
  const proxyUserOptions = useMemo<ComboboxOption[]>(
    () =>
      allProxyUsers.map((u) => ({
        value: u.id,
        label: u.username,
        description: u.status === 'active' ? '正常' : u.status,
      })),
    [allProxyUsers],
  );
  const proxyUsers = useMemo(
    () => allProxyUsers.filter((u) => Boolean(u.subscription_token)),
    [allProxyUsers],
  );

  const sshPollInterval = edge.ssh_poll_interval_sec ?? 15;
  const sshPollMaxDaily = edge.ssh_poll_max_daily ?? 0;
  const estimatedDailySshPolls = useMemo(() => {
    if (sshPollInterval <= 0) return 0;
    const raw = Math.floor(86400 / sshPollInterval);
    return sshPollMaxDaily > 0 ? Math.min(raw, sshPollMaxDaily) : raw;
  }, [sshPollInterval, sshPollMaxDaily]);

  const estimatedDailyProbeWrites = useMemo(() => {
    if (!edge.probe_enabled) return 0;
    const interval = Math.max(1, edge.probe_push_interval_min || 3);
    return Math.floor(1440 / interval) + 48; // probe:live + probe:history (30m)
  }, [edge.probe_enabled, edge.probe_push_interval_min]);

  const adminTotpEnabled = Boolean(
    meQuery.data?.admin?.totp_enabled ?? edge.admin_totp_enabled ?? false,
  );

  const handleSavePanelAccess = async () => {
    setErrorState(null);
    setNotice(null);
    if (
      effectivePanelAccess.admin_proxy_only &&
      effectivePanelAccess.admin_proxy_user_ids.length === 0
    ) {
      setErrorState(new Error('开启「仅允许管理员代理用户访问面板」时，请至少选择 1 位代理用户'));
      return;
    }
    const turningOnPublicBlock =
      effectivePanelAccess.block_public_panel && !(panelAccess?.block_public_panel ?? false);
    if (turningOnPublicBlock) {
      const ok = await confirmAction({
        title: '确认关闭面板公网直连访问？',
        description: panelAccess?.firewall_enforced
          ? `关闭后将由宿主节点「${panelAccess.panel_host_node_name || '本机'}」内核防火墙 (nftables) 直接静默丢弃（DROP）公网访问面板端口的数据包（扫描端口无响应、无 403 暴露），仅放行本机回环与已纳管代理节点出口 IP。请确保你已连接代理，或已配置 Telegram 机器人（发送 /panel 可随时永久恢复公网访问）。`
          : '关闭后，外部公网 IP 直连面板端口将全部被拒绝，仅允许通过代理节点出口、本机回环或已纳管节点访问。请确保你已连接代理，或已配置 Telegram 机器人（可通过 /panel 一键永久恢复公网访问）。',
        confirmText: '确认关闭公网访问',
      });
      if (!ok) return;
    }
    try {
      await updatePanelAccessMutation.mutateAsync({
        block_public_panel: effectivePanelAccess.block_public_panel,
        admin_proxy_only: effectivePanelAccess.admin_proxy_only,
        admin_proxy_user_ids: effectivePanelAccess.admin_proxy_user_ids,
        panel_host_override: effectivePanelAccess.panel_host_override.trim(),
      });
      setPanelAccessDraft(null);
      setNotice('面板访问安全策略已保存并同步下发至全部代理节点 ✓');
    } catch (err) {
      setErrorState(err);
    }
  };

  const selectedPreviewUser = useMemo(() => {
    if (proxyUsers.length === 0) return null;
    return (
      proxyUsers.find((u) => u.id === previewUserId) ??
      proxyUsers.find((u) => u.status === 'active') ??
      proxyUsers[0] ??
      null
    );
  }, [proxyUsers, previewUserId]);

  const cleanBase = (edge.sub_base_url || window.location.origin).replace(/\/+$/, '');
  const cleanPrefix = (edge.sub_path || 's').replace(/^\/+|\/+$/g, '') || 's';
  const adminUuidClean = (edge.probe_admin_uuid ?? '').trim();

  const handleCopy = async (text: string, key: string, label: string, inModal = false) => {
    const ok = await copyText(text);
    if (ok) {
      setErrorState(null);
      setModalCopyErr(null);
      setNotice(`已复制 ${label} ✓`);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1600);
    } else {
      const msg = '浏览器阻止了剪贴板写入，请直接选中文本手动复制';
      if (inModal) {
        setModalCopyErr(msg);
      } else {
        setNotice(null);
        setErrorState(new Error(msg));
      }
    }
  };

  const openNewCred = () => {
    setCredDraft({ name: '', root_domain: '', zone_id: '', account_id: '', api_token: '' });
    setShowManualCredIds(false);
    setCredOpen(true);
  };

  const openEditCred = (c: CfCredentialItem) => {
    setCredDraft({
      id: c.id,
      name: c.name,
      root_domain: c.root_domain,
      zone_id: c.zone_id,
      account_id: c.account_id,
      api_token: '',
    });
    setShowManualCredIds(false);
    setCredOpen(true);
  };

  const handleSaveCred = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      await upsertCredMutation.mutateAsync({
        id: credDraft.id,
        name: credDraft.name.trim(),
        root_domain: credDraft.root_domain.trim(),
        zone_id: showManualCredIds ? credDraft.zone_id.trim() : '',
        account_id: showManualCredIds ? credDraft.account_id.trim() || undefined : undefined,
        api_token: credDraft.api_token.trim() || undefined,
      });
      setCredOpen(false);
      setNotice(`CF DNS 凭证「${credDraft.name}」已保存并自动识别 Zone ID（密文仅存主控库）`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveEdge = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      await saveEdgeMutation.mutateAsync({
        ...edge,
        ...(pubKvToken.trim() ? { public_kv_token: pubKvToken.trim() } : {}),
        ...(sshKvToken.trim() ? { ssh_kv_token: sshKvToken.trim() } : {}),
      });
      setPubKvToken('');
      setSshKvToken('');
      setEdgeDraft(null);
      setNotice('Cloudflare 边缘 KV 与订阅分发配置已保存');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleGenerateProbeUuid = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      const updated = await genProbeUuidMutation.mutateAsync();
      setEdgeDraft(null);
      setNotice(`已由服务端生成并持久化管理探针路径 UUID：/${updated.probe_admin_uuid}`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSyncAllSubsKv = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      const res = await syncSubKvMutation.mutateAsync(undefined);
      setNotice(`已将全部活跃用户订阅同步至 Cloudflare PUBLIC_KV（本次推送 ${res.pushed_count ?? 0} 条）`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handlePushExistingSshTotp = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      await pushSshTotpMutation.mutateAsync();
      setNotice('已将管理员 TOTP 2FA 密钥同步至独立隔离 SSH_SECRET_KV ✓');
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'dns', label: 'CF DNS 凭证池 (Zone:DNS)', badge: String(creds.length) },
          { key: 'kv', label: '公开 KV (订阅 & 探针墙)' },
          { key: 'ssh2fa', label: 'SSH 2FA 隔离 KV' },
          { key: 'security', label: '访问与账号安全' },
        ]}
        active={tab}
        onChange={setTab}
      />

      <FeedbackBanner
        error={errorState || credsQuery.error || edgeQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: CF DNS Credentials Pool (Strict 5-Col Table on md+, Mobile Cards on <md) */}
      {tab === 'dns' && (
        <Card className="overflow-hidden">
          <div className="px-4 sm:px-5 py-3.5 sm:py-4 border-b border-border flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold flex items-center gap-1.5">
                <Cloud className="h-4 w-4 text-muted-foreground shrink-0" />
                <span>Cloudflare DNS 凭证池（按根域名管理 · 全局三处复用）</span>
              </h2>
              <p className="text-xs text-muted-foreground mt-0.5 leading-relaxed">
                仅需最小权限 <code className="font-mono">Zone:DNS:Edit</code>
                ；AES-256-GCM 密文只存在主控库，<strong>绝不下发到任何 VPS 节点</strong>
              </p>
            </div>
            <Button onClick={openNewCred} className="self-start sm:self-auto shrink-0">
              <Plus className="h-3.5 w-3.5" />
              <span>新增 CF DNS 凭证</span>
            </Button>
          </div>
          {creds.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="暂无 CF DNS 凭证"
                description="添加后可为 Root 通配符证书、自动 DDNS 与伪装站复用"
              />
            </div>
          ) : (
            <>
              <div className="hidden md:block">
                <Table className="min-w-[680px]">
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="px-4">凭证名称 / 根域名</TableHead>
                      <TableHead className="px-4">Zone ID</TableHead>
                      <TableHead className="px-4">API Token（脱敏）</TableHead>
                      <TableHead className="px-4">权限校验</TableHead>
                      <TableHead className="px-4 text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {creds.map((c) => (
                      <TableRow key={c.id}>
                        <TableCell className="px-4 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <span className="font-medium">{c.name}</span>
                          </div>
                          <div className="font-mono text-[11px] text-muted-foreground mt-0.5">
                            {c.root_domain}
                          </div>
                        </TableCell>
                        <TableCell className="px-4 font-mono text-muted-foreground whitespace-nowrap">
                          {c.zone_id}
                        </TableCell>
                        <TableCell className="px-4 font-mono whitespace-nowrap">
                          {c.token_masked}
                        </TableCell>
                        <TableCell className="px-4 whitespace-nowrap">
                          <Pill
                            variant={
                              c.status === 'ok' ? 'success' : c.status === 'failed' ? 'error' : 'muted'
                            }
                            className="gap-1"
                          >
                            {c.status === 'ok' && <Check className="h-3 w-3" />}
                            {c.status === 'ok'
                              ? '校验通过'
                              : c.status === 'failed'
                                ? '校验失败'
                                : '未校验'}
                          </Pill>
                        </TableCell>
                        <TableCell className="px-4 text-right whitespace-nowrap space-x-1.5">
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={verifyCredMutation.isPending}
                            onClick={() =>
                              verifyCredMutation.mutate(c.id, {
                                onSuccess: (res) => {
                                  if (res.valid || res.ok) {
                                    setErrorState(null);
                                    setNotice(`凭证「${c.name}」Zone:DNS:Edit 权限校验通过`);
                                  } else {
                                    setNotice(null);
                                    setErrorState(
                                      new Error(
                                        `凭证「${c.name}」权限校验失败：${res.message || res.status || 'Token 无效或缺少 Zone:DNS:Edit 权限'}`,
                                      ),
                                    );
                                  }
                                },
                                onError: (err) => setErrorState(err),
                              })
                            }
                          >
                            测试连接
                          </Button>
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => openEditCred(c)}
                          >
                            <Pencil className="h-3 w-3" />
                            <span>编辑</span>
                          </Button>
                          <Button
                            variant="ghost"
                            size="xs"
                            onClick={() => {
                              void confirmAction({
                                title: '删除 CF 凭证',
                                description: `确认删除凭证「${c.name}」？`,
                                confirmText: '删除',
                              }).then((ok) => {
                                if (!ok) return;
                                deleteCredMutation.mutate(c.id, {
                                  onSuccess: () => setNotice(`凭证「${c.name}」已删除`),
                                  onError: (err) => setErrorState(err),
                                });
                              });
                            }}
                            className="text-destructive hover:text-destructive hover:bg-destructive/10"
                          >
                            <Trash2 className="h-3 w-3" />
                            <span>删除</span>
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              {/* Mobile Credential Cards */}
              <div className="md:hidden space-y-2.5 p-3 bg-muted/20">
                {creds.map((c) => (
                  <div
                    key={c.id}
                    className="rounded-xl border border-border bg-card p-3.5 shadow-sm space-y-2.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 space-y-0.5">
                        <div className="font-semibold text-sm text-foreground truncate">
                          {c.name}
                        </div>
                        <div className="font-mono text-[11px] text-muted-foreground break-all">
                          {c.root_domain}
                        </div>
                      </div>
                      <Pill
                        variant={
                          c.status === 'ok' ? 'success' : c.status === 'failed' ? 'error' : 'muted'
                        }
                        className="gap-1 shrink-0"
                      >
                        {c.status === 'ok' && <Check className="h-3 w-3" />}
                        {c.status === 'ok'
                          ? '校验通过'
                          : c.status === 'failed'
                            ? '校验失败'
                            : '未校验'}
                      </Pill>
                    </div>

                    <div className="grid grid-cols-1 gap-1.5 rounded-lg bg-muted/40 border border-border/70 px-2.5 py-2 text-[11px]">
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-muted-foreground shrink-0">Zone ID</span>
                        <span className="font-mono text-foreground text-right break-all">
                          {c.zone_id || '--'}
                        </span>
                      </div>
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-muted-foreground shrink-0">Account ID</span>
                        <span className="font-mono text-foreground text-right break-all">
                          {c.account_id || '--'}
                        </span>
                      </div>
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-muted-foreground shrink-0">API Token</span>
                        <span className="font-mono text-foreground text-right break-all">
                          {c.token_masked}
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-end gap-1.5 pt-2 border-t border-border/60">
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={verifyCredMutation.isPending}
                        onClick={() =>
                          verifyCredMutation.mutate(c.id, {
                            onSuccess: (res) => {
                              if (res.valid || res.ok) {
                                setErrorState(null);
                                setNotice(`凭证「${c.name}」Zone:DNS:Edit 权限校验通过`);
                              } else {
                                setNotice(null);
                                setErrorState(
                                  new Error(
                                    `凭证「${c.name}」权限校验失败：${res.message || res.status || 'Token 无效或缺少 Zone:DNS:Edit 权限'}`,
                                  ),
                                );
                              }
                            },
                            onError: (err) => setErrorState(err),
                          })
                        }
                      >
                        测试连接
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => openEditCred(c)}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                        <span>编辑</span>
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          void confirmAction({
                            title: '删除 CF 凭证',
                            description: `确认删除凭证「${c.name}」？`,
                            confirmText: '删除',
                          }).then((ok) => {
                            if (!ok) return;
                            deleteCredMutation.mutate(c.id, {
                              onSuccess: () => setNotice(`凭证「${c.name}」已删除`),
                              onError: (err) => setErrorState(err),
                            });
                          });
                        }}
                        className="text-destructive hover:text-destructive hover:bg-destructive/10"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>删除</span>
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </Card>
      )}

      {/* TAB 2: Public KV (Probe & Subscription Switches + Credentials + Previews) */}
      {tab === 'kv' && (
        <div className="space-y-4">
          {/* Top Row: Two independent feature switch cards */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Feature 1: Public Probe Wall Switch */}
            <Card className="p-4 sm:p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3.5">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <div
                      className={`h-8 w-8 rounded-lg flex items-center justify-center shrink-0 border ${
                        edge.probe_enabled
                          ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-600 dark:text-emerald-400'
                          : 'bg-muted border-border text-muted-foreground'
                      }`}
                    >
                      <Activity className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <h3 className="text-sm font-semibold">公开探针墙推送</h3>
                        <Pill variant={edge.probe_enabled ? 'success' : 'muted'}>
                          {edge.probe_enabled ? '推送已开启' : '已停用 · 0 写入'}
                        </Pill>
                      </div>
                      <p className="text-muted-foreground mt-0.5 leading-relaxed">
                        定期将脱敏节点状态与历史曲线写入 <code className="font-mono">probe:*</code>；关闭后完全停止探针 KV 写入
                      </p>
                    </div>
                  </div>
                  <Switch
                    checked={edge.probe_enabled}
                    onChange={(next) => setEdgeDraft({ ...edge, probe_enabled: next })}
                    ariaLabel="切换公开探针墙推送开关"
                  />
                </div>

                <div className={`space-y-1.5 ${edge.probe_enabled ? '' : 'opacity-55'}`}>
                  <Label className="text-muted-foreground">探针快照推送间隔</Label>
                  <AppSelect
                    value={String(edge.probe_push_interval_min)}
                    disabled={!edge.probe_enabled}
                    onValueChange={(v) =>
                      setEdgeDraft({ ...edge, probe_push_interval_min: Number(v) })
                    }
                    ariaLabel="探针快照推送间隔"
                    options={PROBE_INTERVAL_OPTIONS}
                  />
                </div>
              </div>

              <div className="rounded-lg border border-border bg-muted/35 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <span className="text-muted-foreground">预估每日 KV 写入（免费额度 1,000/天）</span>
                <span
                  className={`font-mono font-semibold tabular-nums ${
                    estimatedDailyProbeWrites === 0
                      ? 'text-muted-foreground'
                      : estimatedDailyProbeWrites <= 400
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : estimatedDailyProbeWrites <= 700
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-destructive'
                  }`}
                >
                  {estimatedDailyProbeWrites === 0
                    ? '0 次/天（已暂停）'
                    : `~${estimatedDailyProbeWrites} 次/天（${Math.round((estimatedDailyProbeWrites / 1000) * 100)}%）`}
                </span>
              </div>
            </Card>

            {/* Feature 2: Subscription Distribution Switch */}
            <Card className="p-4 sm:p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3.5">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <div
                      className={`h-8 w-8 rounded-lg flex items-center justify-center shrink-0 border ${
                        edge.sub_enabled
                          ? 'bg-primary/10 border-primary/25 text-primary'
                          : 'bg-muted border-border text-muted-foreground'
                      }`}
                    >
                      <Link2 className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <h3 className="text-sm font-semibold">订阅分发服务</h3>
                        <Pill variant={edge.sub_enabled ? 'primary' : 'muted'}>
                          {edge.sub_enabled ? '分发已开启' : '已停用'}
                        </Pill>
                      </div>
                      <p className="text-muted-foreground mt-0.5 leading-relaxed">
                        控制用户订阅的 CF KV 边缘同步与面板直出接口；关闭后停止同步且直出返回 404
                      </p>
                    </div>
                  </div>
                  <Switch
                    checked={edge.sub_enabled}
                    onChange={(next) => setEdgeDraft({ ...edge, sub_enabled: next })}
                    ariaLabel="切换订阅分发开关"
                  />
                </div>

                <div
                  className={`grid grid-cols-1 sm:grid-cols-3 gap-2.5 ${
                    edge.sub_enabled ? '' : 'opacity-55'
                  }`}
                >
                  <div className="sm:col-span-2 space-y-1.5">
                    <Label className="text-muted-foreground">分发模式</Label>
                    <AppSelect
                      value={edge.sub_mode}
                      disabled={!edge.sub_enabled}
                      onValueChange={(v) =>
                        setEdgeDraft({ ...edge, sub_mode: v as 'panel' | 'cf_kv' })
                      }
                      ariaLabel="订阅分发模式"
                      options={[
                        { value: 'cf_kv', label: 'Cloudflare KV 边缘直出' },
                        { value: 'panel', label: '主控面板本机直出' },
                      ]}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label className="text-muted-foreground">路径前缀</Label>
                    <Input
                      type="text"
                      disabled={!edge.sub_enabled}
                      value={edge.sub_path}
                      onChange={(e) => setEdgeDraft({ ...edge, sub_path: e.target.value })}
                      placeholder="s"
                      className="font-mono"
                    />
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-border/70">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setSubPreviewOpen(true)}
                >
                  <Eye className="h-3.5 w-3.5" />
                  <span>预览订阅落地页</span>
                </Button>
                {edge.sub_enabled && edge.sub_mode === 'cf_kv' && (
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={syncSubKvMutation.isPending}
                    onClick={() => void handleSyncAllSubsKv()}
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${syncSubKvMutation.isPending ? 'animate-spin' : ''}`}
                    />
                    <span>{syncSubKvMutation.isPending ? '推送中...' : '立即推送订阅到 KV'}</span>
                  </Button>
                )}
              </div>
            </Card>
          </div>

          {/* Middle Card: Public KV Credentials & Domain */}
          <Card className="p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold flex items-center gap-1.5">
                  <Database className="h-4 w-4 text-muted-foreground shrink-0" />
                  <span>Cloudflare PUBLIC_KV 凭证与访问域名</span>
                </h3>
                <p className="text-muted-foreground mt-0.5 leading-relaxed">
                  最小权限：<code className="font-mono break-all">Account:Workers KV Storage:Edit</code> · 仅存放公开探针与订阅缓存
                </p>
              </div>
              <Pill variant={edge.has_public_kv_token ? 'success' : 'muted'} className="shrink-0">
                {edge.has_public_kv_token ? 'PUBLIC_KV 已连接' : '未配置 Token'}
              </Pill>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <div className="space-y-1.5">
                <Label className="text-muted-foreground">
                  CF Account ID（留空可由 Token 自动获取）
                </Label>
                <Input
                  type="text"
                  value={edge.public_kv_account_id}
                  onChange={(e) => setEdgeDraft({ ...edge, public_kv_account_id: e.target.value })}
                  placeholder="dash.cloudflare.com/<32位ID>"
                  className="font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-muted-foreground">公开 KV Namespace ID</Label>
                <Input
                  type="text"
                  value={edge.public_kv_namespace_id}
                  onChange={(e) =>
                    setEdgeDraft({ ...edge, public_kv_namespace_id: e.target.value })
                  }
                  placeholder="lite-next-public-kv 的 Namespace ID"
                  className="font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Label className="text-muted-foreground">PUBLIC_KV API Token</Label>
                  {edge.has_public_kv_token && (
                    <span className="text-[11px] font-mono text-emerald-600 dark:text-emerald-400">
                      已配置 {edge.public_kv_token_masked || '(已加密)'}
                    </span>
                  )}
                </div>
                <SecretInput
                  value={pubKvToken}
                  onChange={(e) => setPubKvToken(e.target.value)}
                  placeholder={
                    edge.has_public_kv_token ? '留空保持不变' : '粘贴 Workers KV Storage:Edit Token'
                  }
                  className="font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-muted-foreground">
                  公开基础地址（CF Worker 域名或面板地址）
                </Label>
                <Input
                  type="text"
                  value={edge.sub_base_url}
                  onChange={(e) => setEdgeDraft({ ...edge, sub_base_url: e.target.value })}
                  placeholder="https://status.example.com"
                  className="font-mono"
                />
              </div>
              <div className="sm:col-span-2 space-y-1.5">
                <Label className="text-muted-foreground">
                  管理探针页 UUID 路径（访问此路径才展示 SSH 敲门按钮；根路径{' '}
                  <code className="font-mono">/</code> 绝不展示）
                </Label>
                <div className="flex flex-col sm:flex-row gap-2">
                  <Input
                    type="text"
                    value={edge.probe_admin_uuid}
                    onChange={(e) => setEdgeDraft({ ...edge, probe_admin_uuid: e.target.value })}
                    placeholder="输入或生成随机 UUID"
                    className="flex-1 font-mono"
                  />
                  <Button
                    variant="outline"
                    disabled={genProbeUuidMutation.isPending}
                    onClick={() => void handleGenerateProbeUuid()}
                    className="shrink-0 w-full sm:w-auto"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${genProbeUuidMutation.isPending ? 'animate-spin' : ''}`}
                    />
                    <span>{genProbeUuidMutation.isPending ? '生成中...' : '生成并保存 UUID'}</span>
                  </Button>
                </div>
              </div>
            </div>

            {/* Clean Endpoint Preview Strip */}
            <div className="rounded-xl bg-muted/35 border border-border divide-y divide-border/70 text-[11px]">
              <div className="px-3.5 py-2 flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span className="text-muted-foreground shrink-0">① 公开探针页</span>
                  <span className="font-mono text-foreground break-all">{cleanBase}/</span>
                  {!edge.probe_enabled && <Pill variant="muted">推送已暂停</Pill>}
                </div>
                <Button
                  variant="ghost"
                  size="xs"
                  onClick={() => void handleCopy(`${cleanBase}/`, 'url-probe', '公开探针地址')}
                >
                  {copiedKey === 'url-probe' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  <span>{copiedKey === 'url-probe' ? '已复制' : '复制'}</span>
                </Button>
              </div>
              <div className="px-3.5 py-2 flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span className="text-muted-foreground shrink-0">② 管理探针页</span>
                  <span className="font-mono font-medium text-amber-600 dark:text-amber-400 break-all">
                    {adminUuidClean ? `${cleanBase}/${adminUuidClean}` : '（未配置 probe_admin_uuid）'}
                  </span>
                </div>
                {adminUuidClean && (
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() =>
                      void handleCopy(`${cleanBase}/${adminUuidClean}`, 'url-admin-probe', '管理探针地址')
                    }
                  >
                    {copiedKey === 'url-admin-probe' ? (
                      <Check className="h-3 w-3" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    <span>{copiedKey === 'url-admin-probe' ? '已复制' : '复制'}</span>
                  </Button>
                )}
              </div>
              <div className="px-3.5 py-2 flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span className="text-muted-foreground shrink-0">③ 订阅模板路径</span>
                  <span className="font-mono font-medium text-primary break-all">
                    {cleanBase}/{cleanPrefix}/&lt;32位用户Token&gt;
                  </span>
                  {!edge.sub_enabled && <Pill variant="muted">分发已停用</Pill>}
                </div>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-3 border-t border-border">
              <span className="text-[11px] text-muted-foreground leading-relaxed">
                写入键：<code className="font-mono">probe:live</code> ·{' '}
                <code className="font-mono">probe:history</code> ·{' '}
                <code className="font-mono">probe:meta</code> ·{' '}
                <code className="font-mono">sub:&lt;token&gt;</code>
              </span>
              <Button
                disabled={saveEdgeMutation.isPending}
                onClick={() => void handleSaveEdge()}
                className="w-full sm:w-auto"
              >
                <Check className="h-3.5 w-3.5" />
                <span>{saveEdgeMutation.isPending ? '保存中...' : '保存公开 KV 配置'}</span>
              </Button>
            </div>
          </Card>
        </div>
      )}

      {/* TAB 3: Isolated SSH 2FA KV (Shares Admin TOTP 2FA Secret) */}
      {tab === 'ssh2fa' && (
        <div className="space-y-4">
          {/* Card 1: Shared Admin TOTP 2FA Status Banner */}
          <Card
            className={`p-4 sm:p-5 border ${
              adminTotpEnabled
                ? 'border-emerald-500/25 bg-emerald-500/[0.03]'
                : 'border-amber-500/35 bg-amber-500/[0.04]'
            }`}
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3.5">
              <div className="flex items-start gap-3 min-w-0">
                <div
                  className={`h-9 w-9 rounded-lg flex items-center justify-center shrink-0 border ${
                    adminTotpEnabled
                      ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-600 dark:text-emerald-400'
                      : 'bg-amber-500/15 border-amber-500/30 text-amber-600 dark:text-amber-400'
                  }`}
                >
                  <ShieldCheck className="h-4.5 w-4.5" />
                </div>
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-semibold">共用管理员 TOTP 两步验证（2FA）密钥</h3>
                    <Pill variant={adminTotpEnabled ? 'success' : 'warning'}>
                      {adminTotpEnabled ? '已复用管理员 2FA' : '待绑定管理员 2FA'}
                    </Pill>
                    {adminTotpEnabled && edge.ssh_totp_synced_at && (
                      <Pill variant="primary">
                        已同步至 KV · {formatDateTime(edge.ssh_totp_synced_at)}
                      </Pill>
                    )}
                  </div>
                  <p className="text-muted-foreground leading-relaxed">
                    {adminTotpEnabled
                      ? 'SSH 2FA 敲门与面板管理员登录共用同一个 6 位动态验证码，无需重复扫码；在「访问与账号安全」启用或关闭 2FA 时会自动同步至独立隔离 KV。'
                      : 'SSH 2FA 敲门现已统一复用管理员 TOTP 2FA 密钥。请先前往「访问与账号安全」绑定管理员 TOTP 2FA，绑定后将自动同步至隔离 KV。'}
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {adminTotpEnabled ? (
                  <>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={pushSshTotpMutation.isPending}
                      onClick={() => void handlePushExistingSshTotp()}
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${pushSshTotpMutation.isPending ? 'animate-spin' : ''}`}
                      />
                      <span>{pushSshTotpMutation.isPending ? '同步中...' : '立即同步至隔离 KV'}</span>
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setTab('security')}
                    >
                      <span>管理 2FA</span>
                      <ArrowRight className="h-3.5 w-3.5" />
                    </Button>
                  </>
                ) : (
                  <Button
                    size="sm"
                    onClick={() => setTab('security')}
                  >
                    <Shield className="h-3.5 w-3.5" />
                    <span>前往绑定管理员 2FA</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
            </div>
          </Card>

          {/* Card 2: Isolated SSH_SECRET_KV Credentials */}
          <Card className="p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold flex items-center gap-1.5">
                  <Shield className="h-4 w-4 text-muted-foreground shrink-0" />
                  <span>独立隔离 KV 凭证（SSH_SECRET_KV）</span>
                </h3>
                <p className="text-muted-foreground mt-0.5 leading-relaxed">
                  仅存放 <code className="font-mono">ssh:totp_secret</code> /{' '}
                  <code className="font-mono">ssh:totp_guard</code> /{' '}
                  <code className="font-mono">ssh:cmd_queue</code>，严禁与公开探针 KV 混用
                </p>
              </div>
              <Pill variant={edge.has_ssh_kv_token ? 'success' : 'muted'} className="shrink-0">
                {edge.has_ssh_kv_token ? '隔离 KV 已连接' : '未配置 Token'}
              </Pill>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <div className="space-y-1.5">
                <Label className="text-muted-foreground">
                  SSH 隔离 KV Account ID（留空自动复用公开 KV / DNS 凭证）
                </Label>
                <Input
                  type="text"
                  value={edge.ssh_kv_account_id}
                  onChange={(e) => setEdgeDraft({ ...edge, ssh_kv_account_id: e.target.value })}
                  placeholder={edge.public_kv_account_id || '同账号可留空自动获取'}
                  className="font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-muted-foreground">SSH 隔离 KV Namespace ID</Label>
                <Input
                  type="text"
                  value={edge.ssh_kv_namespace_id}
                  onChange={(e) => setEdgeDraft({ ...edge, ssh_kv_namespace_id: e.target.value })}
                  placeholder="lite-next-ssh-secret-kv 的 Namespace ID"
                  className="font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Label className="text-muted-foreground">SSH_SECRET_KV API Token</Label>
                  {edge.has_ssh_kv_token && (
                    <span className="text-[11px] font-mono text-emerald-600 dark:text-emerald-400">
                      已配置 {edge.ssh_kv_token_masked || '(已加密)'}
                    </span>
                  )}
                </div>
                <SecretInput
                  value={sshKvToken}
                  onChange={(e) => setSshKvToken(e.target.value)}
                  placeholder={edge.has_ssh_kv_token ? '留空保持不变' : '粘贴隔离 KV Token'}
                  className="font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Label className="text-muted-foreground">关联管理探针 UUID 路径</Label>
                  <button
                    type="button"
                    onClick={() => setTab('kv')}
                    className="text-[11px] text-primary hover:underline"
                  >
                    去公开 KV 修改
                  </button>
                </div>
                <Input
                  type="text"
                  readOnly
                  value={adminUuidClean ? `/${adminUuidClean}` : '（未配置 · 需在「公开 KV」生成）'}
                  className="bg-muted/45 font-mono text-muted-foreground"
                />
              </div>
            </div>
          </Card>

          {/* Card 3: Queue Polling Frequency & Daily Quota */}
          <Card className="p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold flex items-center gap-1.5">
                  <RefreshCw className="h-4 w-4 text-muted-foreground shrink-0" />
                  <span>敲门队列轮询与每日配额控制</span>
                </h3>
                <p className="text-muted-foreground mt-0.5 leading-relaxed">
                  控制主控拉取 <code className="font-mono">ssh:cmd_queue</code> 的频率与每日最大次数；敲门放行后由节点内核 nftables 到期自动关门
                </p>
              </div>
              <Pill variant={sshPollInterval > 0 ? 'primary' : 'muted'} className="shrink-0">
                {sshPollInterval > 0 ? `每 ${sshPollInterval}s 轮询` : '自动轮询已停用'}
              </Pill>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <div className="space-y-1.5">
                <Label className="text-muted-foreground">主控队列轮询间隔</Label>
                <AppSelect
                  value={String(sshPollInterval)}
                  onValueChange={(val) =>
                    setEdgeDraft({ ...edge, ssh_poll_interval_sec: Number(val) })
                  }
                  options={SSH_POLL_INTERVAL_OPTIONS}
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-muted-foreground">
                  每日最大轮询次数上限（CST 自然日，0 表示不限）
                </Label>
                <NumberInput
                  value={sshPollMaxDaily}
                  min={0}
                  max={100000}
                  onChange={(val) =>
                    setEdgeDraft({ ...edge, ssh_poll_max_daily: Math.max(0, Math.floor(val || 0)) })
                  }
                  className="flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs text-foreground shadow-sm font-mono tabular-nums"
                />
              </div>
            </div>

            <div className="rounded-xl bg-muted/35 border border-border px-3.5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="space-y-1 min-w-0">
                <div className="text-[11px] text-muted-foreground">
                  今日轮询统计（CF KV 免费额度 100,000 读/天）
                </div>
                <div className="font-medium text-xs flex flex-wrap items-center gap-x-3.5 gap-y-1">
                  <span>
                    今日已轮询：
                    <strong className="font-mono tabular-nums">
                      {edge.ssh_poll_today_count ?? 0}
                    </strong>
                    {sshPollMaxDaily > 0 ? ` / ${sshPollMaxDaily} 次` : ' 次（不限）'}
                  </span>
                  <span className="text-muted-foreground">
                    预计每日：~{estimatedDailySshPolls.toLocaleString()} 次读
                  </span>
                  {edge.ssh_poll_last_at && (
                    <span className="text-muted-foreground">
                      上次：{formatDateTime(edge.ssh_poll_last_at)}
                    </span>
                  )}
                </div>
              </div>
              <Button
                variant="outline"
                size="sm"
                disabled={pollSshNowMutation.isPending}
                onClick={() => {
                  setErrorState(null);
                  setNotice(null);
                  pollSshNowMutation.mutate(undefined, {
                    onSuccess: (res) =>
                      setNotice(
                        `已手动拉取一次 SSH 敲门队列（今日累计 ${res.today_count} 次）✓`,
                      ),
                    onError: (err) => setErrorState(err),
                  });
                }}
                className="shrink-0 w-full sm:w-auto"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${pollSshNowMutation.isPending ? 'animate-spin' : ''}`}
                />
                <span>{pollSshNowMutation.isPending ? '拉取中...' : '立即拉取一次'}</span>
              </Button>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-3 border-t border-border">
              <span className="text-[11px] text-muted-foreground">
                保存隔离 KV 凭证时，若管理员 2FA 已启用将自动同步 <code className="font-mono">ssh:totp_secret</code>
              </span>
              <Button
                disabled={saveEdgeMutation.isPending}
                onClick={() => void handleSaveEdge()}
                className="w-full sm:w-auto"
              >
                <Check className="h-3.5 w-3.5" />
                <span>{saveEdgeMutation.isPending ? '保存中...' : '保存隔离 KV 设置'}</span>
              </Button>
            </div>
          </Card>
        </div>
      )}

      {/* TAB 4: Panel Access Control + Account Security (2FA & Passkey Management) */}
      {tab === 'security' && (
        <div className="space-y-4">
          {/* Security Posture Summary Bar */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Card className="p-3.5 space-y-1">
              <div className="text-[11px] text-muted-foreground flex items-center gap-1.5">
                <Globe className="h-3.5 w-3.5" />
                <span>面板公网直连</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold">
                  {effectivePanelAccess.block_public_panel ? '已关闭' : '已开放'}
                </span>
                <Pill variant={effectivePanelAccess.block_public_panel ? 'warning' : 'success'}>
                  {effectivePanelAccess.block_public_panel ? '仅代理/内网' : '公网可达'}
                </Pill>
              </div>
            </Card>
            <Card className="p-3.5 space-y-1">
              <div className="text-[11px] text-muted-foreground flex items-center gap-1.5">
                <Users className="h-3.5 w-3.5" />
                <span>代理访问权限</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold">
                  {effectivePanelAccess.admin_proxy_only
                    ? `${effectivePanelAccess.admin_proxy_user_ids.length} 位管理员`
                    : '全部代理用户'}
                </span>
                <Pill variant={effectivePanelAccess.admin_proxy_only ? 'primary' : 'muted'}>
                  {effectivePanelAccess.admin_proxy_only ? '路由限制中' : '未限制'}
                </Pill>
              </div>
            </Card>
            <Card className="p-3.5 space-y-1">
              <div className="text-[11px] text-muted-foreground flex items-center gap-1.5">
                <Shield className="h-3.5 w-3.5" />
                <span>TOTP 两步验证</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold">
                  {adminTotpEnabled ? '已启用' : '未启用'}
                </span>
                <Pill variant={adminTotpEnabled ? 'success' : 'muted'}>
                  {adminTotpEnabled ? '共用 SSH 2FA' : '建议开启'}
                </Pill>
              </div>
            </Card>
            <Card className="p-3.5 space-y-1">
              <div className="text-[11px] text-muted-foreground flex items-center gap-1.5">
                <KeyRound className="h-3.5 w-3.5" />
                <span>Passkey / 密码登录</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold tabular-nums">{passkeys.length} 台设备</span>
                <Pill variant={meQuery.data?.admin?.password_enabled !== false ? 'muted' : 'primary'}>
                  {meQuery.data?.admin?.password_enabled !== false ? '密码已开' : '纯无密'}
                </Pill>
              </div>
            </Card>
          </div>

          {/* Section 1: Panel Public Access & Admin Proxy Routing */}
          <Card className="p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold flex items-center gap-1.5">
                  <Lock className="h-4 w-4 text-muted-foreground shrink-0" />
                  <span>面板网络与代理访问控制</span>
                </h3>
                <p className="text-xs text-muted-foreground mt-0.5 leading-relaxed">
                  通过两个独立开关组合，实现「隐藏面板公网端口」与「仅允许指定管理员代理用户经代理访问面板」。
                </p>
              </div>
              <Button
                variant="outline"
                size="xs"
                onClick={() => navigate('/routes')}
              >
                <Route className="h-3 w-3" />
                <span>查看系统托管路由</span>
              </Button>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
              {/* Switch 1: Close public access to panel port */}
              <div className="p-3.5 rounded-xl border border-border bg-muted/25 flex flex-col justify-between gap-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="font-medium text-sm flex flex-wrap items-center gap-1.5">
                      <Globe className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                      <span>开关 1：关闭面板外网直连访问</span>
                      {panelAccess?.firewall_enforced ? (
                        <Pill variant="success">
                          防火墙 DROP 隐身 · {panelAccess.panel_host_node_name || '宿主节点'}
                        </Pill>
                      ) : (
                        <Pill variant="muted">应用层 403 兜底</Pill>
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground leading-relaxed">
                      {panelAccess?.firewall_enforced
                        ? '开启后由宿主机内核防火墙 (nftables) 直接静默丢包（DROP），端口扫描完全无响应且不暴露 403 / 证书；仅放行本机回环与已纳管代理节点出口 IP（节点变更自动同步白名单）。'
                        : '拒绝公网 IP 直接访问面板端口（返回 403），仅放行本机回环、已纳管代理节点的出口 IP 以及 Agent 心跳通道；在面板宿主机安装探针后自动升级为内核防火墙静默丢包（DROP）。'}
                    </p>
                  </div>
                  <Switch
                    checked={effectivePanelAccess.block_public_panel}
                    onChange={(next) =>
                      setPanelAccessDraft({
                        ...effectivePanelAccess,
                        block_public_panel: next,
                      })
                    }
                    ariaLabel="切换关闭面板外网访问"
                  />
                </div>
                <div className="text-[11px] text-muted-foreground flex items-start gap-1.5 pt-2 border-t border-border/70">
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-500 shrink-0 mt-0.5" />
                  <span>
                    应急恢复：随时在 Telegram 机器人发送{' '}
                    <code className="font-mono">/panel</code> 点击「永久开启公网访问」即可立即解除。
                  </span>
                </div>
              </div>

              {/* Switch 2: Admin proxy users only (via read-only system route) */}
              <div className="p-3.5 rounded-xl border border-border bg-muted/25 flex flex-col justify-between gap-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="font-medium text-sm flex items-center gap-1.5">
                      <Users className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                      <span>开关 2：仅允许管理员代理用户访问面板</span>
                    </div>
                    <p className="text-xs text-muted-foreground leading-relaxed">
                      在全部节点自动下发两条只读系统路由：选中用户访问面板走{' '}
                      <code className="font-mono">direct</code> 放行，其余代理用户自动{' '}
                      <code className="font-mono">block</code> 拦截。
                    </p>
                  </div>
                  <Switch
                    checked={effectivePanelAccess.admin_proxy_only}
                    onChange={(next) =>
                      setPanelAccessDraft({
                        ...effectivePanelAccess,
                        admin_proxy_only: next,
                      })
                    }
                    ariaLabel="切换仅管理员代理用户访问面板"
                  />
                </div>

                <div className="space-y-1.5 pt-2 border-t border-border/70">
                  <Label className="text-[11px] text-muted-foreground">
                    允许经代理访问面板的管理员用户（多选，自动覆盖其全部物理/虚拟入站凭据）
                  </Label>
                  <MultiCombobox
                    values={effectivePanelAccess.admin_proxy_user_ids}
                    onChange={(vals) =>
                      setPanelAccessDraft({
                        ...effectivePanelAccess,
                        admin_proxy_user_ids: vals,
                      })
                    }
                    options={proxyUserOptions}
                    placeholder="选择允许访问面板的代理用户..."
                    disabled={!effectivePanelAccess.admin_proxy_only}
                  />
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5 items-end">
              <div className="space-y-1.5">
                <Label className="text-xs text-muted-foreground">
                  自定义面板域名 / IP 覆盖（可选，逗号分隔；留空自动识别 TLS 域名与本机公网 IP）
                </Label>
                <Input
                  type="text"
                  value={effectivePanelAccess.panel_host_override}
                  onChange={(e) =>
                    setPanelAccessDraft({
                      ...effectivePanelAccess,
                      panel_host_override: e.target.value,
                    })
                  }
                  placeholder="例如：panel.example.com, 1.2.3.4"
                  className="font-mono"
                />
              </div>
              <div className="p-2.5 rounded-lg bg-muted/40 border border-border text-[11px] space-y-0.5">
                <div className="text-muted-foreground">当前系统路由生效目标（自动计算）</div>
                <div className="font-mono text-foreground break-all">
                  端口: {panelAccess?.effective_port || '—'} · 域名:{' '}
                  {panelAccess?.effective_domains?.length
                    ? panelAccess.effective_domains.join(', ')
                    : '无'}{' '}
                  · IP:{' '}
                  {panelAccess?.effective_ips?.length
                    ? panelAccess.effective_ips.join(', ')
                    : '无'}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-2 pt-3 border-t border-border">
              <Button
                disabled={updatePanelAccessMutation.isPending}
                onClick={() => void handleSavePanelAccess()}
                className="w-full sm:w-auto"
              >
                <Check className="h-3.5 w-3.5" />
                <span>
                  {updatePanelAccessMutation.isPending ? '保存并同步中...' : '保存面板访问策略'}
                </span>
              </Button>
            </div>
          </Card>

          {/* Section 2: Identity Authentication (2 balanced cards) */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Left Card: Admin TOTP 2FA (shared with SSH 2FA) */}
            <Card className="p-4 sm:p-5 flex flex-col justify-between gap-4">
              <div className="space-y-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <h3 className="text-sm font-semibold flex items-center gap-1.5">
                      <Shield className="h-4 w-4 text-muted-foreground shrink-0" />
                      <span>管理员 TOTP 两步验证（2FA）</span>
                    </h3>
                    <p className="text-muted-foreground mt-0.5 leading-relaxed">
                      SHA1 / 6 位 / 30s 抗重放 · <strong>同时用于面板登录与 SSH 2FA 敲门</strong>，一次绑定两处通用
                    </p>
                  </div>
                  <Pill variant={meQuery.data?.admin?.totp_enabled ? 'success' : 'muted'} className="shrink-0">
                    {meQuery.data?.admin?.totp_enabled ? '已启用' : '未启用'}
                  </Pill>
                </div>

                {!meQuery.data?.admin?.totp_enabled ? (
                  <div className="space-y-3">
                    {!adminTotpSetup ? (
                      <Button
                        disabled={totpSetupMutation.isPending}
                        onClick={() => {
                          setErrorState(null);
                          setNotice(null);
                          totpSetupMutation.mutate(undefined, {
                            onSuccess: (res) => setAdminTotpSetup(res),
                            onError: (err) => setErrorState(err),
                          });
                        }}
                      >
                        <Shield className="h-3.5 w-3.5" />
                        <span>开始绑定 TOTP 2FA</span>
                      </Button>
                    ) : (
                      <div className="p-3.5 rounded-xl bg-muted/40 border border-border space-y-3">
                        <div className="flex flex-col sm:flex-row items-center sm:items-start gap-3.5">
                          <QrCodeSvg
                            value={adminTotpSetup.otpauth_url}
                            size={148}
                            label="管理员 TOTP 绑定二维码"
                          />
                          <div className="space-y-2 min-w-0 flex-1 w-full">
                            <div className="space-y-1">
                              <div className="flex items-center justify-between">
                                <span className="text-muted-foreground">Base32 密钥</span>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() =>
                                    void handleCopy(adminTotpSetup.secret, 'admin-totp', '管理员 2FA 密钥')
                                  }
                                >
                                  {copiedKey === 'admin-totp' ? (
                                    <Check className="h-3 w-3" />
                                  ) : (
                                    <Copy className="h-3 w-3" />
                                  )}
                                  <span>{copiedKey === 'admin-totp' ? '已复制' : '复制密钥'}</span>
                                </Button>
                              </div>
                              <div className="font-mono font-bold select-all break-all">
                                {adminTotpSetup.secret}
                              </div>
                            </div>
                            <div className="space-y-1">
                              <div className="text-muted-foreground">
                                otpauth URI（扫码或导入验证器 App）
                              </div>
                              <div className="font-mono text-[11px] break-all select-all text-muted-foreground">
                                {adminTotpSetup.otpauth_url}
                              </div>
                            </div>
                          </div>
                        </div>
                        <div className="flex flex-col sm:flex-row gap-2">
                          <Input
                            type="text"
                            maxLength={6}
                            inputMode="numeric"
                            autoComplete="one-time-code"
                            value={adminTotpCode}
                            onChange={(e) => setAdminTotpCode(e.target.value)}
                            placeholder="输入 6 位动态码确认启用"
                            className="flex-1 font-mono"
                          />
                          <Button
                            disabled={totpConfirmMutation.isPending || adminTotpCode.trim().length !== 6}
                            onClick={() => {
                              setErrorState(null);
                              setNotice(null);
                              totpConfirmMutation.mutate(adminTotpCode.trim(), {
                                onSuccess: () => {
                                  setAdminTotpSetup(null);
                                  setAdminTotpCode('');
                                  setNotice(
                                    '管理员 TOTP 2FA 已启用（若已配置 SSH 隔离 KV 将自动同步）✓',
                                  );
                                },
                                onError: (err) => setErrorState(err),
                              });
                            }}
                            className="shrink-0 w-full sm:w-auto"
                          >
                            确认启用
                          </Button>
                        </div>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div className="rounded-lg bg-emerald-500/[0.06] border border-emerald-500/20 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <span className="text-emerald-700 dark:text-emerald-300">
                        {edge.ssh_totp_synced_at
                          ? `已自动同步至 SSH 2FA 隔离 KV（${formatDateTime(edge.ssh_totp_synced_at)}）`
                          : 'SSH 2FA 敲门将直接共用此 2FA 密钥'}
                      </span>
                      <button
                        type="button"
                        onClick={() => setTab('ssh2fa')}
                        className="text-primary hover:underline font-medium shrink-0"
                      >
                        查看 SSH 2FA →
                      </button>
                    </div>
                    <div className="flex flex-col sm:flex-row gap-2">
                      <Input
                        type="text"
                        maxLength={6}
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        value={disableTotpCode}
                        onChange={(e) => setDisableTotpCode(e.target.value)}
                        placeholder="输入当前 6 位动态码步进验证以关闭 2FA"
                        className="flex-1 font-mono"
                      />
                      <Button
                        variant="destructive"
                        disabled={totpDisableMutation.isPending || disableTotpCode.trim().length !== 6}
                        onClick={() => {
                          setErrorState(null);
                          setNotice(null);
                          totpDisableMutation.mutate(disableTotpCode.trim(), {
                            onSuccess: () => {
                              setDisableTotpCode('');
                              setNotice('管理员 TOTP 2FA 已关闭（已同步撤销隔离 KV 密钥）');
                            },
                            onError: (err) => setErrorState(err),
                          });
                        }}
                        className="shrink-0 w-full sm:w-auto"
                      >
                        关闭 2FA
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            </Card>

            {/* Right Card: Passkey Devices + Integrated Password Login Toggle */}
            <Card className="p-4 sm:p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold flex items-center gap-1.5">
                    <KeyRound className="h-4 w-4 text-muted-foreground shrink-0" />
                    <span>Passkey 设备与密码登录策略</span>
                  </h3>
                  <p className="text-muted-foreground mt-0.5 leading-relaxed">
                    多设备无密登录；服务端强制校验至少保留 1 种登录方式防锁死
                  </p>
                </div>
                <Pill variant="primary" className="shrink-0">{passkeys.length} 台设备</Pill>
              </div>

              {/* Integrated Password Login Switch */}
              <div className="p-3 rounded-xl bg-muted/35 border border-border flex items-center justify-between gap-3">
                <div className="min-w-0 space-y-0.5">
                  <div className="font-medium flex items-center gap-1.5">
                    <span>允许密码登录</span>
                    <Pill
                      variant={meQuery.data?.admin?.password_enabled !== false ? 'success' : 'warning'}
                    >
                      {meQuery.data?.admin?.password_enabled !== false ? '已开启' : '纯 Passkey 模式'}
                    </Pill>
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    绑定至少 1 台 Passkey 后可关闭密码登录切换纯无密模式
                  </div>
                </div>
                <Switch
                  checked={meQuery.data?.admin?.password_enabled !== false}
                  disabled={setPasswordEnabledMutation.isPending}
                  onChange={(next) => {
                    setErrorState(null);
                    setNotice(null);
                    setPasswordEnabledMutation.mutate(next, {
                      onSuccess: () =>
                        setNotice(next ? '已重新开启密码登录' : '已关闭密码登录，当前为纯 Passkey 无密模式'),
                      onError: (err) => setErrorState(err),
                    });
                  }}
                  ariaLabel="切换密码登录开关"
                />
              </div>

              <div className="flex flex-col sm:flex-row gap-2">
                <Input
                  type="text"
                  value={newPasskeyName}
                  onChange={(e) => setNewPasskeyName(e.target.value)}
                  placeholder="新设备名称（如 MacBook Touch ID）"
                  className="flex-1"
                />
                <Button
                  disabled={registerPasskeyMutation.isPending}
                  onClick={() => {
                    setErrorState(null);
                    setNotice(null);
                    registerPasskeyMutation.mutate(newPasskeyName.trim() || 'Passkey 设备', {
                      onSuccess: (created) => {
                        setNewPasskeyName('');
                        setNotice(`已绑定 Passkey 设备「${created.name}」`);
                      },
                      onError: (err) => setErrorState(err),
                    });
                  }}
                  className="shrink-0 w-full sm:w-auto"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{registerPasskeyMutation.isPending ? '注册中...' : '注册 Passkey'}</span>
                </Button>
              </div>

              {passkeys.length === 0 ? (
                <EmptyState title="尚未绑定 Passkey 设备" />
              ) : (
                <div className="divide-y divide-border rounded-xl border border-border">
                  {passkeys.map((pk) => (
                    <div
                      key={pk.id}
                      className="px-3.5 py-2.5 flex items-center justify-between gap-2"
                    >
                      <div className="min-w-0 flex-1">
                        {renamingPasskeyId === pk.id ? (
                          <div className="flex items-center gap-1.5">
                            <Input
                              type="text"
                              value={renamingPasskeyVal}
                              onChange={(e) => setRenamingPasskeyVal(e.target.value)}
                              className="flex-1 h-7"
                            />
                            <Button
                              size="xs"
                              disabled={renamePasskeyMutation.isPending || !renamingPasskeyVal.trim()}
                              onClick={() =>
                                renamePasskeyMutation.mutate(
                                  { id: pk.id, name: renamingPasskeyVal.trim() },
                                  {
                                    onSuccess: () => {
                                      setRenamingPasskeyId(null);
                                      setNotice(`Passkey 已重命名为「${renamingPasskeyVal.trim()}」`);
                                    },
                                    onError: (err) => setErrorState(err),
                                  },
                                )
                              }
                            >
                              保存
                            </Button>
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => setRenamingPasskeyId(null)}
                            >
                              取消
                            </Button>
                          </div>
                        ) : (
                          <>
                            <div className="font-semibold truncate">{pk.name}</div>
                            <div className="text-[11px] text-muted-foreground tabular-nums">
                              绑定于 {formatDateTime(pk.created_at).slice(0, 10)}
                            </div>
                          </>
                        )}
                      </div>
                      {renamingPasskeyId !== pk.id && (
                        <div className="flex items-center gap-1.5 shrink-0">
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => {
                              setRenamingPasskeyId(pk.id);
                              setRenamingPasskeyVal(pk.name);
                            }}
                          >
                            <Pencil className="h-3 w-3" />
                            <span>改名</span>
                          </Button>
                          <Button
                            variant="ghost"
                            size="xs"
                            onClick={() =>
                              deletePasskeyMutation.mutate(pk.id, {
                                onSuccess: () => setNotice(`Passkey「${pk.name}」已移除`),
                                onError: (err) => setErrorState(err),
                              })
                            }
                            className="text-destructive hover:text-destructive hover:bg-destructive/10"
                          >
                            <Trash2 className="h-3 w-3" />
                            <span>删除</span>
                          </Button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>
        </div>
      )}

      {/* Subscription Landing Page Live Preview Modal (.modal-lg) */}
      <Modal
        open={subPreviewOpen}
        size="lg"
        title="真实个人订阅落地页预览（纯只读 · 零模板直出）"
        subtitle={`${cleanBase}/${cleanPrefix}/<用户Token> · 实时加载所选用户的真实订阅落地页`}
        onClose={() => {
          setSubPreviewOpen(false);
          setModalCopyErr(null);
        }}
        footerLeft={
          <span className="text-muted-foreground text-xs truncate">
            Token 轮换仅限主控后台，公开页严禁任何写操作
          </span>
        }
        footer={
          <Button
            onClick={() => {
              setSubPreviewOpen(false);
              setModalCopyErr(null);
            }}
          >
            关闭预览
          </Button>
        }
      >
        {!selectedPreviewUser || !selectedPreviewUser.subscription_token ? (
          <EmptyState
            title="暂无可预览的代理用户"
            description="请先在「用户管理」创建至少 1 个代理用户并生成订阅 Token，再预览真实订阅落地页"
            action={
              <Button
                onClick={() => {
                  setSubPreviewOpen(false);
                  navigate('/users');
                }}
              >
                前往用户管理
              </Button>
            }
          />
        ) : (
          (() => {
            const token = selectedPreviewUser.subscription_token;
            const externalUrl = `${cleanBase}/${cleanPrefix}/${token}`;
            const localIframeUrl = `${window.location.origin}/${cleanPrefix}/${token}`;
            return (
              <div className="space-y-3.5">
                {modalCopyErr && (
                  <div className="px-3 py-2 rounded-lg pill-error text-[11px]">{modalCopyErr}</div>
                )}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-muted-foreground whitespace-nowrap">选择预览用户：</span>
                    <AppSelect
                      value={selectedPreviewUser.id}
                      onValueChange={setPreviewUserId}
                      ariaLabel="选择预览用户"
                      className="flex-1 sm:flex-none sm:w-52"
                      options={proxyUsers.map((u) => ({
                        value: u.id,
                        label: `${u.username} (${u.status})`,
                      }))}
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="outline"
                      onClick={() =>
                        void handleCopy(externalUrl, 'preview:universal', '通用订阅链接', true)
                      }
                    >
                      {copiedKey === 'preview:universal' ? (
                        <Check className="h-3.5 w-3.5" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      <span>{copiedKey === 'preview:universal' ? '已复制' : '复制通用链接'}</span>
                    </Button>
                    <Button asChild>
                      <a href={externalUrl} target="_blank" rel="noopener noreferrer">
                        <ExternalLink className="h-3.5 w-3.5" />
                        <span>新标签页打开真实落地页</span>
                      </a>
                    </Button>
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-muted/45 border border-border font-mono text-[11px] break-all">
                  {externalUrl}
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {(['mihomo', 'sing-box', 'v2ray', 'surge', 'loon', 'stash'] as const).map(
                    (client) => {
                      const targetUrl = `${externalUrl}?target=${client}`;
                      const key = `preview:${client}`;
                      return (
                        <button
                          key={client}
                          type="button"
                          onClick={() =>
                            void handleCopy(targetUrl, key, `${client} 订阅直链`, true)
                          }
                          className="p-2.5 rounded-xl border border-border bg-muted/40 hover:border-foreground/30 hover:bg-accent/50 text-left space-y-0.5 transition"
                        >
                          <div className="font-semibold flex items-center justify-between">
                            <span>{client}</span>
                            <span className="inline-flex items-center gap-1 text-[10px] text-primary">
                              {copiedKey === key ? (
                                <Check className="h-3 w-3" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                              {copiedKey === key ? '已复制' : '复制'}
                            </span>
                          </div>
                          <div className="font-mono text-[10px] text-muted-foreground">
                            ?target={client}
                          </div>
                        </button>
                      );
                    },
                  )}
                </div>

                <div className="rounded-xl border border-border overflow-hidden bg-background">
                  <div className="px-3 py-1.5 border-b border-border bg-muted/45 flex flex-wrap items-center justify-between gap-1.5 text-[11px] text-muted-foreground">
                    <span className="break-all">主控本机直出实时渲染预览（{localIframeUrl}）</span>
                    <Pill variant="success" className="shrink-0">
                      实时 HTML
                    </Pill>
                  </div>
                  <iframe
                    title={`订阅落地页预览 · ${selectedPreviewUser.username}`}
                    src={localIframeUrl}
                    className="w-full h-[320px] sm:h-[360px] bg-white"
                  />
                </div>
              </div>
            );
          })()
        )}
      </Modal>

      {/* CF DNS Credential Modal (.modal-md) */}
      <Modal
        open={credOpen}
        size="md"
        title={credDraft.id ? `编辑 CF DNS 凭证 · ${credDraft.name}` : '新增 CF DNS 凭证'}
        subtitle="只需输入根域名与 API Token，保存时自动识别 Zone ID 与 Account ID"
        onClose={() => setCredOpen(false)}
        footer={
          <>
            <Button variant="outline" onClick={() => setCredOpen(false)}>
              取消
            </Button>
            <Button
              disabled={
                upsertCredMutation.isPending ||
                !credDraft.name.trim() ||
                !credDraft.root_domain.trim() ||
                (!credDraft.id && !credDraft.api_token.trim())
              }
              onClick={() => void handleSaveCred()}
            >
              {upsertCredMutation.isPending ? '识别并保存中...' : '加密保存'}
            </Button>
          </>
        }
      >
        <div className="space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label className="text-muted-foreground">凭证名称 *</Label>
              <Input
                type="text"
                value={credDraft.name}
                onChange={(e) => setCredDraft({ ...credDraft, name: e.target.value })}
                placeholder="例如：主账号"
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-muted-foreground">托管根域名 *</Label>
              <Input
                type="text"
                value={credDraft.root_domain}
                onChange={(e) => setCredDraft({ ...credDraft, root_domain: e.target.value })}
                placeholder="例如：example.com"
                className="font-mono"
              />
            </div>
            <div className="space-y-1.5 sm:col-span-2">
              <Label className="text-muted-foreground">
                Cloudflare API Token {credDraft.id ? '（留空保持不变）' : '*'}
              </Label>
              <SecretInput
                value={credDraft.api_token}
                onChange={(e) => setCredDraft({ ...credDraft, api_token: e.target.value })}
                placeholder="支持 User API Token 与 Account API Token (cfat_...)"
                className="font-mono"
              />
              <p className="text-[11px] text-muted-foreground">
                建议授予最小权限 <code className="font-mono">Zone:Read</code> +{' '}
                <code className="font-mono">Zone:DNS:Edit</code>，无需手动查找 Zone ID。
              </p>
            </div>
          </div>

          {credDraft.id && (credDraft.zone_id || credDraft.account_id) && !showManualCredIds && (
            <div className="p-2.5 rounded-lg bg-muted/40 border border-border text-[11px] text-muted-foreground space-y-1">
              {credDraft.zone_id && (
                <div className="flex items-center justify-between gap-2">
                  <span>已识别 Zone ID</span>
                  <span className="font-mono text-foreground break-all">{credDraft.zone_id}</span>
                </div>
              )}
              {credDraft.account_id && (
                <div className="flex items-center justify-between gap-2">
                  <span>已识别 Account ID</span>
                  <span className="font-mono text-foreground break-all">{credDraft.account_id}</span>
                </div>
              )}
            </div>
          )}

          <div className="pt-1 border-t border-border">
            <button
              type="button"
              onClick={() => setShowManualCredIds((prev) => !prev)}
              className="text-[11px] text-muted-foreground hover:text-foreground transition-colors underline underline-offset-2"
            >
              {showManualCredIds
                ? '收起手动指定（默认按域名自动获取）'
                : '高级：手动指定 Zone ID / Account ID（可选，留空自动获取）'}
            </button>

            {showManualCredIds && (
              <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">Cloudflare Zone ID（可选）</Label>
                  <Input
                    type="text"
                    value={credDraft.zone_id}
                    onChange={(e) => setCredDraft({ ...credDraft, zone_id: e.target.value })}
                    placeholder="留空自动按根域名查询"
                    className="font-mono"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">Account ID（可选）</Label>
                  <Input
                    type="text"
                    value={credDraft.account_id}
                    onChange={(e) => setCredDraft({ ...credDraft, account_id: e.target.value })}
                    placeholder="留空自动识别"
                    className="font-mono"
                  />
                </div>
              </div>
            )}
          </div>
        </div>
      </Modal>

    </section>
  );
}
