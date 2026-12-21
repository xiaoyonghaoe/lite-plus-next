import { useMemo, useState } from 'react';
import { useMe } from '../api/auth';
import {
  useCfCredentials,
  useCfEdgeConfig,
  useDeleteCfCredentialMutation,
  useDeletePasskeyMutation,
  useGenerateSshTotpMutation,
  usePasskeys,
  useSaveCfEdgeConfigMutation,
  useTotpConfirmMutation,
  useTotpDisableMutation,
  useTotpSetupMutation,
  useUpsertCfCredentialMutation,
  useVerifyCfCredentialMutation,
  type TOTPSetupResult,
} from '../api/endpoints';
import type { CfCredentialItem, CfEdgeConfig } from '../api/types';
import { EmptyState, FeedbackBanner, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { copyToClipboard, formatDateTime, generateUuidV4 } from '../lib/format';

type SettingsTab = 'dns' | 'kv' | 'ssh2fa' | 'security';

const DEFAULT_EDGE: CfEdgeConfig = {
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
  has_ssh_totp_secret: false,
};

export function SettingsCfPage() {
  const [tab, setTab] = useState<SettingsTab>('dns');
  const [credOpen, setCredOpen] = useState(false);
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
  const [sshTotpModal, setSshTotpModal] = useState<{
    secret: string;
    otpauth_url: string;
    pushed: boolean;
  } | null>(null);

  // Admin 2FA state
  const [adminTotpSetup, setAdminTotpSetup] = useState<TOTPSetupResult | null>(null);
  const [adminTotpCode, setAdminTotpCode] = useState('');
  const [disableTotpCode, setDisableTotpCode] = useState('');

  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const meQuery = useMe(true);
  const credsQuery = useCfCredentials();
  const edgeQuery = useCfEdgeConfig();
  const passkeysQuery = usePasskeys();

  const upsertCredMutation = useUpsertCfCredentialMutation();
  const verifyCredMutation = useVerifyCfCredentialMutation();
  const deleteCredMutation = useDeleteCfCredentialMutation();
  const saveEdgeMutation = useSaveCfEdgeConfigMutation();
  const genSshTotpMutation = useGenerateSshTotpMutation();
  const deletePasskeyMutation = useDeletePasskeyMutation();
  const totpSetupMutation = useTotpSetupMutation();
  const totpConfirmMutation = useTotpConfirmMutation();
  const totpDisableMutation = useTotpDisableMutation();

  const creds = useMemo(() => credsQuery.data ?? [], [credsQuery.data]);
  const edge = edgeDraft ?? edgeQuery.data ?? DEFAULT_EDGE;
  const passkeys = passkeysQuery.data ?? [];

  const cleanBase = (edge.sub_base_url || window.location.origin).replace(/\/+$/, '');
  const cleanPrefix = (edge.sub_path || 's').replace(/^\/+|\/+$/g, '');
  const adminUuidClean = edge.probe_admin_uuid.trim();

  const openNewCred = () => {
    setCredDraft({ name: '', root_domain: '', zone_id: '', account_id: '', api_token: '' });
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
        zone_id: credDraft.zone_id.trim(),
        account_id: credDraft.account_id.trim() || undefined,
        api_token: credDraft.api_token.trim() || undefined,
      });
      setCredOpen(false);
      setNotice(`CF DNS 凭证「${credDraft.name}」已加密落盘主控库（绝不下发 Agent）`);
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

  const handleGenSshTotp = async (pushToKv: boolean) => {
    setErrorState(null);
    try {
      const res = await genSshTotpMutation.mutateAsync(pushToKv);
      setSshTotpModal(res);
      setNotice(
        res.pushed
          ? '已生成 SSH 2FA 密钥并同步写入独立隔离 SSH_SECRET_KV'
          : '已生成 SSH 2FA 密钥，可手动填入 Cloudflare KV',
      );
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
          { key: 'security', label: '账号安全 (2FA & Passkey)' },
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

      {/* TAB 1: CF DNS Credentials Pool (Strict 5-Col Table) */}
      {tab === 'dns' && (
        <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
          <div className="px-5 py-4 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">Cloudflare DNS 凭证池（按根域名管理 · 全局三处复用）</h2>
              <p className="text-[var(--muted-foreground)] mt-0.5">
                仅需最小权限 <code className="font-mono">Zone:DNS:Edit</code>；AES-256-GCM 密文仅存主控库，绝不下发 VPS
              </p>
            </div>
            <button
              type="button"
              onClick={openNewCred}
              className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              + 新增 CF DNS 凭证
            </button>
          </div>
          {creds.length === 0 ? (
            <div className="p-6">
              <EmptyState title="暂无 CF DNS 凭证" description="添加后可为 Root 通配符证书、自动 DDNS 与伪装站复用" />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse min-w-[680px]">
                <thead>
                  <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                    <th className="py-3 px-4 font-medium">凭证名称 / 根域名</th>
                    <th className="py-3 px-4 font-medium">Zone ID</th>
                    <th className="py-3 px-4 font-medium">API Token (脱敏)</th>
                    <th className="py-3 px-4 font-medium">权限校验</th>
                    <th className="py-3 px-4 font-medium text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--card-border)]">
                  {creds.map((c) => (
                    <tr key={c.id} className="hover:bg-[var(--content)]">
                      <td className="py-3 px-4">
                        <div className="font-semibold">{c.name}</div>
                        <div className="font-mono text-[11px] text-[var(--muted-foreground)]">
                          {c.root_domain}
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-[var(--muted-foreground)]">{c.zone_id}</td>
                      <td className="py-3 px-4 font-mono">{c.token_masked}</td>
                      <td className="py-3 px-4">
                        <Pill
                          variant={
                            c.status === 'ok' ? 'success' : c.status === 'failed' ? 'error' : 'muted'
                          }
                        >
                          {c.status === 'ok' ? '✓ 校验通过' : c.status === 'failed' ? '校验失败' : '未校验'}
                        </Pill>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                        <button
                          type="button"
                          disabled={verifyCredMutation.isPending}
                          onClick={() =>
                            verifyCredMutation.mutate(c.id, {
                              onSuccess: () => setNotice(`凭证「${c.name}」Zone:DNS:Edit 权限校验通过`),
                              onError: (err) => setErrorState(err),
                            })
                          }
                          className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)]"
                        >
                          校验
                        </button>
                        <button
                          type="button"
                          onClick={() => openEditCred(c)}
                          className="px-2.5 py-1 rounded border border-[var(--border)] text-[var(--primary)]"
                        >
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            if (window.confirm(`确认删除凭证「${c.name}」？`)) {
                              deleteCredMutation.mutate(c.id);
                            }
                          }}
                          className="px-2.5 py-1 rounded border border-[var(--border)] text-[var(--error)]"
                        >
                          删除
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Public KV (Subscription + Probe Wall + probe_admin_uuid + 3 Final URL Previews) */}
      {tab === 'kv' && (
        <div className="p-6 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold">公开 KV（订阅分发 &amp; 公开探针墙）</h3>
              <p className="text-[var(--muted-foreground)] mt-0.5">
                写入键：sub:&lt;token&gt; / probe:live / probe:history / probe:meta · 免费额度内 ~600 写/天
              </p>
            </div>
            <Pill variant="success">PUBLIC_KV</Pill>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">CF Account ID</span>
              <input
                type="text"
                value={edge.public_kv_account_id}
                onChange={(e) => setEdgeDraft({ ...edge, public_kv_account_id: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">公开 KV Namespace ID</span>
              <input
                type="text"
                value={edge.public_kv_namespace_id}
                onChange={(e) => setEdgeDraft({ ...edge, public_kv_namespace_id: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">
                PUBLIC_KV API Token {edge.has_public_kv_token ? '(已加密配置)' : ''}
              </span>
              <input
                type="password"
                value={pubKvToken}
                onChange={(e) => setPubKvToken(e.target.value)}
                placeholder={edge.has_public_kv_token ? '留空保持不变' : '粘贴 Workers KV Storage:Edit Token'}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">探针推送节流间隔 (1..10 分钟)</span>
              <select
                value={edge.probe_push_interval_min}
                onChange={(e) =>
                  setEdgeDraft({ ...edge, probe_push_interval_min: Number(e.target.value) })
                }
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value={1}>每 1 分钟</option>
                <option value={3}>每 3 分钟（推荐 · ~600 写/天）</option>
                <option value={5}>每 5 分钟</option>
                <option value={10}>每 10 分钟</option>
              </select>
            </label>
            <label className="space-y-1 sm:col-span-2">
              <span className="text-[var(--muted-foreground)]">订阅分发模式</span>
              <select
                value={edge.sub_mode}
                onChange={(e) =>
                  setEdgeDraft({ ...edge, sub_mode: e.target.value as 'panel' | 'cf_kv' })
                }
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="cf_kv">Cloudflare KV 边缘分发（推荐，主控零订阅暴露）</option>
                <option value="panel">主控面板本机直出</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">订阅与探针基础 URL (sub_base_url)</span>
              <input
                type="text"
                value={edge.sub_base_url}
                onChange={(e) => setEdgeDraft({ ...edge, sub_base_url: e.target.value })}
                placeholder="https://sub.example.com"
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">订阅路径前缀 (sub_path)</span>
              <input
                type="text"
                value={edge.sub_path}
                onChange={(e) => setEdgeDraft({ ...edge, sub_path: e.target.value })}
                placeholder="s"
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <div className="sm:col-span-2 space-y-1">
              <span className="text-[var(--muted-foreground)]">
                管理探针页 UUID 路径 (probe_admin_uuid · 访问此路径才渲染 SSH 按钮，根路径 / 绝不渲染)
              </span>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={edge.probe_admin_uuid}
                  onChange={(e) => setEdgeDraft({ ...edge, probe_admin_uuid: e.target.value })}
                  placeholder="留空即关闭管理探针入口"
                  className="flex-1 px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
                <button
                  type="button"
                  onClick={() => setEdgeDraft({ ...edge, probe_admin_uuid: generateUuidV4() })}
                  className="px-3 py-2 rounded-lg border border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)] font-medium shrink-0"
                >
                  🎲 生成 UUID
                </button>
              </div>
            </div>
          </div>

          {/* 3 Final URL Previews */}
          <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--border)] space-y-1.5 text-[11px]">
            <div>
              ① 根路径纯公开探针页（无 SSH 按钮）：
              <span className="font-mono font-semibold text-[var(--foreground)] ml-1">{cleanBase}/</span>
            </div>
            <div>
              ② 管理探针页（带 SSH 2FA 开关）：
              <span className="font-mono font-semibold text-[var(--warning)] ml-1 break-all">
                {adminUuidClean ? `${cleanBase}/${adminUuidClean}` : '（未启用 · probe_admin_uuid 为空）'}
              </span>
            </div>
            <div>
              ③ 只读订阅分发地址预览：
              <span className="font-mono font-semibold text-[var(--primary)] ml-1 break-all">
                {cleanBase}/{cleanPrefix}/&lt;32位用户Token&gt;
              </span>
            </div>
          </div>

          <div className="flex justify-end pt-2 border-t border-[var(--card-border)]">
            <button
              type="button"
              disabled={saveEdgeMutation.isPending}
              onClick={() => void handleSaveEdge()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              保存公开 KV 与订阅设置
            </button>
          </div>
        </div>
      )}

      {/* TAB 3: Isolated SSH 2FA KV (auto-mirrors probe_admin_uuid) */}
      {tab === 'ssh2fa' && (
        <div className="p-6 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold">SSH 2FA 独立隔离 KV (SSH_SECRET_KV)</h3>
              <p className="text-[var(--muted-foreground)] mt-0.5">
                仅存放 probe:admin_uuid / ssh:totp_secret / ssh:totp_guard / ssh:cmd_queue，严禁与公开 KV 混用
              </p>
            </div>
            <Pill variant="primary">服务端 TOTP 隔离</Pill>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">SSH 隔离 KV Account ID</span>
              <input
                type="text"
                value={edge.ssh_kv_account_id}
                onChange={(e) => setEdgeDraft({ ...edge, ssh_kv_account_id: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">SSH 隔离 KV Namespace ID</span>
              <input
                type="text"
                value={edge.ssh_kv_namespace_id}
                onChange={(e) => setEdgeDraft({ ...edge, ssh_kv_namespace_id: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">
                SSH_SECRET_KV API Token {edge.has_ssh_kv_token ? '(已加密配置)' : ''}
              </span>
              <input
                type="password"
                value={sshKvToken}
                onChange={(e) => setSshKvToken(e.target.value)}
                placeholder={edge.has_ssh_kv_token ? '留空保持不变' : '粘贴隔离 KV Token'}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">管理探针 UUID 路径（自动镜像自「公开 KV」）</span>
              <input
                type="text"
                readOnly
                value={adminUuidClean ? `/${adminUuidClean}` : '（未配置）'}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono text-[var(--muted-foreground)]"
              />
            </label>
          </div>

          <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--border)] flex flex-wrap items-center justify-between gap-3">
            <div>
              <span className="text-[var(--muted-foreground)]">SSH 敲门 2FA 密钥状态：</span>
              <strong className={edge.has_ssh_totp_secret ? 'text-[var(--success)]' : 'text-[var(--warning)]'}>
                {edge.has_ssh_totp_secret ? '已生成（仅 CF Functions 服务端只读）' : '尚未生成'}
              </strong>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={genSshTotpMutation.isPending}
                onClick={() => void handleGenSshTotp(false)}
                className="px-3 py-1.5 rounded-lg border border-[var(--border)] font-medium"
              >
                生成密钥 (手动填入)
              </button>
              <button
                type="button"
                disabled={genSshTotpMutation.isPending}
                onClick={() => void handleGenSshTotp(true)}
                className="px-3 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium"
              >
                生成并一键同步至隔离 KV
              </button>
            </div>
          </div>

          <div className="flex justify-end pt-2 border-t border-[var(--card-border)]">
            <button
              type="button"
              disabled={saveEdgeMutation.isPending}
              onClick={() => void handleSaveEdge()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              保存隔离 KV 设置
            </button>
          </div>
        </div>
      )}

      {/* TAB 4: Account Security (2FA & Passkey Management) */}
      {tab === 'security' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold">管理员 TOTP 两步验证 (2FA)</h3>
                <p className="text-[var(--muted-foreground)] mt-0.5">
                  SHA1 / 6 位 / 30s / 单调计数器抗重放 · 关闭需步进二次验证
                </p>
              </div>
              <Pill variant={meQuery.data?.admin?.totp_enabled ? 'success' : 'muted'}>
                {meQuery.data?.admin?.totp_enabled ? '已启用' : '未启用'}
              </Pill>
            </div>

            {!meQuery.data?.admin?.totp_enabled ? (
              <div className="space-y-3">
                {!adminTotpSetup ? (
                  <button
                    type="button"
                    disabled={totpSetupMutation.isPending}
                    onClick={() =>
                      totpSetupMutation.mutate(undefined, {
                        onSuccess: (res) => setAdminTotpSetup(res),
                        onError: (err) => setErrorState(err),
                      })
                    }
                    className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
                  >
                    开始绑定 TOTP 2FA
                  </button>
                ) : (
                  <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--border)] space-y-3">
                    <div className="space-y-1">
                      <div className="text-[var(--muted-foreground)]">Base32 密钥</div>
                      <div className="font-mono font-bold select-all">{adminTotpSetup.secret}</div>
                    </div>
                    <div className="space-y-1">
                      <div className="text-[var(--muted-foreground)]">otpauth URI（导入验证器 App）</div>
                      <div className="font-mono text-[11px] break-all select-all text-[var(--muted-foreground)]">
                        {adminTotpSetup.otpauth_url}
                      </div>
                    </div>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        maxLength={6}
                        value={adminTotpCode}
                        onChange={(e) => setAdminTotpCode(e.target.value)}
                        placeholder="输入 6 位动态码确认启用"
                        className="flex-1 px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                      />
                      <button
                        type="button"
                        disabled={totpConfirmMutation.isPending || adminTotpCode.trim().length !== 6}
                        onClick={() =>
                          totpConfirmMutation.mutate(adminTotpCode.trim(), {
                            onSuccess: () => {
                              setAdminTotpSetup(null);
                              setAdminTotpCode('');
                              setNotice('管理员 TOTP 2FA 已启用');
                            },
                            onError: (err) => setErrorState(err),
                          })
                        }
                        className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
                      >
                        确认启用
                      </button>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="flex gap-2">
                <input
                  type="text"
                  maxLength={6}
                  value={disableTotpCode}
                  onChange={(e) => setDisableTotpCode(e.target.value)}
                  placeholder="输入当前 6 位 TOTP 步进验证以关闭"
                  className="flex-1 px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
                <button
                  type="button"
                  disabled={totpDisableMutation.isPending || disableTotpCode.trim().length !== 6}
                  onClick={() =>
                    totpDisableMutation.mutate(disableTotpCode.trim(), {
                      onSuccess: () => {
                        setDisableTotpCode('');
                        setNotice('管理员 TOTP 2FA 已关闭');
                      },
                      onError: (err) => setErrorState(err),
                    })
                  }
                  className="px-3.5 py-2 rounded-lg border border-[var(--error)] text-[var(--error)] font-medium"
                >
                  关闭 2FA
                </button>
              </div>
            )}
          </div>

          <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold">WebAuthn Passkey 设备管理</h3>
                <p className="text-[var(--muted-foreground)] mt-0.5">
                  支持多设备无密登录 · 服务端强制最后登录方式防锁死校验
                </p>
              </div>
              <Pill variant="primary">{passkeys.length} 台设备</Pill>
            </div>
            {passkeys.length === 0 ? (
              <EmptyState title="尚未绑定 Passkey 设备" />
            ) : (
              <div className="divide-y divide-[var(--card-border)] rounded-xl border border-[var(--border)]">
                {passkeys.map((pk) => (
                  <div key={pk.id} className="px-3.5 py-2.5 flex items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold">{pk.name}</div>
                      <div className="text-[11px] text-[var(--muted-foreground)] tabular-nums">
                        绑定于 {formatDateTime(pk.created_at).slice(0, 10)}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        deletePasskeyMutation.mutate(pk.id, {
                          onSuccess: () => setNotice(`Passkey「${pk.name}」已移除`),
                          onError: (err) => setErrorState(err),
                        })
                      }
                      className="px-2.5 py-1 rounded border border-[var(--border)] text-[var(--error)]"
                    >
                      删除
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* CF DNS Credential Modal (.modal-md) */}
      <Modal
        open={credOpen}
        size="md"
        title={credDraft.id ? `编辑 CF DNS 凭证 · ${credDraft.name}` : '新增 CF DNS 凭证'}
        subtitle="最小权限 Zone:DNS:Edit · 严禁使用 Global API Key"
        onClose={() => setCredOpen(false)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setCredOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={upsertCredMutation.isPending || !credDraft.name.trim() || !credDraft.root_domain.trim()}
              onClick={() => void handleSaveCred()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              加密保存
            </button>
          </>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">凭证名称 *</span>
            <input
              type="text"
              value={credDraft.name}
              onChange={(e) => setCredDraft({ ...credDraft, name: e.target.value })}
              placeholder="主账号"
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">根域名 (Root Domain) *</span>
            <input
              type="text"
              value={credDraft.root_domain}
              onChange={(e) => setCredDraft({ ...credDraft, root_domain: e.target.value })}
              placeholder="example.com"
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">Cloudflare Zone ID *</span>
            <input
              type="text"
              value={credDraft.zone_id}
              onChange={(e) => setCredDraft({ ...credDraft, zone_id: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">Account ID (可选)</span>
            <input
              type="text"
              value={credDraft.account_id}
              onChange={(e) => setCredDraft({ ...credDraft, account_id: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          <label className="space-y-1 sm:col-span-2">
            <span className="text-[var(--muted-foreground)]">
              API Token {credDraft.id ? '(留空保持不变)' : '*'}
            </span>
            <input
              type="password"
              value={credDraft.api_token}
              onChange={(e) => setCredDraft({ ...credDraft, api_token: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
        </div>
      </Modal>

      {/* SSH 2FA Secret Result Modal (.modal-sm) */}
      <Modal
        open={Boolean(sshTotpModal)}
        size="sm"
        title="SSH 敲门 2FA 密钥（请立即扫码绑定）"
        subtitle="仅写入独立隔离 SSH_SECRET_KV 的 ssh:totp_secret，绝不暴露给浏览器 JS"
        onClose={() => setSshTotpModal(null)}
        footer={
          <button
            type="button"
            onClick={() => setSshTotpModal(null)}
            className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
          >
            完成
          </button>
        }
      >
        {sshTotpModal && (
          <div className="space-y-3">
            <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--border)] space-y-1">
              <div className="text-[var(--muted-foreground)]">Base32 密钥</div>
              <div className="font-mono font-bold select-all">{sshTotpModal.secret}</div>
            </div>
            <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--border)] space-y-1">
              <div className="text-[var(--muted-foreground)]">otpauth URI</div>
              <div className="font-mono text-[11px] break-all select-all">
                {sshTotpModal.otpauth_url}
              </div>
            </div>
            <button
              type="button"
              onClick={() =>
                void copyToClipboard(sshTotpModal.secret).then(() => setNotice('已复制 SSH 2FA 密钥'))
              }
              className="w-full py-2 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium"
            >
              复制密钥
            </button>
          </div>
        )}
      </Modal>
    </section>
  );
}
