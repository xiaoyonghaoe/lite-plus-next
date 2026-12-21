import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  useCerts,
  useCfCredentials,
  useCreateCertMutation,
  useDecoySites,
  useDeleteCertMutation,
  useDeleteDecoyMutation,
  useRenewCertMutation,
  useServers,
  useUpsertDecoyMutation,
} from '../api/endpoints';
import type { CertItem, DecoySiteItem } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { formatDateShort } from '../lib/format';

type DecoyTab = 'sites' | 'certs';

interface DecoyDraft {
  id?: string;
  node_uuid: string;
  domain: string;
  cert_id: string;
  cf_credential_id: string;
  template: DecoySiteItem['template'];
  enable_http80: boolean;
  max_conns: number;
  enabled: boolean;
}

interface CertDraft {
  mode: CertItem['mode'];
  domain: string;
  node_uuid: string;
  root_cert_id: string;
  share_domain: string;
  cf_credential_id: string;
  cert_path: string;
  key_path: string;
}

export function DecoyPage() {
  const navigate = useNavigate();
  const decoysQuery = useDecoySites();
  const certsQuery = useCerts();
  const serversQuery = useServers();
  const cfCredsQuery = useCfCredentials();

  const upsertDecoyMutation = useUpsertDecoyMutation();
  const deleteDecoyMutation = useDeleteDecoyMutation();
  const createCertMutation = useCreateCertMutation();
  const renewCertMutation = useRenewCertMutation();
  const deleteCertMutation = useDeleteCertMutation();

  const [tab, setTab] = useState<DecoyTab>('sites');
  const [decoyOpen, setDecoyOpen] = useState(false);
  const [certOpen, setCertOpen] = useState(false);
  const [decoyDraft, setDecoyDraft] = useState<DecoyDraft>({
    node_uuid: '',
    domain: '',
    cert_id: '',
    cf_credential_id: '',
    template: 'corporate',
    enable_http80: false,
    max_conns: 128,
    enabled: true,
  });
  const [certDraft, setCertDraft] = useState<CertDraft>({
    mode: 'root',
    domain: '',
    node_uuid: '',
    root_cert_id: '',
    share_domain: '',
    cf_credential_id: '',
    cert_path: '',
    key_path: '',
  });
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const decoys = useMemo(() => decoysQuery.data ?? [], [decoysQuery.data]);
  const certs = useMemo(() => certsQuery.data ?? [], [certsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const cfCreds = useMemo(() => cfCredsQuery.data ?? [], [cfCredsQuery.data]);

  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);
  const rootCerts = useMemo(() => certs.filter((c) => c.mode === 'root' && !c.node_uuid), [certs]);
  const nodeCerts = useMemo(() => certs.filter((c) => Boolean(c.node_uuid) || c.mode !== 'root'), [certs]);

  const autoMatchCfCred = (domain: string): string => {
    const clean = domain.trim().toLowerCase().replace(/^\*\./, '');
    const matched = cfCreds.find(
      (c) => clean === c.root_domain.toLowerCase() || clean.endsWith(`.${c.root_domain.toLowerCase()}`),
    );
    return matched?.id ?? '';
  };

  const openNewDecoy = () => {
    setDecoyDraft({
      node_uuid: servers[0]?.uuid ?? '',
      domain: '',
      cert_id: '',
      cf_credential_id: cfCreds[0]?.id ?? '',
      template: 'corporate',
      enable_http80: false,
      max_conns: 128,
      enabled: true,
    });
    setDecoyOpen(true);
  };

  const openEditDecoy = (d: DecoySiteItem) => {
    setDecoyDraft({
      id: d.id,
      node_uuid: d.node_uuid,
      domain: d.domain,
      cert_id: d.cert_id ?? '',
      cf_credential_id: d.cf_credential_id ?? '',
      template: d.template,
      enable_http80: d.enable_http80,
      max_conns: d.max_conns,
      enabled: d.enabled,
    });
    setDecoyOpen(true);
  };

  const handleSaveDecoy = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      await upsertDecoyMutation.mutateAsync({
        id: decoyDraft.id,
        node_uuid: decoyDraft.node_uuid,
        domain: decoyDraft.domain.trim(),
        cert_id: decoyDraft.cert_id || null,
        cf_credential_id: decoyDraft.cf_credential_id || null,
        template: decoyDraft.template,
        enable_http80: decoyDraft.enable_http80,
        max_conns: Math.max(16, decoyDraft.max_conns),
        enabled: decoyDraft.enabled,
      });
      setDecoyOpen(false);
      setNotice(`伪装站「${decoyDraft.domain}」已保存并下发至 Agent 内置双回环 Web Server`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleCreateCert = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      await createCertMutation.mutateAsync({
        mode: certDraft.mode,
        domain: certDraft.domain.trim(),
        node_uuid: certDraft.node_uuid || null,
        root_cert_id: certDraft.root_cert_id || null,
        share_domain: certDraft.share_domain.trim(),
        cf_credential_id: certDraft.cf_credential_id || null,
        cert_path: certDraft.cert_path.trim(),
        key_path: certDraft.key_path.trim(),
      });
      setCertOpen(false);
      setNotice(`证书「${certDraft.domain || certDraft.share_domain}」已提交签发/绑定`);
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'sites', label: '伪装站列表', badge: String(decoys.length) },
          { key: 'certs', label: '证书与根证书', badge: String(certs.length) },
        ]}
        active={tab}
        onChange={setTab}
        right={
          <>
            <button
              type="button"
              onClick={() => navigate('/settings-cf')}
              className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted-foreground)]"
            >
              管理 CF 凭证池
            </button>
            {tab === 'sites' ? (
              <button
                type="button"
                onClick={openNewDecoy}
                className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
              >
                + 新建节点伪装站
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setCertOpen(true)}
                className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
              >
                + 签发 / 绑定证书
              </button>
            )}
          </>
        }
      />

      <FeedbackBanner
        error={errorState || decoysQuery.error || certsQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Decoy Sites */}
      {tab === 'sites' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="font-semibold">防慢连接快断基线</div>
              <div className="mt-1 text-[var(--muted-foreground)]">
                禁用 Keep-Alive (<code className="font-mono">Connection: close</code>) · TLS/Header 3s · 读写 5s · 仅 GET/HEAD · 128 并发上限
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="font-semibold">双回环零 Caddy 运行</div>
              <div className="mt-1 text-[var(--muted-foreground)]">
                Agent 内置监听 <code className="font-mono">127.0.0.1:8443</code> (REALITY HTTPS) 与 <code className="font-mono">127.0.0.1:8080</code> (TLS 明文回落)
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="font-semibold">CF DNS 凭证池自动匹配</div>
              <div className="mt-1 text-[var(--muted-foreground)]">
                按域名后缀自动复用主控 CF DNS Token（无需手工贴 Token，绝不下发到 VPS）
              </div>
            </div>
          </div>

          {decoysQuery.isLoading ? (
            <LoadingBar text="正在加载伪装站..." />
          ) : decoys.length === 0 ? (
            <EmptyState
              title="暂无节点伪装站"
              description="配置节点级内置伪装站后，可在入站 REALITY/TLS 面板一键引用 127.0.0.1:8443 或 :8080"
            />
          ) : (
            <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[760px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-3 px-4 font-medium">所属节点</th>
                      <th className="py-3 px-4 font-medium">绑定域名</th>
                      <th className="py-3 px-4 font-medium">双回环回落地址</th>
                      <th className="py-3 px-4 font-medium">静态模板</th>
                      <th className="py-3 px-4 font-medium">防慢连接基线</th>
                      <th className="py-3 px-4 font-medium">状态</th>
                      <th className="py-3 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {decoys.map((d) => (
                      <tr key={d.id} className="hover:bg-[var(--content)] transition">
                        <td className="py-3 px-4 font-medium">
                          {d.node_name || serverNameMap.get(d.node_uuid) || d.node_uuid}
                        </td>
                        <td className="py-3 px-4 font-mono">
                          {d.domain}
                          {d.cf_credential_id && (
                            <Pill variant="success" className="ml-1.5 text-[10px] px-1.5 py-0">
                              CF DNS
                            </Pill>
                          )}
                        </td>
                        <td className="py-3 px-4 font-mono text-[11px]">
                          127.0.0.1:8443 · :8080
                        </td>
                        <td className="py-3 px-4">{d.template}</td>
                        <td className="py-3 px-4">
                          <Pill variant="primary">
                            禁KA · 3s/5s · {d.max_conns}并发{d.enable_http80 ? ' · :80跳转' : ''}
                          </Pill>
                        </td>
                        <td className="py-3 px-4">
                          <Pill variant={d.enabled ? 'success' : 'muted'}>
                            {d.enabled ? '运行中' : '已停用'}
                          </Pill>
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                          <button
                            type="button"
                            onClick={() => openEditDecoy(d)}
                            className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                          >
                            编辑
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              if (window.confirm(`确认删除伪装站「${d.domain}」？`)) {
                                deleteDecoyMutation.mutate(d.id);
                              }
                            }}
                            className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
                          >
                            删除
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Certs & Root Wildcard Certs */}
      {tab === 'certs' && (
        <div className="space-y-4">
          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)]">
              <div className="font-semibold">面板 Root 通配符证书（CF DNS-01 统签与扇出续期）</div>
              <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                到期前 30 天每 15 分钟自动续期并扇出下发至全部绑定节点 /opt/lite-plus-agent/certs/
              </div>
            </div>
            {rootCerts.length === 0 ? (
              <div className="p-6 text-center text-[var(--muted-foreground)]">暂无 Root 通配符证书</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[680px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-2.5 px-4 font-medium">通配符域名</th>
                      <th className="py-2.5 px-3 font-medium">状态</th>
                      <th className="py-2.5 px-3 font-medium">签发者 / 指纹</th>
                      <th className="py-2.5 px-3 font-medium">到期时间</th>
                      <th className="py-2.5 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {rootCerts.map((c) => (
                      <tr key={c.id}>
                        <td className="py-2.5 px-4 font-mono font-semibold">{c.domain}</td>
                        <td className="py-2.5 px-3">
                          <Pill
                            variant={
                              c.status === 'issued'
                                ? 'success'
                                : c.status === 'failed'
                                  ? 'error'
                                  : 'warning'
                            }
                          >
                            {c.status}
                          </Pill>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--muted-foreground)]">
                          {c.issuer || 'Let’s Encrypt'} · {c.fingerprint_sha256.slice(0, 12) || '--'}
                        </td>
                        <td className="py-2.5 px-3 tabular-nums">{formatDateShort(c.expires_at)}</td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1.5">
                          <button
                            type="button"
                            disabled={renewCertMutation.isPending}
                            onClick={() =>
                              renewCertMutation.mutate(c.id, {
                                onSuccess: () => setNotice(`已触发根证书「${c.domain}」续期并扇出下发`),
                              })
                            }
                            className="px-2.5 py-1 rounded border border-[var(--primary)] text-[var(--primary)]"
                          >
                            立即续期 &amp; 扇出
                          </button>
                          <button
                            type="button"
                            onClick={() => deleteCertMutation.mutate(c.id)}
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

          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)]">
              <div className="font-semibold">节点级证书（Root 下发 / 本地 File / 单节点 ACME）</div>
            </div>
            {nodeCerts.length === 0 ? (
              <div className="p-6 text-center text-[var(--muted-foreground)]">暂无节点级证书绑定</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[680px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-2.5 px-4 font-medium">节点</th>
                      <th className="py-2.5 px-3 font-medium">域名 / 本地路径</th>
                      <th className="py-2.5 px-3 font-medium">模式</th>
                      <th className="py-2.5 px-3 font-medium">状态</th>
                      <th className="py-2.5 px-3 font-medium">到期</th>
                      <th className="py-2.5 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {nodeCerts.map((c) => (
                      <tr key={c.id}>
                        <td className="py-2.5 px-4">
                          {c.node_name || (c.node_uuid ? serverNameMap.get(c.node_uuid) : '--')}
                        </td>
                        <td className="py-2.5 px-3 font-mono">
                          {c.mode === 'file' ? c.cert_path : c.share_domain || c.domain}
                        </td>
                        <td className="py-2.5 px-3">
                          <Pill variant="primary">{c.mode}</Pill>
                        </td>
                        <td className="py-2.5 px-3">
                          <Pill variant={c.status === 'issued' ? 'success' : 'warning'}>{c.status}</Pill>
                        </td>
                        <td className="py-2.5 px-3 tabular-nums">{formatDateShort(c.expires_at)}</td>
                        <td className="py-2.5 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => deleteCertMutation.mutate(c.id)}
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
        </div>
      )}

      {/* Decoy Site Modal (.modal-md) — Auto-Match CF DNS Credential, ZERO manual token input */}
      <Modal
        open={decoyOpen}
        size="md"
        title={decoyDraft.id ? `编辑伪装站 · ${decoyDraft.domain}` : '新建节点伪装站'}
        subtitle="自动按域名后缀匹配主控 CF DNS 凭证池 · 绝不要求手动输入 CF API Token"
        onClose={() => setDecoyOpen(false)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setDecoyOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={upsertDecoyMutation.isPending || !decoyDraft.domain.trim() || !decoyDraft.node_uuid}
              onClick={() => void handleSaveDecoy()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              保存伪装站
            </button>
          </>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">所属节点 *</span>
            <select
              value={decoyDraft.node_uuid}
              onChange={(e) => setDecoyDraft({ ...decoyDraft, node_uuid: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            >
              <option value="">请选择节点</option>
              {servers.map((s) => (
                <option key={s.uuid} value={s.uuid}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">伪装域名 *</span>
            <input
              type="text"
              value={decoyDraft.domain}
              onChange={(e) => {
                const domain = e.target.value;
                const matched = autoMatchCfCred(domain);
                setDecoyDraft((prev) => ({
                  ...prev,
                  domain,
                  cf_credential_id: matched || prev.cf_credential_id,
                }));
              }}
              placeholder="sub.example.com"
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">CF DNS 凭证（自动按根域匹配）</span>
            <select
              value={decoyDraft.cf_credential_id}
              onChange={(e) => setDecoyDraft({ ...decoyDraft, cf_credential_id: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            >
              <option value="">不使用 CF 自动化（纯手动解析）</option>
              {cfCreds.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.root_domain})
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">静态站点模板</span>
            <select
              value={decoyDraft.template}
              onChange={(e) =>
                setDecoyDraft({
                  ...decoyDraft,
                  template: e.target.value as DecoySiteItem['template'],
                })
              }
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            >
              <option value="corporate">企业官网 (Corporate)</option>
              <option value="blog">技术博客 (Blog)</option>
              <option value="saas">SaaS 文档 (SaaS)</option>
              <option value="status">API 状态页 (Status)</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">独立并发连接上限</span>
            <input
              type="number"
              min={16}
              value={decoyDraft.max_conns}
              onChange={(e) => setDecoyDraft({ ...decoyDraft, max_conns: Number(e.target.value) })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          <div className="flex items-center justify-between p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
            <div>
              <div className="font-medium">开启公网 :80 → 301 HTTPS</div>
              <div className="text-[11px] text-[var(--muted-foreground)]">基于 CAP_NET_BIND_SERVICE</div>
            </div>
            <Switch
              checked={decoyDraft.enable_http80}
              onChange={(next) => setDecoyDraft({ ...decoyDraft, enable_http80: next })}
              ariaLabel="开启公网 80 跳转"
            />
          </div>
        </div>
      </Modal>

      {/* Cert Create Modal (.modal-md) */}
      <Modal
        open={certOpen}
        size="md"
        title="签发 / 绑定证书"
        subtitle="优先推荐 Root 通配符统签下发；File 模式支持节点本地证书每分钟指纹热载"
        onClose={() => setCertOpen(false)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setCertOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={createCertMutation.isPending}
              onClick={() => void handleCreateCert()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              提交
            </button>
          </>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1 sm:col-span-2">
            <span className="text-[var(--muted-foreground)]">证书模式</span>
            <select
              value={certDraft.mode}
              onChange={(e) => setCertDraft({ ...certDraft, mode: e.target.value as CertItem['mode'] })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            >
              <option value="root">root（面板通配符证书 CF DNS-01 统签）</option>
              <option value="file">file（节点本地文件路径）</option>
              <option value="acme">acme（单节点 CSR 签发，私钥不离节点）</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">域名 *</span>
            <input
              type="text"
              value={certDraft.domain}
              onChange={(e) => setCertDraft({ ...certDraft, domain: e.target.value })}
              placeholder={certDraft.mode === 'root' ? '*.example.com' : 'node.example.com'}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          {certDraft.mode !== 'file' && (
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">CF DNS 凭证</span>
              <select
                value={certDraft.cf_credential_id}
                onChange={(e) => setCertDraft({ ...certDraft, cf_credential_id: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="">自动匹配</option>
                {cfCreds.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.root_domain})
                  </option>
                ))}
              </select>
            </label>
          )}
          {certDraft.mode !== 'root' && (
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">绑定节点</span>
              <select
                value={certDraft.node_uuid}
                onChange={(e) => setCertDraft({ ...certDraft, node_uuid: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="">请选择节点</option>
                {servers.map((s) => (
                  <option key={s.uuid} value={s.uuid}>
                    {s.name}
                  </option>
                ))}
              </select>
            </label>
          )}
          {certDraft.mode === 'file' && (
            <>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">证书文件路径 (cert_path)</span>
                <input
                  type="text"
                  value={certDraft.cert_path}
                  onChange={(e) => setCertDraft({ ...certDraft, cert_path: e.target.value })}
                  placeholder="/opt/lite-plus-agent/certs/fullchain.pem"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">私钥文件路径 (key_path)</span>
                <input
                  type="text"
                  value={certDraft.key_path}
                  onChange={(e) => setCertDraft({ ...certDraft, key_path: e.target.value })}
                  placeholder="/opt/lite-plus-agent/certs/privkey.pem"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>
            </>
          )}
        </div>
      </Modal>
    </section>
  );
}
