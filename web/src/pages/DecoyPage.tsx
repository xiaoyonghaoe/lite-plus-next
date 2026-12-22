import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  useBindRootCertMutation,
  useCerts,
  useCfCredentials,
  useCreateCertMutation,
  useDecoySites,
  useDeleteCertMutation,
  useDeleteDecoyMutation,
  useInbounds,
  useRenewCertMutation,
  useServers,
  useUpsertDecoyMutation,
} from '../api/endpoints';
import type { CertItem, DecoySiteItem } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { NumberInput } from '../components/ui/NumberInput';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { formatDateShort } from '../lib/format';

type DecoyTab = 'sites' | 'certs';

const TEMPLATE_LABELS: Record<DecoySiteItem['template'], string> = {
  corporate: '企业官网',
  blog: '技术博客',
  saas: 'SaaS 官网',
  status: 'API 状态页',
};

function calcDaysLeft(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return null;
  return Math.max(0, Math.ceil((ts - Date.now()) / 86_400_000));
}

interface DecoyDraft {
  id?: string;
  node_uuid: string;
  domain: string;
  cert_id: string;
  cf_credential_id: string;
  sync_dns: boolean;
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
  const inboundsQuery = useInbounds();

  const upsertDecoyMutation = useUpsertDecoyMutation();
  const deleteDecoyMutation = useDeleteDecoyMutation();
  const createCertMutation = useCreateCertMutation();
  const bindRootCertMutation = useBindRootCertMutation();
  const renewCertMutation = useRenewCertMutation();
  const deleteCertMutation = useDeleteCertMutation();

  const [tab, setTab] = useState<DecoyTab>('sites');
  const [decoyOpen, setDecoyOpen] = useState(false);
  const [certOpen, setCertOpen] = useState(false);
  const [bindCertTarget, setBindCertTarget] = useState<CertItem | null>(null);
  const [bindNodeUuid, setBindNodeUuid] = useState('');
  const [bindShareDomain, setBindShareDomain] = useState('');
  const [certActionFeedback, setCertActionFeedback] = useState<string | null>(null);
  const [decoyDraft, setDecoyDraft] = useState<DecoyDraft>({
    node_uuid: '',
    domain: '',
    cert_id: '',
    cf_credential_id: '',
    sync_dns: false,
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
  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);

  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);
  const certMap = useMemo(() => new Map(certs.map((c) => [c.id, c])), [certs]);
  const cfCredMap = useMemo(() => new Map(cfCreds.map((c) => [c.id, c])), [cfCreds]);
  const rootCerts = useMemo(() => certs.filter((c) => c.mode === 'root' && !c.node_uuid), [certs]);
  const nodeCerts = useMemo(
    () => certs.filter((c) => Boolean(c.node_uuid) || c.mode !== 'root'),
    [certs],
  );

  const autoMatchCfCred = (domain: string): string => {
    const clean = domain.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    let bestId = '';
    let bestLen = -1;
    for (const c of cfCreds) {
      const root = c.root_domain.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
      if (!root) continue;
      if ((clean === root || clean.endsWith(`.${root}`)) && root.length > bestLen) {
        bestId = c.id;
        bestLen = root.length;
      }
    }
    return bestId;
  };

  const openNewDecoy = () => {
    setDecoyDraft({
      node_uuid: servers[0]?.uuid ?? '',
      domain: '',
      cert_id: '',
      cf_credential_id: cfCreds[0]?.id ?? '',
      sync_dns: false,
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
      sync_dns: false,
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
        clear_cert: !decoyDraft.cert_id,
        cf_credential_id: decoyDraft.cf_credential_id || null,
        disable_cf_auto: !decoyDraft.cf_credential_id,
        sync_dns: Boolean(decoyDraft.sync_dns && decoyDraft.cf_credential_id),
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

  const handleBindRootCert = async () => {
    if (!bindCertTarget || !bindNodeUuid || !bindShareDomain.trim()) return;
    setErrorState(null);
    setNotice(null);
    try {
      await bindRootCertMutation.mutateAsync({
        root_cert_id: bindCertTarget.id,
        node_uuid: bindNodeUuid,
        share_domain: bindShareDomain.trim(),
      });
      setBindCertTarget(null);
      setNotice(
        `已将通配符证书「${bindCertTarget.domain}」绑定至节点并下发子域 ${bindShareDomain.trim()}`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleInspectRenewAll = async () => {
    setErrorState(null);
    if (rootCerts.length === 0) {
      setCertActionFeedback('当前暂无 Root 通配符证书可巡检');
      return;
    }
    try {
      await Promise.all(rootCerts.map((c) => renewCertMutation.mutateAsync(c.id)));
      setCertActionFeedback(
        `✓ 已通过 proxy.cert.apply 巡检 ${rootCerts.length} 张 Root 证书并扇出同步至绑定节点`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'sites', label: `伪装站列表 (${decoys.length})` },
          { key: 'certs', label: `证书与根证书 (${certs.length})` },
        ]}
        active={tab}
        onChange={setTab}
        right={
          <>
            <button
              type="button"
              onClick={() => navigate('/settings-cf')}
              className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
            >
              管理 CF 凭证池
            </button>
            {tab === 'sites' ? (
              <button
                type="button"
                onClick={openNewDecoy}
                className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition"
              >
                + 新建节点伪装站
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setCertOpen(true)}
                className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition"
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
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="font-semibold">防慢连接快断基线</div>
              <div className="mt-1 text-[var(--muted-foreground)]">
                强制关闭 Keep-Alive (<code className="font-mono">Connection: close</code>) · TLS/Header 3s · 读写/空闲 5s · 仅放行 GET/HEAD · 128 并发上限
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="font-semibold">证书自动内存热切换</div>
              <div className="mt-1 text-[var(--muted-foreground)]">
                直读 <code className="font-mono">/opt/lite-plus-agent/certs/</code>，Root 通配符续期推送后零重启无缝切换，全程非 root
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="font-semibold">CF DNS 凭证集中复用</div>
              <div className="mt-1 text-[var(--muted-foreground)]">
                主控端自动按根域名匹配 CF Token 改 <code className="font-mono">A/AAAA</code> 并签发通配符证书，绝不下发到 VPS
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
                      <th className="py-3 px-4 font-medium">绑定域名 &amp; CF DNS</th>
                      <th className="py-3 px-4 font-medium">监听地址（供入站回落）</th>
                      <th className="py-3 px-4 font-medium">关联证书 &amp; 模板</th>
                      <th className="py-3 px-4 font-medium">防慢连接 / :80 跳转</th>
                      <th className="py-3 px-4 font-medium">运行状态</th>
                      <th className="py-3 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {decoys.map((d) => {
                      const boundCert = d.cert_id ? certMap.get(d.cert_id) : undefined;
                      const matchedRoot =
                        boundCert ??
                        rootCerts.find((rc) => {
                          const suffix = rc.domain.replace(/^\*\./, '').toLowerCase();
                          return d.domain.toLowerCase().endsWith(suffix);
                        });
                      const certLabel = matchedRoot?.domain || '自动通配符';
                      const tplLabel = TEMPLATE_LABELS[d.template] ?? d.template;

                      return (
                        <tr key={d.id} className="hover:bg-[var(--content)] transition">
                          <td className="py-3 px-4 font-medium whitespace-nowrap">
                            {d.node_name || serverNameMap.get(d.node_uuid) || d.node_uuid}
                          </td>
                          <td className="py-3 px-4 font-mono whitespace-nowrap">
                            {d.domain}
                            {d.cf_credential_id && (
                              <span className="ml-1.5 px-1.5 py-0.5 rounded pill-success font-sans">
                                A/AAAA
                              </span>
                            )}
                          </td>
                          <td className="py-3 px-4 font-mono whitespace-nowrap">
                            127.0.0.1:8443 (HTTPS) · :8080 (HTTP)
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap">
                            <span className="font-mono text-[11px]">{certLabel}</span> · {tplLabel}
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap">
                            <span className="px-2 py-0.5 rounded pill-primary">
                              禁KA · 3s/5s ·{' '}
                              {d.enable_http80 ? ':80跳转' : `${d.max_conns}并发`}
                            </span>
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap">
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
                                  deleteDecoyMutation.mutate(d.id, {
                                    onSuccess: () => setNotice(`伪装站「${d.domain}」已删除`),
                                    onError: (err) => setErrorState(err),
                                  });
                                }
                              }}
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
        </div>
      )}

      {/* TAB 2: Certs & Root Wildcard Certs */}
      {tab === 'certs' && (
        <div className="space-y-4">
          {/* Root Wildcard Certs Card */}
          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="font-semibold">
                  面板 Root 通配符证书（主力推荐 · CF DNS-01 自动签发与扇出续期）
                </div>
                <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                  私钥 AES-256-GCM 存主控库，下发至节点{' '}
                  <code className="font-mono">/opt/lite-plus-agent/certs/</code>
                  ；到期前 30 天每 15 分钟自动续期并重推
                </div>
              </div>
              <div className="flex items-center gap-2">
                {certActionFeedback && (
                  <span className="text-[11px] text-[var(--success)] font-medium">
                    {certActionFeedback}
                  </span>
                )}
                <button
                  type="button"
                  disabled={renewCertMutation.isPending}
                  onClick={() => void handleInspectRenewAll()}
                  className="px-3 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium hover:bg-[var(--primary-soft)] disabled:opacity-50"
                >
                  立即巡检续期
                </button>
              </div>
            </div>
            {rootCerts.length === 0 ? (
              <div className="p-6 text-center text-[var(--muted-foreground)]">
                暂无 Root 通配符证书
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[700px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-2.5 px-4 font-medium">通配符域名 (SAN)</th>
                      <th className="py-2.5 px-3 font-medium">签发方式 &amp; CF 凭证</th>
                      <th className="py-2.5 px-3 font-medium">签发者 / 指纹</th>
                      <th className="py-2.5 px-3 font-medium">到期剩余</th>
                      <th className="py-2.5 px-3 font-medium">已分发节点</th>
                      <th className="py-2.5 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {rootCerts.map((c) => {
                      const daysLeft = calcDaysLeft(c.expires_at);
                      const cfName =
                        (c.cf_credential_id && cfCredMap.get(c.cf_credential_id)?.name) ||
                        cfCreds.find((cr) =>
                          c.domain.toLowerCase().endsWith(cr.root_domain.toLowerCase()),
                        )?.name ||
                        '默认 CF 凭证';
                      const distributedNodes = nodeCerts.filter(
                        (nc) => nc.root_cert_id === c.id,
                      ).length;

                      return (
                        <tr key={c.id} className="hover:bg-[var(--content)]/60 transition">
                          <td className="py-2.5 px-4 font-mono font-semibold whitespace-nowrap">
                            {c.domain}
                            <span className="ml-1.5 px-1.5 py-0.5 rounded pill-success font-sans text-[10px]">
                              自动续期
                            </span>
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            CF DNS-01 ·{' '}
                            <span className="text-[var(--muted-foreground)]">{cfName}</span>
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            {c.issuer || 'Let’s Encrypt'}
                            <span className="font-mono text-[10px] text-[var(--muted-foreground)] ml-1.5">
                              {c.fingerprint_sha256 ? c.fingerprint_sha256.slice(0, 12) : '--'}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 tabular-nums whitespace-nowrap">
                            {daysLeft !== null ? (
                              <span
                                className={`px-2 py-0.5 rounded-full ${
                                  daysLeft <= 14
                                    ? 'pill-error'
                                    : daysLeft <= 30
                                      ? 'pill-warning'
                                      : 'pill-success'
                                }`}
                              >
                                剩 {daysLeft} 天
                              </span>
                            ) : (
                              <Pill variant={c.status === 'issued' ? 'success' : 'warning'}>
                                {c.status}
                              </Pill>
                            )}
                          </td>
                          <td className="py-2.5 px-3 tabular-nums whitespace-nowrap">
                            {distributedNodes} 台节点
                          </td>
                          <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1.5">
                            <button
                              type="button"
                              onClick={() => {
                                const rootSuffix = c.domain.replace(/^\*\./, '');
                                setBindCertTarget(c);
                                setBindNodeUuid(servers[0]?.uuid ?? '');
                                setBindShareDomain(`node1.${rootSuffix}`);
                              }}
                              className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)]"
                            >
                              绑定节点
                            </button>
                            <button
                              type="button"
                              disabled={renewCertMutation.isPending}
                              onClick={() =>
                                renewCertMutation.mutate(c.id, {
                                  onSuccess: () =>
                                    setCertActionFeedback(
                                      `✓ 已通过 proxy.cert.apply 校验 ${c.domain} 并同步至全部绑定节点`,
                                    ),
                                  onError: (err) => setErrorState(err),
                                })
                              }
                              className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                            >
                              续期并扇出
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                deleteCertMutation.mutate(c.id, {
                                  onSuccess: () => setNotice(`证书「${c.domain}」已删除`),
                                  onError: (err) => setErrorState(err),
                                })
                              }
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
            )}
          </div>

          {/* Node Certs Card */}
          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="font-semibold">
                  节点级证书绑定（供入站 TLS 与伪装站引用 · 引用中禁止删除）
                </div>
                <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                  支持 <code className="font-mono">root</code>（单级子域下发）、
                  <code className="font-mono">file</code>（本地文件每分钟指纹热载）与可选{' '}
                  <code className="font-mono">acme</code>（私钥永不离节点）
                </div>
              </div>
            </div>
            {nodeCerts.length === 0 ? (
              <div className="p-6 text-center text-[var(--muted-foreground)]">
                暂无节点级证书绑定
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[720px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-2.5 px-4 font-medium">所属节点</th>
                      <th className="py-2.5 px-3 font-medium">绑定域名 / 本地路径</th>
                      <th className="py-2.5 px-3 font-medium">模式</th>
                      <th className="py-2.5 px-3 font-medium">到期时间</th>
                      <th className="py-2.5 px-3 font-medium">引用关系</th>
                      <th className="py-2.5 px-4 font-medium text-right">保护状态</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {nodeCerts.map((c) => {
                      const daysLeft = calcDaysLeft(c.expires_at);
                      const refInbounds = inbounds.filter((i) => i.cert_id === c.id);
                      const refDecoys = decoys.filter((d) => d.cert_id === c.id);
                      const refNames = [
                        ...refInbounds.map((i) => `入站:${i.name}`),
                        ...refDecoys.map((d) => `伪装:${d.domain}`),
                      ];
                      const locked = refNames.length > 0;

                      return (
                        <tr key={c.id} className="hover:bg-[var(--content)]/60 transition">
                          <td className="py-2.5 px-4 font-medium whitespace-nowrap">
                            {c.node_name || (c.node_uuid ? serverNameMap.get(c.node_uuid) : '--')}
                          </td>
                          <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                            {c.mode === 'file' ? c.cert_path : c.share_domain || c.domain}
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <span
                              className={`px-2 py-0.5 rounded ${
                                c.mode === 'root' ? 'pill-primary' : 'pill-muted'
                              }`}
                            >
                              {c.mode === 'root'
                                ? 'root 统签下发'
                                : c.mode === 'file'
                                  ? 'file 本地热载'
                                  : 'acme 单节点'}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 tabular-nums whitespace-nowrap">
                            {formatDateShort(c.expires_at)}
                            {daysLeft !== null ? ` (${daysLeft}天)` : ''}
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap text-[var(--muted-foreground)]">
                            {locked ? refNames.join(' · ') : '未绑定入站'}
                          </td>
                          <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1.5">
                            {locked ? (
                              <span className="px-2 py-0.5 rounded-full pill-warning">
                                入站引用 · 禁删
                              </span>
                            ) : (
                              <>
                                <span className="px-2 py-0.5 rounded-full pill-muted">可解绑删除</span>
                                <button
                                  type="button"
                                  onClick={() =>
                                    deleteCertMutation.mutate(c.id, {
                                      onSuccess: () => setNotice('节点证书已解绑删除'),
                                      onError: (err) => setErrorState(err),
                                    })
                                  }
                                  className="px-2 py-0.5 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
                                >
                                  删除
                                </button>
                              </>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Decoy Site Modal (.modal-md) */}
      <Modal
        open={decoyOpen}
        size="md"
        title={decoyDraft.id ? `编辑伪装站 · ${decoyDraft.domain}` : '新建节点伪装站'}
        subtitle="自动按域名后缀匹配主控 CF DNS 凭证池 · 绝不要求手动输入 CF API Token"
        onClose={() => setDecoyOpen(false)}
        footer={
          <div className="w-full flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setDecoyOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={
                upsertDecoyMutation.isPending || !decoyDraft.domain.trim() || !decoyDraft.node_uuid
              }
              onClick={() => void handleSaveDecoy()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              保存伪装站
            </button>
          </div>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">所属节点 *</span>
            <select
              value={decoyDraft.node_uuid}
              onChange={(e) => setDecoyDraft({ ...decoyDraft, node_uuid: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">CF DNS 凭证（自动按根域匹配）</span>
            <select
              value={decoyDraft.cf_credential_id}
              onChange={(e) => setDecoyDraft({ ...decoyDraft, cf_credential_id: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="corporate">企业官网 (Corporate)</option>
              <option value="blog">技术博客 (Blog)</option>
              <option value="saas">SaaS 官网 (SaaS)</option>
              <option value="status">API 状态页 (Status)</option>
            </select>
          </label>
          <label className="space-y-1 sm:col-span-2">
            <span className="text-[var(--muted-foreground)]">关联证书 (cert_id)</span>
            <select
              value={decoyDraft.cert_id}
              onChange={(e) => setDecoyDraft({ ...decoyDraft, cert_id: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="">自动匹配节点 / Root 通配符证书</option>
              {certs.map((c) => (
                <option key={c.id} value={c.id}>
                  [{c.mode}] {c.share_domain || c.domain}
                  {c.node_uuid ? ` (${serverNameMap.get(c.node_uuid) || c.node_uuid.slice(0, 8)})` : ''}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">独立并发连接上限</span>
            <NumberInput
              min={16}
              value={decoyDraft.max_conns}
              onChange={(v) => setDecoyDraft({ ...decoyDraft, max_conns: v })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <div className="flex items-center justify-between p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
            <div>
              <div className="font-medium">启用伪装站</div>
              <div className="text-[11px] text-[var(--muted-foreground)]">
                关闭后停止该节点内置双回环伪装服务
              </div>
            </div>
            <Switch
              checked={decoyDraft.enabled}
              onChange={(next) => setDecoyDraft({ ...decoyDraft, enabled: next })}
              ariaLabel="启用伪装站"
            />
          </div>
          <div className="sm:col-span-2 flex items-center justify-between p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
            <div>
              <div className="font-medium">开启公网 :80 → 301 HTTPS</div>
              <div className="text-[11px] text-[var(--muted-foreground)]">
                基于 CAP_NET_BIND_SERVICE
              </div>
            </div>
            <Switch
              checked={decoyDraft.enable_http80}
              onChange={(next) => setDecoyDraft({ ...decoyDraft, enable_http80: next })}
              ariaLabel="开启公网 80 跳转"
            />
          </div>
          <label className="sm:col-span-2 flex items-center justify-between p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)] cursor-pointer">
            <div>
              <div className="font-medium">同步 CF A/AAAA 解析记录 (sync_dns)</div>
              <div className="text-[11px] text-[var(--muted-foreground)]">
                由主控面板调用 Cloudflare DNS API 自动写入该节点的 A/AAAA 解析（Agent 永不接触 CF Token）
              </div>
            </div>
            <input
              type="checkbox"
              disabled={!decoyDraft.cf_credential_id}
              checked={Boolean(decoyDraft.sync_dns && decoyDraft.cf_credential_id)}
              onChange={(e) => setDecoyDraft({ ...decoyDraft, sync_dns: e.target.checked })}
              className="w-4 h-4 accent-[var(--primary)] disabled:opacity-40"
            />
          </label>
        </div>
      </Modal>

      {/* Bind Root Wildcard Cert to Node Modal (.modal-sm) */}
      <Modal
        open={Boolean(bindCertTarget)}
        size="sm"
        title={`绑定通配符证书到节点 · ${bindCertTarget?.domain ?? ''}`}
        subtitle="将主控 Root 通配符证书分发至指定 VPS 并生成对应单级子域节点证书"
        onClose={() => setBindCertTarget(null)}
        footer={
          <div className="w-full flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setBindCertTarget(null)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={bindRootCertMutation.isPending || !bindNodeUuid || !bindShareDomain.trim()}
              onClick={() => void handleBindRootCert()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              {bindRootCertMutation.isPending ? '下发中...' : '确认绑定并下发'}
            </button>
          </div>
        }
      >
        <div className="space-y-3">
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">目标节点 *</span>
            <select
              value={bindNodeUuid}
              onChange={(e) => setBindNodeUuid(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="">请选择节点</option>
              {servers.map((s) => (
                <option key={s.uuid} value={s.uuid}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">分配单级子域名 (share_domain) *</span>
            <input
              type="text"
              value={bindShareDomain}
              onChange={(e) => setBindShareDomain(e.target.value)}
              placeholder="us1.example.com"
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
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
          <div className="w-full flex items-center justify-end gap-2">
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
          </div>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1 sm:col-span-2">
            <span className="text-[var(--muted-foreground)]">证书模式</span>
            <select
              value={certDraft.mode}
              onChange={(e) =>
                setCertDraft({ ...certDraft, mode: e.target.value as CertItem['mode'] })
              }
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          {certDraft.mode !== 'file' && (
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">CF DNS 凭证</span>
              <select
                value={certDraft.cf_credential_id}
                onChange={(e) => setCertDraft({ ...certDraft, cf_credential_id: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">私钥文件路径 (key_path)</span>
                <input
                  type="text"
                  value={certDraft.key_path}
                  onChange={(e) => setCertDraft({ ...certDraft, key_path: e.target.value })}
                  placeholder="/opt/lite-plus-agent/certs/privkey.pem"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                />
              </label>
            </>
          )}
        </div>
      </Modal>
    </section>
  );
}
