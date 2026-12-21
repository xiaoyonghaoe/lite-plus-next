import { useMemo, useState } from 'react';
import {
  useDeleteOutboundMutation,
  useInbounds,
  useOutboundFromInboundMutation,
  useOutbounds,
  useParseOutboundUriMutation,
  useProbeOutboundMutation,
  useServers,
  useUpsertOutboundMutation,
} from '../api/endpoints';
import type { OutboundItem, OutboundProbeNodeResult } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { ALL_PROTOCOLS, type ProxyProtocol } from '../lib/inboundRules';

type OutboundModalTab = 'basic' | 'stream';

interface OutboundDraft {
  id?: string;
  tag: string;
  protocol: ProxyProtocol | 'freedom';
  address: string;
  port: number;
  source_inbound_id: string;
  node_uuids: string[];
  password_or_uuid: string;
  ss_method: string;
  domain_strategy: string;
  transport: string;
  security: string;
  sni: string;
  reality_meta: string;
  enabled: boolean;
}

const EMPTY_DRAFT: OutboundDraft = {
  tag: '',
  protocol: 'shadowsocks',
  address: '',
  port: 443,
  source_inbound_id: '',
  node_uuids: [],
  password_or_uuid: '',
  ss_method: '2022-blake3-aes-128-gcm',
  domain_strategy: 'AsIs',
  transport: 'tcp',
  security: 'none',
  sni: '',
  reality_meta: '',
  enabled: true,
};

function formatProtocolCore(o: OutboundItem): { proto: string; core: string } {
  const protoMap: Record<OutboundItem['protocol'], string> = {
    shadowsocks: 'Shadowsocks 2022',
    vless: 'VLESS',
    vmess: 'VMess',
    trojan: 'Trojan',
    anytls: 'AnyTLS',
    hysteria2: 'Hysteria2',
    tuic: 'TUIC',
    socks: 'SOCKS5',
    http: 'HTTP',
    freedom: 'Freedom',
  };
  const strategy = String(o.settings['domain_strategy'] ?? '');
  const core = strategy.startsWith('xray')
    ? 'xray'
    : o.protocol === 'freedom'
      ? 'xray'
      : 'sing-box';
  return { proto: protoMap[o.protocol] ?? o.protocol.toUpperCase(), core };
}

function buildOutboundSecrets(
  protocol: OutboundDraft['protocol'],
  cred: string,
): Record<string, string> | undefined {
  const clean = cred.trim();
  if (!clean || protocol === 'freedom') return undefined;
  if (protocol === 'vless' || protocol === 'vmess') {
    return { uuid: clean };
  }
  return { password: clean };
}

export function OutboundsPage() {
  const outboundsQuery = useOutbounds();
  const serversQuery = useServers();
  const inboundsQuery = useInbounds();
  const upsertMutation = useUpsertOutboundMutation();
  const deleteMutation = useDeleteOutboundMutation();
  const probeMutation = useProbeOutboundMutation();
  const parseUriMutation = useParseOutboundUriMutation();
  const fromInboundMutation = useOutboundFromInboundMutation();

  const [editOpen, setEditOpen] = useState(false);
  const [modalTab, setModalTab] = useState<OutboundModalTab>('basic');
  const [draft, setDraft] = useState<OutboundDraft>(EMPTY_DRAFT);
  const [shareUri, setShareUri] = useState('');
  const [importHint, setImportHint] = useState<string | null>(null);
  const [probeOpen, setProbeOpen] = useState(false);
  const [probeTitle, setProbeTitle] = useState('');
  const [probeUrl, setProbeUrl] = useState('https://www.gstatic.com/generate_204');
  const [probeResults, setProbeResults] = useState<OutboundProbeNodeResult[]>([]);
  const [probeAt, setProbeAt] = useState<string | null>(null);
  const [lastProbePayload, setLastProbePayload] = useState<{
    outbound_id?: string;
    spec?: Partial<OutboundItem>;
    node_uuids?: string[];
  } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const outbounds = useMemo(() => outboundsQuery.data ?? [], [outboundsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);
  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);

  const openNew = () => {
    setDraft({
      ...EMPTY_DRAFT,
      node_uuids: servers[0] ? [servers[0].uuid] : [],
    });
    setModalTab('basic');
    setShareUri('');
    setImportHint(null);
    setEditOpen(true);
  };

  const openEdit = (o: OutboundItem) => {
    setDraft({
      id: o.id,
      tag: o.tag,
      protocol: o.protocol,
      address: o.address,
      port: o.port,
      source_inbound_id: o.source_inbound_id ?? '',
      node_uuids: [...o.node_uuids],
      password_or_uuid: String(o.settings['password'] ?? o.settings['uuid'] ?? ''),
      ss_method: String(o.settings['method'] ?? '2022-blake3-aes-128-gcm'),
      domain_strategy: String(o.settings['domain_strategy'] ?? 'AsIs'),
      transport: String(o.settings['transport'] ?? 'tcp'),
      security: String(o.settings['security'] ?? 'none'),
      sni: String(o.settings['sni'] ?? ''),
      reality_meta: String(o.settings['reality_meta'] ?? ''),
      enabled: o.enabled,
    });
    setModalTab('basic');
    setShareUri('');
    setImportHint(null);
    setEditOpen(true);
  };

  const handleImportInbound = async (inboundId: string) => {
    if (!inboundId) {
      setDraft((prev) => ({ ...prev, source_inbound_id: '' }));
      return;
    }
    setErrorState(null);
    try {
      const parsed = await fromInboundMutation.mutateAsync(inboundId);
      const settings = parsed.settings ?? {};
      const secrets = parsed.secrets ?? {};
      setDraft((prev) => ({
        ...prev,
        source_inbound_id: inboundId,
        tag: prev.tag || parsed.tag || '',
        protocol: parsed.protocol ?? prev.protocol,
        address: parsed.address ?? prev.address,
        port: parsed.port ?? prev.port,
        password_or_uuid: String(secrets['password'] ?? secrets['uuid'] ?? prev.password_or_uuid),
        ss_method: String(settings['method'] ?? settings['ss_method'] ?? prev.ss_method),
        transport: String(settings['transport'] ?? prev.transport),
        security: String(settings['security'] ?? prev.security),
        sni: String(settings['sni'] ?? prev.sni),
      }));
      setImportHint(
        `✓ 已由服务端从入站「${parsed.tag || inboundId}」填充协议、地址与安全参数`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleParseUri = async () => {
    const trimmed = shareUri.trim();
    if (!trimmed) return;
    setErrorState(null);
    try {
      const parsed = await parseUriMutation.mutateAsync(trimmed);
      const settings = parsed.settings ?? {};
      const secrets = parsed.secrets ?? {};
      setDraft((prev) => ({
        ...prev,
        tag: parsed.tag || prev.tag,
        protocol: parsed.protocol ?? prev.protocol,
        address: parsed.address ?? prev.address,
        port: parsed.port ?? prev.port,
        password_or_uuid: String(secrets['password'] ?? secrets['uuid'] ?? prev.password_or_uuid),
        ss_method: String(settings['method'] ?? prev.ss_method),
        transport: String(settings['transport'] ?? prev.transport),
        security: String(settings['security'] ?? prev.security),
        sni: String(settings['sni'] ?? prev.sni),
      }));
      setImportHint(
        `✓ 服务端已解析分享链接 ${String(parsed.protocol ?? '').toUpperCase()} (${parsed.address}:${parsed.port})`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const toggleNode = (uuid: string) => {
    setDraft((prev) => ({
      ...prev,
      node_uuids: prev.node_uuids.includes(uuid)
        ? prev.node_uuids.filter((x) => x !== uuid)
        : [...prev.node_uuids, uuid],
    }));
  };

  const runProbe = async (
    title: string,
    payload: { outbound_id?: string; spec?: Partial<OutboundItem>; node_uuids?: string[] },
  ) => {
    setProbeTitle(title);
    setLastProbePayload(payload);
    setProbeResults([]);
    setProbeAt(null);
    setProbeOpen(true);
    setErrorState(null);
    try {
      const res = await probeMutation.mutateAsync({ ...payload, probe_url: probeUrl });
      setProbeResults(res.results ?? []);
      setProbeAt(new Date().toLocaleTimeString('zh-CN', { hour12: false }));
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleProbeBeforeSave = () => {
    const secrets = buildOutboundSecrets(draft.protocol, draft.password_or_uuid);
    void runProbe(`保存前预检 · ${draft.tag || draft.address}`, {
      node_uuids: draft.node_uuids,
      spec: {
        tag: draft.tag.trim() || 'probe-preview',
        protocol: draft.protocol,
        address: draft.address.trim(),
        port: draft.port,
        secrets,
        settings: {
          method: draft.ss_method,
          domain_strategy: draft.domain_strategy,
          transport: draft.transport,
          security: draft.security,
          sni: draft.sni,
          reality_meta: draft.reality_meta,
        },
      },
    });
  };

  const handleSave = async () => {
    const cleanTag = draft.tag.trim();
    if (!cleanTag || cleanTag === 'direct' || cleanTag === 'block') {
      setErrorState(new Error('出站名称不能为空，且不可与内置保留目标 direct / block 重名'));
      return;
    }
    setErrorState(null);
    setNotice(null);
    const secrets = buildOutboundSecrets(draft.protocol, draft.password_or_uuid);
    try {
      await upsertMutation.mutateAsync({
        id: draft.id,
        tag: cleanTag,
        protocol: draft.protocol,
        address: draft.protocol === 'freedom' ? '' : draft.address.trim(),
        port: draft.protocol === 'freedom' ? 0 : draft.port,
        source_inbound_id: draft.source_inbound_id || null,
        node_uuids: draft.node_uuids,
        enabled: draft.enabled,
        ...(secrets ? { secrets } : {}),
        settings: {
          method: draft.ss_method,
          domain_strategy: draft.domain_strategy,
          transport: draft.transport,
          security: draft.security,
          sni: draft.sni,
          reality_meta: draft.reality_meta,
        },
      });
      setEditOpen(false);
      setNotice(`出站「${cleanTag}」已保存并推送至 ${draft.node_uuids.length} 个节点`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const probeSummary = useMemo(() => {
    const okRows = probeResults.filter((r) => r.ok);
    const validRtts = okRows
      .map((r) => r.http_rtt_ms)
      .filter((v): v is number => typeof v === 'number' && v >= 0);
    const avgMs =
      validRtts.length > 0
        ? validRtts.reduce((sum, v) => sum + v, 0) / validRtts.length
        : null;
    return {
      okCount: okRows.length,
      totalCount: probeResults.length,
      avgMs,
    };
  }, [probeResults]);

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">出站管理</h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            简洁出站配置（支持多节点部署、从入站/分享链接一键导入），配合「虚拟入站 + 路由规则」灵活指定不同落地；所有测速统一弹框展示
          </p>
        </div>
        <button
          type="button"
          onClick={openNew}
          className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition"
        >
          + 新建出站
        </button>
      </div>

      <FeedbackBanner
        error={errorState || outboundsQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {outboundsQuery.isLoading ? (
        <LoadingBar text="正在加载出站列表..." />
      ) : outbounds.length === 0 ? (
        <EmptyState
          title="暂无自定义出站"
          description="系统默认内置 direct 与 block；可点击「+ 新建出站」添加单跳落地出站并多节点统一下发"
          action={
            <button
              type="button"
              onClick={openNew}
              className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              + 新建出站
            </button>
          }
        />
      ) : (
        <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border)] flex items-center justify-between gap-2">
            <div className="text-sm font-semibold">出站列表（支持多节点统一部署）</div>
            <span className="text-xs text-[var(--muted-foreground)]">
              共 {outbounds.length} 条自定义出站 · 内置保留 direct / block
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse min-w-[740px]">
              <thead>
                <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                  <th className="py-3 px-4 font-medium">出站名称 (Tag)</th>
                  <th className="py-3 px-4 font-medium">部署目标节点（多节点）</th>
                  <th className="py-3 px-4 font-medium">协议 / 内核</th>
                  <th className="py-3 px-4 font-medium">目标地址:端口</th>
                  <th className="py-3 px-4 font-medium">下发状态</th>
                  <th className="py-3 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--card-border)]">
                {outbounds.map((o) => {
                  const meta = formatProtocolCore(o);
                  return (
                    <tr key={o.id} className="hover:bg-[var(--content)] transition">
                      <td className="py-3 px-4 font-medium whitespace-nowrap">{o.tag}</td>
                      <td className="py-3 px-4">
                        <div className="flex flex-wrap gap-1">
                          {o.node_uuids.map((uid) => (
                            <span key={uid} className="px-1.5 py-0.5 rounded pill-muted">
                              {serverNameMap.get(uid) || uid}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {meta.proto} · {meta.core}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums whitespace-nowrap">
                        {o.protocol === 'freedom' ? (
                          <span className="font-sans text-[var(--muted-foreground)]">直连出口</span>
                        ) : (
                          `${o.address}:${o.port}`
                        )}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <Pill variant={o.enabled ? 'success' : 'muted'}>
                          {o.enabled
                            ? `${o.node_uuids.length}/${o.node_uuids.length} 已生效`
                            : '已禁用'}
                        </Pill>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                        {o.protocol !== 'freedom' && (
                          <button
                            type="button"
                            onClick={() =>
                              void runProbe(`${o.tag} (${o.address}:${o.port} · ${meta.proto})`, {
                                outbound_id: o.id,
                                node_uuids: o.node_uuids,
                              })
                            }
                            className="px-2 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)]"
                          >
                            测速
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => openEdit(o)}
                          className="px-2 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                        >
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            if (window.confirm(`确认删除出站「${o.tag}」？`)) {
                              deleteMutation.mutate(o.id, {
                                onSuccess: () => setNotice(`出站「${o.tag}」已删除`),
                                onError: (err) => setErrorState(err),
                              });
                            }
                          }}
                          className="px-2 py-1 rounded-md border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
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

      {/* Outbound Edit Modal (.modal-lg, 2 Tabs) */}
      <Modal
        open={editOpen}
        size="lg"
        title={
          draft.id
            ? `编辑出站 · ${draft.tag}`
            : '新建出站（支持多节点部署 & 保存前先测延迟）'
        }
        subtitle="支持粘贴分享链接或从已有入站一键导入 · 禁用保留名 direct / block"
        onClose={() => setEditOpen(false)}
        tabs={
          <div className="flex items-center gap-1 text-xs -mb-px">
            {(
              [
                ['basic', '1. 基础与多节点部署'],
                ['stream', '2. 传输 · 安全'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setModalTab(k)}
                className={`px-3 py-2 border-b-2 transition ${
                  modalTab === k
                    ? 'border-[var(--primary)] text-[var(--primary)] font-semibold'
                    : 'border-transparent text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        }
        footer={
          <div className="w-full flex flex-wrap items-center justify-between gap-2 text-xs">
            <button
              type="button"
              disabled={probeMutation.isPending || draft.node_uuids.length === 0 || draft.protocol === 'freedom'}
              onClick={handleProbeBeforeSave}
              className="px-3 py-2 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium hover:opacity-85 disabled:opacity-50"
            >
              ⚡ 弹框先测延迟（不保存）
            </button>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setEditOpen(false)}
                className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
              >
                取消
              </button>
              <button
                type="button"
                disabled={upsertMutation.isPending || !draft.tag.trim()}
                onClick={() => void handleSave()}
                className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
              >
                {upsertMutation.isPending ? '保存中...' : '保存并下发'}
              </button>
            </div>
          </div>
        }
      >
        {/* Quick Import Bar (soft-primary-box) */}
        <div className="p-3.5 rounded-xl soft-primary-box space-y-2.5">
          <div className="font-semibold">极速导入（二选一）</div>
          <div className="flex flex-col sm:flex-row gap-2">
            <select
              value={draft.source_inbound_id}
              disabled={fromInboundMutation.isPending}
              onChange={(e) => void handleImportInbound(e.target.value)}
              className="sm:w-1/2 px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="">从已有入站一键填充...</option>
              {inbounds.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.name} ({i.protocol} :{i.port})
                </option>
              ))}
            </select>
            <div className="sm:w-1/2 flex gap-1.5">
              <input
                type="text"
                value={shareUri}
                onChange={(e) => setShareUri(e.target.value)}
                placeholder="粘贴 ss:// / vless:// / anytls:// 链接"
                className="flex-1 px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono text-[var(--foreground)]"
              />
              <button
                type="button"
                disabled={parseUriMutation.isPending || !shareUri.trim()}
                onClick={() => void handleParseUri()}
                className="shrink-0 px-2.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
              >
                {parseUriMutation.isPending ? '解析中...' : '解析'}
              </button>
            </div>
          </div>
          {importHint && <div className="text-[var(--success)]">{importHint}</div>}
        </div>

        {/* OUT TAB 1: BASIC */}
        {modalTab === 'basic' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">出站标识 (Tag)</span>
                <input
                  type="text"
                  value={draft.tag}
                  onChange={(e) => setDraft({ ...draft, tag: e.target.value })}
                  placeholder="不可为 direct / block"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">出站协议</span>
                <select
                  value={draft.protocol}
                  onChange={(e) =>
                    setDraft({ ...draft, protocol: e.target.value as OutboundDraft['protocol'] })
                  }
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                >
                  <option value="freedom">Freedom (直连出口)</option>
                  {ALL_PROTOCOLS.map((p) => (
                    <option key={p} value={p}>
                      {p.toUpperCase()}
                    </option>
                  ))}
                </select>
              </label>

              {draft.protocol !== 'freedom' && (
                <>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">目标服务器地址 (Address)</span>
                    <input
                      type="text"
                      value={draft.address}
                      onChange={(e) => setDraft({ ...draft, address: e.target.value })}
                      placeholder="IP 或域名"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">目标端口 (Port)</span>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={draft.port}
                      onChange={(e) => setDraft({ ...draft, port: Number(e.target.value) })}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">
                      {draft.protocol === 'shadowsocks' ? 'SS 密钥 (Password)' : '加密 / UUID / 密码'}
                    </span>
                    <input
                      type="password"
                      value={draft.password_or_uuid}
                      onChange={(e) => setDraft({ ...draft, password_or_uuid: e.target.value })}
                      placeholder={draft.id ? '留空保持当前加密密钥不变' : '写入加密 secrets'}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  {draft.protocol === 'shadowsocks' ? (
                    <label className="space-y-1">
                      <span className="text-[var(--muted-foreground)]">SS 加密算法 (method)</span>
                      <input
                        type="text"
                        value={draft.ss_method}
                        onChange={(e) => setDraft({ ...draft, ss_method: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                      />
                    </label>
                  ) : (
                    <label className="space-y-1">
                      <span className="text-[var(--muted-foreground)]">
                        内核与域名策略 (domain_strategy)
                      </span>
                      <select
                        value={draft.domain_strategy}
                        onChange={(e) => setDraft({ ...draft, domain_strategy: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                      >
                        <option value="AsIs">sing-box · AsIs (跟随节点栈)</option>
                        <option value="UseIPv4">sing-box · 仅 IPv4 (UseIPv4)</option>
                        <option value="UseIPv6">sing-box · 仅 IPv6 (UseIPv6)</option>
                        <option value="xray-AsIs">xray-core · AsIs</option>
                      </select>
                    </label>
                  )}
                </>
              )}
            </div>

            <div className="p-3.5 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-1">
                <span className="font-semibold">部署到哪些线路节点（支持多节点单跳出站）</span>
                <span className="text-[var(--muted-foreground)]">
                  已选 {draft.node_uuids.length} 台 · 通过虚拟入站 + 路由指定落地
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {servers.map((s) => {
                  const checked = draft.node_uuids.includes(s.uuid);
                  return (
                    <button
                      key={s.uuid}
                      type="button"
                      onClick={() => toggleNode(s.uuid)}
                      className={`px-3 py-1.5 rounded-lg border transition ${
                        checked
                          ? 'pill-primary font-medium'
                          : 'border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]'
                      }`}
                    >
                      {checked ? '✓ ' : '+ '}
                      {s.name}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {/* OUT TAB 2: STREAM & SECURITY */}
        {modalTab === 'stream' && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">传输协议</span>
              <select
                value={draft.transport}
                onChange={(e) => setDraft({ ...draft, transport: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="tcp">tcp</option>
                <option value="ws">ws</option>
                <option value="grpc">grpc</option>
                <option value="httpupgrade">httpupgrade</option>
                <option value="quic">quic</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">安全模式</span>
              <select
                value={draft.security}
                onChange={(e) => setDraft({ ...draft, security: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="none">none</option>
                <option value="tls">tls</option>
                <option value="reality">reality</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">SNI / uTLS 指纹</span>
              <input
                type="text"
                value={draft.sni}
                onChange={(e) => setDraft({ ...draft, sni: e.target.value })}
                placeholder="例如 chrome / domain.com"
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">REALITY PublicKey / ShortID</span>
              <input
                type="text"
                value={draft.reality_meta}
                onChange={(e) => setDraft({ ...draft, reality_meta: e.target.value })}
                placeholder="选 REALITY 时填写"
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
              />
            </label>
          </div>
        )}
      </Modal>

      {/* Centered Multi-Node Probe Result Modal (.modal-md) with 3-Card Summary Strip */}
      <Modal
        open={probeOpen}
        size="md"
        title="⚡ 节点链路测速与协议握手结果"
        subtitle={`目标：${probeTitle} · 并行执行协议端到端 204 + TCP 握手双指标`}
        onClose={() => setProbeOpen(false)}
        footer={
          <div className="w-full flex items-center justify-between gap-2 text-xs">
            <span className="text-[var(--muted-foreground)] tabular-nums">
              {probeAt ? `测速时间：${probeAt}` : ''}
            </span>
            <div className="flex gap-2">
              {lastProbePayload && (
                <button
                  type="button"
                  disabled={probeMutation.isPending}
                  onClick={() => void runProbe(probeTitle, lastProbePayload)}
                  className="px-3.5 py-2 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium disabled:opacity-50"
                >
                  {probeMutation.isPending ? '⏳ 测速中...' : '🔄 重新测速'}
                </button>
              )}
              <button
                type="button"
                onClick={() => setProbeOpen(false)}
                className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
              >
                关闭
              </button>
            </div>
          </div>
        }
      >
        <div className="space-y-4">
          <div className="flex items-center gap-2">
            <span className="text-[var(--muted-foreground)] shrink-0">测速目标 URL</span>
            <input
              type="text"
              value={probeUrl}
              onChange={(e) => setProbeUrl(e.target.value)}
              className="flex-1 px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
            {lastProbePayload && (
              <button
                type="button"
                disabled={probeMutation.isPending}
                onClick={() => void runProbe(probeTitle, lastProbePayload)}
                className="shrink-0 px-3 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
              >
                {probeMutation.isPending ? '测速中...' : '重新测速'}
              </button>
            )}
          </div>

          {/* 3-Card Summary Strip (probeModalSummary) */}
          <div className="grid grid-cols-3 gap-2.5 text-center">
            {probeMutation.isPending ? (
              <div className="col-span-3 p-3 rounded-xl bg-[var(--content)] text-[var(--muted-foreground)]">
                正在并行下发探测任务至各节点 Agent...
              </div>
            ) : (
              <>
                <div className="p-3 rounded-xl bg-[var(--content)] border border-[var(--card-border)]">
                  <div className="text-[var(--muted-foreground)]">通过项 / 总项</div>
                  <div className="text-base font-bold tabular-nums mt-0.5 text-[var(--success)]">
                    {probeSummary.okCount} / {probeSummary.totalCount}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-[var(--content)] border border-[var(--card-border)]">
                  <div className="text-[var(--muted-foreground)]">平均端到端延迟</div>
                  <div className="text-base font-bold tabular-nums mt-0.5">
                    {probeSummary.avgMs !== null ? `${probeSummary.avgMs.toFixed(1)} ms` : '--'}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-[var(--content)] border border-[var(--card-border)]">
                  <div className="text-[var(--muted-foreground)]">模式</div>
                  <div className="text-sm font-semibold mt-1 text-[var(--primary)]">
                    代理协议 204 + TCP
                  </div>
                </div>
              </>
            )}
          </div>

          {probeMutation.isPending ? (
            <LoadingBar text="等待 Agent 返回 TCP 握手与协议端到端 204 探测结果..." />
          ) : probeResults.length === 0 ? (
            <EmptyState
              title="暂无测速结果"
              description="请确认已绑定至少一台在线节点，或检查上方错误提示"
            />
          ) : (
            <div className="rounded-xl border border-[var(--card-border)] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[520px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-2.5 px-3.5 font-medium">探测源 / 检查项</th>
                      <th className="py-2.5 px-3.5 font-medium">TCP 握手 RTT</th>
                      <th className="py-2.5 px-3.5 font-medium">协议 204 / TLS 延迟</th>
                      <th className="py-2.5 px-3.5 font-medium">出口 IP / 证书</th>
                      <th className="py-2.5 px-3.5 font-medium">诊断结论</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {probeResults.map((r) => (
                      <tr key={r.node_uuid}>
                        <td className="py-2.5 px-3.5 font-medium">{r.node_name}</td>
                        <td className="py-2.5 px-3.5 font-mono tabular-nums">
                          {r.tcp_rtt_ms !== null ? (
                            `${r.tcp_rtt_ms.toFixed(1)} ms`
                          ) : (
                            <span className="text-[var(--error)]">超时</span>
                          )}
                        </td>
                        <td
                          className={`py-2.5 px-3.5 font-mono tabular-nums font-semibold ${
                            r.ok ? 'text-[var(--success)]' : 'text-[var(--error)]'
                          }`}
                        >
                          {r.http_rtt_ms !== null ? `${r.http_rtt_ms.toFixed(1)} ms` : '--'}
                        </td>
                        <td className="py-2.5 px-3.5 font-mono text-[var(--muted-foreground)]">
                          {r.egress_ip || '--'}
                        </td>
                        <td className="py-2.5 px-3.5">
                          {r.ok ? (
                            <Pill variant="success">204 OK · 协议握手通过</Pill>
                          ) : (
                            <div className="space-y-0.5">
                              <Pill variant="error">{r.error_category || 'failed'}</Pill>
                              {r.error_detail && (
                                <div className="text-[10px] text-[var(--muted-foreground)]">
                                  {r.error_detail}
                                </div>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </Modal>
    </section>
  );
}
