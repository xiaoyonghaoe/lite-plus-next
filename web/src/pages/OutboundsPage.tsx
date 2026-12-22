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
import { Switch } from '../components/ui/Switch';
import { ALL_PROTOCOLS } from '../lib/inboundRules';
import {
  applyParsedOutboundToDraft,
  buildOutboundSecrets,
  buildOutboundSettings,
  draftFromSavedOutbound,
  EMPTY_OUTBOUND_DRAFT,
  formatProbeHttpRtt,
  formatProbeTcpRtt,
  type OutboundDraft,
} from '../lib/outboundForm';

type OutboundModalTab = 'basic' | 'stream';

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
  const [draft, setDraft] = useState<OutboundDraft>(EMPTY_OUTBOUND_DRAFT);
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
      ...EMPTY_OUTBOUND_DRAFT,
      node_uuids: servers[0] ? [servers[0].uuid] : [],
    });
    setModalTab('basic');
    setShareUri('');
    setImportHint(null);
    setEditOpen(true);
  };

  const openEdit = (o: OutboundItem) => {
    setDraft(draftFromSavedOutbound(o));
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
      setDraft((prev) =>
        applyParsedOutboundToDraft(prev, parsed, {
          sourceInboundId: inboundId,
          keepExistingTag: true,
        }),
      );
      setImportHint(
        `✓ 已由服务端从入站「${parsed.tag || inboundId}」填充协议、凭证、传输与安全参数`,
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
      setDraft((prev) => applyParsedOutboundToDraft(prev, parsed));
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
    const secrets = buildOutboundSecrets(draft);
    const settings = buildOutboundSettings(draft);
    void runProbe(`保存前预检 · ${draft.tag || draft.address}`, {
      ...(draft.id ? { outbound_id: draft.id } : {}),
      node_uuids: draft.node_uuids,
      spec: {
        tag: draft.tag.trim() || 'probe-preview',
        protocol: draft.protocol,
        address: draft.address.trim(),
        port: draft.port,
        ...(secrets ? { secrets } : {}),
        settings,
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
    const secrets = buildOutboundSecrets(draft);
    const settings = buildOutboundSettings(draft);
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
        settings,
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

                  {(draft.protocol === 'http' || draft.protocol === 'socks') && (
                    <label className="space-y-1">
                      <span className="text-[var(--muted-foreground)]">认证用户名 (Username)</span>
                      <input
                        type="text"
                        value={draft.username}
                        onChange={(e) => setDraft({ ...draft, username: e.target.value })}
                        placeholder={draft.id ? '留空保持当前用户名不变' : '可选，写入加密 secrets'}
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                      />
                    </label>
                  )}

                  {(draft.protocol === 'vless' ||
                    draft.protocol === 'vmess' ||
                    draft.protocol === 'tuic') && (
                    <label className="space-y-1">
                      <span className="text-[var(--muted-foreground)]">UUID</span>
                      <input
                        type="password"
                        value={draft.uuid}
                        onChange={(e) => setDraft({ ...draft, uuid: e.target.value })}
                        placeholder={draft.id ? '留空保持当前 UUID 不变' : '写入加密 secrets'}
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                      />
                    </label>
                  )}

                  {draft.protocol !== 'vless' && draft.protocol !== 'vmess' && (
                    <label className="space-y-1">
                      <span className="text-[var(--muted-foreground)]">
                        {draft.protocol === 'shadowsocks'
                          ? 'SS 密钥 (Password)'
                          : '认证密码 (Password)'}
                      </span>
                      <input
                        type="password"
                        value={draft.password}
                        onChange={(e) => setDraft({ ...draft, password: e.target.value })}
                        placeholder={draft.id ? '留空保持当前密码不变' : '写入加密 secrets'}
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                      />
                    </label>
                  )}

                  {draft.protocol === 'shadowsocks' && (
                    <label className="space-y-1">
                      <span className="text-[var(--muted-foreground)]">SS 加密算法 (method)</span>
                      <input
                        type="text"
                        value={draft.ss_method}
                        onChange={(e) => setDraft({ ...draft, ss_method: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                      />
                    </label>
                  )}
                </>
              )}

              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">
                  内核与域名策略 (domain_strategy)
                </span>
                <select
                  value={draft.domain_strategy}
                  onChange={(e) => setDraft({ ...draft, domain_strategy: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                >
                  <option value="AsIs">AsIs (跟随节点栈)</option>
                  <option value="UseIPv4">仅 IPv4 (UseIPv4)</option>
                  <option value="UseIPv6">仅 IPv6 (UseIPv6)</option>
                  <option value="UseIPv4v6">IPv4 优先 (UseIPv4v6)</option>
                  <option value="UseIPv6v4">IPv6 优先 (UseIPv6v4)</option>
                  <option value="xray-AsIs">xray-core · AsIs</option>
                </select>
              </label>

              <div className="flex items-center justify-between px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
                <div>
                  <div className="font-medium">启用该出站</div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    停用后将从节点快照移除，不参与路由转发
                  </div>
                </div>
                <Switch
                  checked={draft.enabled}
                  onChange={(next) => setDraft({ ...draft, enabled: next })}
                  ariaLabel="启用出站"
                />
              </div>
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
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">传输协议 (transport)</span>
                <select
                  value={draft.transport}
                  onChange={(e) => setDraft({ ...draft, transport: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                >
                  <option value="tcp">tcp (raw)</option>
                  <option value="ws">ws (WebSocket)</option>
                  <option value="grpc">grpc</option>
                  <option value="httpupgrade">httpupgrade</option>
                  <option value="xhttp">xhttp (Xray)</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">安全模式 (security)</span>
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

              {draft.transport === 'ws' && (
                <>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">WebSocket 路径 (ws_path)</span>
                    <input
                      type="text"
                      value={draft.ws_path}
                      onChange={(e) => setDraft({ ...draft, ws_path: e.target.value })}
                      placeholder="/"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">WebSocket Host (ws_host)</span>
                    <input
                      type="text"
                      value={draft.ws_host}
                      onChange={(e) => setDraft({ ...draft, ws_host: e.target.value })}
                      placeholder="可选"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                </>
              )}

              {draft.transport === 'grpc' && (
                <label className="space-y-1 sm:col-span-2">
                  <span className="text-[var(--muted-foreground)]">gRPC ServiceName (grpc_service)</span>
                  <input
                    type="text"
                    value={draft.grpc_service}
                    onChange={(e) => setDraft({ ...draft, grpc_service: e.target.value })}
                    placeholder="gun"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
              )}

              {(draft.transport === 'httpupgrade' || draft.transport === 'xhttp') && (
                <>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">HTTP 路径 (http_path)</span>
                    <input
                      type="text"
                      value={draft.http_path}
                      onChange={(e) => setDraft({ ...draft, http_path: e.target.value })}
                      placeholder="/"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">HTTP Host (http_host)</span>
                    <input
                      type="text"
                      value={draft.http_host}
                      onChange={(e) => setDraft({ ...draft, http_host: e.target.value })}
                      placeholder="可选"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  {draft.transport === 'xhttp' && (
                    <label className="space-y-1">
                      <span className="text-[var(--muted-foreground)]">XHTTP 模式 (http_mode)</span>
                      <select
                        value={draft.http_mode}
                        onChange={(e) => setDraft({ ...draft, http_mode: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                      >
                        <option value="auto">auto</option>
                        <option value="packet-up">packet-up</option>
                        <option value="stream-up">stream-up</option>
                        <option value="stream-one">stream-one</option>
                      </select>
                    </label>
                  )}
                </>
              )}

              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">SNI (server_name)</span>
                <input
                  type="text"
                  value={draft.sni}
                  onChange={(e) => setDraft({ ...draft, sni: e.target.value })}
                  placeholder="例如 example.com"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">uTLS 指纹 (fingerprint)</span>
                <input
                  type="text"
                  value={draft.fingerprint}
                  onChange={(e) => setDraft({ ...draft, fingerprint: e.target.value })}
                  placeholder="例如 chrome / firefox / safari"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                />
              </label>

              {draft.protocol === 'vless' && (
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">VLESS Flow</span>
                  <input
                    type="text"
                    value={draft.flow}
                    onChange={(e) => setDraft({ ...draft, flow: e.target.value })}
                    placeholder="xtls-rprx-vision"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
              )}

              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">ALPN（逗号分隔，可选）</span>
                <input
                  type="text"
                  value={draft.alpn}
                  onChange={(e) => setDraft({ ...draft, alpn: e.target.value })}
                  placeholder="h2,http/1.1"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                />
              </label>

              {draft.security === 'reality' && (
                <>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">
                      REALITY Public Key (reality_public_key)
                    </span>
                    <input
                      type="text"
                      value={draft.reality_public_key}
                      onChange={(e) => setDraft({ ...draft, reality_public_key: e.target.value })}
                      placeholder="Base64Url 公钥"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">
                      REALITY Short ID (reality_short_id)
                    </span>
                    <input
                      type="text"
                      value={draft.reality_short_id}
                      onChange={(e) => setDraft({ ...draft, reality_short_id: e.target.value })}
                      placeholder="16 进制短 ID，可选"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                </>
              )}

              {draft.protocol === 'hysteria2' && (
                <>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">Salamander 混淆密码</span>
                    <input
                      type="text"
                      value={draft.obfs_password}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          obfs_type: e.target.value ? 'salamander' : '',
                          obfs_password: e.target.value,
                        })
                      }
                      placeholder="留空不启用混淆"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  <div className="grid grid-cols-2 gap-2">
                    <label className="space-y-1">
                      <span className="text-[var(--muted-foreground)]">上行 Mbps</span>
                      <input
                        type="number"
                        min={0}
                        value={draft.up_mbps}
                        onChange={(e) => setDraft({ ...draft, up_mbps: Number(e.target.value) })}
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-[var(--muted-foreground)]">下行 Mbps</span>
                      <input
                        type="number"
                        min={0}
                        value={draft.down_mbps}
                        onChange={(e) => setDraft({ ...draft, down_mbps: Number(e.target.value) })}
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                      />
                    </label>
                  </div>
                </>
              )}

              {draft.protocol === 'tuic' && (
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">拥塞控制 (congestion_control)</span>
                  <select
                    value={draft.congestion_control}
                    onChange={(e) => setDraft({ ...draft, congestion_control: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value="bbr">bbr</option>
                    <option value="cubic">cubic</option>
                    <option value="new_reno">new_reno</option>
                  </select>
                </label>
              )}

              {draft.security === 'tls' && (
                <div className="sm:col-span-2 flex items-center justify-between px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--card-border)]">
                  <div>
                    <div className="font-medium">跳过证书校验 (insecure)</div>
                    <div className="text-[11px] text-[var(--muted-foreground)]">
                      仅在对端使用自签证书时开启，生产环境建议关闭
                    </div>
                  </div>
                  <Switch
                    checked={draft.insecure}
                    onChange={(next) => setDraft({ ...draft, insecure: next })}
                    ariaLabel="跳过 TLS 证书校验"
                  />
                </div>
              )}
            </div>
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
                    {probeResults.map((r) => {
                      const tcpDisplay = formatProbeTcpRtt(r);
                      const httpDisplay = formatProbeHttpRtt(r);
                      return (
                        <tr key={r.node_uuid}>
                          <td className="py-2.5 px-3.5 font-medium">{r.node_name}</td>
                          <td className="py-2.5 px-3.5 font-mono tabular-nums">
                            {tcpDisplay.isError ? (
                              <span className="text-[var(--error)]">{tcpDisplay.text}</span>
                            ) : (
                              tcpDisplay.text
                            )}
                          </td>
                          <td
                            className={`py-2.5 px-3.5 font-mono tabular-nums font-semibold ${
                              r.ok ? 'text-[var(--success)]' : 'text-[var(--error)]'
                            }`}
                          >
                            {httpDisplay}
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
                      );
                    })}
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
