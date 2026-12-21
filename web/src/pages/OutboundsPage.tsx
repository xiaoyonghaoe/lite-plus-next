import { useMemo, useState } from 'react';
import {
  useDeleteOutboundMutation,
  useInbounds,
  useOutbounds,
  useProbeOutboundMutation,
  useServers,
  useUpsertOutboundMutation,
} from '../api/endpoints';
import type { OutboundItem, OutboundProbeNodeResult } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { ALL_PROTOCOLS, type ProxyProtocol } from '../lib/inboundRules';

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
  sni: string;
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
  sni: '',
  enabled: true,
};

function parseShareUri(raw: string): Partial<OutboundDraft> | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const u = new URL(trimmed);
    const scheme = u.protocol.replace(':', '').toLowerCase();
    const protoMap: Record<string, ProxyProtocol | 'freedom'> = {
      vless: 'vless',
      vmess: 'vmess',
      trojan: 'trojan',
      ss: 'shadowsocks',
      shadowsocks: 'shadowsocks',
      hysteria2: 'hysteria2',
      hy2: 'hysteria2',
      tuic: 'tuic',
      anytls: 'anytls',
      http: 'http',
      socks: 'socks',
      socks5: 'socks',
    };
    const protocol = protoMap[scheme];
    if (!protocol) return null;
    const tag = u.hash ? decodeURIComponent(u.hash.slice(1)) : u.hostname;
    return {
      protocol,
      tag: tag || u.hostname,
      address: u.hostname,
      port: Number(u.port) || 443,
      password_or_uuid: decodeURIComponent(u.username || u.password || ''),
      sni: u.searchParams.get('sni') ?? '',
    };
  } catch {
    return null;
  }
}

export function OutboundsPage() {
  const outboundsQuery = useOutbounds();
  const serversQuery = useServers();
  const inboundsQuery = useInbounds();
  const upsertMutation = useUpsertOutboundMutation();
  const deleteMutation = useDeleteOutboundMutation();
  const probeMutation = useProbeOutboundMutation();

  const [editOpen, setEditOpen] = useState(false);
  const [draft, setDraft] = useState<OutboundDraft>(EMPTY_DRAFT);
  const [shareUri, setShareUri] = useState('');
  const [probeOpen, setProbeOpen] = useState(false);
  const [probeTitle, setProbeTitle] = useState('');
  const [probeUrl, setProbeUrl] = useState('https://www.gstatic.com/generate_204');
  const [probeResults, setProbeResults] = useState<OutboundProbeNodeResult[]>([]);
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
    setShareUri('');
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
      sni: String(o.settings['sni'] ?? ''),
      enabled: o.enabled,
    });
    setShareUri('');
    setEditOpen(true);
  };

  const handleImportInbound = (inboundId: string) => {
    const inb = inbounds.find((i) => i.id === inboundId);
    if (!inb) return;
    const srv = servers.find((s) => s.uuid === inb.node_uuid);
    setDraft((prev) => ({
      ...prev,
      source_inbound_id: inboundId,
      tag: prev.tag || inb.name,
      protocol: inb.protocol,
      address: inb.public_host || srv?.ipv4 || inb.listen,
      port: inb.public_port || inb.port,
      sni: inb.settings.reality_sni || inb.settings.tls_domain || prev.sni,
    }));
  };

  const handleParseUri = () => {
    const parsed = parseShareUri(shareUri);
    if (!parsed) {
      setErrorState(new Error('无法解析分享链接，请检查格式（如 vless://、trojan://、ss://、anytls://）'));
      return;
    }
    setErrorState(null);
    setDraft((prev) => ({ ...prev, ...parsed }));
    setNotice('已从分享链接一键填充出站配置');
  };

  const toggleNode = (uuid: string) => {
    setDraft((prev) => ({
      ...prev,
      node_uuids: prev.node_uuids.includes(uuid)
        ? prev.node_uuids.filter((x) => x !== uuid)
        : [...prev.node_uuids, uuid],
    }));
  };

  const runProbe = async (title: string, payload: { outbound_id?: string; spec?: Partial<OutboundItem>; node_uuids?: string[] }) => {
    setProbeTitle(title);
    setProbeResults([]);
    setProbeOpen(true);
    setErrorState(null);
    try {
      const res = await probeMutation.mutateAsync({ ...payload, probe_url: probeUrl });
      setProbeResults(res.results ?? []);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleProbeBeforeSave = () => {
    void runProbe(`保存前预检 · ${draft.tag || draft.address}`, {
      node_uuids: draft.node_uuids,
      spec: {
        tag: draft.tag.trim() || 'probe-preview',
        protocol: draft.protocol,
        address: draft.address.trim(),
        port: draft.port,
        settings: {
          password: draft.password_or_uuid,
          method: draft.ss_method,
          sni: draft.sni,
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
        settings: {
          password: draft.password_or_uuid,
          method: draft.ss_method,
          sni: draft.sni,
        },
      });
      setEditOpen(false);
      setNotice(`出站「${cleanTag}」已保存并推送至 ${draft.node_uuids.length} 个节点`);
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">出站管理 · 单跳多节点 · 204 端到端测速</h2>
          <p className="text-[var(--muted-foreground)] mt-0.5">
            简洁单跳出站（无转发链 / 无 via_outbound），配合「虚拟入站 + 路由规则」显式指定落地；保留内置 direct / block
          </p>
        </div>
        <button
          type="button"
          onClick={openNew}
          className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90"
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
          <div className="px-4 py-3 border-b border-[var(--border)] flex items-center justify-between">
            <span className="font-semibold">自定义出站列表</span>
            <span className="text-[var(--muted-foreground)]">
              共 {outbounds.length} 条 · 内置保留 direct / block
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse min-w-[760px]">
              <thead>
                <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                  <th className="py-3 px-4 font-medium">出站名称 (Tag)</th>
                  <th className="py-3 px-4 font-medium">部署目标节点（多节点）</th>
                  <th className="py-3 px-4 font-medium">协议</th>
                  <th className="py-3 px-4 font-medium">目标地址 : 端口</th>
                  <th className="py-3 px-4 font-medium">状态</th>
                  <th className="py-3 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--card-border)]">
                {outbounds.map((o) => (
                  <tr key={o.id} className="hover:bg-[var(--content)] transition">
                    <td className="py-3 px-4 font-semibold">{o.tag}</td>
                    <td className="py-3 px-4">
                      <div className="flex flex-wrap gap-1">
                        {o.node_uuids.map((uid) => (
                          <Pill key={uid} variant="muted">
                            {serverNameMap.get(uid) || uid}
                          </Pill>
                        ))}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <Pill variant="primary">{o.protocol.toUpperCase()}</Pill>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums">
                      {o.protocol === 'freedom' ? '直连出口' : `${o.address}:${o.port}`}
                    </td>
                    <td className="py-3 px-4">
                      <Pill variant={o.enabled ? 'success' : 'muted'}>
                        {o.enabled ? `${o.node_uuids.length} 节点已配置` : '已禁用'}
                      </Pill>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          void runProbe(`${o.tag} (${o.address}:${o.port} · ${o.protocol})`, {
                            outbound_id: o.id,
                            node_uuids: o.node_uuids,
                          })
                        }
                        className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)]"
                      >
                        测速 (204)
                      </button>
                      <button
                        type="button"
                        onClick={() => openEdit(o)}
                        className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                      >
                        编辑
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          if (window.confirm(`确认删除出站「${o.tag}」？`)) {
                            deleteMutation.mutate(o.id);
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

      {/* Outbound Edit Modal (.modal-lg) with Share URI / Inbound Fill & Probe Before Save */}
      <Modal
        open={editOpen}
        size="lg"
        title={draft.id ? `编辑出站 · ${draft.tag}` : '新建单跳出站'}
        subtitle="支持从已有入站或分享链接一键填充，保存前可直接多节点并行探测 204 连通性"
        onClose={() => setEditOpen(false)}
        footer={
          <>
            <button
              type="button"
              disabled={probeMutation.isPending || draft.node_uuids.length === 0}
              onClick={handleProbeBeforeSave}
              className="px-3.5 py-2 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium mr-auto disabled:opacity-50"
            >
              ⚡ 保存前先测速 (204)
            </button>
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
              {upsertMutation.isPending ? '保存中...' : '保存出站'}
            </button>
          </>
        }
      >
        {/* Quick Import Box */}
        <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2.5">
          <div className="font-semibold">快捷导入（二选一，可选）</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">从已有落地入站一键填充</span>
              <select
                value={draft.source_inbound_id}
                onChange={(e) => handleImportInbound(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
              >
                <option value="">-- 选择已有入站 --</option>
                {inbounds.map((i) => (
                  <option key={i.id} value={i.id}>
                    {i.name} ({i.protocol} :{i.port})
                  </option>
                ))}
              </select>
            </label>
            <div className="space-y-1">
              <span className="text-[var(--muted-foreground)]">粘贴代理分享链接一键解析</span>
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={shareUri}
                  onChange={(e) => setShareUri(e.target.value)}
                  placeholder="vless:// / trojan:// / ss:// / anytls://..."
                  className="flex-1 px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                />
                <button
                  type="button"
                  onClick={handleParseUri}
                  className="px-2.5 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] whitespace-nowrap"
                >
                  解析
                </button>
              </div>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">出站 Tag * (不可为 direct / block)</span>
            <input
              type="text"
              value={draft.tag}
              onChange={(e) => setDraft({ ...draft, tag: e.target.value })}
              placeholder="例如 芝加哥家宽"
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">协议</span>
            <select
              value={draft.protocol}
              onChange={(e) =>
                setDraft({ ...draft, protocol: e.target.value as OutboundDraft['protocol'] })
              }
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            >
              <option value="freedom">FREEDOM (直连出口)</option>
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
                <span className="text-[var(--muted-foreground)]">目标服务器地址 *</span>
                <input
                  type="text"
                  value={draft.address}
                  onChange={(e) => setDraft({ ...draft, address: e.target.value })}
                  placeholder="IP 或域名"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">目标端口 *</span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={draft.port}
                  onChange={(e) => setDraft({ ...draft, port: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">凭据（UUID / 密码 / SS 密钥）</span>
                <input
                  type="text"
                  value={draft.password_or_uuid}
                  onChange={(e) => setDraft({ ...draft, password_or_uuid: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">SNI / 加密算法</span>
                <input
                  type="text"
                  value={draft.protocol === 'shadowsocks' ? draft.ss_method : draft.sni}
                  onChange={(e) =>
                    draft.protocol === 'shadowsocks'
                      ? setDraft({ ...draft, ss_method: e.target.value })
                      : setDraft({ ...draft, sni: e.target.value })
                  }
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>
            </>
          )}
        </div>

        <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2">
          <div className="font-semibold">绑定部署节点（多节点统一下发，单跳无跳板链）</div>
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
                      ? 'border-[var(--primary)] bg-[var(--primary-soft)] text-[var(--primary)] font-medium'
                      : 'border-[var(--border)] bg-[var(--card)]'
                  }`}
                >
                  {checked ? '✓ ' : '+ '}
                  {s.name}
                </button>
              );
            })}
          </div>
        </div>
      </Modal>

      {/* Centered Multi-Node Probe Result Modal (.modal-md) */}
      <Modal
        open={probeOpen}
        size="md"
        title={`出站并行测速 · ${probeTitle}`}
        subtitle="Agent 内存临时实例化真实代理协议（TCP 握手 RTT + HTTP 204 端到端 RTT + 出口 IP）"
        onClose={() => setProbeOpen(false)}
        footer={
          <button
            type="button"
            onClick={() => setProbeOpen(false)}
            className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
          >
            关闭
          </button>
        }
      >
        <div className="space-y-3">
          <label className="flex items-center gap-2">
            <span className="text-[var(--muted-foreground)] shrink-0">测速目标 URL</span>
            <input
              type="text"
              value={probeUrl}
              onChange={(e) => setProbeUrl(e.target.value)}
              className="flex-1 px-2.5 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>

          {probeMutation.isPending ? (
            <LoadingBar text="正在通过 WSS 并行下发 proxy.outbound.probe 至所有在线关联节点..." />
          ) : probeResults.length === 0 ? (
            <EmptyState
              title="暂无测速结果"
              description="请确认已绑定至少一台在线节点，或检查上方错误提示"
            />
          ) : (
            <div className="rounded-xl border border-[var(--border)] overflow-hidden">
              <table className="w-full text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                    <th className="py-2.5 px-3 font-medium">源节点</th>
                    <th className="py-2.5 px-3 font-medium">TCP RTT</th>
                    <th className="py-2.5 px-3 font-medium">HTTP 204 RTT</th>
                    <th className="py-2.5 px-3 font-medium">落地出口 IP</th>
                    <th className="py-2.5 px-3 font-medium">结果 / 错误分类</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--card-border)]">
                  {probeResults.map((r) => (
                    <tr key={r.node_uuid}>
                      <td className="py-2.5 px-3 font-medium">{r.node_name}</td>
                      <td className="py-2.5 px-3 font-mono tabular-nums">
                        {r.tcp_rtt_ms !== null ? `${r.tcp_rtt_ms.toFixed(1)} ms` : '--'}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums">
                        {r.http_rtt_ms !== null ? `${r.http_rtt_ms.toFixed(1)} ms` : '--'}
                      </td>
                      <td className="py-2.5 px-3 font-mono">{r.egress_ip || '--'}</td>
                      <td className="py-2.5 px-3">
                        {r.ok ? (
                          <Pill variant="success">OK</Pill>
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
          )}
        </div>
      </Modal>
    </section>
  );
}
