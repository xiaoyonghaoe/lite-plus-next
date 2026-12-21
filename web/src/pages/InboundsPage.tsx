import { useMemo, useState } from 'react';
import {
  useCerts,
  useCheckInboundMutation,
  useDecoySites,
  useDeleteInboundMutation,
  useInbounds,
  useRealityProbeMutation,
  useServers,
  useToggleInboundMutation,
  useUpsertInboundMutation,
} from '../api/endpoints';
import type { InboundItem, RealityProbeResult, VirtualInboundItem } from '../api/types';
import { EmptyState, FeedbackBanner, KpiCard, LoadingBar } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import {
  ALL_PROTOCOLS,
  evaluateInboundCapabilities,
  findPortConflict,
  getDefaultCore,
  getSupportedSecurities,
  getSupportedTransports,
  SS_2022_MULTIUSER_CIPHERS,
  UTLS_FINGERPRINTS,
  validateVirtualInboundName,
  type AddressStack,
  type InboundSecurity,
  type InboundTransport,
  type ProxyCore,
  type ProxyProtocol,
  type SsNetwork,
} from '../lib/inboundRules';
import { randomPort } from '../lib/format';

type ModalTab = 'basic' | 'transport' | 'security' | 'sniff' | 'advanced';

interface InboundDraft {
  id?: string;
  node_uuid: string;
  name: string;
  enabled: boolean;
  sort_index: number;
  protocol: ProxyProtocol;
  core: ProxyCore;
  listen: string;
  stack: AddressStack;
  port: number;
  transport: InboundTransport;
  security: InboundSecurity;
  cert_id: string;
  flow: string;
  share_strategy: InboundItem['share_strategy'];
  public_host: string;
  public_port: number;
  firewall_allow: boolean;
  firewall_allow_nodes: string[];
  max_conns_per_ip: number;
  ss_method: string;
  ss_network: SsNetwork;
  ws_path: string;
  ws_host: string;
  grpc_service: string;
  http_path: string;
  http_host: string;
  http_mode: 'auto' | 'packet-up' | 'stream-up' | 'stream-one';
  alpn: string;
  fallback_enabled: boolean;
  fallback_dest: string;
  reality_dest: string;
  reality_sni: string;
  reality_fingerprint: string;
  reality_short_id: string;
  reality_spider_x: string;
  sniffing: boolean;
  dest_override: string;
  route_only: boolean;
  udp_fragment: boolean;
  anytls_keepalive: string;
  allow_transparent: boolean;
  virtual_inbounds: VirtualInboundItem[];
}

function makeNewDraft(defaultNodeUuid: string): InboundDraft {
  return {
    node_uuid: defaultNodeUuid,
    name: '',
    enabled: true,
    sort_index: 1,
    protocol: 'vless',
    core: 'xray',
    listen: '0.0.0.0',
    stack: 'ipv4',
    port: randomPort(),
    transport: 'tcp',
    security: 'reality',
    cert_id: '',
    flow: 'xtls-rprx-vision',
    share_strategy: 'node',
    public_host: '',
    public_port: 0,
    firewall_allow: true,
    firewall_allow_nodes: [],
    max_conns_per_ip: 50,
    ss_method: SS_2022_MULTIUSER_CIPHERS[0],
    ss_network: 'tcp,udp',
    ws_path: '/',
    ws_host: '',
    grpc_service: 'gun',
    http_path: '/',
    http_host: '',
    http_mode: 'auto',
    alpn: 'h2,http/1.1',
    fallback_enabled: false,
    fallback_dest: '127.0.0.1:8080',
    reality_dest: '127.0.0.1:8443',
    reality_sni: '',
    reality_fingerprint: 'edge',
    reality_short_id: 'a1b2c3d4',
    reality_spider_x: '/',
    sniffing: true,
    dest_override: 'http,tls,quic',
    route_only: true,
    udp_fragment: false,
    anytls_keepalive: '30,30,0',
    allow_transparent: false,
    virtual_inbounds: [],
  };
}

function inboundToDraft(item: InboundItem): InboundDraft {
  return {
    id: item.id,
    node_uuid: item.node_uuid,
    name: item.name,
    enabled: item.enabled,
    sort_index: item.sort_index,
    protocol: item.protocol,
    core: item.core,
    listen: item.listen || '0.0.0.0',
    stack: item.stack || 'ipv4',
    port: item.port,
    transport: item.transport,
    security: item.security,
    cert_id: item.cert_id ?? '',
    flow: item.flow ?? '',
    share_strategy: item.share_strategy ?? 'node',
    public_host: item.public_host ?? '',
    public_port: item.public_port ?? 0,
    firewall_allow: item.firewall_allow,
    firewall_allow_nodes: [...(item.firewall_allow_nodes ?? [])],
    max_conns_per_ip: item.max_conns_per_ip ?? 50,
    ss_method: item.settings.ss_method ?? SS_2022_MULTIUSER_CIPHERS[0],
    ss_network: item.settings.ss_network ?? 'tcp,udp',
    ws_path: item.settings.ws_path ?? '/',
    ws_host: item.settings.ws_host ?? '',
    grpc_service: item.settings.grpc_service ?? 'gun',
    http_path: item.settings.http_path ?? '/',
    http_host: item.settings.http_host ?? '',
    http_mode: item.settings.http_mode ?? 'auto',
    alpn: item.settings.alpn ?? 'h2,http/1.1',
    fallback_enabled: item.settings.fallback_enabled ?? false,
    fallback_dest: item.settings.fallback_dest ?? '127.0.0.1:8080',
    reality_dest: item.settings.reality_dest ?? '127.0.0.1:8443',
    reality_sni: item.settings.reality_sni ?? '',
    reality_fingerprint: item.settings.reality_fingerprint ?? 'edge',
    reality_short_id: item.settings.reality_short_id ?? 'a1b2c3d4',
    reality_spider_x: item.settings.reality_spider_x ?? '/',
    sniffing: item.settings.sniffing ?? true,
    dest_override: item.settings.dest_override ?? 'http,tls,quic',
    route_only: item.settings.route_only ?? true,
    udp_fragment: item.settings.udp_fragment ?? false,
    anytls_keepalive: item.settings.anytls_keepalive ?? '30,30,0',
    allow_transparent: item.settings.allow_transparent ?? false,
    virtual_inbounds: [...(item.virtual_inbounds ?? [])],
  };
}

export function InboundsPage() {
  const inboundsQuery = useInbounds();
  const serversQuery = useServers();
  const certsQuery = useCerts();
  const decoysQuery = useDecoySites();
  const upsertMutation = useUpsertInboundMutation();
  const toggleMutation = useToggleInboundMutation();
  const deleteMutation = useDeleteInboundMutation();
  const checkMutation = useCheckInboundMutation();
  const realityProbeMutation = useRealityProbeMutation();

  const [search, setSearch] = useState('');
  const [nodeFilter, setNodeFilter] = useState('all');
  const [protoFilter, setProtoFilter] = useState('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<ModalTab>('basic');
  const [draft, setDraft] = useState<InboundDraft>(() => makeNewDraft(''));
  const [newVirtName, setNewVirtName] = useState('');
  const [virtErr, setVirtErr] = useState<string | null>(null);
  const [editingVirtId, setEditingVirtId] = useState<number | null>(null);
  const [editingVirtVal, setEditingVirtVal] = useState('');
  const [pendingDeleteVirt, setPendingDeleteVirt] = useState<VirtualInboundItem | null>(null);
  const [realityProbeRes, setRealityProbeRes] = useState<RealityProbeResult | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const certs = useMemo(() => certsQuery.data ?? [], [certsQuery.data]);
  const decoys = useMemo(() => decoysQuery.data ?? [], [decoysQuery.data]);

  const serverNameMap = useMemo(
    () => new Map(servers.map((s) => [s.uuid, s.name])),
    [servers],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return inbounds.filter((inb) => {
      if (nodeFilter !== 'all' && inb.node_uuid !== nodeFilter) return false;
      if (protoFilter !== 'all' && inb.protocol !== protoFilter) return false;
      if (!q) return true;
      const virtMatch = inb.virtual_inbounds.some((v) => v.name.toLowerCase().includes(q));
      return (
        inb.name.toLowerCase().includes(q) ||
        inb.protocol.toLowerCase().includes(q) ||
        String(inb.port).includes(q) ||
        virtMatch
      );
    });
  }, [inbounds, nodeFilter, protoFilter, search]);

  const cap = useMemo(
    () =>
      evaluateInboundCapabilities({
        protocol: draft.protocol,
        core: draft.core,
        transport: draft.transport,
        security: draft.security,
        ssNetwork: draft.ss_network,
        flow: draft.flow,
        firewallAllowNodesCount: draft.firewall_allow_nodes.length,
      }),
    [
      draft.protocol,
      draft.core,
      draft.transport,
      draft.security,
      draft.ss_network,
      draft.flow,
      draft.firewall_allow_nodes.length,
    ],
  );

  const portConflict = useMemo(
    () =>
      findPortConflict(
        {
          id: draft.id ?? '__new__',
          node_uuid: draft.node_uuid,
          name: draft.name,
          enabled: draft.enabled,
          protocol: draft.protocol,
          stack: draft.stack,
          port: draft.port,
          ss_network: draft.ss_network,
        },
        inbounds.map((i) => ({
          id: i.id,
          node_uuid: i.node_uuid,
          name: i.name,
          enabled: i.enabled,
          protocol: i.protocol,
          stack: i.stack,
          port: i.port,
          ss_network: i.settings.ss_network,
        })),
      ),
    [draft, inbounds],
  );

  const nodeDecoys = useMemo(
    () => decoys.filter((d) => d.node_uuid === draft.node_uuid),
    [decoys, draft.node_uuid],
  );

  const handleProtocolChange = (nextProto: ProxyProtocol) => {
    const nextCore = getDefaultCore(nextProto);
    const nextTransports = getSupportedTransports(nextProto, nextCore);
    const nextTransport = nextTransports[0] ?? 'tcp';
    const nextSecs = getSupportedSecurities(nextProto, nextTransport);
    const nextSec = nextSecs.includes('reality')
      ? 'reality'
      : nextSecs.includes('tls')
        ? 'tls'
        : (nextSecs[0] ?? 'none');
    const nextCap = evaluateInboundCapabilities({
      protocol: nextProto,
      core: nextCore,
      transport: nextTransport,
      security: nextSec,
      ssNetwork: draft.ss_network,
      firewallAllowNodesCount: draft.firewall_allow_nodes.length,
    });
    setDraft((prev) => ({
      ...prev,
      protocol: nextProto,
      core: nextCore,
      transport: nextTransport,
      security: nextSec,
      flow: nextCap.defaultFlow,
      fallback_enabled: nextCap.fallbackMode !== 'none' ? prev.fallback_enabled : false,
      route_only: nextCap.forceSniffRouteOnly ? true : prev.route_only,
    }));
    if (activeTab === 'transport' && !nextCap.showTransportTab) setActiveTab('basic');
    if (activeTab === 'security' && !nextCap.showSecurityTab) setActiveTab('basic');
  };

  const handleSecurityChange = (nextSec: InboundSecurity) => {
    const nextTransport = nextSec === 'reality' ? 'tcp' : draft.transport;
    const nextCap = evaluateInboundCapabilities({
      protocol: draft.protocol,
      core: draft.core,
      transport: nextTransport,
      security: nextSec,
      ssNetwork: draft.ss_network,
      firewallAllowNodesCount: draft.firewall_allow_nodes.length,
    });
    setDraft((prev) => ({
      ...prev,
      transport: nextTransport,
      security: nextSec,
      flow: nextCap.defaultFlow,
      fallback_enabled: nextCap.fallbackMode !== 'none' ? prev.fallback_enabled : false,
      route_only: nextCap.forceSniffRouteOnly ? true : prev.route_only,
    }));
  };

  const openNew = () => {
    setDraft(makeNewDraft(servers[0]?.uuid ?? ''));
    setActiveTab('basic');
    setVirtErr(null);
    setRealityProbeRes(null);
    setModalOpen(true);
  };

  const openEdit = (inb: InboundItem, focusVirtId?: number) => {
    setDraft(inboundToDraft(inb));
    setActiveTab('basic');
    setVirtErr(null);
    setRealityProbeRes(null);
    if (focusVirtId !== undefined) {
      const target = inb.virtual_inbounds.find((v) => v.id === focusVirtId);
      if (target) {
        setEditingVirtId(target.id);
        setEditingVirtVal(target.name);
      }
    } else {
      setEditingVirtId(null);
    }
    setModalOpen(true);
  };

  const handleAddVirt = () => {
    const err = validateVirtualInboundName(
      newVirtName,
      draft.virtual_inbounds.map((v) => v.name),
    );
    if (err) {
      setVirtErr(err);
      return;
    }
    setVirtErr(null);
    const nextTempId =
      draft.virtual_inbounds.reduce((m, v) => Math.max(m, v.id), 0) + 1;
    setDraft((prev) => ({
      ...prev,
      virtual_inbounds: [
        ...prev.virtual_inbounds,
        {
          id: nextTempId,
          inbound_id: prev.id ?? '',
          name: newVirtName.trim(),
          grant_count: 0,
          created_at: new Date().toISOString(),
        },
      ],
    }));
    setNewVirtName('');
  };

  const handleCommitVirtRename = (id: number) => {
    const others = draft.virtual_inbounds.filter((v) => v.id !== id).map((v) => v.name);
    const err = validateVirtualInboundName(editingVirtVal, others);
    if (err) {
      setVirtErr(err);
      return;
    }
    setVirtErr(null);
    setDraft((prev) => ({
      ...prev,
      virtual_inbounds: prev.virtual_inbounds.map((v) =>
        v.id === id ? { ...v, name: editingVirtVal.trim() } : v,
      ),
    }));
    setEditingVirtId(null);
  };

  const handleToggleAllowNode = (uuid: string) => {
    setDraft((prev) => {
      const exists = prev.firewall_allow_nodes.includes(uuid);
      const nextNodes = exists
        ? prev.firewall_allow_nodes.filter((id) => id !== uuid)
        : [...prev.firewall_allow_nodes, uuid];
      return {
        ...prev,
        firewall_allow_nodes: nextNodes,
        // Spec 2.2B: auto-zero max_conns_per_ip when relay whitelist is added
        max_conns_per_ip: nextNodes.length > 0 ? 0 : prev.max_conns_per_ip || 50,
      };
    });
  };

  const handleSave = async () => {
    if (portConflict) {
      setErrorState(new Error(`同节点端口冲突：与入站「${portConflict.name}」冲突`));
      return;
    }
    setErrorState(null);
    setNotice(null);
    try {
      await upsertMutation.mutateAsync({
        id: draft.id,
        node_uuid: draft.node_uuid,
        name: draft.name.trim(),
        enabled: draft.enabled,
        sort_index: draft.sort_index,
        protocol: draft.protocol,
        core: draft.core,
        listen: draft.listen.trim() || '0.0.0.0',
        stack: draft.stack,
        port: draft.port,
        transport: draft.transport,
        security: draft.security,
        cert_id: draft.cert_id || null,
        flow: cap.showFlowField ? draft.flow : '',
        share_strategy: draft.share_strategy,
        public_host: draft.public_host.trim(),
        public_port: draft.public_port,
        firewall_allow: draft.firewall_allow,
        firewall_allow_nodes: draft.firewall_allow_nodes,
        max_conns_per_ip: cap.supportsTcpConnLimit ? Math.max(0, draft.max_conns_per_ip) : 0,
        virtual_inbounds: draft.virtual_inbounds,
        settings: {
          ss_method: draft.ss_method,
          ss_network: draft.ss_network,
          ws_path: draft.ws_path,
          ws_host: draft.ws_host,
          grpc_service: draft.grpc_service,
          http_path: draft.http_path,
          http_host: draft.http_host,
          http_mode: draft.http_mode,
          alpn: draft.alpn,
          fallback_enabled: cap.fallbackMode !== 'none' && draft.fallback_enabled,
          fallback_dest: cap.fallbackMode === 'http_8080' ? '127.0.0.1:8080' : draft.fallback_dest,
          reality_dest: draft.reality_dest,
          reality_sni: draft.reality_sni,
          reality_fingerprint: cap.showUtlsFingerprint ? draft.reality_fingerprint : undefined,
          reality_short_id: draft.reality_short_id,
          reality_spider_x: draft.reality_spider_x,
          sniffing: draft.sniffing,
          dest_override: draft.dest_override,
          route_only: cap.forceSniffRouteOnly ? true : draft.route_only,
          udp_fragment: cap.showUdpFragment ? draft.udp_fragment : false,
          anytls_keepalive: draft.anytls_keepalive,
          allow_transparent: cap.showAllowTransparent ? draft.allow_transparent : false,
        },
      });
      setModalOpen(false);
      setNotice(`入站「${draft.name}」已保存并触发配置/防火墙同步`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRealityProbe = async () => {
    if (!draft.node_uuid || !draft.reality_dest) return;
    setErrorState(null);
    try {
      const res = await realityProbeMutation.mutateAsync({
        node_uuid: draft.node_uuid,
        target: draft.reality_dest,
        server_name: draft.reality_sni || undefined,
      });
      setRealityProbeRes(res);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSelfCheck = async (inb: InboundItem) => {
    setErrorState(null);
    try {
      const res = await checkMutation.mutateAsync(inb.id);
      setNotice(
        res.ok
          ? `入站「${inb.name}」连通性自检通过（${res.rtt_ms}ms · ${res.detail}）`
          : `入站「${inb.name}」自检异常：${res.detail}`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const enabledCount = inbounds.filter((i) => i.enabled).length;
  const totalVirtual = inbounds.reduce((s, i) => s + i.virtual_inbounds.length, 0);
  const fwLinked = inbounds.filter((i) => i.firewall_allow).length;
  const sbCount = inbounds.filter((i) => i.core === 'sing-box').length;
  const xrayCount = inbounds.filter((i) => i.core === 'xray').length;

  const visibleTabs: Array<{ key: ModalTab; label: string }> = [
    { key: 'basic', label: '① 基础' },
    ...(cap.showTransportTab ? [{ key: 'transport' as const, label: '② 传输' }] : []),
    ...(cap.showSecurityTab ? [{ key: 'security' as const, label: '③ 安全' }] : []),
    { key: 'sniff', label: '④ 嗅探' },
    { key: 'advanced', label: '⑤ 高级 (地址栈)' },
  ];

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">入站管理 · 虚拟入站 · 防火墙联动</h2>
          <p className="text-[var(--muted-foreground)] mt-0.5">
            双内核 (sing-box + Xray) · 同节点端口防撞车 · 权密分离不可变虚拟入站 ID
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索入站 / 虚拟入站 / 端口..."
            className="w-48 px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
          />
          <select
            value={nodeFilter}
            onChange={(e) => setNodeFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
          >
            <option value="all">全部节点</option>
            {servers.map((s) => (
              <option key={s.uuid} value={s.uuid}>
                {s.name}
              </option>
            ))}
          </select>
          <select
            value={protoFilter}
            onChange={(e) => setProtoFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
          >
            <option value="all">全部协议</option>
            {ALL_PROTOCOLS.map((p) => (
              <option key={p} value={p}>
                {p.toUpperCase()}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={openNew}
            className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90"
          >
            + 新建入站
          </button>
        </div>
      </div>

      <FeedbackBanner
        error={errorState || inboundsQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <KpiCard
          label="物理入站 / 启用"
          value={
            <span>
              {inbounds.length}{' '}
              <span className="text-xs font-normal text-[var(--success)]">/ {enabledCount} 启用</span>
            </span>
          }
        />
        <KpiCard label="虚拟入站总数" value={totalVirtual} accent="primary" />
        <KpiCard
          label="防火墙联动规则"
          value={`${fwLinked} / ${inbounds.length}`}
          accent="success"
          sub="白名单自动追加 [deny-others]"
        />
        <KpiCard
          label="内核分布"
          value={`sing-box ${sbCount} · Xray ${xrayCount}`}
          sub="同节点四层端口防撞车"
        />
      </div>

      {inboundsQuery.isLoading ? (
        <LoadingBar text="正在加载入站列表..." />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="暂无入站配置"
          description="支持 9 种代理协议、双内核自动裁剪与不可变虚拟入站 ID"
          action={
            <button
              type="button"
              onClick={openNew}
              className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              + 新建入站
            </button>
          }
        />
      ) : (
        <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse min-w-[860px]">
              <thead>
                <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                  <th className="py-3 px-4 font-medium w-14">排序</th>
                  <th className="py-3 px-4 font-medium w-16">状态</th>
                  <th className="py-3 px-4 font-medium">入站名称 &amp; 虚拟入站</th>
                  <th className="py-3 px-4 font-medium">节点 · 协议 · 端口</th>
                  <th className="py-3 px-4 font-medium">防火墙 &amp; 并发限流</th>
                  <th className="py-3 px-4 font-medium">安全 / 回落</th>
                  <th className="py-3 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--card-border)]">
                {filtered.map((inb) => (
                  <tr key={inb.id} className="hover:bg-[var(--content)] transition">
                    <td className="py-3 px-4 font-mono tabular-nums text-[var(--muted-foreground)]">
                      #{inb.sort_index}
                    </td>
                    <td className="py-3 px-4">
                      <Switch
                        checked={inb.enabled}
                        onChange={(next) =>
                          toggleMutation.mutate({ id: inb.id, enabled: next })
                        }
                        ariaLabel={`切换入站 ${inb.name}`}
                      />
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-semibold">{inb.name}</div>
                      {inb.virtual_inbounds.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-1">
                          {inb.virtual_inbounds.map((v) => (
                            <button
                              key={v.id}
                              type="button"
                              onClick={() => openEdit(inb, v.id)}
                              title="点击进入就地改名（保留原 ID 不断网）"
                              className="px-2 py-0.5 rounded-full pill-primary text-[10px] hover:opacity-85"
                            >
                              v{v.id} · {v.name} ✏️
                            </button>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="font-medium">
                          {inb.node_name || serverNameMap.get(inb.node_uuid) || inb.node_uuid}
                        </span>
                        <Pill variant="primary">{inb.protocol.toUpperCase()}</Pill>
                        <Pill variant="muted">{inb.core}</Pill>
                      </div>
                      <div className="font-mono text-[11px] text-[var(--muted-foreground)] mt-0.5">
                        {inb.listen}:{inb.port} · {inb.transport} · {inb.stack}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <Pill variant={inb.firewall_allow ? 'success' : 'muted'}>
                          {inb.firewall_allow
                            ? inb.firewall_allow_nodes.length > 0
                              ? `白名单 ${inb.firewall_allow_nodes.length} 机 + deny-others`
                              : '公网放行'
                            : '未联动'}
                        </Pill>
                      </div>
                      <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                        单 IP 限流：{inb.max_conns_per_ip > 0 ? `${inb.max_conns_per_ip} TCP` : '0 (不限)'}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <Pill variant={inb.security === 'reality' ? 'primary' : inb.security === 'tls' ? 'success' : 'muted'}>
                        {inb.security.toUpperCase()}
                      </Pill>
                      {inb.flow && (
                        <div className="font-mono text-[10px] text-[var(--muted-foreground)] mt-0.5">
                          {inb.flow}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                      <button
                        type="button"
                        onClick={() => void handleSelfCheck(inb)}
                        className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)]"
                      >
                        连通性自检
                      </button>
                      <button
                        type="button"
                        onClick={() => openEdit(inb)}
                        className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                      >
                        编辑
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          if (window.confirm(`确认删除入站「${inb.name}」？关联防火墙规则将先自动解除联动。`)) {
                            deleteMutation.mutate(inb.id);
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

      {/* Fixed-Height 5-Tab Inbound Editor Modal (.modal-lg) */}
      <Modal
        open={modalOpen}
        size="lg"
        title={draft.id ? `编辑入站 · ${draft.name}` : '新建入站'}
        subtitle="切换标签与协议高度严格锁定 · 协议与安全层字段按双内核官方能力自动裁剪"
        onClose={() => setModalOpen(false)}
        tabs={
          <div className="flex items-center gap-1.5 overflow-x-auto">
            {visibleTabs.map((t) => (
              <button
                key={t.key}
                type="button"
                onClick={() => setActiveTab(t.key)}
                className={`px-3 py-1.5 rounded-lg font-medium whitespace-nowrap transition ${
                  activeTab === t.key
                    ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                    : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>
        }
        footer={
          <>
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={upsertMutation.isPending || !draft.name.trim() || !draft.node_uuid || Boolean(portConflict)}
              onClick={() => void handleSave()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              {upsertMutation.isPending ? '保存并下发...' : '保存入站'}
            </button>
          </>
        }
      >
        {portConflict && (
          <div className="p-3 rounded-lg border border-[var(--error)] text-[var(--error)] bg-[color-mix(in_srgb,var(--error)_8%,var(--card))]">
            同节点四层端口冲突：当前端口 {draft.port} 与已启用入站「{portConflict.name}」冲突（跨内核亦禁止撞车）。
          </div>
        )}

        {activeTab === 'basic' && (
          <div className="space-y-3.5">
            {/* Card 1: Basic & Protocol */}
            <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold">① 基础配置与核心协议</span>
                <div className="flex items-center gap-2">
                  <span className="text-[var(--muted-foreground)]">启用</span>
                  <Switch
                    checked={draft.enabled}
                    onChange={(next) => setDraft({ ...draft, enabled: next })}
                    ariaLabel="启用入站"
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">入站备注 *</span>
                  <input
                    type="text"
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                    placeholder="例如 美国 -p"
                    className="w-full px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">所属服务器 *</span>
                  <select
                    value={draft.node_uuid}
                    onChange={(e) => setDraft({ ...draft, node_uuid: e.target.value })}
                    className="w-full px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
                  >
                    <option value="">请选择节点</option>
                    {servers.map((s) => (
                      <option key={s.uuid} value={s.uuid}>
                        {s.name}
                      </option>
                    ))}
                  </select>
                </label>
                <div className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">监听端口 *</span>
                  <div className="flex gap-1.5">
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={draft.port}
                      onChange={(e) => setDraft({ ...draft, port: Number(e.target.value) })}
                      className="flex-1 px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                    />
                    <button
                      type="button"
                      onClick={() => setDraft({ ...draft, port: randomPort() })}
                      className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)]"
                    >
                      随机
                    </button>
                  </div>
                </div>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">代理协议 (9 种)</span>
                  <select
                    value={draft.protocol}
                    onChange={(e) => handleProtocolChange(e.target.value as ProxyProtocol)}
                    className="w-full px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
                  >
                    {ALL_PROTOCOLS.map((p) => (
                      <option key={p} value={p}>
                        {p.toUpperCase()}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">服务端内核</span>
                  <select
                    value={draft.core}
                    disabled={cap.supportedCores.length === 1}
                    onChange={(e) => {
                      const nextCore = e.target.value as ProxyCore;
                      const nextTransports = getSupportedTransports(draft.protocol, nextCore);
                      setDraft({
                        ...draft,
                        core: nextCore,
                        transport: nextTransports.includes(draft.transport)
                          ? draft.transport
                          : (nextTransports[0] ?? 'tcp'),
                      });
                    }}
                    className="w-full px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
                  >
                    {cap.supportedCores.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">排序权重</span>
                  <input
                    type="number"
                    value={draft.sort_index}
                    onChange={(e) => setDraft({ ...draft, sort_index: Number(e.target.value) })}
                    className="w-full px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                  />
                </label>
              </div>
              {draft.protocol === 'shadowsocks' && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">SS-2022 多用户加密算法（禁止 chacha20）</span>
                    <select
                      value={draft.ss_method}
                      onChange={(e) => setDraft({ ...draft, ss_method: e.target.value })}
                      className="w-full px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                    >
                      {SS_2022_MULTIUSER_CIPHERS.map((c) => (
                        <option key={c} value={c}>
                          {c}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">监听网络</span>
                    <select
                      value={draft.ss_network}
                      onChange={(e) =>
                        setDraft({ ...draft, ss_network: e.target.value as SsNetwork })
                      }
                      className="w-full px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                    >
                      <option value="tcp,udp">tcp,udp（默认）</option>
                      <option value="tcp">仅 tcp</option>
                      <option value="udp">仅 udp</option>
                    </select>
                  </label>
                </div>
              )}
            </div>

            {/* Card 2: Listen & Share Strategy */}
            <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2.5">
              <div className="font-semibold">② 监听地址与订阅分享地址</div>
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">监听地址</span>
                  <input
                    type="text"
                    value={draft.listen}
                    onChange={(e) => setDraft({ ...draft, listen: e.target.value })}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">分享策略</span>
                  <select
                    value={draft.share_strategy}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        share_strategy: e.target.value as InboundItem['share_strategy'],
                      })
                    }
                    className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
                  >
                    <option value="node">node（域名/IP 自动）</option>
                    <option value="listen">listen（监听地址）</option>
                    <option value="other">other（自定义主机）</option>
                    <option value="none">none（不入订阅）</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">对外主机 (可选)</span>
                  <input
                    type="text"
                    value={draft.public_host}
                    onChange={(e) => setDraft({ ...draft, public_host: e.target.value })}
                    placeholder="cdn.example.com"
                    className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">对外端口 (0=同监听)</span>
                  <input
                    type="number"
                    min={0}
                    max={65535}
                    value={draft.public_port}
                    onChange={(e) => setDraft({ ...draft, public_port: Number(e.target.value) })}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                  />
                </label>
              </div>
            </div>

            {/* Card 3: Virtual Inbounds with Immutable ID + Inline Rename + Separate Delete Confirm */}
            <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold">③ 虚拟入站（支持中文 · 稳定 ID · 改名不断网）</span>
                <span className="text-[11px] text-[var(--muted-foreground)]">
                  共 {draft.virtual_inbounds.length} 个
                </span>
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={newVirtName}
                  onChange={(e) => setNewVirtName(e.target.value)}
                  placeholder="输入中文虚拟入站名称（如 芝加哥家宽）..."
                  className="flex-1 px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
                />
                <button
                  type="button"
                  onClick={handleAddVirt}
                  className="px-3 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium"
                >
                  + 添加
                </button>
              </div>
              {virtErr && <div className="text-[11px] text-[var(--error)]">{virtErr}</div>}
              {draft.virtual_inbounds.length > 0 && (
                <div className="divide-y divide-[var(--card-border)] rounded-lg border border-[var(--border)] bg-[var(--card)]">
                  {draft.virtual_inbounds.map((v) => (
                    <div key={v.id} className="px-3 py-2 flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0 flex-1">
                        <Pill variant="primary">v{v.id}</Pill>
                        {editingVirtId === v.id ? (
                          <div className="flex items-center gap-1.5 flex-1">
                            <input
                              type="text"
                              value={editingVirtVal}
                              onChange={(e) => setEditingVirtVal(e.target.value)}
                              className="flex-1 px-2 py-1 rounded border border-[var(--primary)] bg-[var(--content)]"
                            />
                            <button
                              type="button"
                              onClick={() => handleCommitVirtRename(v.id)}
                              className="px-2 py-1 rounded bg-[var(--primary)] text-[var(--primary-foreground)] text-[11px]"
                            >
                              确定
                            </button>
                            <button
                              type="button"
                              onClick={() => setEditingVirtId(null)}
                              className="px-2 py-1 rounded border border-[var(--border)] text-[11px]"
                            >
                              取消
                            </button>
                          </div>
                        ) : (
                          <span className="font-medium truncate">{v.name}</span>
                        )}
                      </div>
                      {editingVirtId !== v.id && (
                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => {
                              setEditingVirtId(v.id);
                              setEditingVirtVal(v.name);
                            }}
                            className="px-2 py-0.5 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[11px]"
                          >
                            ✏️ 改名
                          </button>
                          <button
                            type="button"
                            onClick={() => setPendingDeleteVirt(v)}
                            className="px-2 py-0.5 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)] text-[11px]"
                          >
                            删除
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
              {pendingDeleteVirt && (
                <div className="p-2.5 rounded-lg border border-[var(--error)] bg-[color-mix(in_srgb,var(--error)_8%,var(--card))] flex items-center justify-between gap-2">
                  <span>
                    确认删除虚拟入站 <strong>v{pendingDeleteVirt.id} · {pendingDeleteVirt.name}</strong>？将级联回收其用户授权与独立凭证。
                  </span>
                  <div className="flex gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => setPendingDeleteVirt(null)}
                      className="px-2 py-1 rounded border border-[var(--border)] bg-[var(--card)]"
                    >
                      取消
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setDraft((prev) => ({
                          ...prev,
                          virtual_inbounds: prev.virtual_inbounds.filter(
                            (x) => x.id !== pendingDeleteVirt.id,
                          ),
                        }));
                        setPendingDeleteVirt(null);
                      }}
                      className="px-2 py-1 rounded bg-[var(--error)] text-white"
                    >
                      确认删除
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Card 4: Firewall Linkage & Single-IP TCP Conn Limit */}
            <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold">④ 防火墙联动与单 IP 并发限流</span>
                <div className="flex items-center gap-2">
                  <span className="text-[var(--muted-foreground)]">同时放行该端口</span>
                  <Switch
                    checked={draft.firewall_allow}
                    onChange={(next) => setDraft({ ...draft, firewall_allow: next })}
                    ariaLabel="同时放行该端口"
                  />
                </div>
              </div>
              {draft.firewall_allow && (
                <div className="space-y-1.5">
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    仅放行指定中转节点（留空=公网放行；选中后自动在防火墙追加 <code className="font-mono">[deny-others]</code> 兜底拒绝）：
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {servers
                      .filter((s) => s.uuid !== draft.node_uuid)
                      .map((s) => {
                        const active = draft.firewall_allow_nodes.includes(s.uuid);
                        return (
                          <button
                            key={s.uuid}
                            type="button"
                            onClick={() => handleToggleAllowNode(s.uuid)}
                            className={`px-2.5 py-1 rounded-lg border text-[11px] transition ${
                              active
                                ? 'border-[var(--primary)] bg-[var(--primary-soft)] text-[var(--primary)] font-medium'
                                : 'border-[var(--border)] bg-[var(--card)]'
                            }`}
                          >
                            {active ? '✓ ' : '+ '}
                            {s.name}
                          </button>
                        );
                      })}
                  </div>
                </div>
              )}
              {cap.supportsTcpConnLimit && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-center pt-1">
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">单 IP 最大同时 TCP 连接数 (0 = 不限)</span>
                    <input
                      type="number"
                      min={0}
                      value={draft.max_conns_per_ip}
                      onChange={(e) =>
                        setDraft({ ...draft, max_conns_per_ip: Math.max(0, Number(e.target.value)) })
                      }
                      className="w-full px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                    />
                  </label>
                  {cap.autoZeroConnLimitHint && (
                    <div className="p-2.5 rounded-lg soft-warning-box text-[11px]">
                      已启用中转白名单节点：系统已自动建议置 <strong>0</strong>（或自动加入防护白名单）以防落地机误伤中转 IP。
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'transport' && (
          <div className="space-y-3.5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">传输方式</span>
                <select
                  value={draft.transport}
                  disabled={cap.supportedTransports.length === 1}
                  onChange={(e) => {
                    const t = e.target.value as InboundTransport;
                    const secs = getSupportedSecurities(draft.protocol, t);
                    setDraft({
                      ...draft,
                      transport: t,
                      security: secs.includes(draft.security) ? draft.security : (secs[0] ?? 'none'),
                    });
                  }}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
                >
                  {cap.supportedTransports.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </label>

              {draft.protocol === 'anytls' && (
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">AnyTLS Keepalive (适配 Shadowrocket)</span>
                  <input
                    type="text"
                    value={draft.anytls_keepalive}
                    onChange={(e) => setDraft({ ...draft, anytls_keepalive: e.target.value })}
                    placeholder="30,30,0"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  />
                </label>
              )}

              {draft.transport === 'ws' && (
                <>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">WebSocket Path</span>
                    <input
                      type="text"
                      value={draft.ws_path}
                      onChange={(e) => setDraft({ ...draft, ws_path: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">WebSocket Host</span>
                    <input
                      type="text"
                      value={draft.ws_host}
                      onChange={(e) => setDraft({ ...draft, ws_host: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                    />
                  </label>
                </>
              )}

              {draft.transport === 'grpc' && (
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">gRPC Service Name</span>
                  <input
                    type="text"
                    value={draft.grpc_service}
                    onChange={(e) => setDraft({ ...draft, grpc_service: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  />
                </label>
              )}

              {(draft.transport === 'httpupgrade' || draft.transport === 'xhttp') && (
                <>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">HTTP Path</span>
                    <input
                      type="text"
                      value={draft.http_path}
                      onChange={(e) => setDraft({ ...draft, http_path: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">HTTP Host</span>
                    <input
                      type="text"
                      value={draft.http_host}
                      onChange={(e) => setDraft({ ...draft, http_host: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                    />
                  </label>
                </>
              )}
            </div>

            {cap.showUdpFragment && (
              <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between">
                <div>
                  <div className="font-medium">UDP Fragment（sing-box UDP 专属）</div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">默认关闭，弱网按需启用</div>
                </div>
                <Switch
                  checked={draft.udp_fragment}
                  onChange={(next) => setDraft({ ...draft, udp_fragment: next })}
                  ariaLabel="UDP Fragment"
                />
              </div>
            )}
          </div>
        )}

        {activeTab === 'security' && (
          <div className="space-y-3.5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">安全层</span>
                <select
                  value={draft.security}
                  onChange={(e) => handleSecurityChange(e.target.value as InboundSecurity)}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
                >
                  {cap.supportedSecurities.map((s) => (
                    <option key={s} value={s}>
                      {s.toUpperCase()}
                    </option>
                  ))}
                </select>
              </label>

              {cap.showFlowField && (
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">VLESS Flow（自动默认 xtls-rprx-vision）</span>
                  <select
                    value={draft.flow}
                    onChange={(e) => setDraft({ ...draft, flow: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  >
                    {cap.allowedFlows.map((f) => (
                      <option key={f || 'empty'} value={f}>
                        {f || '(空 · 不启用 Vision)'}
                      </option>
                    ))}
                  </select>
                </label>
              )}
            </div>

            {draft.security === 'tls' && (
              <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">绑定证书（不含 uTLS 指纹）</span>
                    <select
                      value={draft.cert_id}
                      onChange={(e) => setDraft({ ...draft, cert_id: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)]"
                    >
                      <option value="">请选择证书</option>
                      {certs.map((c) => (
                        <option key={c.id} value={c.id}>
                          [{c.mode}] {c.share_domain || c.domain}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">ALPN (CSV)</span>
                    <input
                      type="text"
                      value={draft.alpn}
                      onChange={(e) => setDraft({ ...draft, alpn: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                    />
                  </label>
                </div>

                {cap.fallbackMode === 'http_8080' ? (
                  <div className="p-3 rounded-lg bg-[var(--card)] border border-[var(--border)] flex items-center justify-between">
                    <div>
                      <div className="font-medium">回落本机明文 HTTP 伪装站 (127.0.0.1:8080)</div>
                      <div className="text-[11px] text-[var(--muted-foreground)]">{cap.fallbackTargetHint}</div>
                    </div>
                    <Switch
                      checked={draft.fallback_enabled}
                      onChange={(next) =>
                        setDraft({
                          ...draft,
                          fallback_enabled: next,
                          fallback_dest: '127.0.0.1:8080',
                        })
                      }
                      ariaLabel="启用明文回落"
                    />
                  </div>
                ) : (
                  <div className="p-2.5 rounded-lg soft-warning-box text-[11px]">
                    当前组合（{draft.protocol.toUpperCase()} + TLS / {draft.core}）不支持回落配置，已按官方规范自动隐藏。
                  </div>
                )}
              </div>
            )}

            {draft.security === 'reality' && (
              <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold">REALITY 偷域名 / 本机 HTTPS 伪装站 (127.0.0.1:8443)</span>
                  {nodeDecoys.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {nodeDecoys.map((d) => (
                        <button
                          key={d.id}
                          type="button"
                          onClick={() =>
                            setDraft({
                              ...draft,
                              reality_dest: '127.0.0.1:8443',
                              reality_sni: d.domain,
                            })
                          }
                          className="px-2 py-0.5 rounded-full pill-success text-[10px]"
                        >
                          一键填入本机伪装站: {d.domain}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">Handshake 目标 (dest)</span>
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={draft.reality_dest}
                        onChange={(e) => setDraft({ ...draft, reality_dest: e.target.value })}
                        placeholder="127.0.0.1:8443 或 www.apple.com:443"
                        className="flex-1 px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                      />
                      <button
                        type="button"
                        disabled={realityProbeMutation.isPending || !draft.node_uuid}
                        onClick={() => void handleRealityProbe()}
                        className="px-2.5 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium whitespace-nowrap"
                      >
                        {realityProbeMutation.isPending ? '探测中...' : '节点实地探测目标'}
                      </button>
                    </div>
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">SNI (server_names)</span>
                    <input
                      type="text"
                      value={draft.reality_sni}
                      onChange={(e) => setDraft({ ...draft, reality_sni: e.target.value })}
                      placeholder="自动带出或手动填写"
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">uTLS 指纹（仅 REALITY 展示）</span>
                    <select
                      value={draft.reality_fingerprint}
                      onChange={(e) => setDraft({ ...draft, reality_fingerprint: e.target.value })}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                    >
                      {UTLS_FINGERPRINTS.map((fp) => (
                        <option key={fp} value={fp}>
                          {fp}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">Short ID / SpiderX</span>
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={draft.reality_short_id}
                        onChange={(e) => setDraft({ ...draft, reality_short_id: e.target.value })}
                        className="w-28 px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                      />
                      <input
                        type="text"
                        value={draft.reality_spider_x}
                        onChange={(e) => setDraft({ ...draft, reality_spider_x: e.target.value })}
                        className="flex-1 px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
                      />
                    </div>
                  </label>
                </div>
                {realityProbeRes && (
                  <div
                    className={`p-2.5 rounded-lg border text-[11px] ${
                      realityProbeRes.ok
                        ? 'border-[var(--success)] text-[var(--success)]'
                        : 'border-[var(--error)] text-[var(--error)]'
                    }`}
                  >
                    {realityProbeRes.ok
                      ? `proxy.reality.probe 通过：RTT ${realityProbeRes.rtt_ms}ms · TLS1.3=${String(realityProbeRes.tls13)} · ALPN=${realityProbeRes.alpn} · SAN=${realityProbeRes.san.join(', ')}`
                      : `探测失败：${realityProbeRes.error || '目标不满足 TLS1.3 + H2'}`}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {activeTab === 'sniff' && (
          <div className="space-y-3">
            <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between">
              <div>
                <div className="font-medium">启用流量嗅探 (Sniffing)</div>
                <div className="text-[11px] text-[var(--muted-foreground)]">默认开启，用于域名分流与域名统计</div>
              </div>
              <Switch
                checked={draft.sniffing}
                onChange={(next) => setDraft({ ...draft, sniffing: next })}
                ariaLabel="启用流量嗅探"
              />
            </div>
            <label className="block space-y-1">
              <span className="text-[var(--muted-foreground)]">Dest Override (CSV)</span>
              <input
                type="text"
                value={draft.dest_override}
                onChange={(e) => setDraft({ ...draft, dest_override: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <div className="p-3.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between">
              <div>
                <div className="font-medium">仅用于路由 (route_only)</div>
                <div className="text-[11px] text-[var(--muted-foreground)]">
                  {cap.forceSniffRouteOnly
                    ? 'REALITY 或 Vision Flow 场景强制锁定为 true'
                    : '避免改写原始目标地址'}
                </div>
              </div>
              <Switch
                checked={cap.forceSniffRouteOnly ? true : draft.route_only}
                disabled={cap.forceSniffRouteOnly}
                onChange={(next) => setDraft({ ...draft, route_only: next })}
                ariaLabel="仅用于路由"
              />
            </div>
          </div>
        )}

        {activeTab === 'advanced' && (
          <div className="space-y-3">
            <div className="p-4 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-3">
              <div>
                <div className="font-semibold">监听地址栈（高级页仅保留地址栈，伪装站归属独立菜单）</div>
                <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                  保存前后端强校验目标节点实际拥有对应公网 IPv4 / IPv6
                </div>
              </div>
              <div className="grid grid-cols-3 gap-2.5">
                {(['ipv4', 'ipv6', 'dual'] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setDraft({ ...draft, stack: st })}
                    className={`p-3 rounded-xl border text-center font-medium transition ${
                      draft.stack === st
                        ? 'border-[var(--primary)] bg-[var(--primary-soft)] text-[var(--primary)]'
                        : 'border-[var(--border)] bg-[var(--card)]'
                    }`}
                  >
                    {st === 'ipv4' ? '仅 IPv4 (0.0.0.0)' : st === 'ipv6' ? '仅 IPv6 (::)' : '双栈 (0.0.0.0, ::)'}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}
      </Modal>
    </section>
  );
}
