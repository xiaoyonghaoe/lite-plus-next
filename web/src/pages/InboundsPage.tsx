import { useEffect, useMemo, useState } from 'react';
import {
  useCerts,
  useCheckInboundMutation,
  useCreateVirtualInboundMutation,
  useDecoySites,
  useDeleteInboundMutation,
  useDeleteVirtualInboundMutation,
  useInbounds,
  useRealityProbeMutation,
  useRenameVirtualInboundMutation,
  useServers,
  useToggleInboundMutation,
  useUpsertInboundMutation,
} from '../api/endpoints';
import type { InboundItem, RealityProbeResult, VirtualInboundItem } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar } from '../components/ui/Feedback';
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

const PROTO_DISPLAY: Record<ProxyProtocol, string> = {
  anytls: 'AnyTLS',
  vless: 'VLESS',
  vmess: 'VMess',
  trojan: 'Trojan',
  shadowsocks: 'SS-2022',
  hysteria2: 'Hysteria2',
  tuic: 'TUIC',
  http: 'HTTP',
  socks: 'SOCKS5',
};

function randomBase64Key(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < byteLen; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(bin);
}

function randomHex(len: number): string {
  const chars = '0123456789abcdef';
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += chars[Math.floor(Math.random() * chars.length)] ?? 'a';
  }
  return out;
}

function randomAlphaNum(len: number): string {
  const chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += chars[Math.floor(Math.random() * chars.length)] ?? 'x';
  }
  return out;
}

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
  ss_master_key: string;
  proxy_user: string;
  proxy_pass: string;
  tcp_header: 'none' | 'http';
  tcp_host: string;
  ws_path: string;
  ws_host: string;
  grpc_service: string;
  grpc_multi: boolean;
  http_path: string;
  http_host: string;
  http_mode: 'auto' | 'packet-up' | 'stream-up' | 'stream-one';
  tls_domain: string;
  sni: string;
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
    ss_master_key: randomBase64Key(16),
    proxy_user: `user_${randomHex(4)}`,
    proxy_pass: randomAlphaNum(12),
    tcp_header: 'none',
    tcp_host: '',
    ws_path: '/ray',
    ws_host: '',
    grpc_service: 'gun',
    grpc_multi: false,
    http_path: '/',
    http_host: '',
    http_mode: 'auto',
    tls_domain: '',
    sni: '',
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
  const firstAcct = item.accounts?.[0];
  const acctParts = (item.settings.accounts_user ?? '').split(':');
  const rawDestOverride = item.settings.dest_override;
  const destOverrideStr = Array.isArray(rawDestOverride)
    ? rawDestOverride.join(',')
    : typeof rawDestOverride === 'string'
      ? rawDestOverride
      : 'http,tls,quic';
  const fallbackVal = item.settings.fallback || item.settings.masquerade || item.settings.fallback_dest || '';
  const fallbackEnabled = Boolean(
    item.settings.fallback || item.settings.masquerade || item.settings.fallback_enabled,
  );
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
    ss_master_key: randomBase64Key(
      (item.settings.ss_method ?? '').includes('256') ? 32 : 16,
    ),
    proxy_user: firstAcct?.user || acctParts[0] || `user_${randomHex(4)}`,
    proxy_pass: firstAcct?.pass || acctParts[1] || randomAlphaNum(12),
    tcp_header: item.settings.tcp_header ?? 'none',
    tcp_host: item.settings.tcp_host ?? '',
    ws_path: item.settings.ws_path ?? '/',
    ws_host: item.settings.ws_host ?? '',
    grpc_service: item.settings.grpc_service ?? 'gun',
    grpc_multi: item.settings.grpc_multi ?? false,
    http_path: item.settings.http_path ?? '/',
    http_host: item.settings.http_host ?? '',
    http_mode: item.settings.http_mode ?? 'auto',
    tls_domain: item.settings.tls_domain ?? '',
    sni: item.settings.sni ?? '',
    alpn: item.settings.alpn ?? 'h2,http/1.1',
    fallback_enabled: fallbackEnabled,
    fallback_dest: fallbackVal || '127.0.0.1:8080',
    reality_dest: item.settings.reality_dest ?? '127.0.0.1:8443',
    reality_sni: item.settings.sni || item.settings.reality_sni || '',
    reality_fingerprint: item.settings.fingerprint || item.settings.reality_fingerprint || 'edge',
    reality_short_id: item.settings.reality_short_id ?? 'a1b2c3d4',
    reality_spider_x: item.settings.spider_x || item.settings.reality_spider_x || '/',
    sniffing: item.settings.sniffing ?? true,
    dest_override: destOverrideStr,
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
  const createVirtMutation = useCreateVirtualInboundMutation();
  const renameVirtMutation = useRenameVirtualInboundMutation();
  const deleteVirtMutation = useDeleteVirtualInboundMutation();

  const [search, setSearch] = useState('');
  const [nodeFilter, setNodeFilter] = useState('all');
  const [protoFilter, setProtoFilter] = useState('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<ModalTab>('basic');
  const [draft, setDraft] = useState<InboundDraft>(() => makeNewDraft(''));
  const [newVirtName, setNewVirtName] = useState('');
  const [virtErr, setVirtErr] = useState<string | null>(null);
  const [virtOk, setVirtOk] = useState<string | null>(null);
  const [editingVirtId, setEditingVirtId] = useState<number | null>(null);
  const [editingVirtVal, setEditingVirtVal] = useState('');
  const [pendingDeleteVirt, setPendingDeleteVirt] = useState<VirtualInboundItem | null>(null);
  const [realityProbeRes, setRealityProbeRes] = useState<RealityProbeResult | null>(null);
  const [realityAutofillMsg, setRealityAutofillMsg] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);
  const [modalError, setModalError] = useState<unknown>(null);

  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const certs = useMemo(() => certsQuery.data ?? [], [certsQuery.data]);
  const decoys = useMemo(() => decoysQuery.data ?? [], [decoysQuery.data]);

  useEffect(() => {
    if (modalOpen && !draft.id && !draft.node_uuid && servers.length > 0) {
      setDraft((prev) => (prev.node_uuid ? prev : { ...prev, node_uuid: servers[0]?.uuid ?? '' }));
    }
  }, [modalOpen, draft.id, draft.node_uuid, servers]);

  const serverNameMap = useMemo(
    () => new Map(servers.map((s) => [s.uuid, s.name])),
    [servers],
  );

  const selectedServer = useMemo(
    () => servers.find((s) => s.uuid === draft.node_uuid) ?? null,
    [servers, draft.node_uuid],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...inbounds]
      .sort((a, b) => a.sort_index - b.sort_index)
      .filter((inb) => {
        if (nodeFilter !== 'all' && inb.node_uuid !== nodeFilter) return false;
        if (protoFilter !== 'all' && inb.protocol !== protoFilter) return false;
        if (!q) return true;
        const virtMatch = inb.virtual_inbounds.some((v) => v.name.toLowerCase().includes(q));
        return (
          inb.name.toLowerCase().includes(q) ||
          inb.protocol.toLowerCase().includes(q) ||
          (inb.public_host ?? '').toLowerCase().includes(q) ||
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

  const destOverrideSet = useMemo(() => {
    return new Set(
      draft.dest_override
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean),
    );
  }, [draft.dest_override]);

  const toggleDestOverride = (proto: 'http' | 'tls' | 'quic') => {
    const next = new Set(destOverrideSet);
    if (next.has(proto)) {
      next.delete(proto);
    } else {
      next.add(proto);
    }
    const ordered = (['http', 'tls', 'quic'] as const).filter((k) => next.has(k));
    setDraft((prev) => ({ ...prev, dest_override: ordered.join(',') }));
  };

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

  const handleAutofillReality = () => {
    const raw = draft.reality_dest.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    if (!raw) return;
    const hasPort = /:\d+$/.test(raw);
    const host = hasPort ? raw.replace(/:\d+$/, '') : raw;
    const normalizedDest = hasPort ? raw : `${host}:443`;
    const isLoopback = host === '127.0.0.1' || host === 'localhost';
    const nextSni = isLoopback ? (draft.reality_sni || nodeDecoys[0]?.domain || '') : host;
    const nextShortId = draft.reality_short_id.trim() || randomHex(8);
    setDraft((prev) => ({
      ...prev,
      reality_dest: normalizedDest,
      reality_sni: nextSni,
      reality_fingerprint: prev.reality_fingerprint || 'edge',
      reality_short_id: nextShortId,
      reality_spider_x: prev.reality_spider_x || '/',
    }));
    setRealityAutofillMsg(`已自动补全目标 ${normalizedDest} · SNI=${nextSni || '(保留)'} · ShortID=${nextShortId}`);
  };

  const openNew = () => {
    const nextDraft = makeNewDraft(servers[0]?.uuid ?? '');
    nextDraft.sort_index = inbounds.length + 1;
    setDraft(nextDraft);
    setActiveTab('basic');
    setVirtErr(null);
    setVirtOk(null);
    setModalError(null);
    setRealityProbeRes(null);
    setRealityAutofillMsg(null);
    setPendingDeleteVirt(null);
    setEditingVirtId(null);
    setModalOpen(true);
  };

  const openEdit = (inb: InboundItem, focusVirtId?: number) => {
    setDraft(inboundToDraft(inb));
    setActiveTab('basic');
    setVirtErr(null);
    setVirtOk(null);
    setModalError(null);
    setRealityProbeRes(null);
    setRealityAutofillMsg(null);
    setPendingDeleteVirt(null);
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

  const handleAddVirt = async () => {
    const err = validateVirtualInboundName(
      newVirtName,
      draft.virtual_inbounds.map((v) => v.name),
    );
    if (err) {
      setVirtErr(err);
      setVirtOk(null);
      return;
    }
    setVirtErr(null);
    const cleanName = newVirtName.trim();
    if (draft.id) {
      try {
        const created = await createVirtMutation.mutateAsync({
          inbound_id: draft.id,
          name: cleanName,
        });
        setDraft((prev) => ({
          ...prev,
          virtual_inbounds: [...prev.virtual_inbounds, created],
        }));
        setNewVirtName('');
        setVirtOk(`已持久化添加虚拟入站 v${created.id} · ${created.name}`);
      } catch (e) {
        setVirtErr(e instanceof Error ? e.message : '添加虚拟入站失败');
        setVirtOk(null);
      }
      return;
    }
    const nextTempId =
      draft.virtual_inbounds.reduce((m, v) => Math.max(m, v.id), 0) + 1;
    setDraft((prev) => ({
      ...prev,
      virtual_inbounds: [
        ...prev.virtual_inbounds,
        {
          id: nextTempId,
          inbound_id: '',
          name: cleanName,
          grant_count: 0,
          created_at: new Date().toISOString(),
        },
      ],
    }));
    setNewVirtName('');
    setVirtOk(`已暂存虚拟入站 v${nextTempId} · ${cleanName}（将在创建入站后自动写入）`);
  };

  const handleCommitVirtRename = async (id: number) => {
    const others = draft.virtual_inbounds.filter((v) => v.id !== id).map((v) => v.name);
    const err = validateVirtualInboundName(editingVirtVal, others);
    if (err) {
      setVirtErr(err);
      setVirtOk(null);
      return;
    }
    setVirtErr(null);
    const cleanName = editingVirtVal.trim();
    if (draft.id) {
      try {
        const renamed = await renameVirtMutation.mutateAsync({
          inbound_id: draft.id,
          vid: id,
          name: cleanName,
        });
        setDraft((prev) => ({
          ...prev,
          virtual_inbounds: prev.virtual_inbounds.map((v) =>
            v.id === id ? { ...v, name: renamed.name } : v,
          ),
        }));
        setEditingVirtId(null);
        setVirtOk(`v${id} 已就地改名为「${renamed.name}」（保留原 ID 不断网）`);
      } catch (e) {
        setVirtErr(e instanceof Error ? e.message : '重命名虚拟入站失败');
        setVirtOk(null);
      }
      return;
    }
    setDraft((prev) => ({
      ...prev,
      virtual_inbounds: prev.virtual_inbounds.map((v) =>
        v.id === id ? { ...v, name: cleanName } : v,
      ),
    }));
    setEditingVirtId(null);
    setVirtOk(`v${id} 已改名为「${cleanName}」`);
  };

  const handleConfirmDeleteVirt = async () => {
    if (!pendingDeleteVirt) return;
    const target = pendingDeleteVirt;
    if (draft.id) {
      try {
        await deleteVirtMutation.mutateAsync({ inbound_id: draft.id, vid: target.id });
        setDraft((prev) => ({
          ...prev,
          virtual_inbounds: prev.virtual_inbounds.filter((x) => x.id !== target.id),
        }));
        setPendingDeleteVirt(null);
        setVirtErr(null);
        setVirtOk(`已删除虚拟入站 v${target.id} · ${target.name}`);
      } catch (e) {
        setVirtErr(e instanceof Error ? e.message : '删除虚拟入站失败');
        setVirtOk(null);
      }
      return;
    }
    setDraft((prev) => ({
      ...prev,
      virtual_inbounds: prev.virtual_inbounds.filter((x) => x.id !== target.id),
    }));
    setPendingDeleteVirt(null);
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
        max_conns_per_ip: nextNodes.length > 0 ? 0 : prev.max_conns_per_ip || 50,
      };
    });
  };

  const handleSave = async () => {
    setModalError(null);
    setErrorState(null);
    setNotice(null);

    if (!draft.name.trim()) {
      setActiveTab('basic');
      setModalError(new Error('请填写「入站备注名」后再保存'));
      return;
    }
    if (!draft.node_uuid) {
      setActiveTab('basic');
      setModalError(new Error('请选择「所属服务器」后再保存'));
      return;
    }
    if (!Number.isInteger(draft.port) || draft.port < 1 || draft.port > 65535) {
      setActiveTab('basic');
      setModalError(new Error('监听端口必须是 1 ~ 65535 之间的整数'));
      return;
    }
    if (portConflict) {
      setActiveTab('basic');
      setModalError(new Error(`同节点端口冲突：当前端口 ${draft.port} 与已启用入站「${portConflict.name}」冲突`));
      return;
    }
    if (draft.share_strategy === 'other' && !draft.public_host.trim()) {
      setActiveTab('basic');
      setModalError(new Error('分享地址策略为「其他」时必须填写「公开地址」'));
      return;
    }
    if (hasIpv6Warning && selectedServer) {
      setActiveTab('advanced');
      setModalError(
        new Error(
          `所选节点「${selectedServer.name}」未上报公网 IPv6，请将监听地址栈切回「仅 IPv4」`,
        ),
      );
      return;
    }

    const destOverrideList = draft.dest_override
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const isHysteria2 = draft.protocol === 'hysteria2';
    const hasHttpFallback = cap.fallbackMode === 'http_8080' && draft.fallback_enabled;
    const fallbackTarget = draft.fallback_dest.trim() || '127.0.0.1:8080';
    const effectiveSni =
      draft.security === 'reality' ? draft.reality_sni.trim() : draft.sni.trim();
    try {
      const saved = await upsertMutation.mutateAsync({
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
        cert_id: draft.security === 'tls' ? draft.cert_id || null : null,
        flow: cap.showFlowField ? draft.flow : '',
        share_strategy: draft.share_strategy,
        public_host: draft.public_host.trim(),
        public_port: draft.public_port,
        firewall_allow: draft.firewall_allow,
        firewall_allow_nodes: draft.firewall_allow_nodes,
        max_conns_per_ip: cap.supportsTcpConnLimit ? Math.max(0, draft.max_conns_per_ip) : 0,
        accounts:
          (draft.protocol === 'http' || draft.protocol === 'socks') && draft.proxy_user.trim()
            ? [{ user: draft.proxy_user.trim(), pass: draft.proxy_pass }]
            : undefined,
        settings: {
          ss_method: draft.ss_method,
          ss_network: draft.ss_network,
          tcp_header: draft.tcp_header,
          tcp_host: draft.tcp_host,
          ws_path: draft.ws_path,
          ws_host: draft.ws_host,
          grpc_service: draft.grpc_service,
          grpc_multi: draft.grpc_multi,
          http_path: draft.http_path,
          http_host: draft.http_host,
          http_mode: draft.http_mode,
          tls_domain: draft.tls_domain,
          sni: effectiveSni,
          alpn: draft.alpn,
          fallback: hasHttpFallback && !isHysteria2 ? fallbackTarget : undefined,
          masquerade:
            hasHttpFallback && isHysteria2
              ? fallbackTarget.startsWith('http')
                ? fallbackTarget
                : `http://${fallbackTarget}`
              : undefined,
          reality_dest: draft.security === 'reality' ? draft.reality_dest.trim() : undefined,
          fingerprint: cap.showUtlsFingerprint ? draft.reality_fingerprint : undefined,
          reality_short_id: draft.security === 'reality' ? draft.reality_short_id.trim() : undefined,
          spider_x: draft.security === 'reality' ? draft.reality_spider_x.trim() : undefined,
          sniffing: draft.sniffing,
          dest_override: destOverrideList.length > 0 ? destOverrideList : undefined,
          route_only: cap.forceSniffRouteOnly ? true : draft.route_only,
          udp_fragment: cap.showUdpFragment ? draft.udp_fragment : false,
          anytls_keepalive: draft.protocol === 'anytls' ? draft.anytls_keepalive : undefined,
          allow_transparent: cap.showAllowTransparent ? draft.allow_transparent : false,
        },
      });
      if (!draft.id && saved?.id && draft.virtual_inbounds.length > 0) {
        for (const v of draft.virtual_inbounds) {
          await createVirtMutation.mutateAsync({ inbound_id: saved.id, name: v.name });
        }
      }
      setModalError(null);
      setModalOpen(false);
      setNotice(`入站「${draft.name.trim()}」已保存并下发节点同步`);
    } catch (err) {
      setModalError(err);
    }
  };

  const handleRealityProbe = async () => {
    if (!draft.node_uuid || !draft.reality_dest) return;
    setModalError(null);
    try {
      const res = await realityProbeMutation.mutateAsync({
        node_uuid: draft.node_uuid,
        target: draft.reality_dest,
        server_name: draft.reality_sni || undefined,
      });
      setRealityProbeRes(res);
    } catch (err) {
      setModalError(err);
    }
  };

  const handleSelfCheck = async (inb: InboundItem) => {
    setErrorState(null);
    try {
      const res = await checkMutation.mutateAsync({ id: inb.id, node_uuid: inb.node_uuid });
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
    { key: 'basic', label: '基础' },
    ...(cap.showTransportTab ? [{ key: 'transport' as const, label: '传输' }] : []),
    ...(cap.showSecurityTab ? [{ key: 'security' as const, label: '安全' }] : []),
    { key: 'sniff', label: '嗅探' },
    { key: 'advanced', label: '高级 (地址栈)' },
  ];

  const hasIpv6Warning =
    selectedServer !== null &&
    !selectedServer.ipv6 &&
    (draft.stack === 'ipv6' || draft.stack === 'dual');

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">入站管理 · 虚拟入站 · 防火墙联动</h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            双内核（sing-box + Xray）· 同节点端口防撞车 · 点击虚拟入站标签可直接就地改名不断网
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索入站 / 虚拟入站 / 地址..."
            className="w-48 px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
          />
          <select
            value={nodeFilter}
            onChange={(e) => setNodeFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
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
            className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
          >
            <option value="all">全部协议</option>
            {ALL_PROTOCOLS.map((p) => (
              <option key={p} value={p}>
                {PROTO_DISPLAY[p]}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={openNew}
            className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition"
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

      {/* Compact Inbound KPI Bar (1:1 Prototype) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="text-[var(--muted-foreground)]">物理入站 / 启用</div>
          <div className="mt-1 text-xl font-bold tabular-nums">
            {inbounds.length}{' '}
            <span className="text-xs font-normal text-[var(--success)]">/ {enabledCount} 启用</span>
          </div>
        </div>
        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="text-[var(--muted-foreground)]">虚拟入站总数</div>
          <div className="mt-1 text-xl font-bold tabular-nums text-[var(--primary)]">
            {totalVirtual}
          </div>
        </div>
        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="text-[var(--muted-foreground)]">防火墙联动规则</div>
          <div className="mt-1 text-sm font-semibold text-[var(--success)] tabular-nums">
            {fwLinked}/{inbounds.length} 已同步 nftables ✓
          </div>
        </div>
        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="text-[var(--muted-foreground)]">内核分布</div>
          <div className="mt-1 text-sm font-semibold tabular-nums">
            sing-box {sbCount} · Xray {xrayCount}
          </div>
        </div>
      </div>

      {inboundsQuery.isLoading ? (
        <LoadingBar text="正在加载入站列表..." />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="没有匹配的入站配置"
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
            <table className="w-full text-xs text-left border-collapse min-w-[820px]">
              <thead>
                <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                  <th className="py-3 px-4 font-medium w-14">排序</th>
                  <th className="py-3 px-4 font-medium w-16">状态</th>
                  <th className="py-3 px-4 font-medium">入站名称 &amp; 虚拟入站（点 ✏️ 就地改名）</th>
                  <th className="py-3 px-4 font-medium">节点 · 协议 · 端口</th>
                  <th className="py-3 px-4 font-medium">防火墙 &amp; 并发限流</th>
                  <th className="py-3 px-4 font-medium">安全模式 / 回落</th>
                  <th className="py-3 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--card-border)]">
                {filtered.map((inb) => {
                  const secVariant =
                    inb.security === 'reality'
                      ? 'primary'
                      : inb.security === 'tls'
                        ? 'success'
                        : 'muted';
                  const secLabel =
                    inb.security === 'reality'
                      ? `REALITY${inb.settings.reality_dest ? ` · ${inb.settings.reality_dest.includes('8443') ? ':8443' : inb.settings.sni || inb.settings.reality_sni || inb.settings.reality_dest}` : ''}`
                      : inb.security === 'tls'
                        ? inb.settings.fallback ||
                          inb.settings.masquerade ||
                          inb.settings.fallback_enabled
                          ? 'TLS · 明文回落 :8080'
                          : 'TLS'
                        : 'NONE';

                  return (
                    <tr
                      key={inb.id}
                      className={`hover:bg-[var(--content)] transition ${inb.enabled ? '' : 'opacity-60'}`}
                    >
                      <td className="py-3 px-4 tabular-nums text-[var(--muted-foreground)]">
                        #{inb.sort_index}
                      </td>
                      <td className="py-3 px-4">
                        <Switch
                          checked={inb.enabled}
                          onChange={(next) =>
                            toggleMutation.mutate(
                              { id: inb.id, enabled: next },
                              { onError: (err) => setErrorState(err) },
                            )
                          }
                          ariaLabel={`切换入站 ${inb.name}`}
                        />
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-medium">{inb.name}</div>
                        <div className="text-[11px] font-mono text-[var(--muted-foreground)] mt-0.5">
                          {inb.share_strategy === 'none'
                            ? '不加入订阅'
                            : inb.public_host || '跟随节点'}
                        </div>
                        {inb.virtual_inbounds.length > 0 && (
                          <div className="mt-1.5 flex flex-wrap gap-1">
                            {inb.virtual_inbounds.map((v) => (
                              <button
                                key={v.id}
                                type="button"
                                onClick={() => openEdit(inb, v.id)}
                                title={`点击就地改名虚拟入站 v${v.id}（不断网）`}
                                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md pill-primary text-[11px] hover:opacity-85 transition"
                              >
                                <span className="font-mono opacity-75">v{v.id}</span>
                                <span>{v.name}</span>
                                <span className="opacity-65 text-[10px]">✏️</span>
                              </button>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-medium">
                          {inb.node_name || serverNameMap.get(inb.node_uuid) || inb.node_uuid}
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] tabular-nums mt-0.5">
                          {PROTO_DISPLAY[inb.protocol]} · {inb.core} ·{' '}
                          <strong className="text-[var(--foreground)]">:{inb.port}</strong>
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        {!inb.firewall_allow ? (
                          <Pill variant="muted">未联动防火墙</Pill>
                        ) : inb.firewall_allow_nodes.length > 0 ? (
                          <Pill variant="warning">
                            仅放行{inb.firewall_allow_nodes.length}中转 · 不限流(0)
                          </Pill>
                        ) : (
                          <Pill variant="success">
                            全公网放行 · TCP限{inb.max_conns_per_ip}
                          </Pill>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        <Pill variant={secVariant}>{secLabel}</Pill>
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
                          className="px-2 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)]"
                        >
                          自检
                        </button>
                        <button
                          type="button"
                          onClick={() => openEdit(inb)}
                          className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                        >
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            if (
                              window.confirm(
                                `确认删除入站「${inb.name}」？关联防火墙规则将先自动解除联动。`,
                              )
                            ) {
                              deleteMutation.mutate(inb.id, {
                                onSuccess: () => setNotice(`入站「${inb.name}」已删除`),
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

      {/* Bottom 3-Item Guardrail Strip (1:1 Prototype L606-610) */}
      <div className="px-4 py-2.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted-foreground)]">
        <span>
          🛡️ <strong>权密分离</strong>：虚拟入站绑定不可变 ID（
          <code className="font-mono">v1/v2…</code>），改名不断网、不丢授权与路由
        </span>
        <span>
          🔥 <strong>落地防误伤</strong>：白名单中转自动追加{' '}
          <code className="font-mono">[deny-others]</code> 并将 TCP 限流置 0
        </span>
        <span>
          🎭 <strong>双回环自动匹配</strong>：REALITY → <code className="font-mono">:8443</code>
          ；TLS 明文回落 → <code className="font-mono">:8080</code>
        </span>
      </div>

      {/* Fixed-Height 5-Tab Inbound Editor Modal (.modal-lg) */}
      <Modal
        open={modalOpen}
        size="lg"
        title={draft.id ? `编辑入站 · ${draft.name}` : '新建入站'}
        subtitle="双内核协议精准联动 · 固定高度无跳动 · 权密分离与防火墙联动"
        onClose={() => setModalOpen(false)}
        tabs={
          <div className="flex items-center gap-1 overflow-x-auto whitespace-nowrap text-xs -mb-px">
            {visibleTabs.map((t) => {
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
        footer={
          <div className="w-full flex flex-wrap items-center justify-between gap-2 text-xs">
            <span
              className={`text-[11px] ${
                modalError || portConflict ? 'text-[var(--error)] font-medium' : 'text-[var(--muted-foreground)]'
              }`}
            >
              {portConflict
                ? '⚠️ 存在端口冲突，请修改监听端口'
                : modalError
                  ? `⚠️ ${modalError instanceof Error ? modalError.message : '保存失败，请查看上方错误提示'}`
                  : '保存后将自动下发至目标节点并异步同步 nftables'}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
              >
                取消
              </button>
              <button
                type="button"
                disabled={upsertMutation.isPending}
                onClick={() => void handleSave()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
              >
                {upsertMutation.isPending && (
                  <span className="inline-block w-3.5 h-3.5 rounded-full border-2 border-current border-t-transparent animate-spin" />
                )}
                {upsertMutation.isPending ? '保存并下发...' : '保存并下发节点'}
              </button>
            </div>
          </div>
        }
      >
        <FeedbackBanner error={modalError} onDismiss={() => setModalError(null)} />
        {portConflict && (
          <div className="p-3 rounded-lg border border-[var(--error)] text-[var(--error)] bg-[color-mix(in_srgb,var(--error)_8%,var(--card))]">
            同节点四层端口冲突：当前端口 {draft.port} 与已启用入站「{portConflict.name}」冲突（跨内核亦禁止撞车）。
          </div>
        )}

        {/* TAB 1: BASIC (Compact 4-Card Grouping) */}
        {activeTab === 'basic' && (
          <div className="space-y-3.5">
            {/* Section 1: Core Identity */}
            <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
              <div className="flex items-center justify-between gap-3 pb-2.5 border-b border-[var(--card-border)]">
                <div>
                  <div className="font-semibold">基础配置与核心协议</div>
                  <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                    关闭开关后不再下发至节点，但保留历史配置与防火墙记录
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-[11px] text-[var(--muted-foreground)]">启用入站</span>
                  <Switch
                    checked={draft.enabled}
                    onChange={(next) => setDraft({ ...draft, enabled: next })}
                    ariaLabel="启用入站"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-6 gap-3">
                <label className="sm:col-span-4 space-y-1">
                  <span className="text-[var(--muted-foreground)]">
                    入站备注名 <span className="text-[var(--error)]">*</span>
                  </span>
                  <input
                    type="text"
                    value={draft.name}
                    onChange={(e) => {
                      setDraft({ ...draft, name: e.target.value });
                      if (modalError) setModalError(null);
                    }}
                    placeholder="如：美国 -ps1"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                  />
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <span className="text-[var(--muted-foreground)]">订阅排序（越小越靠前）</span>
                  <input
                    type="number"
                    min={0}
                    value={draft.sort_index}
                    onChange={(e) => setDraft({ ...draft, sort_index: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                  />
                </label>

                <label className="sm:col-span-4 space-y-1">
                  <span className="text-[var(--muted-foreground)]">
                    所属服务器 <span className="text-[var(--error)]">*</span>
                  </span>
                  <select
                    value={draft.node_uuid}
                    onChange={(e) => {
                      setDraft({ ...draft, node_uuid: e.target.value });
                      if (modalError) setModalError(null);
                    }}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value="">请选择节点</option>
                    {servers.map((s) => (
                      <option key={s.uuid} value={s.uuid}>
                        {s.name} ({s.ipv6 ? '双栈' : '仅 IPv4'})
                      </option>
                    ))}
                  </select>
                </label>
                <div className="sm:col-span-2 space-y-1">
                  <span className="text-[var(--muted-foreground)]">监听端口</span>
                  <div className="flex gap-1.5">
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={draft.port}
                      onChange={(e) => setDraft({ ...draft, port: Number(e.target.value) })}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                    />
                    <button
                      type="button"
                      onClick={() => setDraft({ ...draft, port: randomPort() })}
                      title="随机生成可用端口 (10000~65000)"
                      className="shrink-0 px-2.5 py-2 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] bg-[var(--card)]"
                    >
                      🔀
                    </button>
                  </div>
                </div>

                <label className="sm:col-span-3 space-y-1">
                  <span className="text-[var(--muted-foreground)]">代理协议</span>
                  <select
                    value={draft.protocol}
                    onChange={(e) => handleProtocolChange(e.target.value as ProxyProtocol)}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    {ALL_PROTOCOLS.map((p) => (
                      <option key={p} value={p}>
                        {PROTO_DISPLAY[p]}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="sm:col-span-3 space-y-1">
                  <span className="text-[var(--muted-foreground)] flex items-center justify-between gap-1">
                    <span>运行内核</span>
                    <span className="text-[11px] text-[var(--primary)]">
                      {cap.supportedCores.length === 1
                        ? `仅 ${cap.supportedCores[0]} 支持`
                        : '支持双内核'}
                    </span>
                  </span>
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
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    {cap.supportedCores.map((c) => (
                      <option key={c} value={c}>
                        {c === 'xray' ? 'Xray' : c}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              {/* Protocol-Specific Dynamic Box: Shadowsocks */}
              {draft.protocol === 'shadowsocks' && (
                <div className="pt-3 border-t border-[var(--card-border)] grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">
                      SS 加密方式（多用户 EIH 安全集合）
                    </span>
                    <select
                      value={draft.ss_method}
                      onChange={(e) => {
                        const method = e.target.value;
                        setDraft({
                          ...draft,
                          ss_method: method,
                          ss_master_key: randomBase64Key(method.includes('256') ? 32 : 16),
                        });
                      }}
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    >
                      {SS_2022_MULTIUSER_CIPHERS.map((c) => (
                        <option key={c} value={c}>
                          {c}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">监听网络 (ss_network)</span>
                    <select
                      value={draft.ss_network}
                      onChange={(e) =>
                        setDraft({ ...draft, ss_network: e.target.value as SsNetwork })
                      }
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                    >
                      <option value="tcp,udp">tcp,udp (双协议推荐)</option>
                      <option value="tcp">仅 tcp</option>
                      <option value="udp">仅 udp</option>
                    </select>
                  </label>
                  <div className="sm:col-span-2 flex items-center gap-2">
                    <input
                      type="text"
                      value={draft.ss_master_key}
                      onChange={(e) => setDraft({ ...draft, ss_master_key: e.target.value })}
                      className="flex-1 px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                    <button
                      type="button"
                      onClick={() =>
                        setDraft({
                          ...draft,
                          ss_master_key: randomBase64Key(draft.ss_method.includes('256') ? 32 : 16),
                        })
                      }
                      className="shrink-0 px-3 py-2 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
                    >
                      🎲 随机主密钥
                    </button>
                  </div>
                </div>
              )}

              {/* Protocol-Specific Dynamic Box: HTTP / SOCKS Accounts */}
              {(draft.protocol === 'http' || draft.protocol === 'socks') && (
                <div className="pt-3 border-t border-[var(--card-border)] space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="font-medium">静态认证账号（HTTP &amp; SOCKS 均支持）</span>
                    <button
                      type="button"
                      onClick={() =>
                        setDraft({
                          ...draft,
                          proxy_user: `user_${randomHex(4)}`,
                          proxy_pass: randomAlphaNum(12),
                        })
                      }
                      className="px-2.5 py-1 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
                    >
                      🎲 随机账密
                    </button>
                  </div>
                  <div className="grid grid-cols-2 gap-2.5">
                    <input
                      type="text"
                      value={draft.proxy_user}
                      onChange={(e) => setDraft({ ...draft, proxy_user: e.target.value })}
                      placeholder="用户名"
                      className="px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                    <input
                      type="text"
                      value={draft.proxy_pass}
                      onChange={(e) => setDraft({ ...draft, proxy_pass: e.target.value })}
                      placeholder="密码"
                      className="px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </div>
                  {cap.showAllowTransparent && (
                    <label className="flex items-center gap-2 text-[var(--muted-foreground)] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={draft.allow_transparent}
                        onChange={(e) =>
                          setDraft({ ...draft, allow_transparent: e.target.checked })
                        }
                        className="accent-[var(--primary)]"
                      />
                      允许透明代理 (allow_transparent，仅 HTTP + Xray)
                    </label>
                  )}
                </div>
              )}
            </div>

            {/* Section 2: Listen & Subscription Share Address */}
            <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold">监听地址与订阅分享地址</span>
                <span className="text-[11px] text-[var(--muted-foreground)]">
                  节点模式优先级：自定义域名 &gt; 节点域名 &gt; 证书域名 &gt; 节点 IP
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">监听网卡地址</span>
                  <input
                    type="text"
                    value={draft.listen}
                    onChange={(e) => setDraft({ ...draft, listen: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">分享地址策略</span>
                  <select
                    value={draft.share_strategy}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        share_strategy: e.target.value as InboundItem['share_strategy'],
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value="node">节点默认（优先域名 / 证书 / IP）</option>
                    <option value="listen">使用监听地址</option>
                    <option value="other">其他（自定义公开地址与端口）</option>
                    <option value="none">不加入订阅（如纯落地机）</option>
                  </select>
                </label>
              </div>
              {draft.share_strategy !== 'none' && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <label className="sm:col-span-2 space-y-1">
                    <span className="text-[var(--muted-foreground)]">
                      公开地址（写进订阅给客户端连接）
                    </span>
                    <input
                      type="text"
                      value={draft.public_host}
                      onChange={(e) => setDraft({ ...draft, public_host: e.target.value })}
                      placeholder="例如 cdn.example.com（留空跟随节点策略）"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  <label className="sm:col-span-1 space-y-1">
                    <span className="text-[var(--muted-foreground)]">公开端口（0=同监听）</span>
                    <input
                      type="number"
                      min={0}
                      max={65535}
                      value={draft.public_port}
                      onChange={(e) => setDraft({ ...draft, public_port: Number(e.target.value) })}
                      placeholder="留空同监听端口"
                      className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                    />
                  </label>
                </div>
              )}
            </div>

            {/* Section 3: Virtual Inbounds (List ABOVE Add Input + Solid Primary Button) */}
            <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-semibold">虚拟入站（支持中文 · 就地改名不断网）</span>
                  <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                    每条虚拟入站拥有不可变 ID（如 <code className="font-mono">v1</code>），点{' '}
                    <strong>✏️ 改名</strong> 仅改展示名不断网；删除才会回收授权与独立密钥
                  </div>
                </div>
                <span className="px-2 py-0.5 rounded-full pill-primary shrink-0">权密分离</span>
              </div>

              {draft.virtual_inbounds.length > 0 && (
                <div className="divide-y divide-[var(--card-border)] rounded-lg border border-[var(--border)] bg-[var(--card)]">
                  {draft.virtual_inbounds.map((v) => (
                    <div key={v.id} className="px-3 py-2 flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0 flex-1">
                        <Pill variant="primary" className="font-mono">
                          v{v.id}
                        </Pill>
                        {editingVirtId === v.id ? (
                          <div className="flex items-center gap-1.5 flex-1">
                            <input
                              type="text"
                              value={editingVirtVal}
                              onChange={(e) => setEditingVirtVal(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') {
                                  e.preventDefault();
                                  void handleCommitVirtRename(v.id);
                                }
                              }}
                              className="flex-1 px-2 py-1 rounded border border-[var(--primary)] bg-[var(--background)]"
                            />
                            <button
                              type="button"
                              disabled={renameVirtMutation.isPending}
                              onClick={() => void handleCommitVirtRename(v.id)}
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
                    确认删除虚拟入站{' '}
                    <strong>
                      v{pendingDeleteVirt.id} · {pendingDeleteVirt.name}
                    </strong>
                    ？将级联回收其用户授权与独立凭证。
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
                      disabled={deleteVirtMutation.isPending}
                      onClick={() => void handleConfirmDeleteVirt()}
                      className="px-2 py-1 rounded bg-[var(--error)] text-white"
                    >
                      确认删除
                    </button>
                  </div>
                </div>
              )}

              <div className="flex gap-2 pt-1">
                <input
                  type="text"
                  value={newVirtName}
                  onChange={(e) => setNewVirtName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      void handleAddVirt();
                    }
                  }}
                  placeholder="输入新虚拟入站名称（如：新加坡家宽），按回车添加"
                  className="flex-1 px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                />
                <button
                  type="button"
                  disabled={createVirtMutation.isPending}
                  onClick={() => void handleAddVirt()}
                  className="shrink-0 px-3.5 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90"
                >
                  + 添加虚拟入站
                </button>
              </div>
              {virtErr && <div className="text-[11px] text-[var(--error)]">{virtErr}</div>}
              {virtOk && <div className="text-[11px] text-[var(--success)]">{virtOk}</div>}
            </div>

            {/* Section 4: Firewall Linkage & Single-IP TCP Conn Limit */}
            <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="font-semibold">防火墙联动 · 同时放行该端口</div>
                  <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                    按高级配置的地址栈自动同步 nftables，关闭或删除入站时自动清理规则
                  </div>
                </div>
                <Switch
                  checked={draft.firewall_allow}
                  onChange={(next) => setDraft({ ...draft, firewall_allow: next })}
                  ariaLabel="同时放行该端口"
                />
              </div>

              {draft.firewall_allow && (
                <div className="space-y-3 pt-2.5 border-t border-[var(--card-border)]">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-1">
                      <span className="font-medium">仅放行指定中转节点（留空 = 面向全公网）</span>
                      <span className="text-[11px] text-[var(--muted-foreground)]">
                        勾选后自动追加 <code className="font-mono">[deny-others]</code>
                      </span>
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
                                  ? 'pill-primary font-medium'
                                  : 'border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]'
                              }`}
                            >
                              {active ? '✓ ' : '+ '}
                              {s.name}
                            </button>
                          );
                        })}
                    </div>
                  </div>

                  {cap.supportsTcpConnLimit ? (
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-center">
                      <div className="sm:col-span-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium">单 IP 最大 TCP 并发连接数</span>
                          {cap.autoZeroConnLimitHint && (
                            <span className="px-2 py-0.5 rounded pill-success text-[11px]">
                              白名单落地模式 · 已自动设 0
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                          默认 50，填 0 不限制（不拦 UDP）；白名单落地模式自动置 0 防误伤中转。
                        </div>
                      </div>
                      <input
                        type="number"
                        min={0}
                        value={draft.max_conns_per_ip}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            max_conns_per_ip: Math.max(0, Number(e.target.value)),
                          })
                        }
                        className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)] tabular-nums"
                      />
                    </div>
                  ) : (
                    <div className="p-2.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[11px] text-[var(--muted-foreground)]">
                      当前协议仅监听 UDP，单 IP TCP 并发连接数限制不适用（已自动隐藏）。
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 2: TRANSPORT */}
        {activeTab === 'transport' && (
          <div className="space-y-4">
            <div className="p-3 rounded-xl soft-primary-box text-[var(--foreground)]">
              当前协议 <strong>{PROTO_DISPLAY[draft.protocol]}</strong>（内核{' '}
              <code className="font-mono">{draft.core}</code>）支持传输层：
              <strong className="font-mono ml-1">{cap.supportedTransports.join(' / ')}</strong>
              {cap.showUdpFragment ? ' · 支持 sing-box UDP 分片转发' : ''}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">传输协议 (Transport)</span>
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
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                >
                  {cap.supportedTransports.map((t) => (
                    <option key={t} value={t}>
                      {t === 'tcp'
                        ? 'TCP / RAW (默认)'
                        : t === 'ws'
                          ? 'WebSocket (ws)'
                          : t === 'grpc'
                            ? 'gRPC'
                            : t === 'httpupgrade'
                              ? 'HTTPUpgrade'
                              : t === 'xhttp'
                                ? 'XHTTP / SplitHTTP (Xray 专属)'
                                : 'QUIC (UDP)'}
                    </option>
                  ))}
                </select>
              </label>

              {draft.protocol === 'anytls' && (
                <div className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">
                    AnyTLS Keepalive（Shadowrocket 专属）
                  </span>
                  <input
                    type="text"
                    value={draft.anytls_keepalive}
                    onChange={(e) => setDraft({ ...draft, anytls_keepalive: e.target.value })}
                    placeholder="30,30,0"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    格式：idle_session_check,timeout,min_idle（默认 30,30,0）
                  </div>
                </div>
              )}
            </div>

            {/* TCP Header box */}
            {draft.transport === 'tcp' &&
              (draft.protocol === 'vless' ||
                draft.protocol === 'vmess' ||
                draft.protocol === 'trojan') && (
                <div className="p-3.5 rounded-xl border border-[var(--border)] bg-[var(--content)] grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">TCP 伪装头 (tcp_header)</span>
                    <select
                      value={draft.tcp_header}
                      onChange={(e) =>
                        setDraft({ ...draft, tcp_header: e.target.value as 'none' | 'http' })
                      }
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                    >
                      <option value="none">none (无伪装)</option>
                      <option value="http">http (HTTP 伪装头)</option>
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">伪装 Host (可选)</span>
                    <input
                      type="text"
                      value={draft.tcp_host}
                      onChange={(e) => setDraft({ ...draft, tcp_host: e.target.value })}
                      placeholder="留空自动跟随 SNI"
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                </div>
              )}

            {/* WS / HTTPUpgrade / XHTTP */}
            {(draft.transport === 'ws' ||
              draft.transport === 'httpupgrade' ||
              draft.transport === 'xhttp') && (
              <div className="p-3.5 rounded-xl border border-[var(--border)] bg-[var(--content)] grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">路径 (Path)</span>
                  <input
                    type="text"
                    value={draft.transport === 'ws' ? draft.ws_path : draft.http_path}
                    onChange={(e) =>
                      draft.transport === 'ws'
                        ? setDraft({ ...draft, ws_path: e.target.value })
                        : setDraft({ ...draft, http_path: e.target.value })
                    }
                    className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">Host 伪装域名</span>
                  <input
                    type="text"
                    value={draft.transport === 'ws' ? draft.ws_host : draft.http_host}
                    onChange={(e) =>
                      draft.transport === 'ws'
                        ? setDraft({ ...draft, ws_host: e.target.value })
                        : setDraft({ ...draft, http_host: e.target.value })
                    }
                    placeholder="例如 cdn.example.com"
                    className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
                {draft.transport === 'xhttp' && (
                  <label className="sm:col-span-2 space-y-1">
                    <span className="text-[var(--muted-foreground)]">XHTTP 模式 (http_mode)</span>
                    <select
                      value={draft.http_mode}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          http_mode: e.target.value as InboundDraft['http_mode'],
                        })
                      }
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                    >
                      <option value="auto">auto</option>
                      <option value="packet-up">packet-up</option>
                      <option value="stream-up">stream-up</option>
                      <option value="stream-one">stream-one</option>
                    </select>
                  </label>
                )}
              </div>
            )}

            {/* gRPC */}
            {draft.transport === 'grpc' && (
              <div className="p-3.5 rounded-xl border border-[var(--border)] bg-[var(--content)] grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">gRPC ServiceName</span>
                  <input
                    type="text"
                    value={draft.grpc_service}
                    onChange={(e) => setDraft({ ...draft, grpc_service: e.target.value })}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
                <label className="flex items-center gap-2 pt-5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={draft.grpc_multi}
                    onChange={(e) => setDraft({ ...draft, grpc_multi: e.target.checked })}
                    className="accent-[var(--primary)]"
                  />
                  启用 MultiMode (grpc_multi)
                </label>
              </div>
            )}

            {cap.showUdpFragment && (
              <div className="p-3.5 rounded-xl border border-[var(--border)] bg-[var(--content)] flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium">UDP 分片 (udp_fragment)</div>
                  <div className="text-[var(--muted-foreground)] mt-0.5">
                    当前 sing-box UDP 协议支持开启分片转发
                  </div>
                </div>
                <Switch
                  checked={draft.udp_fragment}
                  onChange={(next) => setDraft({ ...draft, udp_fragment: next })}
                  ariaLabel="UDP 分片"
                />
              </div>
            )}
          </div>
        )}

        {/* TAB 3: SECURITY */}
        {activeTab === 'security' && (
          <div className="space-y-4">
            <div className="p-3 rounded-xl soft-primary-box text-[var(--foreground)]">
              当前协议 <strong>{PROTO_DISPLAY[draft.protocol]}</strong>（
              <code className="font-mono">{draft.transport}</code> ·{' '}
              <code className="font-mono">{draft.core}</code>）允许安全层：
              <strong className="font-mono ml-1">
                {cap.supportedSecurities.map((s) => s.toUpperCase()).join(' / ')}
              </strong>
              {cap.fallbackMode === 'http_8080'
                ? ' · TLS 模式支持本机明文伪装站回落 (:8080)'
                : draft.security === 'reality'
                  ? ' · REALITY 模式支持偷域名或回落本机 HTTPS 伪装站 (:8443)'
                  : ''}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">传输层安全 (Security)</span>
                <select
                  value={draft.security}
                  onChange={(e) => handleSecurityChange(e.target.value as InboundSecurity)}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                >
                  {cap.supportedSecurities.map((s) => (
                    <option key={s} value={s}>
                      {s === 'tls'
                        ? 'TLS (证书加密)'
                        : s === 'reality'
                          ? 'REALITY (免证书伪装)'
                          : 'none (明文)'}
                    </option>
                  ))}
                </select>
              </label>

              {cap.showFlowField && (
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">
                    VLESS Flow（仅 VLESS + TCP + TLS/REALITY 显示）
                  </span>
                  <select
                    value={draft.flow}
                    onChange={(e) => setDraft({ ...draft, flow: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  >
                    {cap.allowedFlows.map((f) => (
                      <option key={f || 'empty'} value={f}>
                        {f || '无 (手动关闭 Flow)'}
                      </option>
                    ))}
                  </select>
                </label>
              )}
            </div>

            {draft.security === 'tls' && (
              <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="space-y-1 sm:col-span-2">
                    <span className="text-[var(--muted-foreground)]">绑定证书（无需 Linux root）</span>
                    <select
                      value={draft.cert_id}
                      onChange={(e) => {
                        const cid = e.target.value;
                        const found = certs.find((c) => c.id === cid);
                        const domain = found ? found.share_domain || found.domain : '';
                        setDraft({
                          ...draft,
                          cert_id: cid,
                          tls_domain: draft.tls_domain || domain,
                          sni: draft.sni || domain,
                        });
                      }}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                    >
                      <option value="">请选择证书</option>
                      {certs.map((c) => (
                        <option key={c.id} value={c.id}>
                          [{c.mode}] {c.share_domain || c.domain}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="space-y-1 sm:col-span-2">
                    <span className="text-[var(--muted-foreground)]">TLS 域名 (tls_domain)</span>
                    <input
                      type="text"
                      value={draft.tls_domain}
                      onChange={(e) => setDraft({ ...draft, tls_domain: e.target.value })}
                      placeholder="hk.example.com"
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">SNI</span>
                    <input
                      type="text"
                      value={draft.sni}
                      onChange={(e) => setDraft({ ...draft, sni: e.target.value })}
                      placeholder="留空跟随 TLS 域名"
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">ALPN (逗号分隔)</span>
                    <input
                      type="text"
                      value={draft.alpn}
                      onChange={(e) => setDraft({ ...draft, alpn: e.target.value })}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                </div>

                {cap.fallbackMode === 'http_8080' ? (
                  <div className="pt-3 border-t border-[var(--border)] flex items-center justify-between gap-3">
                    <div>
                      <div className="font-medium">
                        启用本机伪装站明文回落 (<code className="font-mono">127.0.0.1:8080</code>)
                      </div>
                      <div className="text-[var(--muted-foreground)] mt-0.5">
                        {cap.fallbackTargetHint}
                      </div>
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
                  <div className="pt-2 border-t border-[var(--border)] text-[11px] text-[var(--muted-foreground)]">
                    ℹ️ 当前协议在普通 TLS 模式下不支持回落伪装站（AnyTLS 如需回落本机伪装站或偷域名，请将上方安全模式切为{' '}
                    <strong>REALITY</strong>）。
                  </div>
                )}
              </div>
            )}

            {draft.security === 'reality' && (
              <div className="p-4 rounded-xl soft-primary-box space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold">REALITY 偷域名 / 本机伪装站回落</span>
                  <button
                    type="button"
                    disabled={realityProbeMutation.isPending || !draft.node_uuid}
                    onClick={() => void handleRealityProbe()}
                    className="px-2.5 py-1 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
                  >
                    {realityProbeMutation.isPending ? '⏳ 探测中...' : '⚡ 节点实地探测目标'}
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[var(--muted-foreground)]">本机已部署伪装站：</span>
                  {nodeDecoys.length === 0 ? (
                    <span className="text-[11px] text-[var(--muted-foreground)]">
                      当前节点暂无本机伪装站，可直接填写公网 TLS1.3 目标域名
                    </span>
                  ) : (
                    nodeDecoys.map((d) => (
                      <button
                        key={d.id}
                        type="button"
                        onClick={() => {
                          setDraft({
                            ...draft,
                            reality_dest: '127.0.0.1:8443',
                            reality_sni: d.domain,
                          });
                          setRealityAutofillMsg(`已填入本机伪装站 ${d.domain} (127.0.0.1:8443)`);
                        }}
                        className="px-2 py-0.5 rounded-full pill-success text-[11px] hover:opacity-85"
                      >
                        🎭 {d.domain} (:8443)
                      </button>
                    ))
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1 sm:col-span-2">
                    <span className="text-[var(--muted-foreground)]">
                      偷域名 / 回落目标 (reality_dest)
                    </span>
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={draft.reality_dest}
                        onChange={(e) => setDraft({ ...draft, reality_dest: e.target.value })}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            handleAutofillReality();
                          }
                        }}
                        placeholder="输入要偷的域名（如 www.apple.com）或点击上方本机伪装站"
                        className="flex-1 px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                      />
                      <button
                        type="button"
                        onClick={handleAutofillReality}
                        className="shrink-0 px-3 py-1.5 rounded-lg border border-[var(--primary)] bg-[var(--card)] text-[var(--primary)] font-medium hover:opacity-85"
                      >
                        ✨ 一键带出 SNI 等
                      </button>
                    </div>
                    <div className="text-[11px] text-[var(--muted-foreground)]">
                      {realityAutofillMsg ||
                        '输入任意域名后点击「一键带出」，自动补齐 :443 端口、SNI、uTLS 指纹、ShortID 与 SpiderX。'}
                    </div>
                  </div>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">SNI (Server Names，逗号分隔)</span>
                    <input
                      type="text"
                      value={draft.reality_sni}
                      onChange={(e) => setDraft({ ...draft, reality_sni: e.target.value })}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">uTLS 指纹 (Fingerprint)</span>
                    <select
                      value={draft.reality_fingerprint}
                      onChange={(e) => setDraft({ ...draft, reality_fingerprint: e.target.value })}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                    >
                      {UTLS_FINGERPRINTS.map((fp) => (
                        <option key={fp} value={fp}>
                          {fp === 'edge' ? 'edge (默认)' : fp}
                        </option>
                      ))}
                    </select>
                  </label>
                  <div className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">ShortID</span>
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={draft.reality_short_id}
                        onChange={(e) => setDraft({ ...draft, reality_short_id: e.target.value })}
                        className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                      />
                      <button
                        type="button"
                        onClick={() => setDraft({ ...draft, reality_short_id: randomHex(8) })}
                        className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
                        title="随机生成 ShortID"
                      >
                        🎲
                      </button>
                    </div>
                  </div>
                  <label className="space-y-1">
                    <span className="text-[var(--muted-foreground)]">SpiderX</span>
                    <input
                      type="text"
                      value={draft.reality_spider_x}
                      onChange={(e) => setDraft({ ...draft, reality_spider_x: e.target.value })}
                      placeholder="/"
                      className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                  </label>
                </div>

                {realityProbeRes && (
                  <div
                    className={`p-2.5 rounded-lg bg-[var(--card)] border text-[11px] ${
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

        {/* TAB 4: SNIFFING (Single Outer Card + 3 Checkbox Chips + Lock Badge) */}
        {activeTab === 'sniff' && (
          <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-4">
            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="font-semibold">启用流量嗅探 (Sniffing)</div>
                <div className="text-[var(--muted-foreground)] mt-0.5">
                  从 TLS SNI / HTTP Host / QUIC 中还原真实域名用于路由分流与域名统计
                </div>
              </div>
              <Switch
                checked={draft.sniffing}
                onChange={(next) => setDraft({ ...draft, sniffing: next })}
                ariaLabel="启用流量嗅探"
              />
            </div>

            <div className="space-y-1.5 pt-2 border-t border-[var(--border)]">
              <div className="font-medium">目标覆写协议 (dest_override)</div>
              <div className="flex flex-wrap gap-2">
                {(['http', 'tls', 'quic'] as const).map((proto) => (
                  <label
                    key={proto}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] cursor-pointer font-mono"
                  >
                    <input
                      type="checkbox"
                      checked={destOverrideSet.has(proto)}
                      onChange={() => toggleDestOverride(proto)}
                      className="accent-[var(--primary)]"
                    />
                    {proto}
                  </label>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-[var(--border)] gap-3">
              <div>
                <div className="font-medium flex flex-wrap items-center gap-2">
                  <span>仅用于路由 (route_only)</span>
                  {cap.forceSniffRouteOnly && (
                    <span className="px-2 py-0.5 rounded pill-primary text-[11px]">
                      REALITY / Vision 已自动强制开启
                    </span>
                  )}
                </div>
                <div className="text-[var(--muted-foreground)] mt-0.5">
                  只用嗅探域名匹配路由规则，不篡改实际拨号目标 IP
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

        {/* TAB 5: ADVANCED (Pure IP Stack Only · 2-Line Left-Aligned Cards) */}
        {activeTab === 'advanced' && (
          <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-3">
            <div>
              <div className="font-semibold">监听地址栈 (IP Stack)</div>
              <div className="text-[var(--muted-foreground)] mt-0.5">
                保存前自动核验所选节点是否具备对应公网 IPv4 / IPv6；Agent 自动折叠双栈重叠套接字
              </div>
            </div>
            <div className="grid grid-cols-3 gap-2.5">
              {(
                [
                  ['ipv4', '仅 IPv4', '0.0.0.0'],
                  ['ipv6', '仅 IPv6', '::'],
                  ['dual', '双栈 (Dual)', '0.0.0.0, ::'],
                ] as const
              ).map(([st, title, addr]) => {
                const active = draft.stack === st;
                return (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setDraft({ ...draft, stack: st })}
                    className={`p-3 rounded-xl border text-left transition ${
                      active
                        ? 'pill-primary font-semibold flex-col items-start'
                        : 'border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]'
                    }`}
                  >
                    <div>{title}</div>
                    <div
                      className={`font-mono font-normal mt-0.5 ${
                        active ? 'opacity-80' : 'text-[var(--muted-foreground)]'
                      }`}
                    >
                      {addr}
                    </div>
                  </button>
                );
              })}
            </div>
            {hasIpv6Warning && selectedServer && (
              <div className="p-2.5 rounded-lg soft-warning-box text-[var(--warning)]">
                ⚠️ 所选节点「{selectedServer.name}」未上报公网 IPv6，后端将拒绝保存 IPv6 / 双栈配置，请切回「仅 IPv4」。
              </div>
            )}
          </div>
        )}
      </Modal>
    </section>
  );
}
