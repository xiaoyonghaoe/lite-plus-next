import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Activity,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Check,
  Copy,
  Dices,
  Globe,
  GripVertical,
  Link2,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Shuffle,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import {
  useCerts,
  useCheckInboundMutation,
  useCreateVirtualInboundMutation,
  useDecoySites,
  useDeleteInboundMutation,
  useDeleteVirtualInboundMutation,
  useInbounds,
  useOutbounds,
  useParseInboundUriMutation,
  useRealityBatchProbeMutation,
  useRealityProbeMutation,
  useRealitySniCatalog,
  useRefreshRealitySniCatalogMutation,
  useRenameVirtualInboundMutation,
  useReorderInboundsMutation,
  useResyncInboundMutation,
  useServers,
  useToggleInboundMutation,
  useUpsertInboundMutation,
} from '../api/endpoints';
import type {
  InboundItem,
  InboundLinkedOutbound,
  InboundStaticAccount,
  RealityProbeResult,
  RealityScanTargetResult,
  VirtualInboundItem,
} from '../api/types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { confirmAction } from '@/components/ui/confirm-dialog';
import { UnderlineTabs } from '@/components/ui/tabs';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { EmptyState, FeedbackBanner, LoadingBar } from '@/components/ui/Feedback';
import { Input, SecretInput, Textarea } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { NumberInput } from '@/components/ui/NumberInput';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';
import { copyText, formatDateTime, randomPort } from '../lib/format';
import {
  ALL_PROTOCOLS,
  evaluateInboundCapabilities,
  findPortConflict,
  getDefaultCore,
  getSs2022KeyByteLength,
  getSupportedSecurities,
  getSupportedTransports,
  hasUsableReportedIp,
  isFirewallCapabilityUnsupported,
  SS_2022_MULTIUSER_CIPHERS,
  TUIC_CONGESTION_CONTROLS,
  UTLS_FINGERPRINTS,
  validateSs2022ServerKey,
  validateVirtualInboundName,
  type AddressStack,
  type Hysteria2ObfsType,
  type InboundSecurity,
  type InboundTransport,
  type ProxyCore,
  type ProxyProtocol,
  type SsNetwork,
  type TuicCongestionControl,
} from '../lib/inboundRules';

const NUMBER_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70 tabular-nums';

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
  mtproto: 'MTProto',
};

function generateMtprotoFakeTlsSecret(domain: string): string {
  const cleanDom = (domain.trim() || 'www.cloudflare.com').toLowerCase();
  const keyBytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(keyBytes);
  } else {
    for (let i = 0; i < 16; i += 1) keyBytes[i] = Math.floor(Math.random() * 256);
  }
  const domBytes = new TextEncoder().encode(cleanDom);
  const all = new Uint8Array(1 + 16 + domBytes.length);
  all[0] = 0xee;
  all.set(keyBytes, 1);
  all.set(domBytes, 17);
  return Array.from(all)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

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
  firewall_public: boolean;
  firewall_allow_nodes: string[];
  firewall_allow_external_inbounds: string[];
  firewall_linked_outbounds: InboundLinkedOutbound[];
  max_conns_per_ip: number;
  ss_method: string;
  ss_network: SsNetwork;
  ss_server_key: string;
  has_ss_server_key?: boolean;
  accounts: InboundStaticAccount[];
  accounts_dirty: boolean;
  existing_accounts_count: number;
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
  reality_public_key: string;
  reality_spider_x: string;
  sniffing: boolean;
  dest_override: string;
  route_only: boolean;
  udp_fragment: boolean;
  anytls_keepalive: string;
  padding_scheme: string;
  up_mbps: number;
  down_mbps: number;
  obfs_type: Hysteria2ObfsType;
  obfs_password: string;
  congestion_control: TuicCongestionControl;
  zero_rtt_handshake: boolean;
  heartbeat: string;
  allow_transparent: boolean;
  mtproto_domain: string;
  mtproto_secret: string;
  mtproto_ad_tag: string;
  mtproto_outbound_tag: string;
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
    firewall_public: true,
    firewall_allow_nodes: [],
    firewall_allow_external_inbounds: [],
    firewall_linked_outbounds: [],
    max_conns_per_ip: 200,
    ss_method: SS_2022_MULTIUSER_CIPHERS[0],
    ss_network: 'tcp,udp',
    ss_server_key: '',
    has_ss_server_key: false,
    accounts: [{ user: `user_${randomHex(4)}`, pass: randomAlphaNum(12) }],
    accounts_dirty: true,
    existing_accounts_count: 0,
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
    reality_public_key: '',
    reality_spider_x: '/',
    sniffing: true,
    dest_override: 'http,tls,quic',
    route_only: true,
    udp_fragment: false,
    anytls_keepalive: '30,30,0',
    padding_scheme: '',
    up_mbps: 0,
    down_mbps: 0,
    obfs_type: '',
    obfs_password: '',
    congestion_control: 'bbr',
    zero_rtt_handshake: false,
    heartbeat: '',
    allow_transparent: false,
    mtproto_domain: 'www.cloudflare.com',
    mtproto_secret: '',
    mtproto_ad_tag: '',
    mtproto_outbound_tag: '',
    virtual_inbounds: [],
  };
}

function inboundToDraft(item: InboundItem): InboundDraft {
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
  const cc = item.settings.congestion_control;
  const congestionControl: TuicCongestionControl =
    cc === 'cubic' || cc === 'new_reno' ? cc : 'bbr';
  const obfsType: Hysteria2ObfsType =
    item.settings.obfs_type === 'salamander' || Boolean(item.settings.obfs_password)
      ? 'salamander'
      : '';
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
    firewall_public:
      item.firewall_public ??
      (item.firewall_allow &&
        (item.firewall_allow_nodes ?? []).length === 0 &&
        (item.firewall_allow_external_inbounds ?? []).length === 0),
    firewall_allow_nodes: (item.firewall_allow_nodes ?? []).filter((u) => u && u !== item.node_uuid),
    firewall_allow_external_inbounds: [...(item.firewall_allow_external_inbounds ?? [])],
    firewall_linked_outbounds: [...(item.firewall_linked_outbounds ?? [])],
    max_conns_per_ip: item.max_conns_per_ip ?? 200,
    ss_method: item.settings.ss_method ?? SS_2022_MULTIUSER_CIPHERS[0],
    ss_network: item.settings.ss_network ?? 'tcp,udp',
    ss_server_key: '',
    has_ss_server_key: item.has_ss_server_key,
    accounts: [],
    accounts_dirty: false,
    existing_accounts_count: item.accounts_count ?? item.accounts?.length ?? 0,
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
    reality_public_key: item.reality_public_key || item.settings.reality_public_key || '',
    reality_spider_x: item.settings.spider_x || item.settings.reality_spider_x || '/',
    sniffing: item.settings.sniffing ?? true,
    dest_override: destOverrideStr,
    route_only: item.settings.route_only ?? true,
    udp_fragment: item.settings.udp_fragment ?? false,
    anytls_keepalive: item.settings.anytls_keepalive ?? '30,30,0',
    padding_scheme: item.settings.padding_scheme ?? '',
    up_mbps: item.settings.up_mbps ?? 0,
    down_mbps: item.settings.down_mbps ?? 0,
    obfs_type: obfsType,
    obfs_password: item.settings.obfs_password ?? '',
    congestion_control: congestionControl,
    zero_rtt_handshake: item.settings.zero_rtt_handshake ?? false,
    heartbeat: item.settings.heartbeat ?? '',
    allow_transparent: item.settings.allow_transparent ?? false,
    mtproto_domain: item.settings.mtproto_domain ?? 'www.cloudflare.com',
    mtproto_secret: item.mtproto_secret ?? '',
    mtproto_ad_tag: item.settings.mtproto_ad_tag ?? '',
    mtproto_outbound_tag: item.settings.mtproto_outbound_tag ?? '',
    virtual_inbounds: [...(item.virtual_inbounds ?? [])],
  };
}

interface ExternalInboundDraft {
  id?: string;
  name: string;
  enabled: boolean;
  sort_index: number;
  protocol: Exclude<ProxyProtocol, 'mtproto'>;
  public_host: string;
  port: number;
  transport: InboundTransport;
  security: InboundSecurity;
  flow: string;
  ss_method: string;
  external_uuid: string;
  external_password: string;
  external_username: string;
  has_external_secret: boolean;
  sni: string;
  alpn: string;
  fingerprint: string;
  reality_public_key: string;
  reality_short_id: string;
  spider_x: string;
  ws_path: string;
  ws_host: string;
  grpc_service: string;
  http_path: string;
  http_host: string;
  http_mode: 'auto' | 'packet-up' | 'stream-up' | 'stream-one';
  obfs_type: Hysteria2ObfsType;
  obfs_password: string;
  congestion_control: TuicCongestionControl;
  anytls_keepalive: string;
  vless_encryption: string;
  xhttp_extra: string;
  insecure: boolean;
  egress_ips_text: string;
  external_remark: string;
}

const EXTERNAL_PROTOCOLS: readonly Exclude<ProxyProtocol, 'mtproto'>[] = [
  'vless',
  'vmess',
  'trojan',
  'anytls',
  'shadowsocks',
  'hysteria2',
  'tuic',
  'http',
  'socks',
];

function makeNewExternalDraft(sortIndex: number): ExternalInboundDraft {
  return {
    name: '',
    enabled: true,
    sort_index: sortIndex,
    protocol: 'vless',
    public_host: '',
    port: 443,
    transport: 'tcp',
    security: 'reality',
    flow: '',
    ss_method: 'aes-256-gcm',
    external_uuid: '',
    external_password: '',
    external_username: '',
    has_external_secret: false,
    sni: '',
    alpn: '',
    fingerprint: 'edge',
    reality_public_key: '',
    reality_short_id: '',
    spider_x: '',
    ws_path: '/',
    ws_host: '',
    grpc_service: '',
    http_path: '/',
    http_host: '',
    http_mode: 'auto',
    obfs_type: '',
    obfs_password: '',
    congestion_control: 'bbr',
    anytls_keepalive: '',
    vless_encryption: '',
    xhttp_extra: '',
    insecure: false,
    egress_ips_text: '',
    external_remark: '',
  };
}

function externalInboundToDraft(item: InboundItem): ExternalInboundDraft {
  const proto = item.protocol === 'mtproto' ? 'vless' : item.protocol;
  const cc = item.settings.congestion_control;
  return {
    id: item.id,
    name: item.name,
    enabled: item.enabled,
    sort_index: item.sort_index,
    protocol: proto,
    public_host: item.public_host ?? '',
    port: item.port || 443,
    transport: item.transport || 'tcp',
    security: item.security || 'none',
    flow: item.flow ?? '',
    ss_method: item.settings.ss_method || 'aes-256-gcm',
    external_uuid: '',
    external_password: '',
    external_username: '',
    has_external_secret: Boolean(item.has_external_secret),
    sni: item.settings.sni || item.settings.tls_domain || '',
    alpn: item.settings.alpn || '',
    fingerprint: item.settings.fingerprint || 'edge',
    reality_public_key: item.reality_public_key || item.settings.reality_public_key || '',
    reality_short_id: item.settings.reality_short_id || '',
    spider_x: item.settings.spider_x || '',
    ws_path: item.settings.ws_path || '/',
    ws_host: item.settings.ws_host || '',
    grpc_service: item.settings.grpc_service || '',
    http_path: item.settings.http_path || '/',
    http_host: item.settings.http_host || '',
    http_mode: item.settings.http_mode || 'auto',
    obfs_type: item.settings.obfs_type === 'salamander' ? 'salamander' : '',
    obfs_password: item.settings.obfs_password || '',
    congestion_control: cc === 'cubic' || cc === 'new_reno' ? cc : 'bbr',
    anytls_keepalive: item.settings.anytls_keepalive || '',
    vless_encryption: item.settings.vless_encryption || '',
    xhttp_extra: item.settings.xhttp_extra || '',
    insecure: Boolean(item.settings.insecure),
    egress_ips_text: (item.settings.egress_ips ?? []).join('\n'),
    external_remark: item.settings.external_remark || '',
  };
}

export function InboundsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const inboundsQuery = useInbounds();
  const serversQuery = useServers();
  const outboundsQuery = useOutbounds();
  const certsQuery = useCerts();
  const decoysQuery = useDecoySites();
  const upsertMutation = useUpsertInboundMutation();
  const parseInboundUriMutation = useParseInboundUriMutation();
  const reorderMutation = useReorderInboundsMutation();
  const resyncMutation = useResyncInboundMutation();
  const toggleMutation = useToggleInboundMutation();
  const deleteMutation = useDeleteInboundMutation();
  const checkMutation = useCheckInboundMutation();
  const realityProbeMutation = useRealityProbeMutation();
  const realityBatchProbeMutation = useRealityBatchProbeMutation();
  const sniCatalogQuery = useRealitySniCatalog();
  const refreshSniCatalogMutation = useRefreshRealitySniCatalogMutation();
  const createVirtMutation = useCreateVirtualInboundMutation();
  const renameVirtMutation = useRenameVirtualInboundMutation();
  const deleteVirtMutation = useDeleteVirtualInboundMutation();

  const [search, setSearch] = useState('');
  const [nodeFilter, setNodeFilter] = useState('all');
  const [protoFilter, setProtoFilter] = useState('all');
  const [dragInboundId, setDragInboundId] = useState<string | null>(null);
  const [dragOverId, setDragOverId] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [externalModalOpen, setExternalModalOpen] = useState(false);
  const [externalDraft, setExternalDraft] = useState<ExternalInboundDraft>(() =>
    makeNewExternalDraft(1),
  );
  const [extShareUri, setExtShareUri] = useState('');
  const [extImportHint, setExtImportHint] = useState<string | null>(null);
  const [extModalError, setExtModalError] = useState<unknown>(null);
  const [activeTab, setActiveTab] = useState<ModalTab>('basic');
  const [draft, setDraft] = useState<InboundDraft>(() => makeNewDraft(''));
  const [newVirtName, setNewVirtName] = useState('');
  const [virtErr, setVirtErr] = useState<string | null>(null);
  const [virtOk, setVirtOk] = useState<string | null>(null);
  const [editingVirtId, setEditingVirtId] = useState<number | null>(null);
  const [editingVirtVal, setEditingVirtVal] = useState('');
  const [pendingDeleteVirt, setPendingDeleteVirt] = useState<VirtualInboundItem | null>(null);
  const [realityProbeModalOpen, setRealityProbeModalOpen] = useState(false);
  const [probeInput, setProbeInput] = useState('');
  const [probeSelectedSni, setProbeSelectedSni] = useState('');
  const [probeTargetTested, setProbeTargetTested] = useState('');
  const [probeModalError, setProbeModalError] = useState<unknown>(null);
  const [activeSniRegion, setActiveSniRegion] = useState('GLOBAL');
  const [realityProbeRes, setRealityProbeRes] = useState<RealityProbeResult | null>(null);
  const [realityScanMap, setRealityScanMap] = useState<Record<string, RealityScanTargetResult>>({});
  const [realityAutofillMsg, setRealityAutofillMsg] = useState<string | null>(null);
  const [copiedPubKey, setCopiedPubKey] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);
  const [modalError, setModalError] = useState<unknown>(null);

  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const certs = useMemo(() => certsQuery.data ?? [], [certsQuery.data]);
  const decoys = useMemo(() => decoysQuery.data ?? [], [decoysQuery.data]);

  useEffect(() => {
    if (modalOpen && !draft.id && !draft.node_uuid && servers.length > 0) {
      const firstSrv = servers[0] ?? null;
      setDraft((prev) =>
        prev.node_uuid
          ? prev
          : {
              ...prev,
              node_uuid: firstSrv?.uuid ?? '',
              firewall_allow: !isFirewallCapabilityUnsupported(firstSrv),
            },
      );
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

  const sortedInbounds = useMemo(
    () => [...inbounds].sort((a, b) => a.sort_index - b.sort_index),
    [inbounds],
  );

  const externalInbounds = useMemo(
    () => sortedInbounds.filter((i) => i.source_type === 'external'),
    [sortedInbounds],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return sortedInbounds.filter((inb) => {
      if (nodeFilter === '__external__') {
        if (inb.source_type !== 'external') return false;
      } else if (nodeFilter !== 'all' && inb.node_uuid !== nodeFilter) {
        return false;
      }
      if (protoFilter !== 'all' && inb.protocol !== protoFilter) return false;
      if (!q) return true;
      const virtMatch = inb.virtual_inbounds.some((v) => v.name.toLowerCase().includes(q));
      return (
        inb.name.toLowerCase().includes(q) ||
        inb.protocol.toLowerCase().includes(q) ||
        (inb.public_host ?? '').toLowerCase().includes(q) ||
        (inb.settings.egress_ips ?? []).some((ip) => ip.toLowerCase().includes(q)) ||
        String(inb.port).includes(q) ||
        virtMatch
      );
    });
  }, [sortedInbounds, nodeFilter, protoFilter, search]);

  const activeLinkedOutboundCount = useMemo(
    () =>
      draft.firewall_linked_outbounds.filter((o) => o.enabled && (o.nodes?.length ?? 0) > 0).length,
    [draft.firewall_linked_outbounds],
  );

  const cap = useMemo(
    () =>
      evaluateInboundCapabilities({
        protocol: draft.protocol,
        core: draft.core,
        transport: draft.transport,
        security: draft.security,
        ssNetwork: draft.ss_network,
        flow: draft.flow,
        firewallAllowNodesCount: draft.firewall_public
          ? 0
          : draft.firewall_allow_nodes.length +
            draft.firewall_allow_external_inbounds.length +
            activeLinkedOutboundCount,
      }),
    [
      draft.protocol,
      draft.core,
      draft.transport,
      draft.security,
      draft.ss_network,
      draft.flow,
      draft.firewall_public,
      draft.firewall_allow_nodes.length,
      draft.firewall_allow_external_inbounds.length,
      activeLinkedOutboundCount,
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
        inbounds
          .filter((i) => i.source_type !== 'external')
          .map((i) => ({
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
    const nextSecs = getSupportedSecurities(nextProto, nextTransport, nextCore);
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
    const currentSupports = getSupportedSecurities(
      draft.protocol,
      draft.transport,
      draft.core,
    ).includes(nextSec);
    const nextTransport = currentSupports ? draft.transport : 'tcp';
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

  const normalizeRealityTarget = (rawInput: string): { host: string; dest: string } => {
    const cleaned = rawInput
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '')
      .trim();
    if (!cleaned) return { host: '', dest: '' };
    const hasPort = /:\d+$/.test(cleaned);
    const host = (hasPort ? cleaned.replace(/:\d+$/, '') : cleaned).toLowerCase();
    const dest = hasPort ? `${host}:${cleaned.split(':').pop()}` : `${host}:443`;
    return { host, dest };
  };

  const applyRealityTarget = (rawTarget: string, preferredSni?: string, summaryNote?: string) => {
    const { host, dest } = normalizeRealityTarget(rawTarget);
    if (!dest) return;
    const isLoopback = host === '127.0.0.1' || host === 'localhost';
    const nextSni =
      (preferredSni && preferredSni.trim()) ||
      (isLoopback ? draft.reality_sni || nodeDecoys[0]?.domain || '' : host);
    const nextShortId = draft.reality_short_id.trim() || randomHex(8);
    setDraft((prev) => ({
      ...prev,
      reality_dest: dest,
      reality_sni: nextSni,
      reality_fingerprint: prev.reality_fingerprint || 'edge',
      reality_short_id: nextShortId,
      reality_spider_x: prev.reality_spider_x || '/',
    }));
    setRealityAutofillMsg(
      summaryNote ||
        `已应用目标 ${dest} · SNI=${nextSni || '(保留)'} · ShortID=${nextShortId}`,
    );
  };

  const openRealityProbeModal = (initialTarget?: string) => {
    const startVal = (initialTarget ?? draft.reality_dest).trim();
    setProbeInput(startVal);
    setProbeModalError(null);
    setProbeSelectedSni('');
    const sniGroups = sniCatalogQuery.data?.groups ?? [];
    const srvRegion = (selectedServer?.region_override || selectedServer?.region || '').toUpperCase();
    const matchedGroup = sniGroups.find(
      (g) => srvRegion && (srvRegion === g.code || srvRegion.includes(g.code)),
    );
    setActiveSniRegion(matchedGroup?.code || sniGroups[0]?.code || 'GLOBAL');
    setRealityProbeModalOpen(true);
  };

  const openNew = () => {
    const firstSrv = servers[0] ?? null;
    const nextDraft = makeNewDraft(firstSrv?.uuid ?? '');
    nextDraft.sort_index = inbounds.length + 1;
    if (isFirewallCapabilityUnsupported(firstSrv)) {
      nextDraft.firewall_allow = false;
      nextDraft.firewall_public = false;
    }
    setDraft(nextDraft);
    setActiveTab('basic');
    setVirtErr(null);
    setVirtOk(null);
    setModalError(null);
    setRealityProbeModalOpen(false);
    setRealityProbeRes(null);
    setRealityScanMap({});
    setRealityAutofillMsg(null);
    setCopiedPubKey(false);
    setPendingDeleteVirt(null);
    setEditingVirtId(null);
    setModalOpen(true);
  };

  const openNewExternal = () => {
    setExternalDraft(makeNewExternalDraft(inbounds.length + 1));
    setExtShareUri('');
    setExtImportHint(null);
    setExtModalError(null);
    setExternalModalOpen(true);
  };

  const openEdit = (inb: InboundItem, focusVirtId?: number) => {
    if (inb.source_type === 'external') {
      setExternalDraft(externalInboundToDraft(inb));
      setExtShareUri('');
      setExtImportHint(null);
      setExtModalError(null);
      setExternalModalOpen(true);
      return;
    }
    setDraft(inboundToDraft(inb));
    setActiveTab('basic');
    setVirtErr(null);
    setVirtOk(null);
    setModalError(null);
    setRealityProbeModalOpen(false);
    setRealityProbeRes(null);
    setRealityScanMap({});
    setRealityAutofillMsg(null);
    setCopiedPubKey(false);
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

  // Support deep-link ?edit=<inbound_id> (e.g. from FirewallPage rules or dynamic protection policies)
  useEffect(() => {
    const editId = searchParams.get('edit');
    if (!editId || !inboundsQuery.data) return;
    const target = inbounds.find((i) => i.id === editId);
    if (target) {
      openEdit(target);
    }
    const nextParams = new URLSearchParams(searchParams);
    nextParams.delete('edit');
    setSearchParams(nextParams, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, inboundsQuery.data]);

  const handleRequestDeleteInbound = (inb: InboundItem) => {
    const linkedOutboundsMap = new Map<
      string,
      { tag: string; firewallAutoAllow: boolean; enabled: boolean }
    >();
    for (const o of outboundsQuery.data ?? []) {
      if (o.source_inbound_id === inb.id) {
        linkedOutboundsMap.set(o.id, {
          tag: o.tag || o.id.slice(0, 8),
          firewallAutoAllow: Boolean(o.firewall_auto_allow),
          enabled: o.enabled,
        });
      }
    }
    for (const lo of inb.firewall_linked_outbounds ?? []) {
      const existing = linkedOutboundsMap.get(lo.outbound_id);
      linkedOutboundsMap.set(lo.outbound_id, {
        tag: lo.tag || existing?.tag || lo.outbound_id.slice(0, 8),
        firewallAutoAllow: true,
        enabled: lo.enabled,
      });
    }
    const linkedOutboundsList = Array.from(linkedOutboundsMap.values());

    const referencingLandings =
      inb.source_type === 'external'
        ? inbounds.filter(
            (x) =>
              x.source_type !== 'external' &&
              (x.firewall_allow_external_inbounds ?? []).includes(inb.id),
          )
        : [];

    const warningParts: string[] = [];
    if (linkedOutboundsList.length > 0) {
      const labels = linkedOutboundsList.map((o) => {
        const flags: string[] = [];
        if (o.firewallAutoAllow) flags.push('已开防火墙白名单');
        if (!o.enabled) flags.push('已禁用');
        return flags.length > 0 ? `「${o.tag}」(${flags.join('·')})` : `「${o.tag}」`;
      });
      warningParts.push(
        `⚠️ 当前有 ${linkedOutboundsList.length} 个关联出站指向此入站：${labels.join('、')}。删除后这些出站将无法继续连通此入站，且相关防火墙白名单联动会被自动解除。`,
      );
    }
    if (referencingLandings.length > 0) {
      const names = referencingLandings.map((x) => `「${x.name}」`).join('、');
      warningParts.push(
        `⚠️ 当前有 ${referencingLandings.length} 个自有落地入站引用了此非托管入站的出口 IP 白名单：${names}，删除后将从这些落地机防火墙白名单中移除。`,
      );
    }

    const description =
      warningParts.length > 0
        ? `${warningParts.join('\n')}\n确认继续删除入站「${inb.name}」？`
        : `确认删除入站「${inb.name}」？关联防火墙规则将先自动解除联动。`;

    void confirmAction({
      title: linkedOutboundsList.length > 0 ? '删除入站（存在关联出站）' : '删除入站',
      description,
      confirmText: '确认删除',
    }).then((ok) => {
      if (!ok) return;
      deleteMutation.mutate(inb.id, {
        onSuccess: () => setNotice(`入站「${inb.name}」已删除`),
        onError: (err) => setErrorState(err),
      });
    });
  };

  const handleDropReorder = (sourceId: string, targetId: string) => {
    setDragInboundId(null);
    setDragOverId(null);
    if (!sourceId || !targetId || sourceId === targetId) return;
    const nextIds = sortedInbounds.map((item) => item.id);
    const fromIdx = nextIds.indexOf(sourceId);
    const toIdx = nextIds.indexOf(targetId);
    if (fromIdx < 0 || toIdx < 0) return;
    const [moved] = nextIds.splice(fromIdx, 1);
    if (!moved) return;
    nextIds.splice(toIdx, 0, moved);
    setErrorState(null);
    reorderMutation.mutate(nextIds, {
      onError: (err) => setErrorState(err),
    });
  };

  const handleStepReorder = (idx: number, direction: -1 | 1) => {
    const current = filtered[idx];
    const target = filtered[idx + direction];
    if (!current || !target) return;
    handleDropReorder(current.id, target.id);
  };

  const handleResync = async (inb: InboundItem) => {
    setErrorState(null);
    try {
      const updated = await resyncMutation.mutateAsync(inb.id);
      if (updated.sync_status === 'failed') {
        setErrorState(new Error(`入站「${inb.name}」节点执行失败：${updated.sync_detail || '请检查节点日志'}`));
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleAddAccountRow = (randomize: boolean) => {
    setDraft((prev) => ({
      ...prev,
      accounts_dirty: true,
      accounts: [
        ...prev.accounts,
        randomize
          ? { user: `user_${randomHex(4)}`, pass: randomAlphaNum(12) }
          : { user: '', pass: '' },
      ],
    }));
  };

  const handleUpdateAccountRow = (idx: number, field: 'user' | 'pass', value: string) => {
    setDraft((prev) => ({
      ...prev,
      accounts_dirty: true,
      accounts: prev.accounts.map((row, i) => (i === idx ? { ...row, [field]: value } : row)),
    }));
  };

  const handleRandomizeAccountRow = (idx: number) => {
    setDraft((prev) => ({
      ...prev,
      accounts_dirty: true,
      accounts: prev.accounts.map((row, i) =>
        i === idx ? { user: `user_${randomHex(4)}`, pass: randomAlphaNum(12) } : row,
      ),
    }));
  };

  const handleRemoveAccountRow = (idx: number) => {
    setDraft((prev) => {
      const nextAccounts = prev.accounts.filter((_, i) => i !== idx);
      return {
        ...prev,
        accounts: nextAccounts,
        accounts_dirty: prev.id ? nextAccounts.length > 0 : true,
      };
    });
  };

  const handleCopyRealityPubKey = async () => {
    if (!draft.reality_public_key) return;
    const ok = await copyText(draft.reality_public_key);
    if (ok) {
      setModalError(null);
      setCopiedPubKey(true);
      setNotice('已复制 REALITY 公钥 ✓');
      window.setTimeout(() => setCopiedPubKey(false), 1800);
    } else {
      setModalError(new Error('剪贴板写入被浏览器阻止，请直接选中上方公钥文本手动复制'));
    }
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

  const handleToggleAllowExternalInbound = (extId: string) => {
    setDraft((prev) => {
      const exists = prev.firewall_allow_external_inbounds.includes(extId);
      const next = exists
        ? prev.firewall_allow_external_inbounds.filter((id) => id !== extId)
        : [...prev.firewall_allow_external_inbounds, extId];
      return {
        ...prev,
        firewall_allow_external_inbounds: next,
        max_conns_per_ip: next.length > 0 ? 0 : prev.max_conns_per_ip || 200,
      };
    });
  };

  const handleParseExternalUri = async () => {
    const trimmed = extShareUri.trim();
    if (!trimmed) return;
    setExtModalError(null);
    try {
      const parsed = await parseInboundUriMutation.mutateAsync(trimmed);
      const st = parsed.settings ?? {};
      const nextProto = (
        parsed.protocol && parsed.protocol !== 'mtproto' ? parsed.protocol : 'vless'
      ) as Exclude<ProxyProtocol, 'mtproto'>;
      const cc = st.congestion_control;
      const hostTrim = (parsed.public_host ?? '').trim();
      const isIPLiteral =
        /^(\d{1,3}\.){3}\d{1,3}$/.test(hostTrim) ||
        (hostTrim.includes(':') && /^[0-9a-fA-F:]+$/.test(hostTrim));
      const detectedEgress =
        (st.egress_ips ?? []).length > 0
          ? (st.egress_ips ?? [])
          : isIPLiteral
            ? [hostTrim]
            : [];
      setExternalDraft((prev) => ({
        ...prev,
        name: parsed.name || prev.name,
        protocol: nextProto,
        public_host: parsed.public_host ?? prev.public_host,
        port: parsed.port ?? prev.port,
        transport: parsed.transport ?? prev.transport,
        security: parsed.security ?? prev.security,
        flow: parsed.flow ?? '',
        ss_method: st.ss_method || prev.ss_method,
        external_uuid: parsed.external_uuid ?? '',
        external_password: parsed.external_password ?? '',
        external_username: parsed.external_username ?? '',
        sni: st.sni || '',
        alpn: st.alpn || '',
        fingerprint: st.fingerprint || 'edge',
        reality_public_key: st.reality_public_key || '',
        reality_short_id: st.reality_short_id || '',
        spider_x: st.spider_x || '',
        ws_path: st.ws_path || '/',
        ws_host: st.ws_host || '',
        grpc_service: st.grpc_service || '',
        http_path: st.http_path || '/',
        http_host: st.http_host || '',
        http_mode: st.http_mode || 'auto',
        obfs_type: st.obfs_type === 'salamander' ? 'salamander' : '',
        obfs_password: st.obfs_password || '',
        congestion_control: cc === 'cubic' || cc === 'new_reno' ? cc : 'bbr',
        anytls_keepalive: st.anytls_keepalive || '',
        vless_encryption: st.vless_encryption || '',
        xhttp_extra: st.xhttp_extra || '',
        insecure: Boolean(st.insecure),
        egress_ips_text: detectedEgress.length > 0 ? detectedEgress.join('\n') : prev.egress_ips_text,
      }));
      setExtImportHint(
        `✓ 已解析 ${nextProto.toUpperCase()} (${parsed.public_host}:${parsed.port})${
          detectedEgress.length > 0
            ? ` · 已自动写入下方出口 IP：${detectedEgress.join(', ')}`
            : ' · 服务器地址为域名，如需防火墙联动请手动填写下方出口 IP'
        }`,
      );
    } catch (err) {
      setExtModalError(err);
    }
  };

  const handleSaveExternal = async () => {
    setExtModalError(null);
    setErrorState(null);
    setNotice(null);
    if (!externalDraft.name.trim()) {
      setExtModalError(new Error('请填写「外部入站名称」'));
      return;
    }
    if (!externalDraft.public_host.trim()) {
      setExtModalError(new Error('请填写「服务器地址 / 域名」'));
      return;
    }
    if (!Number.isInteger(externalDraft.port) || externalDraft.port < 1 || externalDraft.port > 65535) {
      setExtModalError(new Error('端口必须是 1 ~ 65535 之间的整数'));
      return;
    }
    const egressIps = externalDraft.egress_ips_text
      .split(/[\n,;\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      await upsertMutation.mutateAsync({
        id: externalDraft.id,
        source_type: 'external',
        name: externalDraft.name.trim(),
        enabled: externalDraft.enabled,
        sort_index: externalDraft.sort_index,
        protocol: externalDraft.protocol,
        core: 'external',
        public_host: externalDraft.public_host.trim(),
        port: externalDraft.port,
        transport: externalDraft.transport,
        security: externalDraft.security,
        flow: externalDraft.flow.trim(),
        share_strategy: 'other',
        external_uuid: externalDraft.external_uuid.trim() || undefined,
        external_password: externalDraft.external_password.trim() || undefined,
        external_username: externalDraft.external_username.trim() || undefined,
        settings: {
          ss_method: externalDraft.protocol === 'shadowsocks' ? externalDraft.ss_method.trim() : undefined,
          sni: externalDraft.sni.trim() || undefined,
          alpn: externalDraft.alpn.trim() || undefined,
          fingerprint: externalDraft.security === 'reality' ? externalDraft.fingerprint || 'edge' : undefined,
          reality_public_key:
            externalDraft.security === 'reality' ? externalDraft.reality_public_key.trim() : undefined,
          reality_short_id:
            externalDraft.security === 'reality' ? externalDraft.reality_short_id.trim() : undefined,
          spider_x: externalDraft.security === 'reality' ? externalDraft.spider_x.trim() : undefined,
          ws_path: externalDraft.transport === 'ws' ? externalDraft.ws_path.trim() || '/' : undefined,
          ws_host: externalDraft.transport === 'ws' ? externalDraft.ws_host.trim() : undefined,
          grpc_service:
            externalDraft.transport === 'grpc' ? externalDraft.grpc_service.trim() : undefined,
          http_path:
            externalDraft.transport === 'httpupgrade' || externalDraft.transport === 'xhttp'
              ? externalDraft.http_path.trim() || '/'
              : undefined,
          http_host:
            externalDraft.transport === 'httpupgrade' || externalDraft.transport === 'xhttp'
              ? externalDraft.http_host.trim()
              : undefined,
          http_mode: externalDraft.transport === 'xhttp' ? externalDraft.http_mode : undefined,
          obfs_type:
            externalDraft.protocol === 'hysteria2' && externalDraft.obfs_type
              ? externalDraft.obfs_type
              : undefined,
          obfs_password:
            externalDraft.protocol === 'hysteria2' && externalDraft.obfs_type === 'salamander'
              ? externalDraft.obfs_password.trim()
              : undefined,
          congestion_control:
            externalDraft.protocol === 'tuic' ? externalDraft.congestion_control : undefined,
          anytls_keepalive:
            externalDraft.protocol === 'anytls' ? externalDraft.anytls_keepalive.trim() : undefined,
          vless_encryption:
            externalDraft.protocol === 'vless' && externalDraft.vless_encryption.trim()
              ? externalDraft.vless_encryption.trim()
              : undefined,
          xhttp_extra:
            externalDraft.transport === 'xhttp' && externalDraft.xhttp_extra.trim()
              ? externalDraft.xhttp_extra.trim()
              : undefined,
          insecure: externalDraft.insecure,
          egress_ips: egressIps,
          external_remark: externalDraft.external_remark.trim() || undefined,
        },
      });
      setExternalModalOpen(false);
      setNotice(`外部入站「${externalDraft.name.trim()}」已保存（仅用于订阅下发，不推送给节点 Agent）`);
    } catch (err) {
      setExtModalError(err);
    }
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
    if (draft.protocol === 'shadowsocks' && draft.ss_server_key.trim()) {
      const ssKeyErr = validateSs2022ServerKey(draft.ss_method, draft.ss_server_key);
      if (ssKeyErr) {
        setActiveTab('basic');
        setModalError(new Error(ssKeyErr));
        return;
      }
    }
    if ((draft.protocol === 'http' || draft.protocol === 'socks') && draft.accounts_dirty) {
      const incomplete = draft.accounts.some((row) => {
        const hasU = row.user.trim().length > 0;
        const hasP = row.pass.trim().length > 0;
        return hasU !== hasP;
      });
      if (incomplete) {
        setActiveTab('basic');
        setModalError(new Error('请完整填写每个静态账号的用户名和密码，或删除未完成的行'));
        return;
      }
    }
    if (draft.enabled && draft.firewall_allow && firewallUnsupported && selectedServer) {
      setActiveTab('basic');
      setModalError(
        new Error(
          `所选在线节点「${selectedServer.name}」未上报防火墙能力，请先关闭「防火墙联动」或升级节点 Agent`,
        ),
      );
      return;
    }
    if (
      draft.protocol === 'hysteria2' &&
      draft.obfs_type === 'salamander' &&
      !draft.obfs_password.trim()
    ) {
      setActiveTab('transport');
      setModalError(new Error('Hysteria2 启用 Salamander 混淆时必须填写混淆密码'));
      return;
    }
    if (draft.security === 'tls' && !draft.cert_id.trim()) {
      setActiveTab('security');
      setModalError(new Error('安全模式为 TLS 时必须绑定一张有效证书'));
      return;
    }
    if (hasIpv4Warning && selectedServer) {
      setActiveTab('advanced');
      setModalError(
        new Error(
          `所选节点「${selectedServer.name}」未上报可用公网 IPv4，请将监听地址栈切回「仅 IPv6」或检查节点 IP 上报`,
        ),
      );
      return;
    }
    if (hasIpv6Warning && selectedServer) {
      setActiveTab('advanced');
      setModalError(
        new Error(
          `所选节点「${selectedServer.name}」未上报可用公网 IPv6，请将监听地址栈切回「仅 IPv4」`,
        ),
      );
      return;
    }

    const destOverrideList = draft.dest_override
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const isHysteria2 = draft.protocol === 'hysteria2';
    const isTuic = draft.protocol === 'tuic';
    const isAnytls = draft.protocol === 'anytls';
    const isProxyAuthProto = draft.protocol === 'http' || draft.protocol === 'socks';
    const cleanedAccounts: InboundStaticAccount[] =
      isProxyAuthProto && (!draft.id || draft.accounts_dirty)
        ? draft.accounts
            .map((a) => ({ user: a.user.trim(), pass: a.pass.trim() }))
            .filter((a) => a.user.length > 0 && a.pass.length > 0)
        : [];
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
        firewall_public: draft.firewall_public,
        firewall_allow_nodes: draft.firewall_allow_nodes.filter((u) => u && u !== draft.node_uuid),
        firewall_allow_external_inbounds: draft.firewall_allow_external_inbounds,
        max_conns_per_ip: cap.supportsTcpConnLimit ? Math.max(0, draft.max_conns_per_ip) : 0,
        ss_server_key:
          draft.protocol === 'shadowsocks' && draft.ss_server_key.trim()
            ? draft.ss_server_key.trim()
            : undefined,
        mtproto_secret:
          draft.protocol === 'mtproto' && draft.mtproto_secret.trim()
            ? draft.mtproto_secret.trim()
            : undefined,
        accounts: cleanedAccounts.length > 0 ? cleanedAccounts : undefined,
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
          anytls_keepalive: isAnytls ? draft.anytls_keepalive : undefined,
          padding_scheme:
            isAnytls && draft.padding_scheme.trim() ? draft.padding_scheme.trim() : undefined,
          up_mbps: isHysteria2 && draft.up_mbps > 0 ? Math.floor(draft.up_mbps) : undefined,
          down_mbps: isHysteria2 && draft.down_mbps > 0 ? Math.floor(draft.down_mbps) : undefined,
          obfs_type: isHysteria2 && draft.obfs_type ? draft.obfs_type : undefined,
          obfs_password:
            isHysteria2 && draft.obfs_type === 'salamander' && draft.obfs_password.trim()
              ? draft.obfs_password.trim()
              : undefined,
          congestion_control: isTuic ? draft.congestion_control : undefined,
          zero_rtt_handshake: isTuic ? draft.zero_rtt_handshake : undefined,
          heartbeat: isTuic && draft.heartbeat.trim() ? draft.heartbeat.trim() : undefined,
          allow_transparent: cap.showAllowTransparent ? draft.allow_transparent : false,
          mtproto_domain:
            draft.protocol === 'mtproto'
              ? draft.mtproto_domain.trim() || 'www.cloudflare.com'
              : undefined,
          mtproto_ad_tag:
            draft.protocol === 'mtproto' && draft.mtproto_ad_tag.trim()
              ? draft.mtproto_ad_tag.trim()
              : undefined,
          mtproto_outbound_tag:
            draft.protocol === 'mtproto' && draft.mtproto_outbound_tag.trim()
              ? draft.mtproto_outbound_tag.trim()
              : undefined,
        },
      });
      if (!draft.id && saved?.id && draft.virtual_inbounds.length > 0) {
        for (const v of draft.virtual_inbounds) {
          await createVirtMutation.mutateAsync({ inbound_id: saved.id, name: v.name });
        }
      }
      setModalError(null);
      setModalOpen(false);
      if (saved?.sync_status === 'synced') {
        setNotice(`入站「${draft.name.trim()}」已保存，节点执行成功并生效 ✓`);
      } else if (saved?.sync_status === 'failed') {
        setErrorState(
          new Error(
            `入站「${draft.name.trim()}」已保存，但节点执行失败：${saved.sync_detail || '请检查节点配置'}`,
          ),
        );
      } else if (saved?.sync_status === 'offline') {
        setNotice(`入站「${draft.name.trim()}」已保存（目标节点离线，重连后将自动下发执行）`);
      } else {
        setNotice(`入站「${draft.name.trim()}」已保存并已发往节点执行`);
      }
    } catch (err) {
      setModalError(err);
    }
  };

  const handleRealityProbe = async (rawOverride?: string) => {
    const { host, dest } = normalizeRealityTarget(rawOverride ?? probeInput);
    if (!draft.node_uuid) {
      setProbeModalError(new Error('请先在「基础」页签选择所属服务器节点'));
      return;
    }
    if (!dest) {
      setProbeModalError(new Error('请输入要探测的目标域名或网址（如 www.kernel.org 或 https://www.apple.com）'));
      return;
    }
    setProbeInput(dest);
    setProbeTargetTested(dest);
    setProbeModalError(null);
    try {
      const res = await realityProbeMutation.mutateAsync({
        node_uuid: draft.node_uuid,
        target: dest,
        server_name: host || undefined,
      });
      setRealityProbeRes(res);
      setProbeSelectedSni(host);
      setRealityScanMap((prev) => ({
        ...prev,
        [host]: { ...res, target: dest, host },
      }));
    } catch (err) {
      setProbeModalError(err);
    }
  };

  const handleRealityGroupSpeedtest = async (domains: readonly string[]) => {
    if (!draft.node_uuid) {
      setProbeModalError(new Error('请先在「基础」页签选择所属服务器节点'));
      return;
    }
    if (domains.length === 0) return;
    setProbeModalError(null);
    try {
      const targets = domains.map((d) => (d.includes(':') ? d : `${d}:443`));
      const res = await realityBatchProbeMutation.mutateAsync({
        node_uuid: draft.node_uuid,
        targets,
      });
      setRealityScanMap((prev) => {
        const next = { ...prev };
        for (const item of res) {
          next[item.host.toLowerCase()] = item;
        }
        return next;
      });
    } catch (err) {
      setProbeModalError(err);
    }
  };

  const handleSelfCheck = async (inb: InboundItem) => {
    setErrorState(null);
    setNotice(null);
    try {
      const res = await checkMutation.mutateAsync({ id: inb.id, node_uuid: inb.node_uuid });
      if (res.ok) {
        setNotice(
          `入站「${inb.name}」连通性自检通过（${res.rtt_ms !== null ? `${res.rtt_ms}ms` : '--'} · ${res.detail}）`,
        );
      } else {
        setErrorState(new Error(`入站「${inb.name}」自检异常：${res.detail}`));
      }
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

  const firewallUnsupported = isFirewallCapabilityUnsupported(selectedServer);

  const hasIpv4Warning =
    selectedServer !== null &&
    !hasUsableReportedIp(selectedServer.ipv4) &&
    (draft.stack === 'ipv4' || draft.stack === 'dual');

  const hasIpv6Warning =
    selectedServer !== null &&
    !hasUsableReportedIp(selectedServer.ipv6) &&
    (draft.stack === 'ipv6' || draft.stack === 'dual');

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold tracking-tight">入站管理 · 虚拟入站 · 防火墙联动</h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            双内核（sing-box + Xray）· 同节点端口防撞车 · 按住行首手柄拖拽排序
          </p>
        </div>
        <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-2 text-xs w-full lg:w-auto">
          <div className="relative w-full sm:w-52">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索入站 / 虚拟入站 / 地址..."
              className="bg-card pl-8"
            />
          </div>
          <div className="grid grid-cols-2 sm:flex sm:items-center gap-2">
            <AppSelect
              value={nodeFilter}
              onValueChange={setNodeFilter}
              ariaLabel="按节点筛选入站"
              className="w-full sm:w-36"
              options={[
                { value: 'all', label: '全部节点' },
                { value: '__external__', label: '外部入站（非托管）' },
                ...servers.map((s) => ({ value: s.uuid, label: s.name })),
              ]}
            />
            <AppSelect
              value={protoFilter}
              onValueChange={setProtoFilter}
              ariaLabel="按协议筛选入站"
              className="w-full sm:w-32"
              options={[
                { value: 'all', label: '全部协议' },
                ...ALL_PROTOCOLS.map((p) => ({ value: p, label: PROTO_DISPLAY[p] })),
              ]}
            />
          </div>
          <div className="flex items-center gap-2 w-full sm:w-auto">
            <Button variant="outline" onClick={openNewExternal} className="flex-1 sm:flex-initial">
              <Globe className="h-3.5 w-3.5" />
              录入外部入站
            </Button>
            <Button onClick={openNew} className="flex-1 sm:flex-initial">
              <Plus className="h-3.5 w-3.5" />
              新建入站
            </Button>
          </div>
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
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5 sm:gap-3 text-xs">
        <Card className="p-3 sm:p-3.5">
          <div className="text-muted-foreground">物理入站 / 启用</div>
          <div className="mt-1 text-xl font-bold tabular-nums tracking-tight">
            {inbounds.length}{' '}
            <span className="text-xs font-normal text-[var(--success)]">/ {enabledCount} 启用</span>
          </div>
        </Card>
        <Card className="p-3 sm:p-3.5">
          <div className="text-muted-foreground">虚拟入站总数</div>
          <div className="mt-1 text-xl font-bold tabular-nums tracking-tight text-foreground">
            {totalVirtual}
          </div>
        </Card>
        <Card className="p-3 sm:p-3.5">
          <div className="text-muted-foreground">防火墙联动规则</div>
          <div className="mt-1 text-sm font-semibold text-[var(--success)] tabular-nums">
            {fwLinked}/{inbounds.length} 已同步 nftables ✓
          </div>
        </Card>
        <Card className="p-3 sm:p-3.5">
          <div className="text-muted-foreground">内核分布</div>
          <div className="mt-1 text-sm font-semibold tabular-nums">
            sing-box {sbCount} · Xray {xrayCount}
          </div>
        </Card>
      </div>

      {inboundsQuery.isLoading ? (
        <LoadingBar text="正在加载入站列表..." />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="没有匹配的入站配置"
          description="支持 9 种代理协议、双内核自动裁剪与不可变虚拟入站 ID"
          action={
            <Button onClick={openNew}>
              <Plus className="h-3.5 w-3.5" />
              新建入站
            </Button>
          }
        />
      ) : (
        <>
        <Card className="hidden md:block overflow-hidden">
          <Table className="min-w-[960px]">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="px-2 w-12 text-center" title="按住手柄拖拽排序">
                  排序
                </TableHead>
                <TableHead className="px-3 w-36">入站名称</TableHead>
                <TableHead className="px-3">节点</TableHead>
                <TableHead className="px-3">协议</TableHead>
                <TableHead className="px-3">绑定</TableHead>
                <TableHead className="px-4">防火墙 &amp; 并发限流</TableHead>
                <TableHead className="px-4">安全模式 / 回落</TableHead>
                <TableHead className="px-4">执行状态</TableHead>
                <TableHead className="px-3 w-16 text-center">启用</TableHead>
                <TableHead className="px-4 text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((inb) => {
                const isExternal = inb.source_type === 'external';
                const linkedOutboundsCount = (inb.firewall_linked_outbounds ?? []).filter(
                  (o) => o.enabled && (o.nodes?.length ?? 0) > 0,
                ).length;
                const linkedExtCount = (inb.firewall_allow_external_inbounds ?? []).length;
                const legacyNodesCount = (inb.firewall_allow_nodes ?? []).length;
                const totalWhitelistSources =
                  linkedOutboundsCount + linkedExtCount + legacyNodesCount;
                const isPublicFw =
                  inb.firewall_public ?? (inb.firewall_allow && totalWhitelistSources === 0);
                const secVariant =
                  inb.protocol === 'mtproto'
                    ? 'primary'
                    : inb.security === 'reality'
                      ? 'primary'
                      : inb.security === 'tls'
                        ? 'success'
                        : 'muted';
                const secLabel =
                  inb.protocol === 'mtproto'
                    ? `Fake-TLS · ${inb.settings.mtproto_domain || 'www.cloudflare.com'}${
                        inb.settings.mtproto_outbound_tag
                          ? ` → ${inb.settings.mtproto_outbound_tag}`
                          : ''
                      }`
                    : inb.security === 'reality'
                      ? `REALITY${inb.settings.reality_dest ? ` · ${inb.settings.reality_dest.includes('8443') ? ':8443' : inb.settings.sni || inb.settings.reality_sni || inb.settings.reality_dest}` : inb.settings.sni ? ` · ${inb.settings.sni}` : ''}`
                      : inb.security === 'tls'
                        ? inb.settings.fallback ||
                          inb.settings.masquerade ||
                          inb.settings.fallback_enabled
                          ? 'TLS · 明文回落 :8080'
                          : inb.settings.insecure
                            ? 'TLS · 跳过证书'
                            : 'TLS'
                        : 'NONE';
                const supportsTcpLimit =
                  !isExternal &&
                  inb.protocol !== 'hysteria2' &&
                  inb.protocol !== 'tuic' &&
                  !(inb.protocol === 'shadowsocks' && inb.settings.ss_network === 'udp');
                const syncStatus = inb.sync_status ?? 'pending';
                const syncVariant: 'success' | 'primary' | 'error' | 'warning' | 'muted' = isExternal
                  ? 'muted'
                  : syncStatus === 'synced'
                    ? 'success'
                    : syncStatus === 'syncing'
                      ? 'primary'
                      : syncStatus === 'failed'
                        ? 'error'
                        : syncStatus === 'offline'
                          ? 'muted'
                          : 'warning';
                const syncLabel = isExternal
                  ? '非托管 · 仅订阅'
                  : syncStatus === 'synced'
                    ? '已生效'
                    : syncStatus === 'syncing'
                      ? '执行中'
                      : syncStatus === 'failed'
                        ? '执行失败'
                        : syncStatus === 'offline'
                          ? '节点离线'
                          : '待同步';
                const bindAddr = isExternal
                  ? `${inb.public_host}:${inb.port}`
                  : `${inb.listen || '0.0.0.0'}:${inb.port}`;
                const isDragging = dragInboundId === inb.id;
                const isDragOver = dragOverId === inb.id && dragInboundId !== inb.id;

                return (
                  <TableRow
                    key={inb.id}
                    draggable={!reorderMutation.isPending}
                    onDragStart={(e) => {
                      setDragInboundId(inb.id);
                      e.dataTransfer.effectAllowed = 'move';
                      e.dataTransfer.setData('text/plain', inb.id);
                    }}
                    onDragOver={(e) => {
                      e.preventDefault();
                      e.dataTransfer.dropEffect = 'move';
                      if (dragOverId !== inb.id) setDragOverId(inb.id);
                    }}
                    onDragLeave={() => {
                      if (dragOverId === inb.id) setDragOverId(null);
                    }}
                    onDrop={(e) => {
                      e.preventDefault();
                      const srcId = dragInboundId || e.dataTransfer.getData('text/plain');
                      handleDropReorder(srcId, inb.id);
                    }}
                    onDragEnd={() => {
                      setDragInboundId(null);
                      setDragOverId(null);
                    }}
                    className={`group ${inb.enabled ? '' : 'opacity-60'} ${
                      isDragging ? 'opacity-40' : ''
                    } ${isDragOver ? 'ring-2 ring-inset ring-ring bg-accent/60' : ''}`}
                  >
                    <TableCell className="py-2.5 px-2 text-center whitespace-nowrap">
                      <span
                        className="inline-flex items-center justify-center cursor-grab active:cursor-grabbing p-1 rounded text-muted-foreground hover:bg-accent hover:text-foreground transition"
                        title="按住拖拽排序"
                      >
                        <GripVertical className="h-3.5 w-3.5" />
                      </span>
                    </TableCell>
                    <TableCell className="py-3 px-3 max-w-[144px]">
                      <div className="font-medium truncate" title={inb.name}>
                        {inb.name}
                      </div>
                    </TableCell>
                    <TableCell className="py-3 px-3 whitespace-nowrap font-medium">
                      {isExternal ? (
                        <Pill variant="warning" className="gap-1">
                          <Globe className="h-3 w-3" />
                          <span>外部入站</span>
                        </Pill>
                      ) : (
                        inb.node_name || serverNameMap.get(inb.node_uuid) || inb.node_uuid
                      )}
                    </TableCell>
                    <TableCell className="py-3 px-3 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-muted/60 border border-border font-mono text-[11px]">
                        <span className="font-medium text-foreground">
                          {PROTO_DISPLAY[inb.protocol]}
                        </span>
                        <span className="text-muted-foreground">/</span>
                        <span className="text-muted-foreground">
                          {isExternal ? 'external' : inb.core}
                        </span>
                      </span>
                    </TableCell>
                    <TableCell className="py-3 px-3 whitespace-nowrap font-mono tabular-nums text-muted-foreground">
                      {bindAddr}
                    </TableCell>
                    <TableCell className="py-3 px-4">
                      {isExternal ? (
                        (inb.settings.egress_ips ?? []).length > 0 ? (
                          <span title={`出口 IP：${(inb.settings.egress_ips ?? []).join(', ')}`}>
                            <Pill variant="primary">
                              出口 IP ×{(inb.settings.egress_ips ?? []).length}
                            </Pill>
                          </span>
                        ) : (
                          <Pill variant="muted">无权限控制 · 仅订阅</Pill>
                        )
                      ) : isPublicFw ? (
                        <Pill variant="success">
                          公开访问
                          {totalWhitelistSources > 0 ? ` · 已录${totalWhitelistSources}联动` : ''}
                          {supportsTcpLimit ? ` · TCP限${inb.max_conns_per_ip}` : ''}
                        </Pill>
                      ) : totalWhitelistSources > 0 ? (
                        <Pill variant="warning">
                          仅放行
                          {[
                            linkedOutboundsCount > 0 ? `${linkedOutboundsCount}出站` : '',
                            linkedExtCount > 0 ? `${linkedExtCount}外部` : '',
                            legacyNodesCount > 0 ? `${legacyNodesCount}中转` : '',
                          ]
                            .filter(Boolean)
                            .join('+')}
                          {supportsTcpLimit
                            ? inb.max_conns_per_ip > 0
                              ? ` · TCP限${inb.max_conns_per_ip}`
                              : ' · 不限流(0)'
                            : ''}
                        </Pill>
                      ) : (
                        <Pill variant="muted">
                          未公开
                          {supportsTcpLimit && inb.max_conns_per_ip > 0
                            ? ` · TCP限${inb.max_conns_per_ip}`
                            : ''}
                        </Pill>
                      )}
                    </TableCell>
                    <TableCell className="py-3 px-4">
                      <Pill variant={secVariant}>{secLabel}</Pill>
                    </TableCell>
                    <TableCell className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span
                          title={
                            inb.sync_detail
                              ? `${inb.sync_detail}${inb.synced_at ? ` · ${formatDateTime(inb.synced_at)}` : ''}`
                              : syncLabel
                          }
                        >
                          <Pill variant={syncVariant}>{syncLabel}</Pill>
                        </span>
                        {!isExternal && (syncStatus === 'failed' || syncStatus === 'pending') && (
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={resyncMutation.isPending}
                            onClick={() => void handleResync(inb)}
                            className="h-5 px-1.5 text-[10px]"
                          >
                            <RefreshCw className="h-2.5 w-2.5" />
                            重试
                          </Button>
                        )}
                      </div>
                      {!isExternal && syncStatus === 'failed' && inb.sync_detail && (
                        <div
                          className="text-[10px] text-[var(--error)] mt-0.5 max-w-[160px] truncate"
                          title={inb.sync_detail}
                        >
                          {inb.sync_detail}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="py-3 px-3 text-center">
                      <Switch
                        checked={inb.enabled}
                        onChange={(next) =>
                          toggleMutation.mutate(
                            { id: inb.id, enabled: next },
                            {
                              onSuccess: (res) => {
                                if (res.sync_status === 'synced') {
                                  setNotice(`入站「${inb.name}」已${next ? '启用' : '停用'}并在节点生效 ✓`);
                                } else if (res.sync_status === 'failed') {
                                  setErrorState(new Error(`入站「${inb.name}」节点执行失败：${res.sync_detail || ''}`));
                                }
                              },
                              onError: (err) => setErrorState(err),
                            },
                          )
                        }
                        ariaLabel={`切换入站 ${inb.name}`}
                      />
                    </TableCell>
                    <TableCell className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-1">
                        {!isExternal &&
                          (inb.protocol === 'mtproto' ? (
                            <Button
                              variant="ghost"
                              size="icon"
                              onClick={() => {
                                const srv = servers.find((s) => s.uuid === inb.node_uuid);
                                const host =
                                  inb.share_strategy === 'other' && inb.public_host
                                    ? inb.public_host
                                    : srv?.ipv4 || srv?.ipv6 || inb.listen || '';
                                const port = inb.public_port > 0 ? inb.public_port : inb.port;
                                const secret = inb.mtproto_secret || '';
                                const link = `tg://proxy?server=${encodeURIComponent(host)}&port=${port}&secret=${encodeURIComponent(secret)}`;
                                void copyText(link).then((ok) => {
                                  if (ok) {
                                    setNotice(`已复制 Telegram MTProto 链接：${link}`);
                                  }
                                });
                              }}
                              title="复制 tg://proxy 链接"
                              aria-label={`复制 ${inb.name} Telegram 链接`}
                            >
                              <Copy className="h-3.5 w-3.5" />
                            </Button>
                          ) : (
                            <Button
                              variant="ghost"
                              size="icon"
                              onClick={() => void handleSelfCheck(inb)}
                              title="连通性自检"
                              aria-label={`自检 ${inb.name}`}
                            >
                              <Activity className="h-3.5 w-3.5" />
                            </Button>
                          ))}
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={() => openEdit(inb)}
                          title="编辑"
                          aria-label={`编辑 ${inb.name}`}
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={() => handleRequestDeleteInbound(inb)}
                          title="删除"
                          aria-label={`删除 ${inb.name}`}
                          className="text-muted-foreground hover:text-destructive hover:bg-destructive/10"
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

        {/* Mobile Inbound Card List */}
        <div className="md:hidden space-y-2.5">
          {filtered.map((inb, idx) => {
            const isExternal = inb.source_type === 'external';
            const linkedOutboundsCount = (inb.firewall_linked_outbounds ?? []).filter(
              (o) => o.enabled && (o.nodes?.length ?? 0) > 0,
            ).length;
            const linkedExtCount = (inb.firewall_allow_external_inbounds ?? []).length;
            const legacyNodesCount = (inb.firewall_allow_nodes ?? []).length;
            const totalWhitelistSources = linkedOutboundsCount + linkedExtCount + legacyNodesCount;
            const isPublicFw =
              inb.firewall_public ?? (inb.firewall_allow && totalWhitelistSources === 0);
            const secVariant =
              inb.protocol === 'mtproto'
                ? 'primary'
                : inb.security === 'reality'
                  ? 'primary'
                  : inb.security === 'tls'
                    ? 'success'
                    : 'muted';
            const secLabel =
              inb.protocol === 'mtproto'
                ? `Fake-TLS · ${inb.settings.mtproto_domain || 'www.cloudflare.com'}${
                    inb.settings.mtproto_outbound_tag
                      ? ` → ${inb.settings.mtproto_outbound_tag}`
                      : ''
                  }`
                : inb.security === 'reality'
                  ? `REALITY${inb.settings.reality_dest ? ` · ${inb.settings.reality_dest.includes('8443') ? ':8443' : inb.settings.sni || inb.settings.reality_sni || inb.settings.reality_dest}` : inb.settings.sni ? ` · ${inb.settings.sni}` : ''}`
                  : inb.security === 'tls'
                    ? inb.settings.fallback ||
                      inb.settings.masquerade ||
                      inb.settings.fallback_enabled
                      ? 'TLS · 明文回落 :8080'
                      : inb.settings.insecure
                        ? 'TLS · 跳过证书'
                        : 'TLS'
                    : 'NONE';
            const supportsTcpLimit =
              !isExternal &&
              inb.protocol !== 'hysteria2' &&
              inb.protocol !== 'tuic' &&
              !(inb.protocol === 'shadowsocks' && inb.settings.ss_network === 'udp');
            const syncStatus = inb.sync_status ?? 'pending';
            const syncVariant: 'success' | 'primary' | 'error' | 'warning' | 'muted' = isExternal
              ? 'muted'
              : syncStatus === 'synced'
                ? 'success'
                : syncStatus === 'syncing'
                  ? 'primary'
                  : syncStatus === 'failed'
                    ? 'error'
                    : syncStatus === 'offline'
                      ? 'muted'
                      : 'warning';
            const syncLabel = isExternal
              ? '非托管 · 仅订阅'
              : syncStatus === 'synced'
                ? '已生效'
                : syncStatus === 'syncing'
                  ? '执行中'
                  : syncStatus === 'failed'
                    ? '执行失败'
                    : syncStatus === 'offline'
                      ? '节点离线'
                      : '待同步';
            const bindAddr = isExternal
              ? `${inb.public_host}:${inb.port}`
              : `${inb.listen || '0.0.0.0'}:${inb.port}`;
            const nodeName = isExternal
              ? '外部入站（非托管）'
              : inb.node_name || serverNameMap.get(inb.node_uuid) || inb.node_uuid;

            return (
              <Card
                key={inb.id}
                className={`p-3.5 space-y-3 ${inb.enabled ? '' : 'opacity-65'}`}
              >
                {/* Card Header */}
                <div className="flex items-start justify-between gap-2.5">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-semibold text-sm text-foreground truncate">
                        {inb.name}
                      </span>
                      <Pill variant={syncVariant} className="shrink-0">
                        {syncLabel}
                      </Pill>
                    </div>
                    {inb.virtual_inbounds.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {inb.virtual_inbounds.map((v) => (
                          <Pill key={v.id} variant="primary" className="text-[10px]">
                            #{v.id} {v.name}
                          </Pill>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="shrink-0 pt-0.5">
                    <Switch
                      checked={inb.enabled}
                      onChange={(next) =>
                        toggleMutation.mutate(
                          { id: inb.id, enabled: next },
                          {
                            onSuccess: (res) => {
                              if (res.sync_status === 'synced') {
                                setNotice(`入站「${inb.name}」已${next ? '启用' : '停用'}并在节点生效 ✓`);
                              } else if (res.sync_status === 'failed') {
                                setErrorState(new Error(`入站「${inb.name}」节点执行失败：${res.sync_detail || ''}`));
                              }
                            },
                            onError: (err) => setErrorState(err),
                          },
                        )
                      }
                      ariaLabel={`切换入站 ${inb.name}`}
                    />
                  </div>
                </div>

                {syncStatus === 'failed' && inb.sync_detail && (
                  <div className="text-[11px] text-[var(--error)] break-words rounded-md border border-[var(--error)]/30 bg-[color-mix(in_srgb,var(--error)_8%,var(--card))] px-2.5 py-1.5">
                    {inb.sync_detail}
                  </div>
                )}

                {/* Meta 2-col Grid */}
                <div className="grid grid-cols-2 gap-x-3 gap-y-2 pt-2.5 border-t border-border text-[11px]">
                  <div className="min-w-0">
                    <div className="text-muted-foreground">节点</div>
                    <div className="font-medium text-foreground truncate mt-0.5">{nodeName}</div>
                  </div>
                  <div className="min-w-0">
                    <div className="text-muted-foreground">协议 / 内核</div>
                    <div className="mt-0.5">
                      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-muted/60 border border-border font-mono text-[11px]">
                        <span className="font-medium text-foreground">
                          {PROTO_DISPLAY[inb.protocol]}
                        </span>
                        <span className="text-muted-foreground">/</span>
                        <span className="text-muted-foreground">{inb.core}</span>
                      </span>
                    </div>
                  </div>
                  <div className="min-w-0">
                    <div className="text-muted-foreground">绑定地址</div>
                    <div className="font-mono tabular-nums text-foreground break-all mt-0.5">
                      {bindAddr}
                    </div>
                  </div>
                  <div className="min-w-0">
                    <div className="text-muted-foreground">安全 / 回落</div>
                    <div className="mt-0.5">
                      <Pill variant={secVariant} className="max-w-full truncate">
                        {secLabel}
                      </Pill>
                    </div>
                  </div>
                  <div className="col-span-2 min-w-0">
                    <div className="text-muted-foreground">防火墙联动与并发限流</div>
                    <div className="mt-1">
                      {isExternal ? (
                        (inb.settings.egress_ips ?? []).length > 0 ? (
                          <Pill variant="primary">
                            出口 IP：{(inb.settings.egress_ips ?? []).join(', ')}
                          </Pill>
                        ) : (
                          <Pill variant="muted">无权限控制 · 仅订阅</Pill>
                        )
                      ) : isPublicFw ? (
                        <Pill variant="success">
                          公开访问
                          {totalWhitelistSources > 0 ? ` · 已录${totalWhitelistSources}联动` : ''}
                          {supportsTcpLimit ? ` · TCP限${inb.max_conns_per_ip}` : ''}
                        </Pill>
                      ) : totalWhitelistSources > 0 ? (
                        <Pill variant="warning">
                          仅放行
                          {[
                            linkedOutboundsCount > 0 ? `${linkedOutboundsCount}出站` : '',
                            linkedExtCount > 0 ? `${linkedExtCount}外部` : '',
                            legacyNodesCount > 0 ? `${legacyNodesCount}中转` : '',
                          ]
                            .filter(Boolean)
                            .join('+')}
                          {supportsTcpLimit
                            ? inb.max_conns_per_ip > 0
                              ? ` · TCP限${inb.max_conns_per_ip}`
                              : ' · 不限流(0)'
                            : ''}
                        </Pill>
                      ) : (
                        <Pill variant="muted">
                          未公开
                          {supportsTcpLimit && inb.max_conns_per_ip > 0
                            ? ` · TCP限${inb.max_conns_per_ip}`
                            : ''}
                        </Pill>
                      )}
                    </div>
                  </div>
                </div>

                {/* Touch-Friendly Footer Action Bar */}
                <div className="pt-2.5 border-t border-border flex flex-wrap items-center justify-between gap-2">
                  <div className="inline-flex items-center gap-1">
                    <Button
                      variant="outline"
                      size="icon"
                      className="h-8 w-8"
                      disabled={idx === 0 || reorderMutation.isPending}
                      onClick={() => handleStepReorder(idx, -1)}
                      aria-label={`上移入站 ${inb.name}`}
                      title="上移"
                    >
                      <ArrowUp className="h-3.5 w-3.5" />
                    </Button>
                    <Button
                      variant="outline"
                      size="icon"
                      className="h-8 w-8"
                      disabled={idx === filtered.length - 1 || reorderMutation.isPending}
                      onClick={() => handleStepReorder(idx, 1)}
                      aria-label={`下移入站 ${inb.name}`}
                      title="下移"
                    >
                      <ArrowDown className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {!isExternal &&
                      (inb.protocol === 'mtproto' ? (
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => {
                            const srv = servers.find((s) => s.uuid === inb.node_uuid);
                            const host =
                              inb.share_strategy === 'other' && inb.public_host
                                ? inb.public_host
                                : srv?.ipv4 || srv?.ipv6 || inb.listen || '';
                            const port = inb.public_port > 0 ? inb.public_port : inb.port;
                            const secret = inb.mtproto_secret || '';
                            const link = `tg://proxy?server=${encodeURIComponent(host)}&port=${port}&secret=${encodeURIComponent(secret)}`;
                            void copyText(link).then((ok) => {
                              if (ok) {
                                setNotice(`已复制 Telegram MTProto 链接：${link}`);
                              }
                            });
                          }}
                        >
                          <Copy className="h-3.5 w-3.5" />
                          复制链接
                        </Button>
                      ) : (
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => void handleSelfCheck(inb)}
                        >
                          <Activity className="h-3.5 w-3.5" />
                          自检
                        </Button>
                      ))}
                    {!isExternal && (syncStatus === 'failed' || syncStatus === 'pending') && (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={resyncMutation.isPending}
                        onClick={() => void handleResync(inb)}
                      >
                        <RefreshCw className="h-3.5 w-3.5" />
                        重试下发
                      </Button>
                    )}
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => openEdit(inb)}
                    >
                      <Pencil className="h-3.5 w-3.5" />
                      编辑
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => handleRequestDeleteInbound(inb)}
                      className="text-destructive border-destructive/30 hover:text-destructive hover:bg-destructive/10"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      删除
                    </Button>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
        </>
      )}

      {/* Bottom 3-Item Guardrail Strip (1:1 Prototype L606-610) */}
      <Card className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
        <span>
          🛡️ <strong className="text-foreground">权密分离</strong>：虚拟入站使用固定内部编号（
          <code className="font-mono">#1/#2…</code>），改名不断网、不丢授权与路由
        </span>
        <span>
          🔥 <strong className="text-foreground">落地防误伤</strong>：白名单中转自动追加{' '}
          <code className="font-mono">[deny-others]</code> 并将 TCP 限流置 0
        </span>
        <span>
          🎭 <strong className="text-foreground">双回环自动匹配</strong>：REALITY →{' '}
          <code className="font-mono">:8443</code>；TLS 明文回落 →{' '}
          <code className="font-mono">:8080</code>
        </span>
      </Card>

      {/* Fixed-Height 5-Tab Inbound Editor Modal (.modal-lg) */}
      <Modal
        open={modalOpen}
        size="lg"
        title={draft.id ? `编辑入站 · ${draft.name}` : '新建入站'}
        subtitle="双内核协议精准联动 · 固定高度无跳动 · 权密分离与防火墙联动"
        onClose={() => {
          if (!realityProbeModalOpen) setModalOpen(false);
        }}
        tabs={
          <UnderlineTabs
            tabs={visibleTabs}
            value={activeTab}
            onValueChange={setActiveTab}
          />
        }
        footerLeft={
          <span
            className={`text-[11px] truncate ${
              modalError || portConflict ? 'text-[var(--error)] font-medium' : 'text-muted-foreground'
            }`}
          >
            {portConflict
              ? '⚠️ 存在端口冲突，请修改监听端口'
              : modalError
                ? `⚠️ ${modalError instanceof Error ? modalError.message : '保存失败，请查看上方错误提示'}`
                : '保存后将同步等待节点执行并回传生效状态，同时联动更新 nftables'}
          </span>
        }
        footer={
          <div className="flex items-center gap-2">
            <Button variant="outline" onClick={() => setModalOpen(false)}>
              取消
            </Button>
            <Button disabled={upsertMutation.isPending} onClick={() => void handleSave()}>
              {upsertMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {upsertMutation.isPending ? '保存并下发...' : '保存并下发节点'}
            </Button>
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
            <div className="p-4 rounded-xl border border-border bg-muted/40 space-y-3">
              <div className="flex items-center justify-between gap-3 pb-2.5 border-b border-border">
                <div>
                  <div className="font-semibold">基础配置与核心协议</div>
                  <div className="text-[11px] text-muted-foreground mt-0.5">
                    关闭开关后不再下发至节点，但保留历史配置与防火墙记录
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-[11px] text-muted-foreground">启用入站</span>
                  <Switch
                    checked={draft.enabled}
                    onChange={(next) => setDraft({ ...draft, enabled: next })}
                    ariaLabel="启用入站"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-6 gap-3">
                <label className="sm:col-span-4 space-y-1">
                  <span className="block text-muted-foreground">
                    入站备注名 <span className="text-[var(--error)]">*</span>
                  </span>
                  <Input
                    value={draft.name}
                    onChange={(e) => {
                      setDraft({ ...draft, name: e.target.value });
                      if (modalError) setModalError(null);
                    }}
                    placeholder="如：美国 -ps1"
                  />
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <span className="block text-muted-foreground">订阅排序（越小越靠前）</span>
                  <NumberInput
                    min={0}
                    value={draft.sort_index}
                    onChange={(v) => setDraft({ ...draft, sort_index: v })}
                    className={NUMBER_INPUT_CLASS}
                  />
                </label>

                <div className="sm:col-span-4 space-y-1">
                  <span className="block text-muted-foreground">
                    所属服务器 <span className="text-[var(--error)]">*</span>
                  </span>
                  <AppSelect
                    value={draft.node_uuid}
                    ariaLabel="选择所属服务器"
                    className="bg-card"
                    onValueChange={(nextNode) => {
                      setDraft((prev) => ({
                        ...prev,
                        node_uuid: nextNode,
                        firewall_allow_nodes: prev.firewall_allow_nodes.filter(
                          (u) => u && u !== nextNode,
                        ),
                      }));
                      if (modalError) setModalError(null);
                    }}
                    options={[
                      { value: '', label: '请选择节点' },
                      ...servers.map((s) => {
                        const hasV4 = hasUsableReportedIp(s.ipv4);
                        const hasV6 = hasUsableReportedIp(s.ipv6);
                        const stackLabel =
                          hasV4 && hasV6
                            ? '双栈'
                            : hasV6
                              ? '仅 IPv6'
                              : hasV4
                                ? '仅 IPv4'
                                : '无公网IP';
                        return { value: s.uuid, label: `${s.name} (${stackLabel})` };
                      }),
                    ]}
                  />
                </div>
                <div className="sm:col-span-2 space-y-1">
                  <span className="block text-muted-foreground">监听端口</span>
                  <div className="flex gap-1.5">
                    <NumberInput
                      min={1}
                      max={65535}
                      value={draft.port}
                      onChange={(v) => setDraft({ ...draft, port: v })}
                      className={NUMBER_INPUT_CLASS}
                    />
                    <Button
                      variant="outline"
                      size="icon"
                      onClick={() => setDraft({ ...draft, port: randomPort() })}
                      title="随机生成可用端口 (10000~65000)"
                      aria-label="随机生成可用端口"
                      className="h-8 w-8 shrink-0"
                    >
                      <Shuffle className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>

                <div className="sm:col-span-3 space-y-1">
                  <span className="block text-muted-foreground">代理协议</span>
                  <AppSelect
                    value={draft.protocol}
                    onValueChange={(val) => handleProtocolChange(val as ProxyProtocol)}
                    ariaLabel="选择代理协议"
                    className="bg-card"
                    options={ALL_PROTOCOLS.map((p) => ({ value: p, label: PROTO_DISPLAY[p] }))}
                  />
                </div>
                <div className="sm:col-span-3 space-y-1">
                  <span className="text-muted-foreground flex items-center justify-between gap-1">
                    <span>运行内核</span>
                    <span className="text-[11px] font-medium text-foreground">
                      {cap.supportedCores.length === 1
                        ? `仅 ${cap.supportedCores[0]} 支持`
                        : '支持双内核'}
                    </span>
                  </span>
                  <AppSelect
                    value={draft.core}
                    disabled={cap.supportedCores.length === 1}
                    ariaLabel="选择运行内核"
                    className="bg-card"
                    onValueChange={(val) => {
                      const nextCore = val as ProxyCore;
                      const nextTransports = getSupportedTransports(draft.protocol, nextCore);
                      setDraft({
                        ...draft,
                        core: nextCore,
                        transport: nextTransports.includes(draft.transport)
                          ? draft.transport
                          : (nextTransports[0] ?? 'tcp'),
                      });
                    }}
                    options={cap.supportedCores.map((c) => ({
                      value: c,
                      label: c === 'xray' ? 'Xray' : c,
                    }))}
                  />
                </div>
              </div>

              {/* Protocol-Specific Dynamic Box: Shadowsocks */}
              {draft.protocol === 'shadowsocks' && (
                <div className="pt-3 border-t border-border grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <span className="block text-muted-foreground">
                      SS 加密方式（多用户 EIH 安全集合）
                    </span>
                    <AppSelect
                      value={draft.ss_method}
                      ariaLabel="选择 SS 加密方式"
                      className="bg-card font-mono"
                      onValueChange={(method) => {
                        const byteLen = getSs2022KeyByteLength(method);
                        setDraft((prev) => ({
                          ...prev,
                          ss_method: method,
                          ss_server_key:
                            !prev.id && prev.ss_server_key.trim()
                              ? randomBase64Key(byteLen)
                              : '',
                        }));
                      }}
                      options={SS_2022_MULTIUSER_CIPHERS.map((c) => ({ value: c, label: c }))}
                    />
                  </div>
                  <div className="space-y-1">
                    <span className="block text-muted-foreground">监听网络 (ss_network)</span>
                    <AppSelect
                      value={draft.ss_network}
                      ariaLabel="选择 SS 监听网络"
                      className="bg-card"
                      onValueChange={(val) =>
                        setDraft({ ...draft, ss_network: val as SsNetwork })
                      }
                      options={[
                        { value: 'tcp,udp', label: 'tcp,udp (双协议推荐)' },
                        { value: 'tcp', label: '仅 tcp' },
                        { value: 'udp', label: '仅 udp' },
                      ]}
                    />
                  </div>
                  <div className="sm:col-span-2 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-muted-foreground">
                        服务端主密钥 (ss_server_key · {getSs2022KeyByteLength(draft.ss_method)}B Base64)
                      </span>
                      {draft.id && (
                        <Pill variant={draft.has_ss_server_key === false ? 'warning' : 'success'}>
                          {draft.has_ss_server_key === false
                            ? '未配置（保存时自动生成）'
                            : '已配置服务端密钥'}
                        </Pill>
                      )}
                    </div>
                    <div className="flex flex-col sm:flex-row sm:items-center gap-2">
                      <Input
                        value={draft.ss_server_key}
                        onChange={(e) => {
                          setDraft({ ...draft, ss_server_key: e.target.value });
                          if (modalError) setModalError(null);
                        }}
                        placeholder={
                          draft.id
                            ? '留空保持现有服务端密钥'
                            : `留空由后端自动生成，或自定义/随机生成 ${getSs2022KeyByteLength(draft.ss_method)}B Base64 密钥`
                        }
                        className="flex-1 font-mono"
                      />
                      <Button
                        variant="outline"
                        className="w-full sm:w-auto shrink-0"
                        onClick={() =>
                          setDraft({
                            ...draft,
                            ss_server_key: randomBase64Key(
                              getSs2022KeyByteLength(draft.ss_method),
                            ),
                          })
                        }
                      >
                        <Dices className="h-3.5 w-3.5" />
                        随机密钥 ({getSs2022KeyByteLength(draft.ss_method)}B)
                      </Button>
                    </div>
                  </div>
                </div>
              )}

              {/* Protocol-Specific Dynamic Box: HTTP / SOCKS Multi-Account Editor */}
              {(draft.protocol === 'http' || draft.protocol === 'socks') && (
                <div className="pt-3 border-t border-border space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">静态认证账号（HTTP &amp; SOCKS 均支持多账号）</span>
                      {draft.id && !draft.accounts_dirty && (
                        <Pill variant="success">
                          {draft.existing_accounts_count > 0
                            ? `已配置 ${draft.existing_accounts_count} 个静态账号，留空保持不变`
                            : '已保留现有静态账号，留空保持不变'}
                        </Pill>
                      )}
                      {draft.id && draft.accounts_dirty && (
                        <Pill variant="warning">保存时将替换为下方账号列表</Pill>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {draft.id && draft.accounts_dirty && (
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() =>
                            setDraft((prev) => ({
                              ...prev,
                              accounts: [],
                              accounts_dirty: false,
                            }))
                          }
                        >
                          取消修改
                        </Button>
                      )}
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => handleAddAccountRow(true)}
                      >
                        <Dices className="h-3 w-3" />
                        随机新增
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => handleAddAccountRow(false)}
                      >
                        <Plus className="h-3 w-3" />
                        添加账号
                      </Button>
                    </div>
                  </div>
                  {draft.accounts.length === 0 ? (
                    <div className="p-2.5 rounded-lg bg-card border border-border text-[11px] text-muted-foreground">
                      {draft.id
                        ? '当前未修改静态账号，保存将原样保留服务端已存储的账号凭证；点击上方「添加账号」或「随机新增」可显式重置账号列表。'
                        : '留空保存时后端将自动生成 1 个随机静态账号，或点击上方按钮手动添加多个账号。'}
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {draft.accounts.map((acct, idx) => (
                        <div key={idx} className="flex items-center gap-2">
                          <Input
                            value={acct.user}
                            onChange={(e) => handleUpdateAccountRow(idx, 'user', e.target.value)}
                            placeholder={`用户名 #${idx + 1}`}
                            className="flex-1 min-w-0 font-mono"
                          />
                          <Input
                            value={acct.pass}
                            onChange={(e) => handleUpdateAccountRow(idx, 'pass', e.target.value)}
                            placeholder="密码"
                            className="flex-1 min-w-0 font-mono"
                          />
                          <Button
                            variant="outline"
                            size="icon"
                            onClick={() => handleRandomizeAccountRow(idx)}
                            title="随机生成该行账密"
                            aria-label="随机生成该行账密"
                            className="h-8 w-8 shrink-0"
                          >
                            <Dices className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            variant="outline"
                            size="icon"
                            onClick={() => handleRemoveAccountRow(idx)}
                            title="删除该账号"
                            aria-label="删除该账号"
                            className="h-8 w-8 shrink-0 text-destructive hover:bg-destructive/10"
                          >
                            <X className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  )}
                  {cap.showAllowTransparent && (
                    <label className="flex items-center gap-2 text-muted-foreground cursor-pointer">
                      <Checkbox
                        checked={draft.allow_transparent}
                        onCheckedChange={(next) =>
                          setDraft({ ...draft, allow_transparent: next === true })
                        }
                      />
                      <span>允许透明代理 (allow_transparent，仅 HTTP + Xray)</span>
                    </label>
                  )}
                </div>
              )}

              {/* MTProto Fake-TLS (embedded mtg-multi) */}
              {draft.protocol === 'mtproto' && (
                <div className="p-3.5 rounded-lg border border-border bg-card space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-foreground">
                        MTProto Fake-TLS 配置（内嵌 mtg-multi · 单端口多用户）
                      </div>
                      <div className="text-[11px] text-muted-foreground mt-0.5">
                        支持粘贴 3x-ui 原有 ee... 密钥无缝迁移，或填伪装域名一键生成；授权给多个用户后同端口自动分发独立密钥
                      </div>
                    </div>
                    <Pill variant="primary">Fake-TLS ee</Pill>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="space-y-1">
                      <span className="block text-muted-foreground">伪装域名 (Fake-TLS SNI)</span>
                      <Input
                        value={draft.mtproto_domain}
                        onChange={(e) => setDraft({ ...draft, mtproto_domain: e.target.value })}
                        placeholder="www.cloudflare.com"
                        className="font-mono"
                      />
                    </label>
                    <div className="space-y-1">
                      <span className="block text-muted-foreground">
                        转发出口（可选，默认本机直连 Telegram）
                      </span>
                      <AppSelect
                        value={draft.mtproto_outbound_tag}
                        onValueChange={(val) => setDraft({ ...draft, mtproto_outbound_tag: val })}
                        ariaLabel="选择 MTProto 转发出口"
                        className="bg-card"
                        options={[
                          { value: '', label: '本机直连 Telegram DC（默认）' },
                          ...(outboundsQuery.data ?? [])
                            .filter(
                              (o) =>
                                o.enabled &&
                                o.protocol !== 'freedom' &&
                                o.node_uuids.includes(draft.node_uuid),
                            )
                            .map((o) => ({
                              value: o.tag,
                              label: `${o.tag} (${o.protocol.toUpperCase()} · ${o.address}:${o.port})`,
                            })),
                        ]}
                      />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <span className="block text-muted-foreground">
                      默认 Fake-TLS 密钥 (ee... Hex / Base64，留空保存时自动生成)
                    </span>
                    <div className="flex gap-1.5">
                      <Input
                        value={draft.mtproto_secret}
                        onChange={(e) => setDraft({ ...draft, mtproto_secret: e.target.value })}
                        placeholder="留空自动生成，或粘贴 3x-ui 现有 ee... 密钥"
                        className="flex-1 min-w-0 font-mono"
                      />
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() =>
                          setDraft({
                            ...draft,
                            mtproto_secret: generateMtprotoFakeTlsSecret(draft.mtproto_domain),
                          })
                        }
                        className="shrink-0"
                      >
                        <Dices className="h-3.5 w-3.5" />
                        生成
                      </Button>
                    </div>
                  </div>
                  <label className="block space-y-1">
                    <span className="block text-muted-foreground">
                      推广频道标签 Ad-Tag（可选，@MTProxybot 提供的 32 位 Hex）
                    </span>
                    <Input
                      value={draft.mtproto_ad_tag}
                      onChange={(e) => setDraft({ ...draft, mtproto_ad_tag: e.target.value })}
                      placeholder="留空不使用推广标签"
                      className="font-mono"
                    />
                  </label>
                  {draft.mtproto_secret.trim() && (
                    <div className="p-2.5 rounded-lg bg-muted/40 border border-border flex items-center justify-between gap-2">
                      <code className="text-[11px] font-mono break-all text-foreground">
                        {`tg://proxy?server=${encodeURIComponent(
                          draft.share_strategy === 'other' && draft.public_host.trim()
                            ? draft.public_host.trim()
                            : selectedServer?.ipv4 || selectedServer?.ipv6 || draft.listen || 'SERVER_IP',
                        )}&port=${draft.public_port > 0 ? draft.public_port : draft.port}&secret=${encodeURIComponent(
                          draft.mtproto_secret.trim(),
                        )}`}
                      </code>
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        className="shrink-0"
                        onClick={() => {
                          const host =
                            draft.share_strategy === 'other' && draft.public_host.trim()
                              ? draft.public_host.trim()
                              : selectedServer?.ipv4 || selectedServer?.ipv6 || draft.listen || '';
                          const port = draft.public_port > 0 ? draft.public_port : draft.port;
                          const link = `tg://proxy?server=${encodeURIComponent(host)}&port=${port}&secret=${encodeURIComponent(
                            draft.mtproto_secret.trim(),
                          )}`;
                          void copyText(link).then((ok) => {
                            if (ok) setNotice('已复制 Telegram MTProto 代理链接');
                          });
                        }}
                      >
                        <Copy className="h-3 w-3" />
                        复制
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Section 2: Listen & Subscription Share Address */}
            <div className="p-4 rounded-xl border border-border bg-muted/40 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold">监听地址与订阅分享地址</span>
                <span className="text-[11px] text-muted-foreground">
                  节点模式优先级：自定义域名 &gt; 节点域名 &gt; 证书域名 &gt; 节点 IP
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="block text-muted-foreground">监听网卡地址</span>
                  <Input
                    value={draft.listen}
                    onChange={(e) => setDraft({ ...draft, listen: e.target.value })}
                    className="font-mono"
                  />
                </label>
                <div className="space-y-1">
                  <span className="block text-muted-foreground">分享地址策略</span>
                  <AppSelect
                    value={draft.share_strategy}
                    ariaLabel="选择分享地址策略"
                    className="bg-card"
                    onValueChange={(val) =>
                      setDraft({
                        ...draft,
                        share_strategy: val as InboundItem['share_strategy'],
                      })
                    }
                    options={[
                      { value: 'node', label: '节点默认（优先域名 / 证书 / IP）' },
                      { value: 'listen', label: '使用监听地址' },
                      { value: 'other', label: '其他（自定义公开地址与端口）' },
                      { value: 'none', label: '不加入订阅（如纯落地机）' },
                    ]}
                  />
                </div>
              </div>
              {draft.share_strategy === 'other' ? (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <label className="sm:col-span-2 space-y-1">
                    <span className="block text-muted-foreground">
                      公开地址（写进订阅给客户端连接） <span className="text-[var(--error)]">*</span>
                    </span>
                    <Input
                      value={draft.public_host}
                      onChange={(e) => setDraft({ ...draft, public_host: e.target.value })}
                      placeholder="例如 cdn.example.com 或中转入口 IP"
                      className="font-mono"
                    />
                  </label>
                  <label className="sm:col-span-1 space-y-1">
                    <span className="block text-muted-foreground">公开端口（0=同监听）</span>
                    <NumberInput
                      min={0}
                      max={65535}
                      value={draft.public_port}
                      onChange={(v) => setDraft({ ...draft, public_port: v })}
                      placeholder="留空同监听端口"
                      className={NUMBER_INPUT_CLASS}
                    />
                  </label>
                </div>
              ) : draft.share_strategy !== 'none' ? (
                <div className="text-[11px] text-muted-foreground">
                  订阅将自动使用
                  {draft.share_strategy === 'listen'
                    ? `监听地址（${draft.listen && draft.listen !== '0.0.0.0' && draft.listen !== '::' ? draft.listen : selectedServer?.ipv4 || selectedServer?.ipv6 || '节点 IP'}:${draft.port}）`
                    : `节点默认地址（${draft.tls_domain || selectedServer?.ipv4 || selectedServer?.ipv6 || '节点域名/IP'}:${draft.port}）`}
                  ，无需填写公开地址；如需填中转入口或 CDN 域名，请切换为「其他」。
                </div>
              ) : null}
            </div>

            {/* Section 3: Virtual Inbounds (List ABOVE Add Input + Solid Primary Button) */}
            <div className="p-4 rounded-xl border border-border bg-muted/40 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-semibold">虚拟入站（支持中文 · 就地改名不断网）</span>
                  <div className="text-[11px] text-muted-foreground mt-0.5">
                    同一物理端口可拆出多个分流入口（如「日本流媒体」「AI 专线」）；编号（如{' '}
                    <code className="font-mono">#1</code>）是内部固定标识而非版本号，点{' '}
                    <strong className="text-foreground">改名</strong> 仅改展示名不断网
                  </div>
                </div>
                <Pill variant="primary">权密分离</Pill>
              </div>

              {draft.virtual_inbounds.length > 0 && (
                <div className="divide-y divide-border rounded-lg border border-border bg-card overflow-hidden">
                  {draft.virtual_inbounds.map((v) => (
                    <div key={v.id} className="px-3 py-2 flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0 flex-1">
                        <Pill variant="primary" className="font-mono">
                          #{v.id}
                        </Pill>
                        {editingVirtId === v.id ? (
                          <div className="flex items-center gap-1.5 flex-1">
                            <Input
                              value={editingVirtVal}
                              onChange={(e) => setEditingVirtVal(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') {
                                  e.preventDefault();
                                  void handleCommitVirtRename(v.id);
                                }
                              }}
                              className="flex-1 h-7"
                            />
                            <Button
                              size="xs"
                              disabled={renameVirtMutation.isPending}
                              onClick={() => void handleCommitVirtRename(v.id)}
                            >
                              确定
                            </Button>
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => setEditingVirtId(null)}
                            >
                              取消
                            </Button>
                          </div>
                        ) : (
                          <span className="font-medium truncate">{v.name}</span>
                        )}
                      </div>
                      {editingVirtId !== v.id && (
                        <div className="flex items-center gap-1 shrink-0">
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => {
                              setEditingVirtId(v.id);
                              setEditingVirtVal(v.name);
                            }}
                          >
                            <Pencil className="h-3 w-3" />
                            改名
                          </Button>
                          <Button
                            variant="ghost"
                            size="xs"
                            onClick={() => setPendingDeleteVirt(v)}
                            className="text-destructive hover:text-destructive hover:bg-destructive/10"
                          >
                            <Trash2 className="h-3 w-3" />
                            删除
                          </Button>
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
                    <Button variant="outline" size="xs" onClick={() => setPendingDeleteVirt(null)}>
                      取消
                    </Button>
                    <Button
                      variant="destructive"
                      size="xs"
                      disabled={deleteVirtMutation.isPending}
                      onClick={() => void handleConfirmDeleteVirt()}
                    >
                      确认删除
                    </Button>
                  </div>
                </div>
              )}

              <div className="flex flex-col sm:flex-row gap-2 pt-1">
                <Input
                  value={newVirtName}
                  onChange={(e) => setNewVirtName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      void handleAddVirt();
                    }
                  }}
                  placeholder="输入新虚拟入站名称（如：新加坡家宽），按回车添加"
                  className="flex-1"
                />
                <Button
                  className="w-full sm:w-auto shrink-0"
                  disabled={createVirtMutation.isPending}
                  onClick={() => void handleAddVirt()}
                >
                  <Plus className="h-3.5 w-3.5" />
                  添加虚拟入站
                </Button>
              </div>
              {virtErr && <div className="text-[11px] text-[var(--error)]">{virtErr}</div>}
              {virtOk && <div className="text-[11px] text-[var(--success)]">{virtOk}</div>}
            </div>

            {/* Section 4: Firewall Public Toggle, Read-Only Outbound Linkage & External Inbound Whitelist */}
            <div className="p-4 rounded-xl border border-border bg-muted/40 space-y-3">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="font-semibold">公网公开访问（允许所有人直连此端口）</div>
                  <div className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
                    开启公开后放行全公网流量，但仍会完整保留下方已关联的出站与外部入站记录；关闭公开后若存在已关联的出站或外部入站，将自动保留白名单并追加{' '}
                    <code className="font-mono">[deny-others]</code> 防止断流。
                  </div>
                </div>
                <Switch
                  checked={draft.firewall_public}
                  disabled={firewallUnsupported && !draft.firewall_public}
                  onChange={(next) =>
                    setDraft((prev) => ({
                      ...prev,
                      firewall_public: next,
                      max_conns_per_ip:
                        next && cap.supportsTcpConnLimit && prev.max_conns_per_ip === 0
                          ? 200
                          : prev.max_conns_per_ip,
                    }))
                  }
                  ariaLabel="开启公网公开访问"
                />
              </div>

              {firewallUnsupported && selectedServer && (
                <div className="p-2.5 rounded-lg soft-warning-box text-[11px] text-[var(--warning)]">
                  ⚠️ 在线节点「{selectedServer.name}」未上报防火墙能力（需 Agent 支持 firewall v1+），无法启用防火墙联动；请升级 Agent 或保持开关关闭。
                </div>
              )}

              {/* Read-only Outbound Auto-Firewall Linkage */}
              <div className="space-y-2 pt-2.5 border-t border-border">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-medium">
                    <Link2 className="h-3.5 w-3.5 text-primary" />
                    <span>出站自动放行白名单（只读展示）</span>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    onClick={() => {
                      setModalOpen(false);
                      navigate('/outbounds');
                    }}
                  >
                    <span>去出站管理</span>
                    <ArrowRight className="h-3 w-3" />
                  </Button>
                </div>
                {draft.firewall_linked_outbounds.length === 0 ? (
                  <div className="text-[11px] text-muted-foreground">
                    暂无出站自动联动；在「出站管理」导入此入站并开启「自动为落地入站开防火墙白名单」后，将自动展示在此处。
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {draft.firewall_linked_outbounds.map((ob) => (
                      <div
                        key={ob.outbound_id}
                        className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-2 rounded-lg bg-card border border-border text-[11px]"
                      >
                        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                          <Pill variant={ob.enabled ? 'success' : 'muted'}>
                            出站 · {ob.tag}
                          </Pill>
                          {!ob.enabled && <Pill variant="muted">已禁用</Pill>}
                          {ob.nodes.map((n) => (
                            <span
                              key={n.uuid}
                              className="px-1.5 py-0.5 rounded bg-muted/60 font-mono text-[10px] text-foreground"
                            >
                              {n.name}
                              {n.ipv4 ? ` (${n.ipv4})` : ''}
                            </span>
                          ))}
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="text-[10px] text-muted-foreground">
                            仅在出站删除/关开关后撤回
                          </span>
                          <Button
                            type="button"
                            variant="outline"
                            size="xs"
                            onClick={() => {
                              setModalOpen(false);
                              navigate(`/outbounds?edit=${encodeURIComponent(ob.outbound_id)}`);
                            }}
                          >
                            <span>编辑出站</span>
                            <ArrowRight className="h-3 w-3" />
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* External (Unmanaged) Inbound Whitelist */}
              <div className="space-y-2 pt-2.5 border-t border-border">
                <div className="flex flex-wrap items-center justify-between gap-1">
                  <span className="font-medium">关联非托管（外部）入站白名单（支持调整）</span>
                  <span className="text-[11px] text-muted-foreground">
                    仅展示已配置出口 IP 的非托管入站
                  </span>
                </div>
                {externalInbounds.filter((e) => (e.settings.egress_ips ?? []).length > 0).length ===
                0 ? (
                  <div className="text-[11px] text-muted-foreground">
                    暂无带出口 IP 的非托管入站；可先通过顶部「录入外部入站」填写出口 IP 后在此勾选关联。
                  </div>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {externalInbounds
                      .filter((e) => (e.settings.egress_ips ?? []).length > 0)
                      .map((ext) => {
                        const active = draft.firewall_allow_external_inbounds.includes(ext.id);
                        return (
                          <button
                            key={ext.id}
                            type="button"
                            onClick={() => handleToggleAllowExternalInbound(ext.id)}
                            title={`出口 IP：${(ext.settings.egress_ips ?? []).join(', ')}`}
                            className={`px-2.5 py-1 rounded-md border text-[11px] transition ${
                              active
                                ? 'pill-primary font-medium'
                                : 'border-border bg-card text-foreground hover:bg-accent'
                            }`}
                          >
                            {active ? '✓ ' : '+ '}
                            {ext.name} ({(ext.settings.egress_ips ?? [])[0]}
                            {(ext.settings.egress_ips ?? []).length > 1
                              ? ` +${(ext.settings.egress_ips ?? []).length - 1}`
                              : ''}
                            )
                          </button>
                        );
                      })}
                  </div>
                )}
              </div>

              {/* Legacy manual relay nodes compatibility strip (only shown if pre-existing data had manual nodes) */}
              {draft.firewall_allow_nodes.length > 0 && (
                <div className="space-y-1.5 pt-2.5 border-t border-border">
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="text-muted-foreground">
                      旧版手动放行节点（已兼容保留，推荐迁移到出站自动联动）：
                    </span>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => setDraft((prev) => ({ ...prev, firewall_allow_nodes: [] }))}
                    >
                      清空旧手动项
                    </Button>
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {draft.firewall_allow_nodes.map((uid) => (
                      <Pill key={uid} variant="muted">
                        {serverNameMap.get(uid) || uid}
                      </Pill>
                    ))}
                  </div>
                </div>
              )}

              <div className="pt-2.5 border-t border-border">
                {cap.supportsTcpConnLimit ? (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-center">
                    <div className="sm:col-span-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">单 IP 最大 TCP 并发连接数</span>
                        {cap.autoZeroConnLimitHint && (
                          <Pill variant="success">白名单落地模式 · 已自动设 0</Pill>
                        )}
                      </div>
                      <div className="text-[11px] text-muted-foreground mt-0.5">
                        独立于防火墙联动生效；默认 200，填 0 不限制（不拦 UDP）；白名单落地模式自动置 0 防误伤中转。
                      </div>
                    </div>
                    <NumberInput
                      min={0}
                      value={draft.max_conns_per_ip}
                      onChange={(v) =>
                        setDraft({
                          ...draft,
                          max_conns_per_ip: Math.max(0, v),
                        })
                      }
                      className={NUMBER_INPUT_CLASS}
                    />
                  </div>
                ) : (
                  <div className="p-2.5 rounded-lg bg-card border border-border text-[11px] text-muted-foreground">
                    当前协议仅监听 UDP，单 IP TCP 并发连接数限制不适用（已自动隐藏）。
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: TRANSPORT */}
        {activeTab === 'transport' && (
          <div className="space-y-4">
            <div className="p-3 rounded-xl soft-primary-box text-foreground">
              当前协议 <strong>{PROTO_DISPLAY[draft.protocol]}</strong>（内核{' '}
              <code className="font-mono">{draft.core}</code>）支持传输层：
              <strong className="font-mono ml-1">{cap.supportedTransports.join(' / ')}</strong>
              {cap.showUdpFragment ? ' · 支持 sing-box UDP 分片转发' : ''}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <span className="block text-muted-foreground">传输协议 (Transport)</span>
                <AppSelect
                  value={draft.transport}
                  disabled={cap.supportedTransports.length === 1}
                  ariaLabel="选择传输协议"
                  className="bg-card"
                  onValueChange={(val) => {
                    const t = val as InboundTransport;
                    const secs = getSupportedSecurities(draft.protocol, t, draft.core);
                    const nextSec = secs.includes(draft.security) ? draft.security : (secs[0] ?? 'none');
                    const nextCap = evaluateInboundCapabilities({
                      protocol: draft.protocol,
                      core: draft.core,
                      transport: t,
                      security: nextSec,
                      ssNetwork: draft.ss_network,
                      firewallAllowNodesCount: draft.firewall_allow_nodes.length,
                    });
                    setDraft({
                      ...draft,
                      transport: t,
                      security: nextSec,
                      flow: nextCap.showFlowField ? draft.flow || nextCap.defaultFlow : '',
                      route_only: nextCap.forceSniffRouteOnly ? true : draft.route_only,
                    });
                  }}
                  options={cap.supportedTransports.map((t) => ({
                    value: t,
                    label:
                      t === 'tcp'
                        ? 'TCP / RAW (默认)'
                        : t === 'ws'
                          ? 'WebSocket (ws)'
                          : t === 'grpc'
                            ? 'gRPC'
                            : t === 'httpupgrade'
                              ? 'HTTPUpgrade'
                              : t === 'xhttp'
                                ? 'XHTTP / SplitHTTP (Xray 专属)'
                                : 'QUIC (UDP)',
                  }))}
                />
              </div>

              {draft.protocol === 'anytls' && (
                <div className="space-y-1">
                  <span className="block text-muted-foreground">
                    AnyTLS Keepalive（Shadowrocket 专属）
                  </span>
                  <Input
                    value={draft.anytls_keepalive}
                    onChange={(e) => setDraft({ ...draft, anytls_keepalive: e.target.value })}
                    placeholder="30,30,0"
                    className="font-mono"
                  />
                  <div className="text-[11px] text-muted-foreground">
                    格式：idle_session_check,timeout,min_idle（默认 30,30,0）
                  </div>
                </div>
              )}
            </div>

            {/* AnyTLS Padding Scheme */}
            {draft.protocol === 'anytls' && (
              <div className="p-3.5 rounded-xl border border-border bg-muted/40 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium">填充方案 (padding_scheme)</span>
                  <span className="text-[11px] text-muted-foreground">
                    每行一条规则，留空使用内核默认方案
                  </span>
                </div>
                <Textarea
                  rows={3}
                  value={draft.padding_scheme}
                  onChange={(e) => setDraft({ ...draft, padding_scheme: e.target.value })}
                  placeholder={'stop=8\n0=30-30\n1=100-400'}
                  className="font-mono resize-y"
                />
              </div>
            )}

            {/* Hysteria2 Bandwidth & Obfs */}
            {draft.protocol === 'hysteria2' && (
              <div className="p-3.5 rounded-xl border border-border bg-muted/40 space-y-3">
                <div className="font-medium">Hysteria2 带宽与混淆参数</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">上行带宽上限 (up_mbps，0=不限)</span>
                    <NumberInput
                      min={0}
                      value={draft.up_mbps}
                      onChange={(v) =>
                        setDraft({ ...draft, up_mbps: Math.max(0, v) })
                      }
                      className={NUMBER_INPUT_CLASS}
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">下行带宽上限 (down_mbps，0=不限)</span>
                    <NumberInput
                      min={0}
                      value={draft.down_mbps}
                      onChange={(v) =>
                        setDraft({ ...draft, down_mbps: Math.max(0, v) })
                      }
                      className={NUMBER_INPUT_CLASS}
                    />
                  </label>
                  <div className="space-y-1">
                    <span className="block text-muted-foreground">混淆类型 (obfs_type)</span>
                    <AppSelect
                      value={draft.obfs_type}
                      ariaLabel="选择 Hysteria2 混淆类型"
                      className="bg-card"
                      onValueChange={(val) => {
                        const nextType = val as Hysteria2ObfsType;
                        setDraft((prev) => ({
                          ...prev,
                          obfs_type: nextType,
                          obfs_password:
                            nextType === 'salamander'
                              ? prev.obfs_password || randomAlphaNum(16)
                              : '',
                        }));
                      }}
                      options={[
                        { value: '', label: '无混淆 (默认)' },
                        { value: 'salamander', label: 'salamander' },
                      ]}
                    />
                  </div>
                  {draft.obfs_type === 'salamander' && (
                    <div className="space-y-1">
                      <span className="block text-muted-foreground">
                        混淆密码 (obfs_password) <span className="text-[var(--error)]">*</span>
                      </span>
                      <div className="flex gap-1.5">
                        <Input
                          value={draft.obfs_password}
                          onChange={(e) => setDraft({ ...draft, obfs_password: e.target.value })}
                          placeholder="输入或随机生成混淆密码"
                          className="flex-1 min-w-0 font-mono"
                        />
                        <Button
                          variant="outline"
                          size="icon"
                          onClick={() => setDraft({ ...draft, obfs_password: randomAlphaNum(16) })}
                          title="随机生成混淆密码"
                          aria-label="随机生成混淆密码"
                          className="h-8 w-8 shrink-0"
                        >
                          <Dices className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TUIC Congestion Control / 0-RTT / Heartbeat */}
            {draft.protocol === 'tuic' && (
              <div className="p-3.5 rounded-xl border border-border bg-muted/40 space-y-3">
                <div className="font-medium">TUIC 拥塞控制与心跳参数</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <span className="block text-muted-foreground">拥塞控制 (congestion_control)</span>
                    <AppSelect
                      value={draft.congestion_control}
                      ariaLabel="选择 TUIC 拥塞控制"
                      className="bg-card font-mono"
                      onValueChange={(val) =>
                        setDraft({
                          ...draft,
                          congestion_control: val as TuicCongestionControl,
                        })
                      }
                      options={TUIC_CONGESTION_CONTROLS.map((cc) => ({
                        value: cc,
                        label: cc === 'bbr' ? 'bbr (推荐)' : cc,
                      }))}
                    />
                  </div>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">心跳间隔 (heartbeat)</span>
                    <Input
                      value={draft.heartbeat}
                      onChange={(e) => setDraft({ ...draft, heartbeat: e.target.value })}
                      placeholder="10s（留空使用内核默认）"
                      className="font-mono"
                    />
                  </label>
                </div>
                <div className="pt-2 border-t border-border flex items-center justify-between gap-3">
                  <div>
                    <div className="font-medium">启用 0-RTT 握手 (zero_rtt_handshake)</div>
                    <div className="text-[11px] text-muted-foreground mt-0.5">
                      降低弱网重连首包延迟，按需开启
                    </div>
                  </div>
                  <Switch
                    checked={draft.zero_rtt_handshake}
                    onChange={(next) => setDraft({ ...draft, zero_rtt_handshake: next })}
                    ariaLabel="启用 0-RTT 握手"
                  />
                </div>
              </div>
            )}

            {/* TCP Header box */}
            {draft.transport === 'tcp' &&
              (draft.protocol === 'vless' ||
                draft.protocol === 'vmess' ||
                draft.protocol === 'trojan') && (
                <div className="p-3.5 rounded-xl border border-border bg-muted/40 grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <span className="block text-muted-foreground">TCP 伪装头 (tcp_header)</span>
                    <AppSelect
                      value={draft.tcp_header}
                      ariaLabel="选择 TCP 伪装头"
                      className="bg-card"
                      onValueChange={(val) =>
                        setDraft({ ...draft, tcp_header: val as 'none' | 'http' })
                      }
                      options={[
                        { value: 'none', label: 'none (无伪装)' },
                        { value: 'http', label: 'http (HTTP 伪装头)' },
                      ]}
                    />
                  </div>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">伪装 Host (可选)</span>
                    <Input
                      value={draft.tcp_host}
                      onChange={(e) => setDraft({ ...draft, tcp_host: e.target.value })}
                      placeholder="留空自动跟随 SNI"
                      className="font-mono"
                    />
                  </label>
                </div>
              )}

            {/* WS / HTTPUpgrade / XHTTP */}
            {(draft.transport === 'ws' ||
              draft.transport === 'httpupgrade' ||
              draft.transport === 'xhttp') && (
              <div className="p-3.5 rounded-xl border border-border bg-muted/40 grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="block text-muted-foreground">路径 (Path)</span>
                  <Input
                    value={draft.transport === 'ws' ? draft.ws_path : draft.http_path}
                    onChange={(e) =>
                      draft.transport === 'ws'
                        ? setDraft({ ...draft, ws_path: e.target.value })
                        : setDraft({ ...draft, http_path: e.target.value })
                    }
                    className="font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="block text-muted-foreground">Host 伪装域名</span>
                  <Input
                    value={draft.transport === 'ws' ? draft.ws_host : draft.http_host}
                    onChange={(e) =>
                      draft.transport === 'ws'
                        ? setDraft({ ...draft, ws_host: e.target.value })
                        : setDraft({ ...draft, http_host: e.target.value })
                    }
                    placeholder="例如 cdn.example.com"
                    className="font-mono"
                  />
                </label>
                {draft.transport === 'xhttp' && (
                  <div className="sm:col-span-2 space-y-1">
                    <span className="block text-muted-foreground">XHTTP 模式 (http_mode)</span>
                    <AppSelect
                      value={draft.http_mode}
                      ariaLabel="选择 XHTTP 模式"
                      className="bg-card"
                      onValueChange={(val) =>
                        setDraft({
                          ...draft,
                          http_mode: val as InboundDraft['http_mode'],
                        })
                      }
                      options={[
                        { value: 'auto', label: 'auto' },
                        { value: 'packet-up', label: 'packet-up' },
                        { value: 'stream-up', label: 'stream-up' },
                        { value: 'stream-one', label: 'stream-one' },
                      ]}
                    />
                  </div>
                )}
              </div>
            )}

            {/* gRPC */}
            {draft.transport === 'grpc' && (
              <div className="p-3.5 rounded-xl border border-border bg-muted/40 grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="block text-muted-foreground">gRPC ServiceName</span>
                  <Input
                    value={draft.grpc_service}
                    onChange={(e) => setDraft({ ...draft, grpc_service: e.target.value })}
                    className="font-mono"
                  />
                </label>
                <label className="flex items-center gap-2 pt-5 cursor-pointer">
                  <Checkbox
                    checked={draft.grpc_multi}
                    onCheckedChange={(next) => setDraft({ ...draft, grpc_multi: next === true })}
                  />
                  <span>启用 MultiMode (grpc_multi)</span>
                </label>
              </div>
            )}

            {cap.showUdpFragment && (
              <div className="p-3.5 rounded-xl border border-border bg-muted/40 flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium">UDP 分片 (udp_fragment)</div>
                  <div className="text-muted-foreground mt-0.5">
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
            <div className="p-3 rounded-xl soft-primary-box text-foreground">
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
              <div className="space-y-1">
                <span className="block text-muted-foreground">传输层安全 (Security)</span>
                <AppSelect
                  value={draft.security}
                  ariaLabel="选择传输层安全"
                  className="bg-card"
                  onValueChange={(val) => handleSecurityChange(val as InboundSecurity)}
                  options={cap.supportedSecurities.map((s) => ({
                    value: s,
                    label:
                      s === 'tls'
                        ? 'TLS (证书加密)'
                        : s === 'reality'
                          ? 'REALITY (免证书伪装)'
                          : 'none (明文)',
                  }))}
                />
              </div>

              {cap.showFlowField && (
                <div className="space-y-1">
                  <span className="block text-muted-foreground">
                    VLESS Flow（仅 VLESS + TCP + TLS/REALITY 显示）
                  </span>
                  <AppSelect
                    value={draft.flow}
                    ariaLabel="选择 VLESS Flow"
                    className="bg-card font-mono"
                    onValueChange={(val) => setDraft({ ...draft, flow: val })}
                    options={cap.allowedFlows.map((f) => ({
                      value: f,
                      label: f || '无 (手动关闭 Flow)',
                    }))}
                  />
                </div>
              )}
            </div>

            {draft.security === 'tls' && (
              <div className="p-4 rounded-xl border border-border bg-muted/40 space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1 sm:col-span-2">
                    <span className="block text-muted-foreground">
                      绑定证书（无需 Linux root） <span className="text-[var(--error)]">*</span>
                    </span>
                    <AppSelect
                      value={draft.cert_id}
                      ariaLabel="选择绑定证书"
                      className="bg-card"
                      onValueChange={(cid) => {
                        const found = certs.find((c) => c.id === cid);
                        const domain = found ? found.share_domain || found.domain : '';
                        setDraft({
                          ...draft,
                          cert_id: cid,
                          tls_domain: draft.tls_domain || domain,
                          sni: draft.sni || domain,
                        });
                        if (modalError) setModalError(null);
                      }}
                      options={[
                        { value: '', label: '请选择证书（TLS 必填）' },
                        ...certs.map((c) => ({
                          value: c.id,
                          label: `[${c.mode}] ${c.share_domain || c.domain}`,
                        })),
                      ]}
                    />
                    {certs.length === 0 && (
                      <div className="text-[11px] text-[var(--warning)]">
                        当前暂无可用证书，请先在「证书与伪装站」页面签发或导入证书。
                      </div>
                    )}
                  </div>
                  <label className="space-y-1 sm:col-span-2">
                    <span className="block text-muted-foreground">TLS 域名 (tls_domain)</span>
                    <Input
                      value={draft.tls_domain}
                      onChange={(e) => setDraft({ ...draft, tls_domain: e.target.value })}
                      placeholder="hk.example.com"
                      className="font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">SNI</span>
                    <Input
                      value={draft.sni}
                      onChange={(e) => setDraft({ ...draft, sni: e.target.value })}
                      placeholder="留空跟随 TLS 域名"
                      className="font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">ALPN (逗号分隔)</span>
                    <Input
                      value={draft.alpn}
                      onChange={(e) => setDraft({ ...draft, alpn: e.target.value })}
                      className="font-mono"
                    />
                  </label>
                </div>

                {cap.fallbackMode === 'http_8080' ? (
                  <div className="pt-3 border-t border-border flex items-center justify-between gap-3">
                    <div>
                      <div className="font-medium">
                        启用本机伪装站明文回落 (<code className="font-mono">127.0.0.1:8080</code>)
                      </div>
                      <div className="text-muted-foreground mt-0.5">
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
                  <div className="pt-2 border-t border-border text-[11px] text-muted-foreground">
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
                  <span className="text-[11px] text-muted-foreground">
                    强制要求目标支持 <code className="font-mono">TLS 1.3 + h2</code>
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-muted-foreground">本机已部署伪装站：</span>
                  {nodeDecoys.length === 0 ? (
                    <span className="text-[11px] text-muted-foreground">
                      当前节点暂无本机伪装站，点击下方「探测」测试任意域名或从 CatEacc 推荐池优选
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
                        className="px-2 py-0.5 rounded-md pill-success text-[11px] hover:opacity-85 transition"
                      >
                        🎭 {d.domain} (:8443)
                      </button>
                    ))
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1 sm:col-span-2">
                    <span className="block text-muted-foreground">
                      偷域名 / 回落目标 (reality_dest)
                    </span>
                    <div className="flex gap-1.5">
                      <Input
                        value={draft.reality_dest}
                        onChange={(e) => setDraft({ ...draft, reality_dest: e.target.value })}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            openRealityProbeModal(draft.reality_dest);
                          }
                        }}
                        placeholder="如 www.kernel.org:443，或点击右侧「探测」实时检测/挑选推荐站点"
                        className="flex-1 font-mono"
                      />
                      <Button
                        className="shrink-0"
                        disabled={!draft.node_uuid}
                        onClick={() => openRealityProbeModal(draft.reality_dest)}
                      >
                        <Search className="h-3.5 w-3.5" />
                        探测
                      </Button>
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      {realityAutofillMsg ||
                        '点击「探测」打开 REALITY 探测弹窗：支持自定义网址实时检测 TLS 1.3 / h2 / SAN，或从 CatEacc 推荐池一键优选。'}
                    </div>
                  </div>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">SNI (Server Names，逗号分隔)</span>
                    <Input
                      value={draft.reality_sni}
                      onChange={(e) => setDraft({ ...draft, reality_sni: e.target.value })}
                      className="font-mono"
                    />
                  </label>
                  <div className="space-y-1">
                    <span className="block text-muted-foreground">uTLS 指纹 (Fingerprint)</span>
                    <AppSelect
                      value={draft.reality_fingerprint}
                      ariaLabel="选择 uTLS 指纹"
                      className="bg-card"
                      onValueChange={(val) => setDraft({ ...draft, reality_fingerprint: val })}
                      options={UTLS_FINGERPRINTS.map((fp) => ({
                        value: fp,
                        label: fp === 'edge' ? 'edge (默认)' : fp,
                      }))}
                    />
                  </div>
                  <div className="space-y-1">
                    <span className="block text-muted-foreground">ShortID</span>
                    <div className="flex gap-1.5">
                      <Input
                        value={draft.reality_short_id}
                        onChange={(e) => setDraft({ ...draft, reality_short_id: e.target.value })}
                        className="flex-1 font-mono"
                      />
                      <Button
                        variant="outline"
                        size="icon"
                        onClick={() => setDraft({ ...draft, reality_short_id: randomHex(8) })}
                        title="随机生成 ShortID"
                        aria-label="随机生成 ShortID"
                        className="h-8 w-8 shrink-0"
                      >
                        <Dices className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">SpiderX</span>
                    <Input
                      value={draft.reality_spider_x}
                      onChange={(e) => setDraft({ ...draft, reality_spider_x: e.target.value })}
                      placeholder="/"
                      className="font-mono"
                    />
                  </label>
                  {draft.id && draft.reality_public_key && (
                    <div className="space-y-1 sm:col-span-2">
                      <span className="block text-muted-foreground">
                        REALITY 公钥 (reality_public_key · 只读)
                      </span>
                      <div className="flex flex-col sm:flex-row gap-1.5">
                        <Input
                          readOnly
                          value={draft.reality_public_key}
                          className="flex-1 min-w-0 bg-card font-mono text-muted-foreground select-all"
                        />
                        <Button
                          variant="outline"
                          className="w-full sm:w-auto shrink-0"
                          onClick={() => void handleCopyRealityPubKey()}
                        >
                          {copiedPubKey ? (
                            <Check className="h-3.5 w-3.5 text-[var(--success)]" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {copiedPubKey ? '已复制' : '复制公钥'}
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* TAB 4: SNIFFING (Single Outer Card + 3 Checkbox Chips + Lock Badge) */}
        {activeTab === 'sniff' && (
          <div className="p-4 rounded-xl border border-border bg-muted/40 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="font-semibold">启用流量嗅探 (Sniffing)</div>
                <div className="text-muted-foreground mt-0.5">
                  从 TLS SNI / HTTP Host / QUIC 中还原真实域名用于路由分流与域名统计
                </div>
              </div>
              <Switch
                checked={draft.sniffing}
                onChange={(next) => setDraft({ ...draft, sniffing: next })}
                ariaLabel="启用流量嗅探"
              />
            </div>

            <div className="space-y-1.5 pt-2 border-t border-border">
              <div className="font-medium">目标覆写协议 (dest_override)</div>
              <div className="flex flex-wrap gap-2">
                {(['http', 'tls', 'quic'] as const).map((proto) => (
                  <label
                    key={proto}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-border bg-card cursor-pointer font-mono hover:bg-accent transition"
                  >
                    <Checkbox
                      checked={destOverrideSet.has(proto)}
                      onCheckedChange={() => toggleDestOverride(proto)}
                    />
                    {proto}
                  </label>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-border gap-3">
              <div>
                <div className="font-medium flex flex-wrap items-center gap-2">
                  <span>仅用于路由 (route_only)</span>
                  {cap.forceSniffRouteOnly && (
                    <Pill variant="primary">REALITY / Vision 已自动强制开启</Pill>
                  )}
                </div>
                <div className="text-muted-foreground mt-0.5">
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
          <div className="p-4 rounded-xl border border-border bg-muted/40 space-y-3">
            <div>
              <div className="font-semibold">监听地址栈 (IP Stack)</div>
              <div className="text-muted-foreground mt-0.5">
                保存前自动核验所选节点是否具备对应公网 IPv4 / IPv6；Agent 自动折叠双栈重叠套接字
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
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
                        : 'border-border bg-card hover:bg-accent'
                    }`}
                  >
                    <div>{title}</div>
                    <div
                      className={`font-mono font-normal mt-0.5 ${
                        active ? 'opacity-80' : 'text-muted-foreground'
                      }`}
                    >
                      {addr}
                    </div>
                  </button>
                );
              })}
            </div>
            {hasIpv4Warning && selectedServer && (
              <div className="p-2.5 rounded-lg soft-warning-box text-[var(--warning)]">
                ⚠️ 所选节点「{selectedServer.name}」未上报可用公网 IPv4，后端将拒绝保存 IPv4 / 双栈配置，请切回「仅 IPv6」或检查节点 IP 上报。
              </div>
            )}
            {hasIpv6Warning && selectedServer && (
              <div className="p-2.5 rounded-lg soft-warning-box text-[var(--warning)]">
                ⚠️ 所选节点「{selectedServer.name}」未上报可用公网 IPv6，后端将拒绝保存 IPv6 / 双栈配置，请切回「仅 IPv4」。
              </div>
            )}
          </div>
        )}
      </Modal>

      {/* REALITY Target Probe & CatEacc Curated SNI Picker Modal (.modal-lg, spacious 3x-ui style) */}
      <Modal
        open={realityProbeModalOpen}
        size="lg"
        title="REALITY 目标探测与优选"
        subtitle={
          selectedServer
            ? `节点「${selectedServer.name}」实时检验 TLS 1.3 + ALPN h2 + 证书 SAN`
            : '请先选择所属服务器节点'
        }
        onClose={() => setRealityProbeModalOpen(false)}
        footerLeft={
          <span className="text-[11px] text-muted-foreground">
            {sniCatalogQuery.data?.synced_at
              ? `CatEacc 推荐池 · 每 ${sniCatalogQuery.data.sync_interval_hours ?? 24}h 自动同步 · 上次 ${formatDateTime(sniCatalogQuery.data.synced_at)}`
              : 'CatEacc 推荐池 · 每 24h 自动同步（内置基线）'}
          </span>
        }
        footer={
          <div className="flex items-center gap-2">
            <Button variant="outline" onClick={() => setRealityProbeModalOpen(false)}>
              关闭
            </Button>
            {realityProbeRes?.ok && probeTargetTested && (
              <Button
                onClick={() => {
                  applyRealityTarget(
                    probeTargetTested,
                    probeSelectedSni || normalizeRealityTarget(probeTargetTested).host,
                    `✓ 已应用探测通过的目标 ${probeTargetTested}（${realityProbeRes.tls_version || 'TLS 1.3'} · ${realityProbeRes.alpn || 'h2'} · ${realityProbeRes.rtt_ms} ms）`,
                  );
                  setRealityProbeModalOpen(false);
                }}
              >
                <Check className="h-3.5 w-3.5" />
                应用此目标并带出 SNI
              </Button>
            )}
          </div>
        }
      >
        <div className="space-y-5">
          <FeedbackBanner
            error={probeModalError}
            onDismiss={() => setProbeModalError(null)}
          />

          {/* 3x-ui style target input + instant probe */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-1.5">
              <span className="font-semibold text-foreground">自定义网址 / 域名探测</span>
              <span className="text-[11px] text-muted-foreground">
                支持粘贴完整网址（自动清洗路径并补全 <code className="font-mono">:443</code>）
              </span>
            </div>
            <div className="flex flex-col sm:flex-row gap-2">
              <Input
                value={probeInput}
                onChange={(e) => setProbeInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    void handleRealityProbe();
                  }
                }}
                placeholder="输入任意网址或域名，如 www.kernel.org / https://www.apple.com"
                className="flex-1 min-w-0 font-mono h-9"
              />
              <Button
                size="lg"
                className="w-full sm:w-auto shrink-0 text-xs px-4"
                disabled={realityProbeMutation.isPending || !draft.node_uuid}
                onClick={() => void handleRealityProbe()}
              >
                {realityProbeMutation.isPending ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Zap className="h-3.5 w-3.5" />
                )}
                {realityProbeMutation.isPending ? '探测中...' : '开始探测'}
              </Button>
            </div>
          </div>

          {/* 3x-ui style probe result card */}
          {realityProbeRes && (
            <div
              className={`p-3.5 sm:p-4 rounded-xl border space-y-3.5 bg-muted/40 ${
                realityProbeRes.ok && realityProbeRes.alpn === 'h2'
                  ? 'border-[var(--success)]'
                  : realityProbeRes.ok
                    ? 'border-[var(--warning)]'
                    : 'border-[var(--error)]'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <Pill
                    variant={
                      realityProbeRes.ok && realityProbeRes.alpn === 'h2'
                        ? 'success'
                        : realityProbeRes.ok
                          ? 'warning'
                          : 'error'
                    }
                  >
                    {realityProbeRes.ok && realityProbeRes.alpn === 'h2'
                      ? '✅ 适合 REALITY'
                      : realityProbeRes.ok
                        ? '⚠️ 仅 TLS 1.3 (非 h2)'
                        : '❌ 不适合 / 探测失败'}
                  </Pill>
                  <span className="font-mono font-semibold text-sm break-all">{probeTargetTested}</span>
                </div>
                {realityProbeRes.ok && (
                  <Button
                    size="sm"
                    className="w-full sm:w-auto"
                    onClick={() => {
                      applyRealityTarget(
                        probeTargetTested,
                        probeSelectedSni || normalizeRealityTarget(probeTargetTested).host,
                        `✓ 已应用探测目标 ${probeTargetTested}（${realityProbeRes.tls_version || 'TLS 1.3'} · ${realityProbeRes.alpn || 'h2'} · ${realityProbeRes.rtt_ms} ms）`,
                      );
                      setRealityProbeModalOpen(false);
                    }}
                  >
                    <Check className="h-3 w-3" />
                    应用目标 + SNI
                  </Button>
                )}
              </div>

              {realityProbeRes.ok ? (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 sm:gap-3">
                    <div className="px-3.5 py-2.5 rounded-lg bg-card border border-border">
                      <div className="text-[11px] text-muted-foreground">TLS 版本</div>
                      <div className="font-mono font-semibold text-sm mt-1 text-[var(--success)]">
                        {realityProbeRes.tls_version || (realityProbeRes.tls13 ? 'TLS 1.3' : '未知')}
                      </div>
                    </div>
                    <div className="px-3.5 py-2.5 rounded-lg bg-card border border-border">
                      <div className="text-[11px] text-muted-foreground">ALPN 协议</div>
                      <div
                        className={`font-mono font-semibold text-sm mt-1 ${
                          realityProbeRes.alpn === 'h2'
                            ? 'text-[var(--success)]'
                            : 'text-[var(--warning)]'
                        }`}
                      >
                        {realityProbeRes.alpn || 'none'}
                      </div>
                    </div>
                    <div className="px-3.5 py-2.5 rounded-lg bg-card border border-border">
                      <div className="text-[11px] text-muted-foreground">节点握手延迟</div>
                      <div className="font-mono font-semibold text-sm mt-1 tabular-nums">
                        {realityProbeRes.rtt_ms} ms
                      </div>
                    </div>
                  </div>

                  {realityProbeRes.san.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-[11px] text-muted-foreground break-words">
                        证书 SAN 域名（点击可切换填入的 SNI，当前选中：
                        <code className="font-mono text-foreground font-medium ml-1 break-all">
                          {probeSelectedSni || normalizeRealityTarget(probeTargetTested).host}
                        </code>
                        ）
                      </div>
                      <div className="flex flex-wrap gap-1.5 sm:gap-2">
                        {realityProbeRes.san.slice(0, 12).map((san) => {
                          const cleanSan = san.replace(/^\*\./, '');
                          const active = (probeSelectedSni || '') === cleanSan;
                          return (
                            <button
                              key={san}
                              type="button"
                              onClick={() => setProbeSelectedSni(cleanSan)}
                              className={`max-w-full break-all text-left px-2.5 py-1 rounded-md font-mono text-[11px] border transition ${
                                active
                                  ? 'pill-primary'
                                  : 'border-border bg-card hover:bg-accent'
                              }`}
                            >
                              {san}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <div className="px-3 py-2 rounded-lg bg-card border border-border text-xs text-[var(--error)] font-mono break-all">
                  {realityProbeRes.error || 'TLS 1.3 握手失败，该域名不能用于 REALITY'}
                </div>
              )}
            </div>
          )}

          {/* CatEacc 9-region + Global curated SNI pool (spacious table layout, zero inner scroll trap) */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold text-foreground">
                  CatEacc 非 CF 优选 SNI 推荐池
                </span>
                <Pill variant={sniCatalogQuery.data?.from_remote ? 'success' : 'muted'}>
                  {sniCatalogQuery.data?.from_remote ? '已同步上游' : '内置基线'}
                </Pill>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  disabled={refreshSniCatalogMutation.isPending}
                  onClick={() => {
                    setProbeModalError(null);
                    refreshSniCatalogMutation.mutate(undefined, {
                      onError: (err) => setProbeModalError(err),
                    });
                  }}
                >
                  <RefreshCw
                    className={`h-3 w-3 ${refreshSniCatalogMutation.isPending ? 'animate-spin' : ''}`}
                  />
                  {refreshSniCatalogMutation.isPending ? '拉取中...' : '刷新推荐池'}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={realityBatchProbeMutation.isPending || !draft.node_uuid}
                  onClick={() => {
                    const grp = (sniCatalogQuery.data?.groups ?? []).find(
                      (g) => g.code === activeSniRegion,
                    );
                    void handleRealityGroupSpeedtest((grp?.items ?? []).map((x) => x.domain));
                  }}
                >
                  {realityBatchProbeMutation.isPending ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <Zap className="h-3 w-3" />
                  )}
                  {realityBatchProbeMutation.isPending ? '测速中...' : '并发测速本组'}
                </Button>
              </div>
            </div>

            {sniCatalogQuery.isLoading ? (
              <LoadingBar text="正在加载推荐 SNI 池..." />
            ) : (
              <>
                <div className="flex flex-wrap gap-1.5">
                  {(sniCatalogQuery.data?.groups ?? []).map((grp) => {
                    const active = grp.code === activeSniRegion;
                    const shortLabel = grp.code === 'GLOBAL' ? '全球通用' : grp.label.replace(/\s*\([A-Z]{2}\)$/, '');
                    return (
                      <Button
                        key={grp.code}
                        variant={active ? 'default' : 'outline'}
                        size="sm"
                        onClick={() => setActiveSniRegion(grp.code)}
                      >
                        {shortLabel}
                      </Button>
                    );
                  })}
                </div>

                <Card className="overflow-hidden">
                  <div className="hidden sm:block">
                    <Table>
                      <TableHeader>
                        <TableRow className="hover:bg-transparent">
                          <TableHead className="px-4">推荐域名</TableHead>
                          <TableHead className="px-4">站点说明</TableHead>
                          <TableHead className="px-4">节点实测</TableHead>
                          <TableHead className="px-4 text-right">操作</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {((sniCatalogQuery.data?.groups ?? []).find((g) => g.code === activeSniRegion)
                          ?.items ?? []
                        ).map((item) => {
                          const scan = realityScanMap[item.domain.toLowerCase()];
                          return (
                            <TableRow key={item.domain}>
                              <TableCell className="py-2.5 px-4 font-mono font-medium">
                                {item.domain}
                              </TableCell>
                              <TableCell className="py-2.5 px-4 text-muted-foreground">
                                {item.desc}
                              </TableCell>
                              <TableCell className="py-2.5 px-4 font-mono tabular-nums whitespace-nowrap">
                                {scan ? (
                                  scan.ok ? (
                                    <span
                                      className={
                                        scan.alpn === 'h2'
                                          ? 'text-[var(--success)] font-medium'
                                          : 'text-[var(--warning)]'
                                      }
                                    >
                                      {scan.rtt_ms} ms · {scan.alpn || 'TLS1.3'}
                                    </span>
                                  ) : (
                                    <span className="text-[var(--error)]" title={scan.error}>
                                      不可用
                                    </span>
                                  )
                                ) : (
                                  <span className="text-muted-foreground">--</span>
                                )}
                              </TableCell>
                              <TableCell className="py-2.5 px-4 text-right whitespace-nowrap">
                                <div className="inline-flex items-center gap-1.5">
                                  <Button
                                    variant="outline"
                                    size="xs"
                                    disabled={realityProbeMutation.isPending || !draft.node_uuid}
                                    onClick={() => void handleRealityProbe(item.domain)}
                                  >
                                    探测
                                  </Button>
                                  <Button
                                    variant="secondary"
                                    size="xs"
                                    onClick={() => {
                                      applyRealityTarget(
                                        item.domain,
                                        item.domain,
                                        scan?.ok
                                          ? `✓ 已选用推荐目标 ${item.domain}:443（${scan.rtt_ms} ms · ${scan.alpn || 'h2'}）`
                                          : `✓ 已选用 CatEacc 推荐目标 ${item.domain}:443（${item.desc}）`,
                                      );
                                      setRealityProbeModalOpen(false);
                                    }}
                                  >
                                    选用
                                  </Button>
                                </div>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  </div>

                  {/* Mobile CatEacc Scan Cards */}
                  <div className="sm:hidden divide-y divide-border">
                    {((sniCatalogQuery.data?.groups ?? []).find((g) => g.code === activeSniRegion)
                      ?.items ?? []
                    ).map((item) => {
                      const scan = realityScanMap[item.domain.toLowerCase()];
                      return (
                        <div key={item.domain} className="p-3 space-y-2">
                          <div className="flex items-start justify-between gap-2">
                            <div className="min-w-0 flex-1">
                              <div className="font-mono font-medium text-foreground break-all">
                                {item.domain}
                              </div>
                              <div className="text-[11px] text-muted-foreground mt-0.5">
                                {item.desc}
                              </div>
                            </div>
                            <div className="shrink-0 font-mono text-[11px] tabular-nums">
                              {scan ? (
                                scan.ok ? (
                                  <span
                                    className={
                                      scan.alpn === 'h2'
                                        ? 'text-[var(--success)] font-medium'
                                        : 'text-[var(--warning)]'
                                    }
                                  >
                                    {scan.rtt_ms} ms · {scan.alpn || 'TLS1.3'}
                                  </span>
                                ) : (
                                  <span className="text-[var(--error)]">不可用</span>
                                )
                              ) : (
                                <span className="text-muted-foreground">--</span>
                              )}
                            </div>
                          </div>
                          <div className="grid grid-cols-2 gap-2">
                            <Button
                              variant="outline"
                              size="sm"
                              className="w-full"
                              disabled={realityProbeMutation.isPending || !draft.node_uuid}
                              onClick={() => void handleRealityProbe(item.domain)}
                            >
                              探测
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="w-full"
                              onClick={() => {
                                applyRealityTarget(
                                  item.domain,
                                  item.domain,
                                  scan?.ok
                                    ? `✓ 已选用推荐目标 ${item.domain}:443（${scan.rtt_ms} ms · ${scan.alpn || 'h2'}）`
                                    : `✓ 已选用 CatEacc 推荐目标 ${item.domain}:443（${item.desc}）`,
                                );
                                setRealityProbeModalOpen(false);
                              }}
                            >
                              选用
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </Card>
              </>
            )}
          </div>
        </div>
      </Modal>

      {/* External (Unmanaged, Subscription-Only) Inbound Modal */}
      <Modal
        open={externalModalOpen}
        onClose={() => setExternalModalOpen(false)}
        title={externalDraft.id ? `编辑外部入站 · ${externalDraft.name}` : '录入外部（非托管）入站'}
        subtitle="不在 Lite-Plus 托管服务器上运行 · 仅用于订阅下发与落地白名单出口 IP 记录"
        size="lg"
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button variant="outline" onClick={() => setExternalModalOpen(false)}>
              取消
            </Button>
            <Button
              disabled={upsertMutation.isPending}
              onClick={() => void handleSaveExternal()}
            >
              {upsertMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {upsertMutation.isPending ? '保存中...' : '保存外部入站'}
            </Button>
          </div>
        }
      >
        <div className="space-y-4 text-xs">
          <FeedbackBanner
            error={extModalError}
            onDismiss={() => setExtModalError(null)}
          />

          <div className="p-3 rounded-xl soft-warning-box text-[11px] leading-relaxed">
            ⚠️ <strong>无服务端权限控制</strong>：此入站不会下发给任何托管服务器 Agent，面板无法为其做流量统计、单用户独立密码、连接数限流或踢下线。它仅用于在「用户管理」中勾选后下发到订阅；若填写了出口 IP，可在托管落地入站中关联开白名单。
          </div>

          {/* One-click share URI import */}
          <div className="p-3.5 rounded-xl soft-primary-box space-y-2">
            <div className="font-semibold">粘贴分享链接一键填入（可选）</div>
            <div className="flex flex-col sm:flex-row gap-1.5">
              <Input
                value={extShareUri}
                onChange={(e) => setExtShareUri(e.target.value)}
                placeholder="vless:// / vmess:// / trojan:// / ss:// / hy2:// / tuic:// / anytls:// ..."
                className="flex-1 bg-card font-mono"
              />
              <Button
                type="button"
                disabled={parseInboundUriMutation.isPending || !extShareUri.trim()}
                onClick={() => void handleParseExternalUri()}
                className="w-full sm:w-auto shrink-0"
              >
                {parseInboundUriMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                解析填入
              </Button>
            </div>
            {extImportHint && <div className="text-[var(--success)]">{extImportHint}</div>}
          </div>

          {/* Core fields */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="block text-muted-foreground">外部入站名称 *</span>
              <Input
                value={externalDraft.name}
                onChange={(e) => setExternalDraft({ ...externalDraft, name: e.target.value })}
                placeholder="例如：香港外部中转 · 3x-ui"
              />
            </label>
            <div className="space-y-1">
              <span className="block text-muted-foreground">协议 *</span>
              <AppSelect
                value={externalDraft.protocol}
                onValueChange={(val) => {
                  const p = val as Exclude<ProxyProtocol, 'mtproto'>;
                  const nextSec: InboundSecurity =
                    p === 'trojan' || p === 'hysteria2' || p === 'tuic' || p === 'anytls'
                      ? 'tls'
                      : p === 'vless'
                        ? externalDraft.security
                        : 'none';
                  const nextTr: InboundTransport =
                    p === 'hysteria2' || p === 'tuic' ? 'quic' : 'tcp';
                  setExternalDraft((prev) => ({
                    ...prev,
                    protocol: p,
                    security: nextSec,
                    transport: nextTr,
                  }));
                }}
                ariaLabel="选择外部入站协议"
                options={EXTERNAL_PROTOCOLS.map((p) => ({ value: p, label: PROTO_DISPLAY[p] }))}
              />
            </div>
            <label className="space-y-1">
              <span className="block text-muted-foreground">服务器地址 / 域名 *</span>
              <Input
                value={externalDraft.public_host}
                onChange={(e) =>
                  setExternalDraft({ ...externalDraft, public_host: e.target.value })
                }
                placeholder="IP 或域名"
                className="font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="block text-muted-foreground">端口 *</span>
              <NumberInput
                min={1}
                max={65535}
                value={externalDraft.port}
                onChange={(v) => setExternalDraft({ ...externalDraft, port: v })}
                className={NUMBER_INPUT_CLASS}
              />
            </label>

            {/* Protocol-specific credentials */}
            {(externalDraft.protocol === 'vless' ||
              externalDraft.protocol === 'vmess' ||
              externalDraft.protocol === 'tuic') && (
              <label className="space-y-1 sm:col-span-2">
                <span className="block text-muted-foreground">
                  UUID *{' '}
                  {externalDraft.id && externalDraft.has_external_secret && (
                    <span className="text-[var(--success)]">（已保存加密凭据，留空保持不变）</span>
                  )}
                </span>
                <SecretInput
                  value={externalDraft.external_uuid}
                  onChange={(e) =>
                    setExternalDraft({ ...externalDraft, external_uuid: e.target.value })
                  }
                  placeholder={externalDraft.id ? '留空保持已保存 UUID 不变' : 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'}
                  className="font-mono"
                />
              </label>
            )}

            {externalDraft.protocol === 'shadowsocks' && (
              <label className="space-y-1">
                <span className="block text-muted-foreground">SS 加密方式 *</span>
                <Input
                  value={externalDraft.ss_method}
                  onChange={(e) =>
                    setExternalDraft({ ...externalDraft, ss_method: e.target.value })
                  }
                  placeholder="aes-256-gcm / 2022-blake3-aes-128-gcm"
                  className="font-mono"
                />
              </label>
            )}

            {(externalDraft.protocol === 'http' || externalDraft.protocol === 'socks') && (
              <label className="space-y-1">
                <span className="block text-muted-foreground">用户名（选填）</span>
                <Input
                  value={externalDraft.external_username}
                  onChange={(e) =>
                    setExternalDraft({ ...externalDraft, external_username: e.target.value })
                  }
                  placeholder={externalDraft.id ? '留空保持原用户名' : '可选'}
                  className="font-mono"
                />
              </label>
            )}

            {externalDraft.protocol !== 'vless' && externalDraft.protocol !== 'vmess' && (
              <label
                className={`space-y-1 ${
                  externalDraft.protocol === 'trojan' ||
                  externalDraft.protocol === 'hysteria2' ||
                  externalDraft.protocol === 'tuic' ||
                  externalDraft.protocol === 'anytls'
                    ? 'sm:col-span-2'
                    : ''
                }`}
              >
                <span className="block text-muted-foreground">
                  {externalDraft.protocol === 'http' || externalDraft.protocol === 'socks'
                    ? '密码（选填）'
                    : '认证密码 / 密钥 *'}{' '}
                  {externalDraft.id && externalDraft.has_external_secret && (
                    <span className="text-[var(--success)]">（已保存加密凭据，留空保持不变）</span>
                  )}
                </span>
                <SecretInput
                  value={externalDraft.external_password}
                  onChange={(e) =>
                    setExternalDraft({ ...externalDraft, external_password: e.target.value })
                  }
                  placeholder={externalDraft.id ? '留空保持已保存密码不变' : '写入加密存储'}
                  className="font-mono"
                />
              </label>
            )}
          </div>

          {/* Transport & Security */}
          <div className="p-3.5 rounded-xl border border-border bg-muted/40 space-y-3">
            <div className="font-semibold">传输层与安全参数（用于生成客户端订阅）</div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <span className="block text-muted-foreground">传输方式</span>
                <AppSelect
                  value={externalDraft.transport}
                  onValueChange={(val) =>
                    setExternalDraft({ ...externalDraft, transport: val as InboundTransport })
                  }
                  ariaLabel="外部入站传输方式"
                  options={[
                    { value: 'tcp', label: 'TCP' },
                    { value: 'ws', label: 'WebSocket (WS)' },
                    { value: 'grpc', label: 'gRPC' },
                    { value: 'httpupgrade', label: 'HTTPUpgrade' },
                    { value: 'xhttp', label: 'XHTTP' },
                    { value: 'quic', label: 'QUIC' },
                  ]}
                />
              </div>
              <div className="space-y-1">
                <span className="block text-muted-foreground">安全模式</span>
                <AppSelect
                  value={externalDraft.security}
                  onValueChange={(val) =>
                    setExternalDraft({ ...externalDraft, security: val as InboundSecurity })
                  }
                  ariaLabel="外部入站安全模式"
                  options={[
                    { value: 'none', label: 'NONE' },
                    { value: 'tls', label: 'TLS' },
                    { value: 'reality', label: 'REALITY' },
                  ]}
                />
              </div>
              {externalDraft.protocol === 'vless' && (
                <label className="space-y-1">
                  <span className="block text-muted-foreground">Flow（选填）</span>
                  <Input
                    value={externalDraft.flow}
                    onChange={(e) => setExternalDraft({ ...externalDraft, flow: e.target.value })}
                    placeholder="xtls-rprx-vision"
                    className="font-mono"
                  />
                </label>
              )}
              {externalDraft.protocol === 'vless' && externalDraft.vless_encryption && (
                <label className="space-y-1 sm:col-span-3">
                  <span className="block text-muted-foreground">
                    VLESS Encryption（后量子加密参数，已从分享链接自动解析）
                  </span>
                  <Input
                    value={externalDraft.vless_encryption}
                    onChange={(e) =>
                      setExternalDraft({ ...externalDraft, vless_encryption: e.target.value })
                    }
                    className="font-mono text-[11px]"
                  />
                </label>
              )}
            </div>

            {externalDraft.transport === 'ws' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="block text-muted-foreground">WS Path</span>
                  <Input
                    value={externalDraft.ws_path}
                    onChange={(e) => setExternalDraft({ ...externalDraft, ws_path: e.target.value })}
                    placeholder="/"
                    className="font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="block text-muted-foreground">WS Host</span>
                  <Input
                    value={externalDraft.ws_host}
                    onChange={(e) => setExternalDraft({ ...externalDraft, ws_host: e.target.value })}
                    placeholder="可选"
                    className="font-mono"
                  />
                </label>
              </div>
            )}

            {externalDraft.transport === 'grpc' && (
              <label className="block space-y-1">
                <span className="block text-muted-foreground">gRPC ServiceName</span>
                <Input
                  value={externalDraft.grpc_service}
                  onChange={(e) =>
                    setExternalDraft({ ...externalDraft, grpc_service: e.target.value })
                  }
                  placeholder="gun"
                  className="font-mono"
                />
              </label>
            )}

            {(externalDraft.transport === 'httpupgrade' || externalDraft.transport === 'xhttp') && (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="block text-muted-foreground">HTTP Path</span>
                  <Input
                    value={externalDraft.http_path}
                    onChange={(e) =>
                      setExternalDraft({ ...externalDraft, http_path: e.target.value })
                    }
                    placeholder="/"
                    className="font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="block text-muted-foreground">HTTP Host</span>
                  <Input
                    value={externalDraft.http_host}
                    onChange={(e) =>
                      setExternalDraft({ ...externalDraft, http_host: e.target.value })
                    }
                    placeholder="可选"
                    className="font-mono"
                  />
                </label>
                {externalDraft.transport === 'xhttp' && (
                  <div className="space-y-1">
                    <span className="block text-muted-foreground">XHTTP Mode</span>
                    <AppSelect
                      value={externalDraft.http_mode}
                      onValueChange={(val) =>
                        setExternalDraft({
                          ...externalDraft,
                          http_mode: val as ExternalInboundDraft['http_mode'],
                        })
                      }
                      ariaLabel="XHTTP Mode"
                      options={[
                        { value: 'auto', label: 'auto' },
                        { value: 'packet-up', label: 'packet-up' },
                        { value: 'stream-up', label: 'stream-up' },
                        { value: 'stream-one', label: 'stream-one' },
                      ]}
                    />
                  </div>
                )}
              </div>
            )}

            {(externalDraft.security === 'tls' || externalDraft.security === 'reality') && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="block text-muted-foreground">SNI</span>
                  <Input
                    value={externalDraft.sni}
                    onChange={(e) => setExternalDraft({ ...externalDraft, sni: e.target.value })}
                    placeholder="example.com"
                    className="font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="block text-muted-foreground">ALPN（选填）</span>
                  <Input
                    value={externalDraft.alpn}
                    onChange={(e) => setExternalDraft({ ...externalDraft, alpn: e.target.value })}
                    placeholder="h2,http/1.1"
                    className="font-mono"
                  />
                </label>
                {externalDraft.security === 'reality' && (
                  <>
                    <label className="space-y-1 sm:col-span-2">
                      <span className="block text-muted-foreground">REALITY Public Key (pbk) *</span>
                      <Input
                        value={externalDraft.reality_public_key}
                        onChange={(e) =>
                          setExternalDraft({ ...externalDraft, reality_public_key: e.target.value })
                        }
                        className="font-mono"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="block text-muted-foreground">REALITY Short ID (sid)</span>
                      <Input
                        value={externalDraft.reality_short_id}
                        onChange={(e) =>
                          setExternalDraft({ ...externalDraft, reality_short_id: e.target.value })
                        }
                        className="font-mono"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="block text-muted-foreground">uTLS Fingerprint (fp)</span>
                      <Input
                        value={externalDraft.fingerprint}
                        onChange={(e) =>
                          setExternalDraft({ ...externalDraft, fingerprint: e.target.value })
                        }
                        placeholder="chrome / edge"
                        className="font-mono"
                      />
                    </label>
                  </>
                )}
                {externalDraft.security === 'tls' && (
                  <div className="sm:col-span-2 flex items-center justify-between px-3 py-2 rounded-lg bg-card border border-border">
                    <div>
                      <div className="font-medium">跳过 TLS 证书校验 (insecure / skip-cert-verify)</div>
                      <div className="text-[11px] text-muted-foreground">
                        外部节点使用自签证书时开启
                      </div>
                    </div>
                    <Switch
                      checked={externalDraft.insecure}
                      onChange={(next) => setExternalDraft({ ...externalDraft, insecure: next })}
                      ariaLabel="跳过 TLS 证书校验"
                    />
                  </div>
                )}
              </div>
            )}

            {externalDraft.protocol === 'hysteria2' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <span className="block text-muted-foreground">Hysteria2 混淆</span>
                  <AppSelect
                    value={externalDraft.obfs_type}
                    onValueChange={(val) =>
                      setExternalDraft({ ...externalDraft, obfs_type: val as Hysteria2ObfsType })
                    }
                    ariaLabel="Hysteria2 混淆"
                    options={[
                      { value: '', label: '无混淆' },
                      { value: 'salamander', label: 'salamander' },
                    ]}
                  />
                </div>
                {externalDraft.obfs_type === 'salamander' && (
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">混淆密码</span>
                    <Input
                      value={externalDraft.obfs_password}
                      onChange={(e) =>
                        setExternalDraft({ ...externalDraft, obfs_password: e.target.value })
                      }
                      className="font-mono"
                    />
                  </label>
                )}
              </div>
            )}
          </div>

          {/* Egress IPs for landing-node firewall whitelist linkage */}
          <div className="p-3.5 rounded-xl border border-border bg-muted/40 space-y-2">
            <div className="font-semibold">出口 IP / 防火墙白名单联动 IP（选填）</div>
            <div className="text-[11px] text-muted-foreground space-y-1 leading-relaxed">
              <div>
                <span className="font-medium text-foreground">作用：</span>
                仅用于给本面板内的<strong>自有落地入站</strong>自动放行防火墙（在落地入站关闭「公网开放」并勾选关联本入站时生效，同时豁免动态防护限流）；若只下发订阅、不转发到自有落地机，留空即可。
              </div>
              <div>
                <span className="font-medium text-foreground">自动识别与填写：</span>
                解析分享链接时，若协议里的服务器地址是公网 IP 会自动写入下方；如果该外部机器是
                <strong>中转机（入口 IP ≠ 出口 IP）</strong>或链接中是<strong>域名</strong>
                ，请修改或补充该机器连向你落地机时实际使用的出口 IPv4 / IPv6 / CIDR（每行或逗号分隔）。
              </div>
            </div>
            <Textarea
              rows={2}
              value={externalDraft.egress_ips_text}
              onChange={(e) =>
                setExternalDraft({ ...externalDraft, egress_ips_text: e.target.value })
              }
              placeholder="解析到公网 IP 时会自动填入，也可手动修改/补充多行，例如：&#10;203.0.113.9&#10;2001:db8::1"
              className="font-mono bg-card"
            />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <label className="space-y-1">
                <span className="block text-muted-foreground">备注（选填）</span>
                <Input
                  value={externalDraft.external_remark}
                  onChange={(e) =>
                    setExternalDraft({ ...externalDraft, external_remark: e.target.value })
                  }
                  placeholder="例如：某厂商中转入口"
                  className="bg-card"
                />
              </label>
              <div className="flex items-center justify-between px-3 py-2 rounded-lg bg-card border border-border self-end">
                <span className="font-medium">启用下发订阅</span>
                <Switch
                  checked={externalDraft.enabled}
                  onChange={(next) => setExternalDraft({ ...externalDraft, enabled: next })}
                  ariaLabel="启用外部入站"
                />
              </div>
            </div>
          </div>
        </div>
      </Modal>
    </section>
  );
}
