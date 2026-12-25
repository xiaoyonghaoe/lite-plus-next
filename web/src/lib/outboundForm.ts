import type { OutboundItem, OutboundProbeNodeResult } from '../api/types';
import type { ProxyProtocol } from './inboundRules';

export interface OutboundDraft {
  id?: string;
  tag: string;
  protocol: ProxyProtocol | 'freedom';
  address: string;
  port: number;
  source_inbound_id: string;
  via_outbound_id: string;
  firewall_auto_allow: boolean;
  node_uuids: string[];
  username: string;
  uuid: string;
  password: string;
  ss_method: string;
  domain_strategy: string;
  transport: string;
  ws_path: string;
  ws_host: string;
  grpc_service: string;
  http_path: string;
  http_host: string;
  http_mode: string;
  security: string;
  sni: string;
  alpn: string;
  fingerprint: string;
  insecure: boolean;
  flow: string;
  reality_public_key: string;
  reality_short_id: string;
  obfs_type: string;
  obfs_password: string;
  up_mbps: number;
  down_mbps: number;
  congestion_control: string;
  enabled: boolean;
}

export const EMPTY_OUTBOUND_DRAFT: OutboundDraft = {
  tag: '',
  protocol: 'shadowsocks',
  address: '',
  port: 443,
  source_inbound_id: '',
  via_outbound_id: '',
  firewall_auto_allow: false,
  node_uuids: [],
  username: '',
  uuid: '',
  password: '',
  ss_method: '2022-blake3-aes-128-gcm',
  domain_strategy: 'AsIs',
  transport: 'tcp',
  ws_path: '',
  ws_host: '',
  grpc_service: '',
  http_path: '',
  http_host: '',
  http_mode: 'auto',
  security: 'none',
  sni: '',
  alpn: '',
  fingerprint: '',
  insecure: false,
  flow: '',
  reality_public_key: '',
  reality_short_id: '',
  obfs_type: '',
  obfs_password: '',
  up_mbps: 0,
  down_mbps: 0,
  congestion_control: 'bbr',
  enabled: true,
};

function strVal(m: Record<string, unknown> | undefined, key: string): string {
  if (!m) return '';
  const v = m[key];
  if (v === null || v === undefined) return '';
  return String(v);
}

function numVal(m: Record<string, unknown> | undefined, key: string, fallback = 0): number {
  if (!m) return fallback;
  const v = Number(m[key]);
  return Number.isFinite(v) ? v : fallback;
}

function boolVal(m: Record<string, unknown> | undefined, key: string, fallback = false): boolean {
  if (!m) return fallback;
  const v = m[key];
  if (typeof v === 'boolean') return v;
  if (typeof v === 'string') return v === 'true' || v === '1';
  if (typeof v === 'number') return v !== 0;
  return fallback;
}

export function buildOutboundSecrets(
  draft: Pick<OutboundDraft, 'protocol' | 'username' | 'uuid' | 'password'>,
): Record<string, string> | undefined {
  if (draft.protocol === 'freedom') return undefined;
  const out: Record<string, string> = {};
  const user = draft.username.trim();
  const uid = draft.uuid.trim();
  const pass = draft.password.trim();

  switch (draft.protocol) {
    case 'vless':
    case 'vmess':
      if (uid) out.uuid = uid;
      break;
    case 'tuic':
      if (uid) out.uuid = uid;
      if (pass) out.password = pass;
      break;
    case 'http':
    case 'socks':
      if (user) out.username = user;
      if (pass) out.password = pass;
      break;
    default:
      if (pass) out.password = pass;
      break;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

export function buildOutboundSettings(
  draft: OutboundDraft,
): Record<string, string | number | boolean> {
  const settings: Record<string, string | number | boolean> = {
    domain_strategy: draft.domain_strategy,
  };
  if (draft.protocol === 'freedom') {
    return settings;
  }
  if (draft.protocol === 'shadowsocks') {
    const m = draft.ss_method.trim() || '2022-blake3-aes-128-gcm';
    settings.method = m;
    settings.ss_method = m;
  }
  if (draft.transport) {
    settings.transport = draft.transport;
  }
  if (draft.transport === 'ws') {
    if (draft.ws_path.trim()) settings.ws_path = draft.ws_path.trim();
    if (draft.ws_host.trim()) settings.ws_host = draft.ws_host.trim();
  } else if (draft.transport === 'grpc') {
    if (draft.grpc_service.trim()) settings.grpc_service = draft.grpc_service.trim();
  } else if (draft.transport === 'httpupgrade' || draft.transport === 'xhttp') {
    if (draft.http_path.trim()) settings.http_path = draft.http_path.trim();
    if (draft.http_host.trim()) settings.http_host = draft.http_host.trim();
    if (draft.transport === 'xhttp' && draft.http_mode.trim()) {
      settings.http_mode = draft.http_mode.trim();
    }
  }
  if (draft.security) {
    settings.security = draft.security;
  }
  if (draft.sni.trim()) settings.sni = draft.sni.trim();
  if (draft.alpn.trim()) settings.alpn = draft.alpn.trim();
  if (draft.fingerprint.trim()) settings.fingerprint = draft.fingerprint.trim();
  if (draft.insecure) settings.insecure = true;
  if (draft.protocol === 'vless' && draft.flow.trim()) {
    settings.flow = draft.flow.trim();
  }
  if (draft.security === 'reality') {
    if (draft.reality_public_key.trim()) {
      settings.reality_public_key = draft.reality_public_key.trim();
    }
    if (draft.reality_short_id.trim()) {
      settings.reality_short_id = draft.reality_short_id.trim();
    }
  }
  if (draft.protocol === 'hysteria2') {
    if (draft.obfs_type.trim()) settings.obfs_type = draft.obfs_type.trim();
    if (draft.obfs_password.trim()) settings.obfs_password = draft.obfs_password.trim();
    if (draft.up_mbps > 0) settings.up_mbps = draft.up_mbps;
    if (draft.down_mbps > 0) settings.down_mbps = draft.down_mbps;
  }
  if (draft.protocol === 'tuic' && draft.congestion_control.trim()) {
    settings.congestion_control = draft.congestion_control.trim();
  }
  return settings;
}

export function draftFromSavedOutbound(o: OutboundItem): OutboundDraft {
  const st = o.settings ?? {};
  return {
    ...EMPTY_OUTBOUND_DRAFT,
    id: o.id,
    tag: o.tag ?? '',
    protocol: o.protocol,
    address: o.address ?? '',
    port: o.port,
    source_inbound_id: o.source_inbound_id ?? '',
    via_outbound_id: o.via_outbound_id ?? '',
    firewall_auto_allow: Boolean(o.firewall_auto_allow),
    node_uuids: [...(o.node_uuids ?? [])],
    username: strVal(st, 'username'),
    uuid: strVal(st, 'uuid'),
    password: strVal(st, 'password'),
    ss_method: strVal(st, 'method') || strVal(st, 'ss_method') || '2022-blake3-aes-128-gcm',
    domain_strategy: strVal(st, 'domain_strategy') || 'AsIs',
    transport: strVal(st, 'transport') || 'tcp',
    ws_path: strVal(st, 'ws_path'),
    ws_host: strVal(st, 'ws_host'),
    grpc_service: strVal(st, 'grpc_service'),
    http_path: strVal(st, 'http_path'),
    http_host: strVal(st, 'http_host'),
    http_mode: strVal(st, 'http_mode') || 'auto',
    security: strVal(st, 'security') || 'none',
    sni: strVal(st, 'sni'),
    alpn: strVal(st, 'alpn'),
    fingerprint: strVal(st, 'fingerprint'),
    insecure: boolVal(st, 'insecure', false),
    flow: strVal(st, 'flow'),
    reality_public_key: strVal(st, 'reality_public_key'),
    reality_short_id: strVal(st, 'reality_short_id'),
    obfs_type: strVal(st, 'obfs_type'),
    obfs_password: strVal(st, 'obfs_password'),
    up_mbps: numVal(st, 'up_mbps', 0),
    down_mbps: numVal(st, 'down_mbps', 0),
    congestion_control: strVal(st, 'congestion_control') || 'bbr',
    enabled: o.enabled,
  };
}

export function applyParsedOutboundToDraft(
  prev: OutboundDraft,
  parsed: Partial<OutboundItem>,
  opts?: { sourceInboundId?: string; keepExistingTag?: boolean },
): OutboundDraft {
  const st = parsed.settings ?? {};
  const sec = parsed.secrets ?? {};
  const nextProto = parsed.protocol ?? prev.protocol;
  const nextTransport = strVal(st, 'transport') || prev.transport;
  const nextSecurity = strVal(st, 'security') || prev.security;

  return {
    ...prev,
    source_inbound_id:
      opts?.sourceInboundId !== undefined ? opts.sourceInboundId : prev.source_inbound_id,
    tag: opts?.keepExistingTag ? prev.tag || parsed.tag || '' : parsed.tag || prev.tag,
    protocol: nextProto,
    address: parsed.address ?? prev.address,
    port: parsed.port ?? prev.port,
    username: strVal(sec, 'username') || strVal(st, 'username') || '',
    uuid: strVal(sec, 'uuid') || strVal(st, 'uuid') || '',
    password: strVal(sec, 'password') || strVal(st, 'password') || '',
    ss_method: strVal(st, 'method') || strVal(st, 'ss_method') || prev.ss_method,
    domain_strategy: strVal(st, 'domain_strategy') || prev.domain_strategy,
    transport: nextTransport,
    ws_path: strVal(st, 'ws_path'),
    ws_host: strVal(st, 'ws_host'),
    grpc_service: strVal(st, 'grpc_service'),
    http_path: strVal(st, 'http_path'),
    http_host: strVal(st, 'http_host'),
    http_mode: strVal(st, 'http_mode') || 'auto',
    security: nextSecurity,
    sni: strVal(st, 'sni'),
    alpn: strVal(st, 'alpn'),
    fingerprint: strVal(st, 'fingerprint'),
    insecure: boolVal(st, 'insecure', false),
    flow: strVal(st, 'flow'),
    reality_public_key: strVal(st, 'reality_public_key'),
    reality_short_id: strVal(st, 'reality_short_id'),
    obfs_type: strVal(st, 'obfs_type'),
    obfs_password: strVal(st, 'obfs_password'),
    up_mbps: numVal(st, 'up_mbps', 0),
    down_mbps: numVal(st, 'down_mbps', 0),
    congestion_control: strVal(st, 'congestion_control') || 'bbr',
  };
}

export function formatProbeTcpRtt(r: OutboundProbeNodeResult): { text: string; isError: boolean } {
  if (typeof r.tcp_rtt_ms === 'number' && Number.isFinite(r.tcp_rtt_ms)) {
    return { text: `${r.tcp_rtt_ms.toFixed(1)} ms`, isError: false };
  }
  if (r.ok || r.error_category === 'agent_offline') {
    return { text: '--', isError: false };
  }
  return { text: '超时', isError: true };
}

export function formatProbeHttpRtt(r: OutboundProbeNodeResult): string {
  if (typeof r.http_rtt_ms === 'number' && Number.isFinite(r.http_rtt_ms)) {
    return `${r.http_rtt_ms.toFixed(1)} ms`;
  }
  return '--';
}
