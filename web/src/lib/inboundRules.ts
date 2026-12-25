/**
 * Official 9-Protocol Capability Matrix & Dynamic Pruning Rules (Spec Section 2.1 - 2.3).
 * Matches sing-box & Xray-core official constraints strictly.
 */

export type ProxyProtocol =
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'shadowsocks'
  | 'hysteria2'
  | 'tuic'
  | 'anytls'
  | 'http'
  | 'socks'
  | 'mtproto';

export type ProxyCore = 'xray' | 'sing-box' | 'mtproto' | 'external';
export type AddressStack = 'ipv4' | 'ipv6' | 'dual';
export type InboundTransport = 'tcp' | 'ws' | 'grpc' | 'httpupgrade' | 'xhttp' | 'quic';
export type InboundSecurity = 'none' | 'tls' | 'reality';
export type SsNetwork = 'tcp,udp' | 'tcp' | 'udp';

export interface InboundFormCapability {
  supportedCores: readonly ProxyCore[];
  defaultCore: ProxyCore;
  supportedTransports: readonly InboundTransport[];
  supportedSecurities: readonly InboundSecurity[];
  showTransportTab: boolean;
  showSecurityTab: boolean;
  showFlowField: boolean;
  allowedFlows: readonly string[];
  defaultFlow: string;
  showUtlsFingerprint: boolean;
  fallbackMode: 'none' | 'https_8443' | 'http_8080';
  fallbackTargetHint: string;
  supportsTcpConnLimit: boolean;
  showUdpFragment: boolean;
  forceSniffRouteOnly: boolean;
  showAllowTransparent: boolean;
  autoZeroConnLimitHint: boolean;
}

export const ALL_PROTOCOLS: readonly ProxyProtocol[] = [
  'vless',
  'vmess',
  'trojan',
  'anytls',
  'shadowsocks',
  'hysteria2',
  'tuic',
  'http',
  'socks',
  'mtproto',
];

export const SS_2022_MULTIUSER_CIPHERS = [
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
] as const;

export const UTLS_FINGERPRINTS = [
  'edge',
  'chrome',
  'firefox',
  'safari',
  'ios',
  'qq',
  'random',
] as const;

export const TUIC_CONGESTION_CONTROLS = ['bbr', 'cubic', 'new_reno'] as const;
export type TuicCongestionControl = (typeof TUIC_CONGESTION_CONTROLS)[number];

export const HYSTERIA2_OBFS_TYPES = ['', 'salamander'] as const;
export type Hysteria2ObfsType = (typeof HYSTERIA2_OBFS_TYPES)[number];

export const DEFAULT_REALITY_SCAN_TARGETS = [
  'www.apple.com:443',
  'www.microsoft.com:443',
  'www.cloudflare.com:443',
  'aws.amazon.com:443',
  'www.samsung.com:443',
  'www.bing.com:443',
] as const;

export function getSupportedCores(protocol: ProxyProtocol): readonly ProxyCore[] {
  if (protocol === 'mtproto') {
    return ['mtproto'];
  }
  if (protocol === 'anytls' || protocol === 'hysteria2' || protocol === 'tuic') {
    return ['sing-box'];
  }
  return ['xray', 'sing-box'];
}

export function getDefaultCore(protocol: ProxyProtocol): ProxyCore {
  if (protocol === 'mtproto') {
    return 'mtproto';
  }
  if (protocol === 'anytls' || protocol === 'hysteria2' || protocol === 'tuic') {
    return 'sing-box';
  }
  return 'xray';
}

export function getSupportedTransports(
  protocol: ProxyProtocol,
  core: ProxyCore,
): readonly InboundTransport[] {
  if (protocol === 'vless' || protocol === 'vmess' || protocol === 'trojan') {
    return core === 'xray'
      ? ['tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp']
      : ['tcp', 'ws', 'grpc', 'httpupgrade'];
  }
  if (protocol === 'hysteria2' || protocol === 'tuic') {
    return ['quic'];
  }
  return ['tcp'];
}

export function getSupportedSecurities(
  protocol: ProxyProtocol,
  transport: InboundTransport,
  core: ProxyCore = 'xray',
): readonly InboundSecurity[] {
  switch (protocol) {
    case 'vless':
    case 'vmess':
      return transport === 'tcp' ||
        (core === 'xray' && (transport === 'xhttp' || transport === 'grpc'))
        ? ['none', 'tls', 'reality']
        : ['none', 'tls'];
    case 'trojan':
      return ['tls'];
    case 'anytls':
      return ['tls', 'reality'];
    case 'hysteria2':
    case 'tuic':
      return ['tls'];
    case 'http':
      return ['none', 'tls'];
    case 'shadowsocks':
    case 'socks':
    case 'mtproto':
      return ['none'];
  }
}

export interface InboundCapabilityInput {
  protocol: ProxyProtocol;
  core: ProxyCore;
  transport: InboundTransport;
  security: InboundSecurity;
  ssNetwork?: SsNetwork;
  flow?: string;
  firewallAllowNodesCount?: number;
}

export function evaluateInboundCapabilities(input: InboundCapabilityInput): InboundFormCapability {
  const supportedCores = getSupportedCores(input.protocol);
  const core: ProxyCore = supportedCores.includes(input.core)
    ? input.core
    : getDefaultCore(input.protocol);
  const supportedTransports = getSupportedTransports(input.protocol, core);
  const transport: InboundTransport = supportedTransports.includes(input.transport)
    ? input.transport
    : (supportedTransports[0] ?? 'tcp');
  const supportedSecurities = getSupportedSecurities(input.protocol, transport, core);
  const security: InboundSecurity = supportedSecurities.includes(input.security)
    ? input.security
    : (supportedSecurities[0] ?? 'none');
  const ssNetwork: SsNetwork = input.ssNetwork ?? 'tcp,udp';

  // Flow: ONLY for VLESS + TCP + (TLS | REALITY), auto-defaults to xtls-rprx-vision
  const showFlowField =
    input.protocol === 'vless' &&
    transport === 'tcp' &&
    (security === 'tls' || security === 'reality');
  const allowedFlows = showFlowField
    ? core === 'xray'
      ? ['xtls-rprx-vision', 'xtls-rprx-vision-udp443', '']
      : ['xtls-rprx-vision', '']
    : [];
  const defaultFlow = showFlowField ? 'xtls-rprx-vision' : '';

  // uTLS fingerprint ONLY inside REALITY panel (never mixed into plain TLS)
  const showUtlsFingerprint = security === 'reality';

  // Dual loopback fallback matrix (Spec B2):
  // - 127.0.0.1:8443 HTTPS: AnyTLS+REALITY, VLESS+REALITY, VMess+REALITY
  // - 127.0.0.1:8080 HTTP:  Trojan+TLS, Xray VLESS+TLS, Hysteria2
  // - Forbidden: AnyTLS+TLS, sing-box VLESS+TLS, VMess+TLS, TUIC, SS, HTTP, SOCKS
  let fallbackMode: 'none' | 'https_8443' | 'http_8080' = 'none';
  if (
    security === 'reality' &&
    (input.protocol === 'anytls' || input.protocol === 'vless' || input.protocol === 'vmess')
  ) {
    fallbackMode = 'https_8443';
  } else if (
    (input.protocol === 'trojan' && security === 'tls') ||
    (input.protocol === 'vless' && security === 'tls' && core === 'xray') ||
    input.protocol === 'hysteria2'
  ) {
    fallbackMode = 'http_8080';
  }

  const fallbackTargetHint =
    fallbackMode === 'https_8443'
      ? '127.0.0.1:8443（本机 HTTPS 伪装站 / 外部偷域名:443）'
      : fallbackMode === 'http_8080'
        ? '127.0.0.1:8080（本机明文 HTTP 伪装站）'
        : '';

  const showSecurityTab = !(
    input.protocol === 'shadowsocks' ||
    input.protocol === 'socks' ||
    input.protocol === 'mtproto'
  );

  const showUdpFragment =
    core === 'sing-box' &&
    (input.protocol === 'hysteria2' ||
      input.protocol === 'tuic' ||
      (input.protocol === 'shadowsocks' && ssNetwork !== 'tcp'));

  // Hide Transport tab when protocol locks transport and has no extra transport params
  const showTransportTab =
    input.protocol === 'vless' ||
    input.protocol === 'vmess' ||
    input.protocol === 'trojan' ||
    input.protocol === 'anytls' ||
    (input.protocol === 'shadowsocks' && core === 'sing-box') ||
    input.protocol === 'hysteria2' ||
    input.protocol === 'tuic';

  const supportsTcpConnLimit =
    input.protocol !== 'hysteria2' &&
    input.protocol !== 'tuic' &&
    !(input.protocol === 'shadowsocks' && ssNetwork === 'udp');

  const activeFlow = input.flow ?? defaultFlow;
  const forceSniffRouteOnly = security === 'reality' || activeFlow.includes('vision');
  const showAllowTransparent = input.protocol === 'http' && core === 'xray';
  const autoZeroConnLimitHint = (input.firewallAllowNodesCount ?? 0) > 0 && supportsTcpConnLimit;

  return {
    supportedCores,
    defaultCore: getDefaultCore(input.protocol),
    supportedTransports,
    supportedSecurities,
    showTransportTab,
    showSecurityTab,
    showFlowField,
    allowedFlows,
    defaultFlow,
    showUtlsFingerprint,
    fallbackMode,
    fallbackTargetHint,
    supportsTcpConnLimit,
    showUdpFragment,
    forceSniffRouteOnly,
    showAllowTransparent,
    autoZeroConnLimitHint,
  };
}

export function validateVirtualInboundName(
  name: string,
  existingNames: readonly string[],
): string | null {
  const trimmed = name.trim();
  if (!trimmed) return '虚拟入站名称不能为空';
  if (trimmed.includes('#') || trimmed.includes(',')) {
    return '虚拟入站名称不能包含 # 或逗号';
  }
  if (existingNames.some((n) => n.trim() === trimmed)) {
    return `虚拟入站名称「${trimmed}」已存在`;
  }
  return null;
}

export interface PortConflictCandidate {
  id: string;
  node_uuid: string;
  name: string;
  enabled: boolean;
  protocol: ProxyProtocol;
  stack: AddressStack;
  port: number;
  ss_network?: SsNetwork;
}

function expandL4Protos(protocol: ProxyProtocol, ssNetwork?: SsNetwork): Array<'tcp' | 'udp'> {
  if (protocol === 'hysteria2' || protocol === 'tuic') return ['udp'];
  if (protocol === 'shadowsocks') {
    if (ssNetwork === 'tcp') return ['tcp'];
    if (ssNetwork === 'udp') return ['udp'];
    return ['tcp', 'udp'];
  }
  return ['tcp'];
}

function expandStacks(stack: AddressStack): Array<'v4' | 'v6'> {
  if (stack === 'dual') return ['v4', 'v6'];
  return stack === 'ipv6' ? ['v6'] : ['v4'];
}

/**
 * Checks same-node `(l4_proto, stack, port)` collision across both sing-box and xray.
 * TCP 443 (AnyTLS) + UDP 443 (Hysteria2) is valid; TCP 443 + TCP 443 collides.
 */
export function findPortConflict(
  candidate: PortConflictCandidate,
  existing: readonly PortConflictCandidate[],
): PortConflictCandidate | null {
  if (!candidate.enabled) return null;
  const candProtos = expandL4Protos(candidate.protocol, candidate.ss_network);
  const candStacks = expandStacks(candidate.stack);

  for (const other of existing) {
    if (!other.enabled || other.id === candidate.id) continue;
    if (other.node_uuid !== candidate.node_uuid || other.port !== candidate.port) continue;
    const otherProtos = expandL4Protos(other.protocol, other.ss_network);
    const otherStacks = expandStacks(other.stack);
    const protoOverlap = candProtos.some((p) => otherProtos.includes(p));
    const stackOverlap = candStacks.some((s) => otherStacks.includes(s));
    if (protoOverlap && stackOverlap) {
      return other;
    }
  }
  return null;
}

/**
 * Returns the required decoded key byte length for SS-2022 multi-user ciphers.
 */
export function getSs2022KeyByteLength(method: string): 16 | 32 {
  return method.includes('256') ? 32 : 16;
}

/**
 * Validates an optional SS-2022 Base64 server key against the cipher's exact byte length.
 * Empty string is valid (create = backend auto-generates; edit = backend preserves existing).
 */
export function validateSs2022ServerKey(method: string, rawKey: string): string | null {
  const trimmed = rawKey.trim();
  if (!trimmed) return null;
  const expectedBytes = getSs2022KeyByteLength(method);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) || trimmed.length % 4 !== 0) {
    return `SS-2022 服务端密钥必须是合法的 Base64 字符串（${expectedBytes} 字节）`;
  }
  try {
    const decoded = atob(trimmed);
    if (decoded.length !== expectedBytes) {
      return `${method} 需要精确 ${expectedBytes} 字节密钥（当前解码为 ${decoded.length} 字节）`;
    }
  } catch {
    return `SS-2022 服务端密钥 Base64 解码失败（需要 ${expectedBytes} 字节）`;
  }
  return null;
}

/**
 * Reports whether a server-reported IP string is usable (non-empty and not unspecified/loopback/link-local).
 */
export function hasUsableReportedIp(raw: string | null | undefined): boolean {
  const ip = (raw ?? '').trim().toLowerCase();
  if (!ip) return false;
  if (ip === '0.0.0.0' || ip === '::' || ip === '::1') return false;
  if (ip.startsWith('127.') || ip.startsWith('169.254.') || ip.startsWith('fe80:')) return false;
  return true;
}

/**
 * Reports whether an online server explicitly lacks firewall capability required by backend `checkServerFirewallCapability`.
 */
export function isFirewallCapabilityUnsupported(
  server: {
    online?: boolean;
    capabilities?: {
      remote_protocol?: number;
      firewall?: boolean;
      firewall_version?: number;
    };
  } | null,
): boolean {
  if (!server || !server.online || !server.capabilities) return false;
  if (server.capabilities.firewall === false) return true;
  if (
    server.capabilities.remote_protocol !== undefined &&
    server.capabilities.remote_protocol !== 2
  ) {
    return true;
  }
  if (
    server.capabilities.firewall_version !== undefined &&
    server.capabilities.firewall_version < 1
  ) {
    return true;
  }
  return false;
}
