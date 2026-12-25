import type { ProxyCore, ProxyProtocol } from './inboundRules';

export const SINGBOX_ONLY_OUTBOUND_PROTOCOLS: ReadonlySet<string> = new Set([
  'anytls',
  'tuic',
]);

export interface RouteSourceCheckItem {
  inbound_id: string;
  inbound_name: string;
  core: ProxyCore;
}

export interface RouteOutboundCheckItem {
  tag: string;
  protocol: ProxyProtocol | 'freedom' | 'direct' | 'block';
  transport?: string;
}

export interface CrossCoreConflictResult {
  hasConflict: boolean;
  needsBridge?: boolean;
  conflictingInbounds: string[];
  message: string;
  suggestion: string;
}

/**
 * Evaluates cross-core routing compatibility:
 * - Xray inbound -> Hysteria2 outbound now uses Xray native Hysteria2 (zero loopback overhead).
 * - Xray inbound -> AnyTLS / TUIC outbound or sing-box inbound -> XHTTP outbound uses
 *   transparent on-demand local loopback bridging on Agent (non-blocking info hint).
 */
export function checkCrossCoreRouteConflict(
  sources: readonly RouteSourceCheckItem[],
  targetOutbound: RouteOutboundCheckItem | null,
  backupOutbound?: RouteOutboundCheckItem | null,
): CrossCoreConflictResult {
  const checkedOutbounds = [targetOutbound, backupOutbound].filter(
    (o): o is RouteOutboundCheckItem => o !== null && o !== undefined,
  );
  const singboxOnlyTargets = checkedOutbounds.filter((o) =>
    SINGBOX_ONLY_OUTBOUND_PROTOCOLS.has(o.protocol),
  );
  const xrayOnlyTargets = checkedOutbounds.filter(
    (o) => (o.transport ?? '').toLowerCase() === 'xhttp',
  );

  const xraySources = sources.filter((s) => s.core === 'xray');
  const singboxSources = sources.filter((s) => s.core === 'sing-box');

  if (singboxOnlyTargets.length > 0 && xraySources.length > 0) {
    const inboundNames = xraySources.map((s) => s.inbound_name);
    const outboundLabels = singboxOnlyTargets.map((o) => `${o.tag} (${o.protocol})`).join('、');
    return {
      hasConflict: false,
      needsBridge: true,
      conflictingInbounds: inboundNames,
      message: `跨内核自动桥接：Xray 入站 [${inboundNames.join('、')}] 将经由本机内部桥接转发至 sing-box 出站 [${outboundLabels}]`,
      suggestion: 'Agent 将按需自动建立 127.0.0.1 内部回环通道（免双计流量，无需手动干预）',
    };
  }

  if (xrayOnlyTargets.length > 0 && singboxSources.length > 0) {
    const inboundNames = singboxSources.map((s) => s.inbound_name);
    const outboundLabels = xrayOnlyTargets.map((o) => `${o.tag} (xhttp)`).join('、');
    return {
      hasConflict: false,
      needsBridge: true,
      conflictingInbounds: inboundNames,
      message: `跨内核自动桥接：sing-box 入站 [${inboundNames.join('、')}] 将经由本机内部桥接转发至 Xray XHTTP 出站 [${outboundLabels}]`,
      suggestion: 'Agent 将按需自动建立 127.0.0.1 内部回环通道（免双计流量，无需手动干预）',
    };
  }

  return { hasConflict: false, needsBridge: false, conflictingInbounds: [], message: '', suggestion: '' };
}

export interface BuiltinGeoRuleItem {
  kind: 'geosite' | 'geoip';
  code: string;
  category: string;
  label: string;
}

// Authoritative 23 Geosite + 4 GeoIP catalog from Spec Section 2.6B & CONTRACTS_LOCKED
export const BUILTIN_GEO_RULES: readonly BuiltinGeoRuleItem[] = [
  { kind: 'geosite', code: 'openai', category: 'AI', label: 'OpenAI / ChatGPT' },
  { kind: 'geosite', code: 'claude', category: 'AI', label: 'Anthropic Claude' },
  { kind: 'geosite', code: 'gemini', category: 'AI', label: 'Google Gemini' },
  { kind: 'geosite', code: 'copilot', category: 'AI', label: 'GitHub Copilot' },
  { kind: 'geosite', code: 'ai', category: 'AI', label: 'AI 综合集合' },
  { kind: 'geosite', code: 'youtube', category: '流媒体', label: 'YouTube' },
  { kind: 'geosite', code: 'netflix', category: '流媒体', label: 'Netflix' },
  { kind: 'geosite', code: 'disney', category: '流媒体', label: 'Disney+' },
  { kind: 'geosite', code: 'emby', category: '流媒体', label: 'Emby 媒体库' },
  { kind: 'geosite', code: 'crypto', category: '金融', label: '加密货币综合' },
  { kind: 'geosite', code: 'binance', category: '金融', label: 'Binance' },
  { kind: 'geosite', code: 'okx', category: '金融', label: 'OKX' },
  { kind: 'geosite', code: 'google', category: '国际常用', label: 'Google' },
  { kind: 'geosite', code: 'apple', category: '国际常用', label: 'Apple' },
  { kind: 'geosite', code: 'microsoft', category: '国际常用', label: 'Microsoft' },
  { kind: 'geosite', code: 'telegram', category: '通讯', label: 'Telegram' },
  { kind: 'geosite', code: 'wechat', category: '国内', label: '微信' },
  { kind: 'geosite', code: 'tencent', category: '国内', label: '腾讯' },
  { kind: 'geosite', code: 'cn', category: '国内', label: '中国大陆域名' },
  { kind: 'geosite', code: 'geolocation-!cn', category: '国际常用', label: '非大陆域名' },
  { kind: 'geosite', code: 'advertising', category: '拦截', label: '广告域名' },
  { kind: 'geosite', code: 'lan', category: '内网', label: '局域网域名' },
  { kind: 'geosite', code: 'netbird', category: '内网', label: 'NetBird 组网' },
  { kind: 'geoip', code: 'private', category: '内网', label: '私有/回环 IP' },
  { kind: 'geoip', code: 'lan', category: '内网', label: '局域网 IP' },
  { kind: 'geoip', code: 'telegram', category: '通讯', label: 'Telegram IP 段' },
  { kind: 'geoip', code: 'cn', category: '国内', label: '中国大陆 IP 段' },
];
