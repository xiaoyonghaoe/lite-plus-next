import { describe, expect, it } from 'vitest';
import {
  addMonthsClamped,
  billingCycleDaysToMonths,
  calculatePricePerTbCny,
  calculateRenewalTotals,
  convertMicros,
  MICROS_PER_UNIT,
  projectRenewalsForMonth,
} from './billing';
import {
  DEFAULT_REALITY_SCAN_TARGETS,
  evaluateInboundCapabilities,
  findPortConflict,
  getSs2022KeyByteLength,
  hasUsableReportedIp,
  isFirewallCapabilityUnsupported,
  validateSs2022ServerKey,
  validateVirtualInboundName,
} from './inboundRules';
import { BUILTIN_GEO_RULES, checkCrossCoreRouteConflict } from './routeRules';
import { generateQrMatrix } from './qrcode';
import { copyText } from './format';
import { ALL_ZSTATIC_TARGETS, searchZstaticTargets, ZSTATIC_PROVINCES } from './zstaticcdn';

describe('Billing micro-units, end-of-month clamping, and PricePerTBCNY', () => {
  const fx = { USD: 1, CNY: 7.25, EUR: 0.92 };

  it('clamps end-of-month dates without permanent drift after February', () => {
    const anchor = { year: 2025, month: 12, day: 29 };
    expect(addMonthsClamped(anchor, 1)).toEqual({ year: 2026, month: 1, day: 29 });
    expect(addMonthsClamped(anchor, 2)).toEqual({ year: 2026, month: 2, day: 28 });
    expect(addMonthsClamped(anchor, 3)).toEqual({ year: 2026, month: 3, day: 29 });
    expect(addMonthsClamped({ year: 2023, month: 12, day: 31 }, 2)).toEqual({
      year: 2024,
      month: 2,
      day: 29, // leap year
    });
  });

  it('maps billing cycles and calculates PricePerTBCNY in integer micros accurately', () => {
    expect(billingCycleDaysToMonths(30)).toBe(1);
    expect(billingCycleDaysToMonths(90)).toBe(3);
    expect(billingCycleDaysToMonths(365)).toBe(12);

    // $10/month for 2 TiB -> 72.5 CNY / 2 TiB = 36.25 CNY/TiB
    const twoTiB = 2 * 1024 ** 4;
    const pricePerTb = calculatePricePerTbCny(10 * MICROS_PER_UNIT, 'USD', 30, twoTiB, fx);
    expect(pricePerTb).toBe(36.25);

    // Unlimited traffic (0) returns null
    expect(calculatePricePerTbCny(10 * MICROS_PER_UNIT, 'USD', 30, 0, fx)).toBeNull();
  });

  it('projects renewals for target month and recalculates payable/full/saved totals in integer micros', () => {
    const servers = [
      {
        uuid: 's1',
        name: 'US-LA',
        price_micros: 10 * MICROS_PER_UNIT,
        currency: 'USD',
        cycle_days: 30,
        expired_at: '2026-01-31T00:00:00Z',
        auto_renewal: true,
        traffic_limit_bytes: 1024 ** 4,
      },
      {
        uuid: 's2',
        name: 'JP-TYO',
        price_micros: 50 * MICROS_PER_UNIT,
        currency: 'CNY',
        cycle_days: 30,
        expired_at: '2026-02-15T00:00:00Z',
        auto_renewal: false,
        traffic_limit_bytes: 2 * 1024 ** 4,
      },
      {
        uuid: 's3-old',
        name: 'Expired-Old',
        price_micros: 5 * MICROS_PER_UNIT,
        currency: 'USD',
        cycle_days: 30,
        expired_at: '2025-11-10T00:00:00Z',
        auto_renewal: false,
        traffic_limit_bytes: 1024 ** 4,
      },
    ];

    const items = projectRenewalsForMonth(servers, '2026-02', '2026-01-20', fx);
    expect(items.map((i) => i.server_uuid)).toEqual(['s2', 's1']);
    expect(items.find((i) => i.server_uuid === 's1')?.due_dates).toEqual(['2026-02-28']);

    // Select only s2 (50 CNY), uncheck s1 ($10 = 72.5 CNY)
    const totals = calculateRenewalTotals(items, new Set(['s2']), 'CNY', fx);
    expect(totals.payableMicros).toBe(50 * MICROS_PER_UNIT);
    expect(totals.fullTotalMicros).toBe(convertMicros(10 * MICROS_PER_UNIT, 'USD', 'CNY', fx) + 50 * MICROS_PER_UNIT);
    expect(totals.savedMicros).toBe(72_500_000);
  });
});

describe('Inbound 9-protocol dynamic pruning, fallback rules, and port conflicts', () => {
  it('auto-defaults xtls-rprx-vision for VLESS+TCP+(TLS|REALITY) and puts uTLS strictly inside REALITY', () => {
    const vlessReality = evaluateInboundCapabilities({
      protocol: 'vless',
      core: 'xray',
      transport: 'tcp',
      security: 'reality',
    });
    expect(vlessReality.showFlowField).toBe(true);
    expect(vlessReality.defaultFlow).toBe('xtls-rprx-vision');
    expect(vlessReality.showUtlsFingerprint).toBe(true);
    expect(vlessReality.fallbackMode).toBe('https_8443');
    expect(vlessReality.forceSniffRouteOnly).toBe(true);

    const vlessTlsXray = evaluateInboundCapabilities({
      protocol: 'vless',
      core: 'xray',
      transport: 'tcp',
      security: 'tls',
    });
    expect(vlessTlsXray.showFlowField).toBe(true);
    expect(vlessTlsXray.showUtlsFingerprint).toBe(false);
    expect(vlessTlsXray.fallbackMode).toBe('http_8080');

    const vlessWsTls = evaluateInboundCapabilities({
      protocol: 'vless',
      core: 'xray',
      transport: 'ws',
      security: 'tls',
    });
    expect(vlessWsTls.showFlowField).toBe(false);
    expect(vlessWsTls.defaultFlow).toBe('');
  });

  it('forbids fallback on AnyTLS+TLS and allows 127.0.0.1:8443 on AnyTLS+REALITY', () => {
    const anytlsTls = evaluateInboundCapabilities({
      protocol: 'anytls',
      core: 'sing-box',
      transport: 'tcp',
      security: 'tls',
    });
    expect(anytlsTls.supportedCores).toEqual(['sing-box']);
    expect(anytlsTls.fallbackMode).toBe('none');
    expect(anytlsTls.showUtlsFingerprint).toBe(false);

    const anytlsReality = evaluateInboundCapabilities({
      protocol: 'anytls',
      core: 'sing-box',
      transport: 'tcp',
      security: 'reality',
    });
    expect(anytlsReality.fallbackMode).toBe('https_8443');
    expect(anytlsReality.showUtlsFingerprint).toBe(true);
  });

  it('hides Security tab for Shadowsocks/SOCKS and triggers auto-0 conn limit hint for relay whitelist', () => {
    const ss = evaluateInboundCapabilities({
      protocol: 'shadowsocks',
      core: 'xray',
      transport: 'tcp',
      security: 'none',
      ssNetwork: 'tcp,udp',
      firewallAllowNodesCount: 2,
    });
    expect(ss.showSecurityTab).toBe(false);
    expect(ss.showTransportTab).toBe(false);
    expect(ss.autoZeroConnLimitHint).toBe(true);

    const hy2 = evaluateInboundCapabilities({
      protocol: 'hysteria2',
      core: 'sing-box',
      transport: 'quic',
      security: 'tls',
    });
    expect(hy2.supportsTcpConnLimit).toBe(false);
    expect(hy2.showUdpFragment).toBe(true);
    expect(hy2.fallbackMode).toBe('http_8080');
  });

  it('validates virtual inbound names and detects same-node (l4_proto, stack, port) collisions', () => {
    expect(validateVirtualInboundName('芝加哥家宽', ['默认'])).toBeNull();
    expect(validateVirtualInboundName('坏#名', [])).not.toBeNull();
    expect(validateVirtualInboundName('默认', ['默认'])).not.toBeNull();

    const existing = [
      {
        id: 'inb-1',
        node_uuid: 'n1',
        name: 'AnyTLS-443',
        enabled: true,
        protocol: 'anytls' as const,
        stack: 'ipv4' as const,
        port: 443,
      },
    ];
    // UDP 443 (Hysteria2) coexists with TCP 443 (AnyTLS)
    expect(
      findPortConflict(
        {
          id: 'inb-2',
          node_uuid: 'n1',
          name: 'Hy2-443',
          enabled: true,
          protocol: 'hysteria2',
          stack: 'ipv4',
          port: 443,
        },
        existing,
      ),
    ).toBeNull();
    // TCP 443 (VLESS on xray) collides with TCP 443 (AnyTLS on sing-box)
    expect(
      findPortConflict(
        {
          id: 'inb-3',
          node_uuid: 'n1',
          name: 'VLESS-443',
          enabled: true,
          protocol: 'vless',
          stack: 'dual',
          port: 443,
        },
        existing,
      )?.id,
    ).toBe('inb-1');
  });

  it('validates SS-2022 server key byte lengths, usable IPs, firewall capability, and REALITY scan targets', () => {
    expect(getSs2022KeyByteLength('2022-blake3-aes-128-gcm')).toBe(16);
    expect(getSs2022KeyByteLength('2022-blake3-aes-256-gcm')).toBe(32);

    const key16 = btoa('1234567890123456');
    const key32 = btoa('12345678901234567890123456789012');
    expect(validateSs2022ServerKey('2022-blake3-aes-128-gcm', '')).toBeNull();
    expect(validateSs2022ServerKey('2022-blake3-aes-128-gcm', key16)).toBeNull();
    expect(validateSs2022ServerKey('2022-blake3-aes-128-gcm', key32)).not.toBeNull();
    expect(validateSs2022ServerKey('2022-blake3-aes-256-gcm', key32)).toBeNull();
    expect(validateSs2022ServerKey('2022-blake3-aes-256-gcm', key16)).not.toBeNull();
    expect(validateSs2022ServerKey('2022-blake3-aes-128-gcm', 'not-valid-base64!')).not.toBeNull();

    expect(hasUsableReportedIp('203.0.113.10')).toBe(true);
    expect(hasUsableReportedIp('2001:db8::1')).toBe(true);
    expect(hasUsableReportedIp('')).toBe(false);
    expect(hasUsableReportedIp('0.0.0.0')).toBe(false);
    expect(hasUsableReportedIp('127.0.0.1')).toBe(false);
    expect(hasUsableReportedIp('::1')).toBe(false);
    expect(hasUsableReportedIp('fe80::1')).toBe(false);

    expect(
      isFirewallCapabilityUnsupported({
        online: true,
        capabilities: { remote_protocol: 2, firewall: true, firewall_version: 1 },
      }),
    ).toBe(false);
    expect(
      isFirewallCapabilityUnsupported({
        online: true,
        capabilities: { remote_protocol: 2, firewall: false, firewall_version: 0 },
      }),
    ).toBe(true);
    expect(
      isFirewallCapabilityUnsupported({
        online: false,
        capabilities: { remote_protocol: 2, firewall: false, firewall_version: 0 },
      }),
    ).toBe(false);
    expect(DEFAULT_REALITY_SCAN_TARGETS.length).toBeGreaterThanOrEqual(4);
  });
});

describe('Cross-core route bridging and built-in geo catalog', () => {
  it('flags transparent bridge for Xray->AnyTLS and sing-box->XHTTP without blocking Xray->Hysteria2', () => {
    const bridgeAnytls = checkCrossCoreRouteConflict(
      [{ inbound_id: 'i1', inbound_name: 'US-VLESS', core: 'xray' }],
      { tag: 'jp-anytls', protocol: 'anytls' },
    );
    expect(bridgeAnytls.hasConflict).toBe(false);
    expect(bridgeAnytls.needsBridge).toBe(true);
    expect(bridgeAnytls.conflictingInbounds).toEqual(['US-VLESS']);

    const nativeHy2 = checkCrossCoreRouteConflict(
      [{ inbound_id: 'i1', inbound_name: 'US-XHTTP', core: 'xray' }],
      { tag: 'tw-hy2', protocol: 'hysteria2' },
    );
    expect(nativeHy2.hasConflict).toBe(false);
    expect(nativeHy2.needsBridge).toBe(false);

    const bridgeXhttp = checkCrossCoreRouteConflict(
      [{ inbound_id: 'i2', inbound_name: 'US-SB', core: 'sing-box' }],
      { tag: 'hk-xhttp', protocol: 'vless', transport: 'xhttp' },
    );
    expect(bridgeXhttp.hasConflict).toBe(false);
    expect(bridgeXhttp.needsBridge).toBe(true);

    const ok = checkCrossCoreRouteConflict(
      [{ inbound_id: 'i2', inbound_name: 'US-SB', core: 'sing-box' }],
      { tag: 'jp-anytls', protocol: 'anytls' },
    );
    expect(ok.hasConflict).toBe(false);
    expect(ok.needsBridge).toBe(false);
    expect(BUILTIN_GEO_RULES.length).toBe(27); // 23 geosite + 4 geoip
  });

  it('allows REALITY with XHTTP on Xray (with empty flow) and supports MTProto core', () => {
    const xhttpReality = evaluateInboundCapabilities({
      protocol: 'vless',
      core: 'xray',
      transport: 'xhttp',
      security: 'reality',
    });
    expect(xhttpReality.supportedSecurities).toContain('reality');
    expect(xhttpReality.showFlowField).toBe(false);
    expect(xhttpReality.defaultFlow).toBe('');
    expect(xhttpReality.forceSniffRouteOnly).toBe(true);

    const mtp = evaluateInboundCapabilities({
      protocol: 'mtproto',
      core: 'mtproto',
      transport: 'tcp',
      security: 'none',
    });
    expect(mtp.supportedCores).toEqual(['mtproto']);
    expect(mtp.showSecurityTab).toBe(false);
    expect(mtp.showTransportTab).toBe(false);
  });
});

describe('zstaticcdn.com 31-province × 3-carrier search', () => {
  it('contains all 31 provinces × 3 carriers × dual-stack and matches "北京电信"', () => {
    expect(ZSTATIC_PROVINCES.length).toBe(31);
    expect(ALL_ZSTATIC_TARGETS.length).toBe(31 * 3 * 2);

    const results = searchZstaticTargets('北京电信');
    expect(results[0]?.target).toBe('bj-ct-v4.ip.zstaticcdn.com:80');
    expect(results[0]?.recommendedMode).toBe('tcping');

    const cityAlias = searchZstaticTargets('深圳移动');
    expect(cityAlias[0]?.target).toBe('gd-cm-v4.ip.zstaticcdn.com:80');

    const v6 = searchZstaticTargets('上海联通 v6');
    expect(v6[0]?.target).toBe('sh-cu-v6.ip.zstaticcdn.com:80');
  });
});

describe('Pure-TS QR code matrix generator for TOTP otpauth URIs', () => {
  it('generates valid square QR matrices with finder, timing, and dark modules', () => {
    const uri = 'otpauth://totp/Lite-Plus-Next:admin?secret=JBSWY3DPEHPK3PXP&issuer=Lite-Plus-Next';
    const matrix = generateQrMatrix(uri);
    const n = matrix.length;
    expect(n).toBeGreaterThanOrEqual(21);
    expect((n - 17) % 4).toBe(0);
    expect(matrix.every((row) => row.length === n)).toBe(true);
    // Top-left finder center (3x3 dark block at [2..4][2..4])
    expect(matrix[0]?.[0]).toBe(true);
    expect(matrix[3]?.[3]).toBe(true);
    expect(matrix[1]?.[1]).toBe(false);
    // Top-right & bottom-left finder corners
    expect(matrix[0]?.[n - 1]).toBe(true);
    expect(matrix[n - 1]?.[0]).toBe(true);
    // Mandatory dark module at (size - 8, 8)
    expect(matrix[n - 8]?.[8]).toBe(true);
  });
});

describe('Safe universal clipboard copyText helper', () => {
  it('uses navigator.clipboard in secure context and falls back to textarea execCommand when unavailable or throwing', async () => {
    const origWindow = globalThis.window;
    const origNavigator = globalThis.navigator;
    const origDocument = globalThis.document;

    try {
      // 1. Secure context with working navigator.clipboard.writeText
      let written = '';
      Object.defineProperty(globalThis, 'window', {
        configurable: true,
        value: { isSecureContext: true },
      });
      Object.defineProperty(globalThis, 'navigator', {
        configurable: true,
        value: {
          clipboard: {
            writeText: async (txt: string) => {
              written = txt;
            },
          },
        },
      });
      expect(await copyText('https://sub.example.com/s/token123')).toBe(true);
      expect(written).toBe('https://sub.example.com/s/token123');

      // 2. Non-secure HTTP IP context -> textarea + document.execCommand('copy') fallback
      let appendedEl: Record<string, unknown> | null = null;
      let removedEl: Record<string, unknown> | null = null;
      let execCmdCalled = '';
      let rangeArgs: [number, number] | null = null;
      Object.defineProperty(globalThis, 'window', {
        configurable: true,
        value: { isSecureContext: false },
      });
      Object.defineProperty(globalThis, 'document', {
        configurable: true,
        value: {
          activeElement: null,
          createElement: () => {
            const el: Record<string, unknown> = {
              value: '',
              readOnly: false,
              style: {},
              setAttribute: () => undefined,
              focus: () => undefined,
              select: () => undefined,
              setSelectionRange: (start: number, end: number) => {
                rangeArgs = [start, end];
              },
            };
            return el;
          },
          body: {
            appendChild: (el: Record<string, unknown>) => {
              appendedEl = el;
            },
            removeChild: (el: Record<string, unknown>) => {
              removedEl = el;
            },
          },
          execCommand: (cmd: string) => {
            execCmdCalled = cmd;
            return true;
          },
        },
      });
      expect(await copyText('vless://test-fallback')).toBe(true);
      expect(execCmdCalled).toBe('copy');
      expect(rangeArgs).toEqual([0, 'vless://test-fallback'.length]);
      expect(appendedEl).not.toBeNull();
      expect(removedEl).toBe(appendedEl);
      expect(await copyText('')).toBe(false);
    } finally {
      Object.defineProperty(globalThis, 'window', { configurable: true, value: origWindow });
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: origNavigator });
      Object.defineProperty(globalThis, 'document', { configurable: true, value: origDocument });
    }
  });
});
