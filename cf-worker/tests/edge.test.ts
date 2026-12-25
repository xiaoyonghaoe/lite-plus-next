import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { describe, it } from 'node:test';

if (typeof crypto === 'undefined') {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto });
}
import { handleCfsmConfigApi } from '../src/api/config';
import { handleCfsmHistoryAllApi } from '../src/api/history';
import { handleCfsmServerApi } from '../src/api/server';
import { handleCfsmServersApi } from '../src/api/servers';
import { handleSshKnock } from '../src/api/sshKnock';
import { handleWorkerFetch } from '../src/index';
import { detectTargetFromUA, handleSubscriptionRequest } from '../src/lib/subscription';
import { decodeBase32, generateTotpCode, verifyTotpWithReplayGuard } from '../src/lib/totp';
import {
  PUBLIC_KV_KEYS,
  SSH_SECRET_KV_KEYS,
  type EdgeEnv,
  type ProbeHistoryKV,
  type ProbeLiveKV,
  type ProbeMetaKV,
  type SSHCommandQueueItem,
  type SubSnapshotKV,
} from '../src/types';

class MemoryKV {
  public readonly store = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.store.get(key) ?? null;
  }

  async put(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }
}

function createMockEnv(subPath?: string): { env: EdgeEnv; publicKv: MemoryKV; sshKv: MemoryKV } {
  const publicKv = new MemoryKV();
  const sshKv = new MemoryKV();
  const env: EdgeEnv = {
    PUBLIC_KV: publicKv as unknown as KVNamespace,
    SSH_SECRET_KV: sshKv as unknown as KVNamespace,
    SUB_PATH: subPath,
  };
  return { env, publicKv, sshKv };
}

describe('CF Pages TOTP Web Crypto & Anti-Replay Guard', () => {
  const TEST_SECRET = 'JBSWY3DPEHPK3PXP'; // RFC standard Base32 test secret ("Hello!\xDE\xAD\xBE\xEF")

  it('decodes Base32 and verifies current and ±1 window TOTP codes', async () => {
    const decoded = decodeBase32(TEST_SECRET);
    assert.equal(decoded.byteLength, 10);

    const nowMs = 1_760_000_000_000;
    const codeNow = await generateTotpCode(TEST_SECRET, nowMs);
    const codePrev = await generateTotpCode(TEST_SECRET, nowMs - 30_000);
    const codeNext = await generateTotpCode(TEST_SECRET, nowMs + 30_000);
    const codeTooOld = await generateTotpCode(TEST_SECRET, nowMs - 90_000);

    assert.equal(codeNow.length, 6);
    assert.equal((await verifyTotpWithReplayGuard(TEST_SECRET, codeNow, 0, nowMs)).valid, true);
    assert.equal((await verifyTotpWithReplayGuard(TEST_SECRET, codePrev, 0, nowMs)).valid, true);
    assert.equal((await verifyTotpWithReplayGuard(TEST_SECRET, codeNext, 0, nowMs)).valid, true);
    assert.equal((await verifyTotpWithReplayGuard(TEST_SECRET, codeTooOld, 0, nowMs)).valid, false);
  });

  it('enforces monotonic slot anti-replay and 3m/5-fail IP rate limiting in POST /api/ssh/knock', async () => {
    const { env, sshKv } = createMockEnv();
    await sshKv.put(SSH_SECRET_KV_KEYS.totpSecret, TEST_SECRET);

    const nowMs = 1_760_000_100_000;
    const validCode = await generateTotpCode(TEST_SECRET, nowMs);

    const makeReq = (code: string, ip = '203.0.113.10') =>
      new Request('https://edge.example.com/api/ssh/knock', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': ip,
        },
        body: JSON.stringify({
          node_uuid: 'node-us-1',
          action: 'open',
          scope: 'my_ip',
          ttl_sec: 1800,
          totp_code: code,
        }),
      });

    // 1. Valid code succeeds and queues command with 2-minute expiry
    const res1 = await handleSshKnock(makeReq(validCode), env, nowMs);
    assert.equal(res1.status, 200);
    const body1 = (await res1.json()) as Record<string, unknown>;
    assert.equal(body1['ok'], true);
    assert.equal(body1['client_ip'], '203.0.113.10');
    assert.equal(JSON.stringify(body1).includes(TEST_SECRET), false);

    const queueRaw = await sshKv.get(SSH_SECRET_KV_KEYS.cmdQueue);
    if (!queueRaw) {
      throw new Error('Expected ssh:cmd_queue to be written');
    }
    const queue = JSON.parse(queueRaw) as SSHCommandQueueItem[];
    assert.equal(queue.length, 1);
    assert.equal(queue[0]?.node_uuid, 'node-us-1');
    assert.equal(queue[0]?.client_ip, '203.0.113.10');
    assert.equal(
      Date.parse(queue[0]!.expires_at) - Date.parse(queue[0]!.created_at),
      120_000,
    );

    // 2. Replaying the exact same TOTP code in the same 30s slot MUST fail with AUTH_TOTP_REPLAYED
    const resReplay = await handleSshKnock(makeReq(validCode), env, nowMs + 1000);
    assert.equal(resReplay.status, 401);
    const replayBody = (await resReplay.json()) as Record<string, unknown>;
    assert.equal(replayBody['code'], 'AUTH_TOTP_REPLAYED');

    // 3. 5 invalid attempts from another IP triggers 429 lockout for 3 minutes
    const badIp = '198.51.100.22';
    for (let i = 0; i < 5; i += 1) {
      const badRes = await handleSshKnock(makeReq('000000', badIp), env, nowMs + i * 1000);
      assert.equal(badRes.status, 401);
    }
    const lockedRes = await handleSshKnock(makeReq(validCode, badIp), env, nowMs + 10_000);
    assert.equal(lockedRes.status, 429);
    const lockedBody = (await lockedRes.json()) as Record<string, unknown>;
    assert.equal(lockedBody['code'], 'AUTH_RATE_LIMITED');
  });
});

describe('CF Pages Dual-Page Isolation & Read-Only Subscription', () => {
  it('strictly isolates / (zero SSH controls) from /<probe_admin_uuid> and returns 404 on unknown paths', async () => {
    const { env, publicKv, sshKv } = createMockEnv();
    const adminUuid = '7f3a9c2e-4b18-4d9a-9e21-8c6a3f1d0b42';
    const totpSecret = 'JBSWY3DPEHPK3PXP';
    await sshKv.put(SSH_SECRET_KV_KEYS.probeAdminUUID, adminUuid);
    await sshKv.put(SSH_SECRET_KV_KEYS.totpSecret, totpSecret);
    const meta: ProbeMetaKV = {
      site_title: 'Lite-Plus Edge',
      updated_at: '2026-12-21T00:00:00Z',
      nodes: [],
    };
    await publicKv.put(PUBLIC_KV_KEYS.probeMeta, JSON.stringify(meta));

    // Root `/` must NOT contain SSH buttons, /api/ssh/knock, adminUuid, or totpSecret
    const rootRes = await handleWorkerFetch(new Request('https://edge.example.com/'), env);
    assert.equal(rootRes.status, 200);
    const rootHtml = await rootRes.text();
    assert.equal(rootHtml.includes('/api/ssh/knock'), false);
    assert.equal(rootHtml.includes('开启 SSH'), false);
    assert.equal(rootHtml.includes(adminUuid), false);
    assert.equal(rootHtml.includes(totpSecret), false);

    // Valid `/<probe_admin_uuid>` renders admin SSH controls, sets noindex, and NEVER leaks totpSecret
    const adminRes = await handleWorkerFetch(
      new Request(`https://edge.example.com/${adminUuid}`),
      env,
    );
    assert.equal(adminRes.status, 200);
    assert.equal(adminRes.headers.get('X-Robots-Tag'), 'noindex, nofollow');
    const adminHtml = await adminRes.text();
    assert.ok(adminHtml.includes('id="admin-probe-root"'));
    assert.ok(adminHtml.includes('/api/ssh/knock'));
    assert.equal(adminHtml.includes(totpSecret), false);

    // Mismatched UUID returns 404
    const wrongRes = await handleWorkerFetch(
      new Request('https://edge.example.com/00000000-0000-0000-0000-000000000000'),
      env,
    );
    assert.equal(wrongRes.status, 404);
  });

  it('implements 8-level UA detection, ?target= override, custom SUB_PATH, and read-only HTML landing page', async () => {
    assert.equal(detectTargetFromUA('Loon/3.2.1'), 'loon');
    assert.equal(detectTargetFromUA('Surge Mac/5.8.0'), 'surge-mac');
    assert.equal(detectTargetFromUA('Surge iOS/5.8.0'), 'surge');
    assert.equal(detectTargetFromUA('Stash/2.5.0'), 'stash');
    assert.equal(detectTargetFromUA('SFA/1.11.0 sing-box'), 'sing-box');
    assert.equal(detectTargetFromUA('Shadowrocket/2.2.50'), 'v2ray');
    assert.equal(detectTargetFromUA('Clash-Verge/1.7.7 mihomo'), 'mihomo');
    assert.equal(detectTargetFromUA('ClashX/1.118.0'), 'clash');
    assert.equal(detectTargetFromUA('Mozilla/5.0 Chrome/131.0'), null);

    const { env, publicKv } = createMockEnv('a1b2c3d4');
    const token = '9f8e7d6c5b4a3210fedcba9876543210';
    const snapshot: SubSnapshotKV = {
      username: 'alice',
      upload_bytes: 1024,
      download_bytes: 4096,
      used_bytes: 5120,
      quota_bytes: 1073741824,
      expires_at: '2027-01-01T00:00:00Z',
      node_count: 4,
      targets: {
        mihomo: 'proxies:\n  - name: US-1\n',
        v2ray: 'dmxlc3M6Ly90ZXN0',
      },
      updated_at: '2026-12-21T00:00:00Z',
    };
    await publicKv.put(`${PUBLIC_KV_KEYS.subPrefix}${token}`, JSON.stringify(snapshot));

    // Browser HTML request -> read-only landing page with zero rotate button
    const htmlRes = await handleWorkerFetch(
      new Request(`https://sub.example.com/a1b2c3d4/${token}`, {
        headers: {
          Accept: 'text/html',
          'User-Agent': 'Mozilla/5.0 Safari/605.1',
        },
      }),
      env,
    );
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('data-client-filter="mihomo"'));
    assert.ok(html.includes('data-client-filter="sing-box"'));
    assert.ok(html.includes('data-client-filter="surge"'));
    assert.ok(html.includes('data-client-filter="telegram"'));
    assert.equal(html.includes('一键导入'), false);
    assert.equal(html.includes('复制直链'), false);
    assert.equal(html.includes('轮换 Token'), false);
    assert.equal(html.includes('换链接'), false);

    // Explicit ?target=mihomo overrides UA
    const targetRes = await handleSubscriptionRequest(
      new Request(`https://sub.example.com/s/${token}?target=mihomo`, {
        headers: { 'User-Agent': 'Mozilla/5.0' },
      }),
      env,
      token,
    );
    assert.equal(targetRes.status, 200);
    assert.equal(targetRes.headers.get('X-Subscription-Client'), 'mihomo');
    assert.equal(targetRes.headers.get('Profile-Update-Interval'), '24');
    assert.ok((targetRes.headers.get('Subscription-Userinfo') ?? '').includes('upload=1024'));
    assert.equal(await targetRes.text(), 'proxies:\n  - name: US-1\n');
  });

  it('serves all CFSM read-only JSON APIs exclusively from PUBLIC_KV', async () => {
    const { env, publicKv } = createMockEnv();
    const meta: ProbeMetaKV = {
      site_title: 'Lite-Plus',
      updated_at: '2026-12-21T00:00:00Z',
      nodes: [
        {
          uuid: 'n1',
          name: 'US-West',
          region: 'US',
          os: 'Debian 12',
          arch: 'amd64',
          cpu_cores: 2,
          mem_total_bytes: 2147483648,
          disk_total_bytes: 42949672960,
          bandwidth_text: '1 Gbps',
          weight: 1,
        },
      ],
    };
    const live: ProbeLiveKV = {
      updated_at: '2026-12-21T00:00:00Z',
      nodes: [
        {
          uuid: 'n1',
          name: 'US-West',
          region: 'US',
          os: 'Debian 12',
          arch: 'amd64',
          online: true,
          last_seen_at: '2026-12-21T00:00:00Z',
          cpu_pct: 12.5,
          mem_pct: 41.2,
          swap_pct: 0,
          disk_pct: 28.0,
          load_1: 0.35,
          net_up_bps: 1000,
          net_down_bps: 5000,
          total_up_bytes: 100000,
          total_down_bytes: 500000,
          month_used_bytes: 600000,
          month_limit_bytes: 1073741824,
          latency_targets: [{ id: 'ct1', name: '北京电信', rtt_ms: 142, loss_pct: 0, bars_1h: ['ok'] }],
        },
      ],
    };
    const nowIso = new Date().toISOString();
    const history: ProbeHistoryKV = {
      updated_at: nowIso,
      aggregate: [{ ts: nowIso, up_bps: 1000, down_bps: 5000 }],
      by_node: {
        n1: {
          load: [{ ts: nowIso, cpu: 12.5, mem: 41.2, load: 0.35 }],
          ping: [{ ts: nowIso, target: '北京电信', rtt_ms: 142, loss_pct: 0 }],
        },
      },
    };
    await publicKv.put(PUBLIC_KV_KEYS.probeMeta, JSON.stringify(meta));
    await publicKv.put(PUBLIC_KV_KEYS.probeLive, JSON.stringify(live));
    await publicKv.put(PUBLIC_KV_KEYS.probeHistory, JSON.stringify(history));

    const r1 = await handleCfsmConfigApi(env);
    const r2 = await handleCfsmServersApi(env);
    const r3 = await handleCfsmServerApi(new Request('https://edge.example.com/api/server?id=n1'), env);
    const r4 = await handleCfsmHistoryAllApi(
      new Request('https://edge.example.com/api/history/all?id=n1&hours=24'),
      env,
    );

    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(r3.status, 200);
    assert.equal(r4.status, 200);
    const histBody = (await r4.json()) as Array<{ ping_ct: number }>;
    assert.equal(histBody[0]?.ping_ct, 142);
  });

  it('enforces custom SUB_PATH & dynamic probe:meta.sub_path and handles malformed/partial KVSubPayload safely', async () => {
    const token = '9f8e7d6c5b4a3210fedcba9876543210';

    // 1. Custom SUB_PATH hides /s/<token> with 404
    const { env: customEnv, publicKv: customKv } = createMockEnv('my-sub');
    await customKv.put(
      `${PUBLIC_KV_KEYS.subPrefix}${token}`,
      JSON.stringify({
        username: 'bob',
        targets: { v2ray: 'dmxlc3M=' },
      }),
    );
    const blockedRes = await handleWorkerFetch(
      new Request(`https://sub.example.com/s/${token}?target=v2ray`),
      customEnv,
    );
    assert.equal(blockedRes.status, 404);

    // 1b. Dynamic probe:meta.sub_path works automatically without setting env.SUB_PATH!
    const { env: metaSubEnv, publicKv: metaSubKv } = createMockEnv();
    await metaSubKv.put(
      PUBLIC_KV_KEYS.probeMeta,
      JSON.stringify({
        site_title: 'Dynamic SubPath Edge',
        sub_path: 'custom-sub-prefix',
        updated_at: '2026-12-23T00:00:00Z',
        nodes: [],
      }),
    );
    await metaSubKv.put(
      `${PUBLIC_KV_KEYS.subPrefix}${token}`,
      JSON.stringify({
        username: 'alice',
        targets: { v2ray: 'dmxlc3M=' },
      }),
    );
    const dynamicOk = await handleWorkerFetch(
      new Request(`https://sub.example.com/custom-sub-prefix/${token}?target=v2ray`),
      metaSubEnv,
    );
    assert.equal(dynamicOk.status, 200);
    const oldPrefixBlocked = await handleWorkerFetch(
      new Request(`https://sub.example.com/s/${token}?target=v2ray`),
      metaSubEnv,
    );
    assert.equal(oldPrefixBlocked.status, 404);

    // 2. Default SUB_PATH ('s') serves /s/<token>, respects pre-formatted userinfo & base64: profile_title without double-encoding, and never emits NaN
    const { env: defaultEnv, publicKv: defaultKv } = createMockEnv();
    await defaultKv.put(
      `${PUBLIC_KV_KEYS.subPrefix}${token}`,
      JSON.stringify({
        username: 'bob',
        userinfo: 'upload=11; download=22; total=33; expire=44',
        profile_title: 'base64:TGl0ZS1QbHVz',
        targets: { v2ray: 'dmxlc3M=' },
      }),
    );
    const okRes = await handleWorkerFetch(
      new Request(`https://sub.example.com/s/${token}?target=v2ray`),
      defaultEnv,
    );
    assert.equal(okRes.status, 200);
    assert.equal(
      okRes.headers.get('Subscription-Userinfo'),
      'upload=11; download=22; total=33; expire=44',
    );
    assert.equal(okRes.headers.get('Profile-Title'), 'base64:TGl0ZS1QbHVz');

    // 3. Partial KV payload without numeric fields emits clean 0 values (no NaN) on both API & HTML landing page
    const partialToken = '1234567890abcdef1234567890abcdef';
    await defaultKv.put(
      `${PUBLIC_KV_KEYS.subPrefix}${partialToken}`,
      JSON.stringify({
        username: 'charlie',
        targets: { v2ray: 'dGVzdA==' },
      }),
    );
    const partialRes = await handleSubscriptionRequest(
      new Request(`https://sub.example.com/s/${partialToken}?target=v2ray`),
      defaultEnv,
      partialToken,
    );
    assert.equal(partialRes.status, 200);
    assert.equal(
      partialRes.headers.get('Subscription-Userinfo'),
      'upload=0; download=0; total=0; expire=0',
    );
    const partialHtmlRes = await handleSubscriptionRequest(
      new Request(`https://sub.example.com/s/${partialToken}`, {
        headers: { Accept: 'text/html', 'User-Agent': 'Mozilla/5.0' },
      }),
      defaultEnv,
      partialToken,
    );
    assert.equal(partialHtmlRes.status, 200);
    const partialHtml = await partialHtmlRes.text();
    assert.equal(partialHtml.includes('NaN'), false);

    // 4. Malformed KV JSON returns 404 instead of throwing 500
    const badToken = 'abcdefabcdefabcdefabcdefabcdefab';
    await defaultKv.put(`${PUBLIC_KV_KEYS.subPrefix}${badToken}`, '{not-valid-json');
    const badRes = await handleSubscriptionRequest(
      new Request(`https://sub.example.com/s/${badToken}?target=v2ray`),
      defaultEnv,
      badToken,
    );
    assert.equal(badRes.status, 404);
  });

  it('renders rich read-only landing page with nodes_preview, execCommand copy fallback, theme toggle, zero-CDN QR modal, and zero write controls', async () => {
    const { env, publicKv } = createMockEnv('sub');
    const token = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
    const snapshot: SubSnapshotKV = {
      username: 'vip-user',
      upload_bytes: 512 * 1024 * 1024,
      download_bytes: 1536 * 1024 * 1024,
      used_bytes: 2 * 1024 * 1024 * 1024,
      quota_bytes: 10 * 1024 * 1024 * 1024,
      expires_at: '2028-06-15T00:00:00Z',
      nodes_preview: [
        {
          name: '美国芝加哥 · AnyTLS',
          protocol: 'anytls',
          security: 'reality',
          transport: 'tcp',
          address: '203.0.113.10',
          port: 443,
          uri: 'anytls://pass123@203.0.113.10:443?sni=example.com#US-Chicago',
        },
        {
          name: '日本东京 · IPv6 VLESS',
          protocol: 'vless',
          security: 'tls',
          transport: 'ws',
          address: '2001:db8::88',
          port: 8443,
          uri: 'vless://11111111-1111-4111-8111-111111111111@[2001:db8::88]:8443?security=tls#JP-Tokyo',
        },
        {
          name: 'tg',
          protocol: 'mtproto',
          security: 'faketls',
          transport: 'tcp',
          address: '203.0.113.10',
          port: 8444,
          uri: 'tg://proxy?port=8444&secret=ee0123456789abcdef0123456789abcdef7777772e636c6f7564666c6172652e636f6d&server=203.0.113.10',
          targets: ['telegram'],
        },
      ],
      targets: {
        mihomo: 'proxies: []\n',
        v2ray: 'dGVzdA==',
      },
      updated_at: '2026-12-22T00:00:00Z',
    };
    await publicKv.put(`${PUBLIC_KV_KEYS.subPrefix}${token}`, JSON.stringify(snapshot));

    const res = await handleWorkerFetch(
      new Request(`https://sub.example.com/sub/${token}`, {
        headers: {
          Accept: 'text/html,application/xhtml+xml',
          'User-Agent': 'Mozilla/5.0 Chrome/131.0',
        },
      }),
      env,
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('X-Robots-Tag'), 'noindex, nofollow');
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    const html = await res.text();

    // Rich landing page features: theme toggle, expiry countdown, node count fallback, interactive client filter cards
    assert.ok(html.includes('id="theme-toggle"'));
    assert.ok(html.includes('2028-06-15'));
    assert.ok(html.includes('剩余 '));
    assert.ok(html.includes('可用节点列表'));
    assert.ok(html.includes('3 个节点'));
    assert.ok(html.includes('data-client-filter="mihomo"'));
    assert.ok(html.includes('data-client-filter="sing-box"'));
    assert.ok(html.includes('data-client-filter="v2ray"'));
    assert.ok(html.includes('data-client-filter="surge"'));
    assert.ok(html.includes('data-client-filter="loon"'));
    assert.ok(html.includes('data-client-filter="stash"'));
    assert.ok(html.includes('data-client-filter="telegram"'));
    assert.ok(html.includes('applyNodeFilters'));
    assert.ok(html.includes('打开 Telegram'));
    assert.equal(html.includes('一键导入'), false);
    assert.equal(html.includes('复制直链'), false);

    // Concrete nodes_preview rendering (names, badges, IPv4 & bracketed IPv6 endpoints, MTProto, Copy URI & QR modal)
    assert.ok(html.includes('美国芝加哥 · AnyTLS'));
    assert.ok(html.includes('ANYTLS'));
    assert.ok(html.includes('REALITY'));
    assert.ok(html.includes('MTProto'));
    assert.ok(html.includes('Fake-TLS'));
    assert.ok(html.includes('203.0.113.10:443'));
    assert.ok(html.includes('[2001:db8::88]:8443'));
    assert.ok(html.includes('203.0.113.10:8444'));
    assert.ok(html.includes('data-copy="anytls://pass123@203.0.113.10:443?sni=example.com#US-Chicago"'));
    assert.ok(html.includes('data-qr="anytls://pass123@203.0.113.10:443?sni=example.com#US-Chicago"'));
    assert.ok(html.includes('id="qr-modal"'));
    assert.ok(html.includes('makeQrSvg'));

    // Safe clipboard copy with execCommand('copy') fallback
    assert.ok(html.includes("document.execCommand('copy')"));
    assert.ok(html.includes("createElement('textarea')"));

    // Zero external CDN calls
    assert.equal(html.includes('<script src='), false);
    assert.equal(html.includes('<link rel="stylesheet" href='), false);

    // STRICT RED LINE: Read-only — zero token rotation buttons & zero panel callbacks
    assert.equal(html.includes('轮换 Token'), false);
    assert.equal(html.includes('换链接'), false);
    assert.equal(html.includes('fetch('), false);
    assert.equal(html.includes('/api/v1/'), false);
  });
});
