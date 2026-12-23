import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { handleCfsmConfigApi } from '../src/api/config';
import { handleCfsmHistoryAllApi } from '../src/api/history';
import { handleCfsmServerApi } from '../src/api/server';
import { handleCfsmServersApi } from '../src/api/servers';
import { handleWorkerFetch } from '../src/index';
import { parseGitHubThemeTreeUrl } from '../src/lib/themeProxy';
import { PUBLIC_KV_KEYS, type EdgeEnv } from '../src/types';

class MemoryKV {
  public readonly store = new Map<string, string>();

  async get(key: string, type?: string): Promise<string | ArrayBuffer | null> {
    const val = this.store.get(key) ?? null;
    if (val === null) return null;
    if (type === 'arrayBuffer') {
      return new TextEncoder().encode(val).buffer as ArrayBuffer;
    }
    return val;
  }

  async put(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }
}

describe('Domain 5: Cloudflare Worker CFSM Protocol & Online Theme Proxy', () => {
  it('validates GitHub tree URLs strictly and detects 40-char commit SHAs', () => {
    const commitUrl =
      'https://github.com/volcano-1025/CFSM-Theme-LuminaPlus/tree/6c9c78e314b887a9b9a1907017594c9c1f601a2c';
    const parsedCommit = parseGitHubThemeTreeUrl(commitUrl);
    assert.ok(parsedCommit);
    assert.equal(parsedCommit.isCommitSha, true);
    assert.equal(
      parsedCommit.rawBase,
      'https://raw.githubusercontent.com/volcano-1025/CFSM-Theme-LuminaPlus/6c9c78e314b887a9b9a1907017594c9c1f601a2c',
    );

    const branchSub = parseGitHubThemeTreeUrl('https://github.com/Author/theme/tree/dist/sub');
    assert.ok(branchSub);
    assert.equal(branchSub.isCommitSha, false);
    assert.equal(branchSub.rawBase, 'https://raw.githubusercontent.com/Author/theme/dist/sub');

    // Reject non-GitHub, query strings, and path traversal
    assert.equal(parseGitHubThemeTreeUrl('https://evil.example.com/a/b/tree/main'), null);
    assert.equal(parseGitHubThemeTreeUrl('https://github.com/a/b/tree/main?x=1'), null);
    assert.equal(parseGitHubThemeTreeUrl('https://github.com/a/b/tree/main/../etc'), null);
  });

  it('handles corrupt KV JSON gracefully across all CFSM APIs without throwing 500', async () => {
    const publicKv = new MemoryKV();
    const sshKv = new MemoryKV();
    publicKv.store.set(PUBLIC_KV_KEYS.probeMeta, '{bad-json');
    publicKv.store.set(PUBLIC_KV_KEYS.probeLive, '{bad-json');
    publicKv.store.set(PUBLIC_KV_KEYS.probeHistory, '{bad-json');
    const env: EdgeEnv = {
      PUBLIC_KV: publicKv as unknown as KVNamespace,
      SSH_SECRET_KV: sshKv as unknown as KVNamespace,
    };

    const resConfig = await handleCfsmConfigApi(env);
    assert.equal(resConfig.status, 200);
    const cfg = (await resConfig.json()) as { is_public: boolean; authorization: boolean };
    assert.equal(cfg.is_public, true);
    assert.equal(cfg.authorization, false);

    const resServers = await handleCfsmServersApi(env);
    assert.equal(resServers.status, 200);
    const srvs = (await resServers.json()) as { servers: unknown[] };
    assert.deepEqual(srvs.servers, []);

    const resServer = await handleCfsmServerApi(
      new Request('https://edge.test/api/server?id=missing'),
      env,
    );
    assert.equal(resServer.status, 404);

    const resHist = await handleCfsmHistoryAllApi(
      new Request('https://edge.test/api/history/all?id=node-1&hours=24'),
      env,
    );
    assert.equal(resHist.status, 200);

    // Edge WebSocket returns 503 so CFSM themes fall back cleanly to polling
    assert.equal(
      (await handleWorkerFetch(new Request('https://edge.test/api/ws'), env)).status,
      503,
    );
    // Edge POST /api/theme_options returns 401 (read-only isolation)
    assert.equal(
      (
        await handleWorkerFetch(
          new Request('https://edge.test/api/theme_options', { method: 'POST' }),
          env,
        )
      ).status,
      401,
    );
  });

  it('serves native CFSM APIs and bundled LuminaPlus ASSETS when theme_url is empty', async () => {
    const publicKv = new MemoryKV();
    const sshKv = new MemoryKV();
    publicKv.store.set(
      PUBLIC_KV_KEYS.probeMeta,
      JSON.stringify({
        site_title: 'LuminaPlus Edge',
        theme: 'luminaplus',
        theme_url: '',
        theme_options: { desktopNodeViewMode: 'compact' },
        updated_at: '2026-12-23T10:00:00Z',
        nodes: [
          {
            uuid: 'n1',
            name: 'Tokyo-1',
            region: 'JP',
            os: 'Debian 12',
            arch: 'amd64',
            cpu_cores: 4,
            mem_total_bytes: 4096 * 1048576,
            disk_total_bytes: 81920 * 1048576,
            bandwidth_text: '1Gbps',
            weight: 10,
            has_ipv4: true,
            has_ipv6: false,
            billing_price: '30.00',
            billing_cycle: 'month',
            currency: '¥',
          },
        ],
      }),
    );
    publicKv.store.set(
      PUBLIC_KV_KEYS.probeLive,
      JSON.stringify({
        updated_at: '2026-12-23T10:00:00Z',
        nodes: [
          {
            uuid: 'n1',
            name: 'Tokyo-1',
            region: 'JP',
            os: 'Debian 12',
            arch: 'amd64',
            online: true,
            last_seen_at: '2026-12-23T10:00:00Z',
            cpu_pct: 25,
            mem_pct: 50,
            mem_used_bytes: 2048 * 1048576,
            swap_pct: 0,
            disk_pct: 20,
            load_1: 0.4,
            net_up_bps: 1024,
            net_down_bps: 2048,
            total_up_bytes: 10000,
            total_down_bytes: 20000,
            month_used_bytes: 30000,
            month_limit_bytes: 1000 * 1024 * 1024 * 1024,
            latency_targets: [
              { id: 't1', name: '北京电信', rtt_ms: 48.5, loss_pct: 0, bars_1h: ['ok'] },
            ],
          },
        ],
      }),
    );
    publicKv.store.set(
      PUBLIC_KV_KEYS.probeHistory,
      JSON.stringify({
        updated_at: '2026-12-23T10:00:00Z',
        aggregate: [],
        by_node: {
          n1: {
            load: [
              {
                ts: new Date().toISOString(),
                cpu: 25,
                mem: 50,
                load: 0.4,
                net_in_bps: 2048,
                net_out_bps: 1024,
              },
            ],
            ping: [{ ts: new Date().toISOString(), target: '北京电信', rtt_ms: 48.5, loss_pct: 0 }],
          },
        },
      }),
    );

    const env: EdgeEnv = {
      PUBLIC_KV: publicKv as unknown as KVNamespace,
      SSH_SECRET_KV: sshKv as unknown as KVNamespace,
      ASSETS: {
        fetch: async (input: Request | string) => {
          const u = typeof input === 'string' ? input : input.url;
          if (u.endsWith('/index.html')) {
            return new Response(
              '<html><head><title>CFSM</title></head><body>LUMINAPLUS_BUNDLED</body></html>',
              { status: 200 },
            );
          }
          return new Response('Not Found', { status: 404 });
        },
      },
    };

    const cfgRes = await handleWorkerFetch(new Request('https://edge.test/api/config'), env);
    const cfg = (await cfgRes.json()) as Record<string, unknown>;
    assert.equal(cfg['custom_ct_name'], '北京电信');
    assert.deepEqual(cfg['theme_options'], { desktopNodeViewMode: 'compact' });

    const srvsRes = await handleWorkerFetch(new Request('https://edge.test/api/servers'), env);
    const srvs = (await srvsRes.json()) as {
      servers: Array<Record<string, unknown>>;
      stats: { online: number };
    };
    assert.equal(srvs.servers.length, 1);
    assert.equal(srvs.stats.online, 1);
    assert.equal(srvs.servers[0]?.['ram_total'], 4096);
    assert.equal(srvs.servers[0]?.['ram_used'], 2048);
    assert.equal(srvs.servers[0]?.['ping_ct'], 48.5);

    const oneRes = await handleWorkerFetch(new Request('https://edge.test/api/server?id=n1'), env);
    assert.equal(oneRes.status, 200);

    const histRes = await handleWorkerFetch(
      new Request('https://edge.test/api/history/all?id=n1&hours=24'),
      env,
    );
    assert.equal(histRes.status, 200);
    const histRows = (await histRes.json()) as Array<Record<string, unknown>>;
    assert.equal(histRows.length, 1);

    // >24h history requires auth (401 on public edge)
    const hist401 = await handleWorkerFetch(
      new Request('https://edge.test/api/history/all?id=n1&hours=48'),
      env,
    );
    assert.equal(hist401.status, 401);

    const rootRes = await handleWorkerFetch(new Request('https://edge.test/'), env);
    assert.equal(rootRes.status, 200);
    const rootHtml = await rootRes.text();
    assert.ok(rootHtml.includes('LUMINAPLUS_BUNDLED'));
    assert.ok(rootHtml.includes('<title>LuminaPlus Edge</title>'));
  });

  it('dynamically proxies online GitHub theme_url and falls back to bundled LuminaPlus on upstream error or clear', async () => {
    const publicKv = new MemoryKV();
    const onlineThemeUrl =
      'https://github.com/demo/emerald/tree/0123456789abcdef0123456789abcdef01234567';
    publicKv.store.set(
      PUBLIC_KV_KEYS.probeMeta,
      JSON.stringify({
        site_title: 'Emerald Edge',
        theme_url: onlineThemeUrl,
        updated_at: '2026-12-23T10:00:00Z',
        nodes: [],
      }),
    );

    const env: EdgeEnv = {
      PUBLIC_KV: publicKv as unknown as KVNamespace,
      ASSETS: {
        fetch: async (input: Request | string) => {
          const u = typeof input === 'string' ? input : input.url;
          if (u.endsWith('/index.html')) {
            return new Response('<html><head><title>Old</title></head><body>LUMINAPLUS_FALLBACK</body></html>', {
              status: 200,
            });
          }
          return new Response('Not Found', { status: 404 });
        },
      },
    };

    const origFetch = globalThis.fetch;
    let upstreamFail = false;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const target = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (upstreamFail) {
        return new Response('Upstream Error', { status: 502 });
      }
      if (
        target ===
        'https://raw.githubusercontent.com/demo/emerald/0123456789abcdef0123456789abcdef01234567/index.html'
      ) {
        return new Response(
          '<!doctype html><html><head><title>Default</title><script src="./assets/em.js"></script></head><body>EMERALD_ONLINE_WORKER</body></html>',
          { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } },
        );
      }
      if (
        target ===
        'https://raw.githubusercontent.com/demo/emerald/0123456789abcdef0123456789abcdef01234567/assets/em.js'
      ) {
        return new Response('console.log("emerald-worker");', {
          status: 200,
          headers: { 'Content-Type': 'application/javascript' },
        });
      }
      return new Response('Not Found', { status: 404 });
    }) as typeof fetch;

    try {
      const htmlRes = await handleWorkerFetch(new Request('https://edge.test/'), env);
      assert.equal(htmlRes.status, 200);
      assert.equal(htmlRes.headers.get('X-Frame-Options'), 'DENY');
      assert.equal(htmlRes.headers.get('X-Content-Type-Options'), 'nosniff');
      const html = await htmlRes.text();
      assert.ok(html.includes('EMERALD_ONLINE_WORKER'));
      assert.ok(html.includes('src="/assets/em.js"'));
      assert.ok(html.includes('<title>Emerald Edge</title>'));

      // Login / admin routes MUST remain disabled (404) on CF Worker public probe
      assert.equal((await handleWorkerFetch(new Request('https://edge.test/login'), env)).status, 404);
      assert.equal((await handleWorkerFetch(new Request('https://edge.test/admin'), env)).status, 404);

      // Asset is proxied with immutable cache header for 40-char commit SHA
      const jsRes = await handleWorkerFetch(new Request('https://edge.test/assets/em.js'), env);
      assert.equal(jsRes.status, 200);
      assert.ok((jsRes.headers.get('Cache-Control') ?? '').includes('immutable'));
      assert.ok((await jsRes.text()).includes('emerald-worker'));

      // Flag & OS icon canonical asset fetch strips ?v=2 cache-buster and serves real bundled SVG
      const envWithCanonicalFlag: EdgeEnv = {
        ...env,
        ASSETS: {
          fetch: async (input: Request | string) => {
            const u = typeof input === 'string' ? input : input.url;
            if (u === 'https://edge.test/flags/us.svg') {
              return new Response('<svg id="flag-icons-us"></svg>', {
                status: 200,
                headers: { 'Content-Type': 'image/svg+xml' },
              });
            }
            return new Response('Not Found', { status: 404 });
          },
        },
      };
      const flagReal = await handleWorkerFetch(
        new Request('https://edge.test/flags/us.svg?v=2', { headers: { 'If-None-Match': '"stale"' } }),
        envWithCanonicalFlag,
      );
      assert.equal(flagReal.status, 200);
      assert.ok((await flagReal.text()).includes('flag-icons-us'));
      assert.equal(flagReal.headers.get('Cache-Control'), 'public, max-age=604800');

      // Custom background photo CSS injection via theme_options.custom_bg
      publicKv.store.set(
        PUBLIC_KV_KEYS.probeMeta,
        JSON.stringify({
          site_title: 'Emerald Edge',
          theme_url: onlineThemeUrl,
          theme_options: { custom_bg: 'https://cdn.example.com/bg.webp' },
          updated_at: '2026-12-23T10:00:30Z',
          nodes: [],
        }),
      );
      const bgHtmlRes = await handleWorkerFetch(new Request('https://edge.test/'), env);
      assert.equal(bgHtmlRes.status, 200);
      const bgHtml = await bgHtmlRes.text();
      assert.ok(bgHtml.includes('https://cdn.example.com/bg.webp'));
      assert.ok(bgHtml.includes('id="cfsm-custom-bg"'));

      // Flag & OS icon fallbacks return SVG when asset truly missing
      const flagRes = await handleWorkerFetch(new Request('https://edge.test/flags/zz.svg'), env);
      assert.equal(flagRes.status, 200);
      assert.ok((flagRes.headers.get('Content-Type') ?? '').includes('image/svg+xml'));

      // Unbound SSH_SECRET_KV returns clean 503 on /api/ssh/knock instead of throwing
      const sshRes = await handleWorkerFetch(
        new Request('https://edge.test/api/ssh/knock', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ node_uuid: 'n1', action: 'open', totp_code: '123456' }),
        }),
        env,
      );
      assert.equal(sshRes.status, 503);

      // Upstream GitHub failure gracefully falls back to bundled LuminaPlus
      upstreamFail = true;
      const fallbackRes = await handleWorkerFetch(new Request('https://edge.test/'), env);
      assert.equal(fallbackRes.status, 200);
      assert.ok((await fallbackRes.text()).includes('LUMINAPLUS_FALLBACK'));

      // Clearing theme_url restores bundled LuminaPlus without redeploying
      upstreamFail = false;
      publicKv.store.set(
        PUBLIC_KV_KEYS.probeMeta,
        JSON.stringify({ site_title: 'Emerald Edge', theme_url: '', updated_at: '2026-12-23T10:01:00Z', nodes: [] }),
      );
      const resetRes = await handleWorkerFetch(new Request('https://edge.test/'), env);
      assert.equal(resetRes.status, 200);
      assert.ok((await resetRes.text()).includes('LUMINAPLUS_FALLBACK'));
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
