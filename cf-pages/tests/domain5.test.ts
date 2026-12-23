import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { handleEdgeRoute } from '../functions/[[path]]';
import { handleCfsmConfigApi } from '../functions/api/config';
import { handleCfsmHistoryAllApi } from '../functions/api/history/all';
import { handleCfsmServerApi } from '../functions/api/server';
import { handleCfsmServersApi } from '../functions/api/servers';
import { handleCfsmThemeOptionsApi } from '../functions/api/theme_options';
import { handleCfsmWsApi } from '../functions/api/ws';
import { PUBLIC_KV_KEYS, type EdgeEnv } from '../functions/types';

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

describe('Domain 5: CF Pages CFSM Protocol & Dynamic Theme Sync', () => {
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

    const resServer = await handleCfsmServerApi(new Request('https://edge.test/api/server?id=missing'), env);
    assert.equal(resServer.status, 404);

    const resHist = await handleCfsmHistoryAllApi(
      new Request('https://edge.test/api/history/all?id=node-1&hours=24'),
      env,
    );
    assert.equal(resHist.status, 200);

    // Edge WebSocket returns 503 so CFSM themes fall back cleanly to polling
    assert.equal((await handleCfsmWsApi()).status, 503);
    // Edge POST /api/theme_options returns 401 (read-only isolation)
    assert.equal((await handleCfsmThemeOptionsApi()).status, 401);
  });

  it('serves native CFSM /api/config, /api/servers, /api/server, /api/history/all and bundled LuminaPlus ASSETS', async () => {
    const publicKv = new MemoryKV();
    const sshKv = new MemoryKV();
    publicKv.store.set(
      PUBLIC_KV_KEYS.probeMeta,
      JSON.stringify({
        site_title: 'LuminaPlus Edge',
        theme: 'luminaplus',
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
            latency_targets: [{ id: 't1', name: '北京电信', rtt_ms: 48.5, loss_pct: 0, bars_1h: ['ok'] }],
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
            load: [{ ts: new Date().toISOString(), cpu: 25, mem: 50, load: 0.4, net_in_bps: 2048, net_out_bps: 1024 }],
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
            return new Response('<html><head><title>CFSM</title></head><body>LUMINAPLUS_BUNDLED</body></html>', {
              status: 200,
            });
          }
          return new Response('Not Found', { status: 404 });
        },
      },
    };

    const cfgRes = await handleCfsmConfigApi(env);
    const cfg = (await cfgRes.json()) as Record<string, unknown>;
    assert.equal(cfg['custom_ct_name'], '北京电信');
    assert.deepEqual(cfg['theme_options'], { desktopNodeViewMode: 'compact' });

    const srvsRes = await handleCfsmServersApi(env);
    const srvs = (await srvsRes.json()) as {
      servers: Array<Record<string, unknown>>;
      stats: { online: number };
    };
    assert.equal(srvs.servers.length, 1);
    assert.equal(srvs.stats.online, 1);
    assert.equal(srvs.servers[0]?.['ram_total'], 4096);
    assert.equal(srvs.servers[0]?.['ram_used'], 2048);
    assert.equal(srvs.servers[0]?.['ping_ct'], 48.5);

    const oneRes = await handleCfsmServerApi(new Request('https://edge.test/api/server?id=n1'), env);
    assert.equal(oneRes.status, 200);

    const histRes = await handleCfsmHistoryAllApi(
      new Request('https://edge.test/api/history/all?id=n1&hours=24'),
      env,
    );
    assert.equal(histRes.status, 200);
    const histRows = (await histRes.json()) as Array<Record<string, unknown>>;
    assert.equal(histRows.length, 1);

    // >24h history requires auth (401 on public edge)
    const hist401 = await handleCfsmHistoryAllApi(
      new Request('https://edge.test/api/history/all?id=n1&hours=48'),
      env,
    );
    assert.equal(hist401.status, 401);

    const rootRes = await handleEdgeRoute(new Request('https://edge.test/'), env);
    assert.equal(rootRes.status, 200);
    const rootHtml = await rootRes.text();
    assert.ok(rootHtml.includes('LUMINAPLUS_BUNDLED'));
    assert.ok(rootHtml.includes('<title>LuminaPlus Edge</title>'));
  });

  it('dynamically serves and switches custom CFSM themes from PUBLIC_KV without redeploying CF Pages', async () => {
    const publicKv = new MemoryKV();
    const sshKv = new MemoryKV();
    publicKv.store.set(
      PUBLIC_KV_KEYS.probeThemeActive,
      JSON.stringify({
        short: 'emerald',
        files: {
          '/index.html': 'text/html; charset=utf-8',
          '/assets/app.js': 'application/javascript; charset=utf-8',
        },
      }),
    );
    publicKv.store.set(`${PUBLIC_KV_KEYS.probeThemeFilePrefix}emerald:/index.html`, '<html>EMERALD_KV_THEME</html>');
    publicKv.store.set(`${PUBLIC_KV_KEYS.probeThemeFilePrefix}emerald:/assets/app.js`, 'console.log("emerald");');

    const env: EdgeEnv = {
      PUBLIC_KV: publicKv as unknown as KVNamespace,
      SSH_SECRET_KV: sshKv as unknown as KVNamespace,
      ASSETS: {
        fetch: async (input: Request | string) => {
          const u = typeof input === 'string' ? input : input.url;
          if (u.endsWith('/index.html')) {
            return new Response('<html>LUMINAPLUS_DEFAULT</html>', { status: 200 });
          }
          return new Response('Not Found', { status: 404 });
        },
      },
    };

    const htmlRes = await handleEdgeRoute(new Request('https://edge.test/'), env);
    assert.equal(htmlRes.status, 200);
    assert.ok((await htmlRes.text()).includes('EMERALD_KV_THEME'));

    // Login / admin routes MUST remain disabled (404) on CF Pages public probe
    assert.equal((await handleEdgeRoute(new Request('https://edge.test/login'), env)).status, 404);
    assert.equal((await handleEdgeRoute(new Request('https://edge.test/admin'), env)).status, 404);

    const jsRes = await handleEdgeRoute(new Request('https://edge.test/assets/app.js'), env);
    assert.equal(jsRes.status, 200);
    assert.ok((await jsRes.text()).includes('emerald'));

    // Flag & OS icon fallbacks return SVG
    const flagRes = await handleEdgeRoute(new Request('https://edge.test/flags/us.svg'), env);
    assert.equal(flagRes.status, 200);
    assert.ok((flagRes.headers.get('Content-Type') ?? '').includes('image/svg+xml'));

    // Switching back to luminaplus immediately restores bundled LuminaPlus without redeploying
    publicKv.store.set(PUBLIC_KV_KEYS.probeThemeActive, JSON.stringify({ short: 'luminaplus' }));
    const fallbackRes = await handleEdgeRoute(new Request('https://edge.test/'), env);
    assert.equal(fallbackRes.status, 200);
    assert.ok((await fallbackRes.text()).includes('LUMINAPLUS_DEFAULT'));
  });
});
