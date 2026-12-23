import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { handleEdgeRoute } from '../functions/[[path]]';
import { handleMeApi } from '../functions/api/me';
import { handleNodesApi } from '../functions/api/nodes';
import { handlePublicApi } from '../functions/api/public';
import { handleRecentApi } from '../functions/api/recent';
import { handleRecentByUuidApi } from '../functions/api/recent/[uuid]';
import { handleRecordsLoadApi } from '../functions/api/records/load';
import { handleRecordsPingApi } from '../functions/api/records/ping';
import { handleRpc2Api } from '../functions/api/rpc2';
import { renderProbePageHtml } from '../functions/lib/probeHtml';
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

describe('Domain 5: CF Pages robustness and probeHtml alignment', () => {
  it('handles corrupt KV JSON gracefully across all 5 Legacy APIs without throwing 500', async () => {
    const publicKv = new MemoryKV();
    const sshKv = new MemoryKV();
    publicKv.store.set(PUBLIC_KV_KEYS.probeMeta, '{bad-json');
    publicKv.store.set(PUBLIC_KV_KEYS.probeLive, '{bad-json');
    publicKv.store.set(PUBLIC_KV_KEYS.probeHistory, '{bad-json');
    const env: EdgeEnv = {
      PUBLIC_KV: publicKv as unknown as KVNamespace,
      SSH_SECRET_KV: sshKv as unknown as KVNamespace,
    };

    const resPublic = await handlePublicApi(env);
    assert.equal(resPublic.status, 200);
    const bodyPublic = (await resPublic.json()) as { meta: unknown; live: unknown };
    assert.equal(bodyPublic.meta, null);
    assert.equal(bodyPublic.live, null);

    const resNodes = await handleNodesApi(env);
    assert.equal(resNodes.status, 200);

    const resRecent = await handleRecentApi(new Request('https://edge.test/api/recent/node-1'), env);
    assert.equal(resRecent.status, 200);

    const resLoad = await handleRecordsLoadApi(
      new Request('https://edge.test/api/records/load?uuid=node-1&hours=24'),
      env,
    );
    assert.equal(resLoad.status, 200);

    const resPing = await handleRecordsPingApi(
      new Request('https://edge.test/api/records/ping?uuid=node-1&hours=24'),
      env,
    );
    assert.equal(resPing.status, 200);
  });

  it('aligns probeHtml layout (toolbar sort/view, region count, gradient SVG, monthly bar)', () => {
    const html = renderProbePageHtml({
      mode: 'public',
      siteTitle: 'Lite-Plus Probe',
    });
    assert.ok(html.includes('id="region-count-label"'), 'expected region-count-label in hero');
    assert.ok(html.includes('id="gradDown"') && html.includes('id="gradUp"'), 'expected SVG area gradients');
    assert.ok(html.includes('id="sort-select"') && html.includes('id="layout-btn"'), 'expected toolbar sort/layout');
    assert.ok(html.includes('本月流量'), 'expected monthly traffic progress row on node card front');
    assert.ok(!html.includes('ssh-knock-btn'), 'public probe page must never render SSH buttons');
  });

  it('serves Komari JSON-RPC 2.0 (/api/rpc2), /api/me, /api/recent/:uuid and theme ASSETS cleanly', async () => {
    const publicKv = new MemoryKV();
    const sshKv = new MemoryKV();
    publicKv.store.set(
      PUBLIC_KV_KEYS.probeMeta,
      JSON.stringify({
        site_title: 'Aperture Demo',
        theme: 'aperture',
        theme_settings: { appearance: 'dark' },
        updated_at: '2026-12-22T10:00:00Z',
        nodes: [
          {
            uuid: 'n1',
            name: 'Tokyo-1',
            region: 'JP',
            os: 'Ubuntu',
            arch: 'amd64',
            cpu_cores: 4,
            mem_total_bytes: 4294967296,
            disk_total_bytes: 85899345920,
            bandwidth_text: '1Gbps',
            weight: 10,
          },
        ],
      }),
    );
    publicKv.store.set(
      PUBLIC_KV_KEYS.probeLive,
      JSON.stringify({
        updated_at: '2026-12-22T10:00:00Z',
        nodes: [
          {
            uuid: 'n1',
            name: 'Tokyo-1',
            region: 'JP',
            os: 'Ubuntu',
            arch: 'amd64',
            online: true,
            last_seen_at: '2026-12-22T10:00:00Z',
            cpu_pct: 25,
            mem_pct: 50,
            swap_pct: 0,
            disk_pct: 20,
            load_1: 0.4,
            net_up_bps: 1024,
            net_down_bps: 2048,
            total_up_bytes: 10000,
            total_down_bytes: 20000,
            month_used_bytes: 30000,
            month_limit_bytes: 1000000,
            latency_targets: [{ id: 't1', name: '北京电信', rtt_ms: 48.5, loss_pct: 0, bars_1h: ['ok'] }],
          },
        ],
      }),
    );

    const env: EdgeEnv = {
      PUBLIC_KV: publicKv as unknown as KVNamespace,
      SSH_SECRET_KV: sshKv as unknown as KVNamespace,
      ASSETS: {
        fetch: async (input: Request | string) => {
          const u = typeof input === 'string' ? input : input.url;
          if (u.endsWith('/index.html')) {
            return new Response('<html>KOMARI_APERTURE_EDGE</html>', { status: 200 });
          }
          return new Response('Not Found', { status: 404 });
        },
      },
    };

    const meRes = await handleMeApi();
    assert.equal(meRes.status, 200);
    const meJson = (await meRes.json()) as { logged_in: boolean };
    assert.equal(meJson.logged_in, false);

    const rpcRes = await handleRpc2Api(
      new Request('https://edge.test/api/rpc2', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify([
          { jsonrpc: '2.0', id: 1, method: 'common:getNodes' },
          { jsonrpc: '2.0', id: 2, method: 'common:getNodesLatestStatus' },
          { jsonrpc: '2.0', id: 3, method: 'common:getPublicInfo' },
        ]),
      }),
      env,
    );
    assert.equal(rpcRes.status, 200);
    const rpcBatch = (await rpcRes.json()) as Array<{ id: number; result: Record<string, unknown> }>;
    assert.equal(rpcBatch.length, 3);
    assert.ok(rpcBatch[0]?.result['n1'], 'expected n1 in common:getNodes');
    assert.ok(rpcBatch[1]?.result['n1'], 'expected n1 in common:getNodesLatestStatus');
    assert.equal(rpcBatch[2]?.result['theme'], 'aperture');

    const recentRes = await handleRecentByUuidApi('n1', env);
    assert.equal(recentRes.status, 200);
    const recentJson = (await recentRes.json()) as { data: unknown[] };
    assert.equal(recentJson.data.length, 1);

    const rootRes = await handleEdgeRoute(new Request('https://edge.test/'), env);
    assert.equal(rootRes.status, 200);
    assert.ok((await rootRes.text()).includes('KOMARI_APERTURE_EDGE'));
  });

  it('dynamically serves and switches Komari themes from PUBLIC_KV without redeploying CF Pages', async () => {
    const publicKv = new MemoryKV();
    const sshKv = new MemoryKV();
    publicKv.store.set(
      PUBLIC_KV_KEYS.probeThemeActive,
      JSON.stringify({
        short: 'aero',
        version: '1.4.5',
        files: {
          '/index.html': 'text/html; charset=utf-8',
          '/assets/app.js': 'application/javascript; charset=utf-8',
        },
      }),
    );
    publicKv.store.set(`${PUBLIC_KV_KEYS.probeThemeFilePrefix}aero:/index.html`, '<html>AERO_KV_THEME</html>');
    publicKv.store.set(`${PUBLIC_KV_KEYS.probeThemeFilePrefix}aero:/assets/app.js`, 'console.log("aero");');

    const env: EdgeEnv = {
      PUBLIC_KV: publicKv as unknown as KVNamespace,
      SSH_SECRET_KV: sshKv as unknown as KVNamespace,
    };

    const htmlRes = await handleEdgeRoute(new Request('https://edge.test/'), env);
    assert.equal(htmlRes.status, 200);
    assert.ok((await htmlRes.text()).includes('AERO_KV_THEME'));

    // Login / admin routes MUST remain disabled (404) on CF Pages public probe even with active KV theme!
    const loginRes = await handleEdgeRoute(new Request('https://edge.test/login'), env);
    assert.equal(loginRes.status, 404);
    const adminRes = await handleEdgeRoute(new Request('https://edge.test/admin'), env);
    assert.equal(adminRes.status, 404);

    const jsRes = await handleEdgeRoute(new Request('https://edge.test/assets/app.js'), env);
    assert.equal(jsRes.status, 200);
    assert.equal(jsRes.headers.get('Content-Type'), 'application/javascript; charset=utf-8');
    assert.ok((await jsRes.text()).includes('aero'));

    // Switching back to default immediately falls back to built-in probeHtml without redeploying!
    publicKv.store.set(PUBLIC_KV_KEYS.probeThemeActive, JSON.stringify({ short: 'default' }));
    const fallbackRes = await handleEdgeRoute(new Request('https://edge.test/'), env);
    assert.equal(fallbackRes.status, 200);
    assert.ok((await fallbackRes.text()).includes('region-count-label'));
  });
});
