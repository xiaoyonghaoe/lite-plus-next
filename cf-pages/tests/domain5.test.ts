import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { handleNodesApi } from '../functions/api/nodes';
import { handlePublicApi } from '../functions/api/public';
import { handleRecentApi } from '../functions/api/recent';
import { handleRecordsLoadApi } from '../functions/api/records/load';
import { handleRecordsPingApi } from '../functions/api/records/ping';
import { renderProbePageHtml } from '../functions/lib/probeHtml';
import { PUBLIC_KV_KEYS, type EdgeEnv } from '../functions/types';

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
});
