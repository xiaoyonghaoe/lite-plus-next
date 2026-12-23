import { jsonResponse, loadCFSMKVData, resolveSlotsFromKV } from '../../lib/cfsm';
import type { EdgeEnv } from '../../types';

export async function handleCfsmHistoryAllApi(request: Request, env: EdgeEnv): Promise<Response> {
  const url = new URL(request.url);
  const id = (url.searchParams.get('id') || '').trim();
  if (!id) {
    return jsonResponse({ error: 'Missing ID', code: 400 }, 400);
  }
  const rawHours = Number(url.searchParams.get('hours') ?? '24');
  const hours = Number.isFinite(rawHours) && rawHours > 0 ? Math.min(168, rawHours) : 24;
  if (hours > 24) {
    return jsonResponse({ error: 'Unauthorized', code: 401 }, 401);
  }

  const { meta, live, hist } = await loadCFSMKVData(env);
  const slots = resolveSlotsFromKV(meta, live);
  const m = (meta?.nodes ?? []).find((x) => x.uuid === id);
  const nodeHist = hist?.by_node?.[id];
  const memTotalMiB = m?.mem_total_bytes ? Math.round((m.mem_total_bytes / 1048576) * 100) / 100 : 0;
  const diskTotalMiB = m?.disk_total_bytes ? Math.round((m.disk_total_bytes / 1048576) * 100) / 100 : 0;
  const cutoffMs = Date.now() - hours * 3600 * 1000;

  const pingBySlot = new Map<string, Array<{ tsMs: number; rtt: number | null; loss: number }>>();
  for (const pt of nodeHist?.ping ?? []) {
    const slot = slots.targetNameToSlot.get(pt.target);
    const tsMs = Date.parse(pt.ts);
    if (!slot || !Number.isFinite(tsMs)) continue;
    const arr = pingBySlot.get(slot) ?? [];
    arr.push({ tsMs, rtt: pt.loss_pct >= 100 ? null : pt.rtt_ms, loss: pt.loss_pct });
    pingBySlot.set(slot, arr);
  }

  const rows: Array<Record<string, unknown>> = [];
  for (const pt of nodeHist?.load ?? []) {
    const tsMs = Date.parse(pt.ts);
    if (!Number.isFinite(tsMs) || tsMs < cutoffMs) continue;
    const row: Record<string, unknown> = {
      timestamp: tsMs,
      cpu: Math.round(pt.cpu * 100) / 100,
      ram_total: memTotalMiB,
      ram_used: Math.round(((pt.mem / 100) * memTotalMiB) * 100) / 100,
      swap_total: 0,
      swap_used: 0,
      disk_total: diskTotalMiB,
      disk_used: 0,
      load_avg: `${pt.load.toFixed(2)} ${pt.load.toFixed(2)} ${pt.load.toFixed(2)}`,
      net_in_speed: pt.net_in_bps ?? 0,
      net_out_speed: pt.net_out_bps ?? 0,
      processes: 0,
      tcp_conn: 0,
      udp_conn: 0,
    };
    for (const slot of ['ct', 'cu', 'cm', 'bd', 'node_1', 'node_2', 'node_3', 'node_4']) {
      if (!slots.configuredSlots.has(slot)) {
        row[`ping_${slot}`] = false;
        row[`loss_${slot}`] = false;
        continue;
      }
      const list = pingBySlot.get(slot) ?? [];
      let best: { rtt: number | null; loss: number } | null = null;
      let bestDiff = 180_000;
      for (const p of list) {
        const d = Math.abs(p.tsMs - tsMs);
        if (d <= bestDiff) {
          bestDiff = d;
          best = p;
        }
      }
      row[`ping_${slot}`] = best ? best.rtt : null;
      row[`loss_${slot}`] = best ? best.loss : null;
    }
    rows.push(row);
  }

  return jsonResponse(rows);
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleCfsmHistoryAllApi(context.request, context.env);
};
