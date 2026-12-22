import {
  PUBLIC_KV_KEYS,
  type EdgeEnv,
  type ProbeHistoryKV,
  type ProbeLiveKV,
  type ProbeMetaKV,
} from '../../types';

function safeParse<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

/**
 * Komari theme-compatible `/api/recent/:uuid` endpoint used by InstancePage detail sparklines.
 * Strictly reads PUBLIC_KV only.
 */
export async function handleRecentByUuidApi(uuid: string, env: EdgeEnv): Promise<Response> {
  const [liveRaw, metaRaw, histRaw] = await Promise.all([
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeHistory),
  ]);
  const live = safeParse<Partial<ProbeLiveKV>>(liveRaw);
  const meta = safeParse<Partial<ProbeMetaKV>>(metaRaw);
  const hist = safeParse<Partial<ProbeHistoryKV>>(histRaw);

  const nodeMeta = (meta?.nodes ?? []).find((m) => m.uuid === uuid);
  const nodeLive = (live?.nodes ?? []).find((n) => n.uuid === uuid);
  const memTotal = nodeMeta?.mem_total_bytes ?? 0;
  const diskTotal = nodeMeta?.disk_total_bytes ?? 0;

  const points = (hist?.by_node?.[uuid]?.load ?? []).map((pt) => ({
    cpu: { usage: pt.cpu },
    ram: { used: Math.round((pt.mem / 100) * memTotal), total: memTotal },
    swap: { used: 0, total: 0 },
    load: { load1: pt.load, load5: pt.load, load15: pt.load },
    disk: { used: 0, total: diskTotal },
    network: { up: 0, down: 0, totalUp: 0, totalDown: 0 },
    connections: { tcp: 0, udp: 0 },
    uptime: 0,
    process: 0,
    updated_at: pt.ts,
  }));

  if (nodeLive) {
    points.push({
      cpu: { usage: nodeLive.cpu_pct },
      ram: { used: Math.round((nodeLive.mem_pct / 100) * memTotal), total: memTotal },
      swap: { used: 0, total: 0 },
      load: { load1: nodeLive.load_1, load5: nodeLive.load_1, load15: nodeLive.load_1 },
      disk: { used: Math.round((nodeLive.disk_pct / 100) * diskTotal), total: diskTotal },
      network: {
        up: nodeLive.net_up_bps,
        down: nodeLive.net_down_bps,
        totalUp: nodeLive.total_up_bytes,
        totalDown: nodeLive.total_down_bytes,
      },
      connections: { tcp: 0, udp: 0 },
      uptime: 0,
      process: 0,
      updated_at: nodeLive.last_seen_at || live?.updated_at || '',
    });
  }

  return new Response(JSON.stringify({ status: 'success', data: points }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=15',
    },
  });
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  const uuid = String(context.params.uuid ?? '').trim();
  return handleRecentByUuidApi(uuid, context.env);
};
