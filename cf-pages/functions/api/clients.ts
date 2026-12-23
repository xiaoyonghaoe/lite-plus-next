import { PUBLIC_KV_KEYS, type EdgeEnv, type ProbeLiveKV, type ProbeMetaKV } from '../types';

function safeParse<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function handleClientsApi(env: EdgeEnv): Promise<Response> {
  const [metaRaw, liveRaw] = await Promise.all([
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
  ]);
  const meta = safeParse<Partial<ProbeMetaKV>>(metaRaw);
  const live = safeParse<Partial<ProbeLiveKV>>(liveRaw);
  const metaMap = new Map((meta?.nodes ?? []).map((m) => [m.uuid, m]));

  const online: string[] = [];
  const data: Record<string, unknown> = {};
  for (const n of live?.nodes ?? []) {
    if (n.online) online.push(n.uuid);
    const m = metaMap.get(n.uuid);
    const memTotal = m?.mem_total_bytes ?? 0;
    const diskTotal = m?.disk_total_bytes ?? 0;
    data[n.uuid] = {
      updated_at: n.last_seen_at || live?.updated_at || '',
      cpu: { usage: n.cpu_pct },
      ram: { used: Math.round((n.mem_pct / 100) * memTotal), total: memTotal },
      swap: { used: 0, total: 0 },
      load: { load1: n.load_1, load5: n.load_1, load15: n.load_1 },
      disk: { used: Math.round((n.disk_pct / 100) * diskTotal), total: diskTotal },
      network: {
        up: n.net_up_bps,
        down: n.net_down_bps,
        totalUp: n.total_up_bytes,
        totalDown: n.total_down_bytes,
      },
      connections: { tcp: 0, udp: 0 },
      uptime: 0,
      process: 0,
      message: '',
    };
  }

  return new Response(JSON.stringify({ status: 'success', data: { online, data } }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleClientsApi(context.env);
};
