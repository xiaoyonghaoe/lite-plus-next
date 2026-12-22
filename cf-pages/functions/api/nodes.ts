import { PUBLIC_KV_KEYS, type EdgeEnv, type ProbeLiveKV, type ProbeMetaKV } from '../types';

/**
 * Legacy Lite-Theme compatible `/api/nodes` read-only endpoint.
 * Strictly reads PUBLIC_KV only.
 */
function safeParse<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function handleNodesApi(env: EdgeEnv): Promise<Response> {
  const [metaRaw, liveRaw] = await Promise.all([
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
  ]);

  const meta = safeParse<Partial<ProbeMetaKV>>(metaRaw);
  const live = safeParse<Partial<ProbeLiveKV>>(liveRaw);
  const liveByUuid = new Map((live?.nodes ?? []).map((n) => [n.uuid, n]));

  const nodes = (meta?.nodes ?? []).map((m) => {
    const l = liveByUuid.get(m.uuid);
    return {
      uuid: m.uuid,
      name: m.name,
      region: m.region,
      os: m.os,
      arch: m.arch,
      cpu_cores: m.cpu_cores,
      mem_total_bytes: m.mem_total_bytes,
      disk_total_bytes: m.disk_total_bytes,
      bandwidth_text: m.bandwidth_text,
      weight: m.weight,
      online: l?.online ?? false,
      last_seen_at: l?.last_seen_at ?? null,
    };
  });

  return new Response(JSON.stringify({ status: 'success', data: nodes }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=15',
    },
  });
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleNodesApi(context.env);
};
