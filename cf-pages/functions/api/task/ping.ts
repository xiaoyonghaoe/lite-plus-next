import { PUBLIC_KV_KEYS, type EdgeEnv, type ProbeLiveKV } from '../../types';

function safeParse<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function stableTaskId(name: string): number {
  let h = 2166136261;
  for (let i = 0; i < name.length; i += 1) {
    h ^= name.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const v = (h >>> 0) & 0x7fffffff;
  return v === 0 ? 1 : v;
}

export async function handlePingTasksApi(env: EdgeEnv): Promise<Response> {
  const liveRaw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive);
  const live = safeParse<Partial<ProbeLiveKV>>(liveRaw);
  const taskMap = new Map<string, { id: number; name: string; interval: number; clients: string[] }>();

  for (const n of live?.nodes ?? []) {
    for (const t of n.latency_targets ?? []) {
      const key = t.id || t.name;
      const existing = taskMap.get(key) ?? {
        id: stableTaskId(key),
        name: t.name,
        interval: 60,
        clients: [],
      };
      if (!existing.clients.includes(n.uuid)) {
        existing.clients.push(n.uuid);
      }
      taskMap.set(key, existing);
    }
  }

  return new Response(
    JSON.stringify({ status: 'success', data: Array.from(taskMap.values()) }),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'public, max-age=30',
      },
    },
  );
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handlePingTasksApi(context.env);
};
