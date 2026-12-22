import { PUBLIC_KV_KEYS, type EdgeEnv } from '../types';

/**
 * Legacy-compatible read-only public probe API (`/api/public`).
 * Reads strictly from PUBLIC_KV (`probe:meta` + `probe:live`), never touches SSH_SECRET_KV.
 */
function safeParseJson(raw: string | null): unknown {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
}

export async function handlePublicApi(env: EdgeEnv): Promise<Response> {
  const [metaRaw, liveRaw] = await Promise.all([
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
  ]);

  const body = JSON.stringify({
    meta: safeParseJson(metaRaw),
    live: safeParseJson(liveRaw),
  });

  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=15',
    },
  });
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handlePublicApi(context.env);
};
