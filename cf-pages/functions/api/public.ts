import { PUBLIC_KV_KEYS, type EdgeEnv } from '../types';

/**
 * Legacy-compatible read-only public probe API (`/api/public`).
 * Reads strictly from PUBLIC_KV (`probe:meta` + `probe:live`), never touches SSH_SECRET_KV.
 */
export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  const [metaRaw, liveRaw] = await Promise.all([
    context.env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
    context.env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
  ]);

  const body = JSON.stringify({
    meta: metaRaw ? (JSON.parse(metaRaw) as unknown) : null,
    live: liveRaw ? (JSON.parse(liveRaw) as unknown) : null,
  });

  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=15',
    },
  });
};
