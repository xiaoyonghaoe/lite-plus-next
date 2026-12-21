import { PUBLIC_KV_KEYS, type EdgeEnv, type ProbeLiveKV } from '../types';

/**
 * Legacy Lite-Theme compatible `/api/recent` read-only endpoint.
 * Strictly reads PUBLIC_KV (`probe:live`) only.
 */
export async function handleRecentApi(request: Request, env: EdgeEnv): Promise<Response> {
  const url = new URL(request.url);
  const uuid = url.searchParams.get('uuid');
  const liveRaw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive);
  const live = liveRaw ? (JSON.parse(liveRaw) as Partial<ProbeLiveKV>) : null;
  const nodes = live?.nodes ?? [];
  const filtered = uuid ? nodes.filter((n) => n.uuid === uuid) : nodes;

  return new Response(
    JSON.stringify({
      status: 'success',
      updated_at: live?.updated_at ?? null,
      data: filtered,
    }),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'public, max-age=15',
      },
    },
  );
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleRecentApi(context.request, context.env);
};
