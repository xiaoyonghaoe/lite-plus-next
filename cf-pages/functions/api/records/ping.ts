import { PUBLIC_KV_KEYS, type EdgeEnv, type ProbeHistoryKV } from '../../types';

/**
 * Legacy Lite-Theme compatible `/api/records/ping` read-only endpoint.
 * Strictly reads PUBLIC_KV (`probe:history`) only.
 */
export async function handleRecordsPingApi(request: Request, env: EdgeEnv): Promise<Response> {
  const url = new URL(request.url);
  const uuid = url.searchParams.get('uuid');
  const historyRaw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeHistory);
  const history = historyRaw ? (JSON.parse(historyRaw) as Partial<ProbeHistoryKV>) : null;

  const records = uuid ? (history?.by_node?.[uuid]?.ping ?? []) : [];

  return new Response(
    JSON.stringify({
      status: 'success',
      updated_at: history?.updated_at ?? null,
      data: records,
    }),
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
  return handleRecordsPingApi(context.request, context.env);
};
