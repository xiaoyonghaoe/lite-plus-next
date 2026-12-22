import { PUBLIC_KV_KEYS, type EdgeEnv, type ProbeHistoryKV } from '../../types';

/**
 * Legacy Lite-Theme compatible `/api/records/load` read-only endpoint.
 * Strictly reads PUBLIC_KV (`probe:history`) only.
 */
function safeParseHistory(raw: string | null): Partial<ProbeHistoryKV> | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as Partial<ProbeHistoryKV>;
  } catch {
    return null;
  }
}

export async function handleRecordsLoadApi(request: Request, env: EdgeEnv): Promise<Response> {
  const url = new URL(request.url);
  const uuid = url.searchParams.get('uuid');
  const historyRaw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeHistory);
  const history = safeParseHistory(historyRaw);

  const records = uuid ? (history?.by_node?.[uuid]?.load ?? []) : [];

  return new Response(
    JSON.stringify({
      status: 'success',
      updated_at: history?.updated_at ?? null,
      aggregate: history?.aggregate ?? [],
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
  return handleRecordsLoadApi(context.request, context.env);
};
