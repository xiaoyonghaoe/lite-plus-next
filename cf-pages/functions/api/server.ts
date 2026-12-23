import {
  buildCFSMServerFromKV,
  CFSM_LONG_HISTORY_POINTS,
  jsonResponse,
  loadCFSMKVData,
  resolveSlotsFromKV,
} from '../lib/cfsm';
import type { EdgeEnv } from '../types';

export async function handleCfsmServerApi(request: Request, env: EdgeEnv): Promise<Response> {
  const url = new URL(request.url);
  const id = (url.searchParams.get('id') || '').trim();
  if (!id) {
    return jsonResponse({ error: 'Missing ID', code: 400 }, 400);
  }
  const { meta, live, hist } = await loadCFSMKVData(env);
  const m = (meta?.nodes ?? []).find((x) => x.uuid === id);
  const l = (live?.nodes ?? []).find((x) => x.uuid === id);
  if (!m && !l) {
    return jsonResponse({ error: 'Server not found', code: 404 }, 404);
  }
  const slots = resolveSlotsFromKV(meta, live);
  const updatedAt = live?.updated_at || meta?.updated_at || new Date().toISOString();
  const obj = buildCFSMServerFromKV(m, l, hist, slots, updatedAt, false);
  obj['latestReportUpdates'] = [];
  obj['sysConfig'] = { long_history_points: CFSM_LONG_HISTORY_POINTS };
  return jsonResponse(obj);
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleCfsmServerApi(context.request, context.env);
};
