import { jsonResponse } from '../lib/cfsm';
import type { EdgeEnv } from '../types';

/**
 * Stateless Cloudflare Pages Functions cannot hold long-lived Durable Object WebSocket rooms.
 * Per CF-Server-Monitor spec, returning 503 instructs CFSM themes (LuminaPlus, Emerald, Pulse)
 * to fall back cleanly to HTTP polling against `/api/servers` and `/api/server`.
 */
export async function handleCfsmWsApi(): Promise<Response> {
  return jsonResponse({ error: 'WebSocket unavailable on read-only edge', code: 503 }, 503);
}

export const onRequestGet: PagesFunction<EdgeEnv> = async () => {
  return handleCfsmWsApi();
};
