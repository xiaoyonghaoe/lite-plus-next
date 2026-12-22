import { PUBLIC_KV_KEYS, type EdgeEnv, type ProbeMetaKV } from '../types';

/**
 * Legacy Lite-Theme + Komari-compatible read-only public probe API (`/api/public`).
 * Reads strictly from PUBLIC_KV (`probe:meta` + `probe:live`), never touches SSH_SECRET_KV.
 */
function safeParseJson<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export function buildKomariPublicData(meta: Partial<ProbeMetaKV> | null): Record<string, unknown> {
  return {
    allow_cors: true,
    custom_body: '',
    custom_head: '',
    description: meta?.site_description ?? 'Lite-Plus Next 公开节点状态监控',
    disable_password_login: true,
    oauth_provider: '',
    oauth_enable: false,
    ping_record_preserve_time: 72,
    record_enabled: true,
    record_preserve_time: 72,
    sitename: meta?.site_title ?? 'Lite-Plus Next',
    private_site: false,
    theme: meta?.theme ?? 'default',
    theme_settings: meta?.theme_settings ?? {},
  };
}

export async function handlePublicApi(env: EdgeEnv): Promise<Response> {
  const [metaRaw, liveRaw] = await Promise.all([
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
  ]);

  const meta = safeParseJson<Partial<ProbeMetaKV>>(metaRaw);
  const live = safeParseJson<unknown>(liveRaw);

  const body = JSON.stringify({
    status: 'success',
    message: '',
    data: buildKomariPublicData(meta),
    meta,
    live,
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
