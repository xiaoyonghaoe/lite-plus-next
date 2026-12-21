import { renderProbePageHtml } from './lib/probeHtml';
import { handleSubscriptionRequest } from './lib/subscription';
import {
  PUBLIC_KV_KEYS,
  SSH_SECRET_KV_KEYS,
  type EdgeEnv,
  type ProbeLiveKV,
  type ProbeMetaKV,
  type SSHNodeStatusKV,
} from './types';

function constantTimeMatch(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function handleEdgeRoute(request: Request, env: EdgeEnv): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';

  // 1. Root Public Probe (`/`) — strictly read-only, ZERO SSH controls or admin UUID
  if (path === '/') {
    const metaRaw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta);
    let siteTitle = 'Lite-Plus Next';
    if (metaRaw) {
      try {
        const meta = JSON.parse(metaRaw) as Partial<ProbeMetaKV>;
        if (meta.site_title) siteTitle = meta.site_title;
      } catch {
        // Ignore malformed meta JSON and fall back to default title
      }
    }
    const html = renderProbePageHtml({ mode: 'public', siteTitle });
    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  }

  const segments = path.slice(1).split('/');

  // 2. Configurable subscription prefix `/<sub_path>/<token>`
  const configuredSubPath = (env.SUB_PATH ?? 's').replace(/^\/+|\/+$/g, '');
  if (segments.length === 2 && segments[0] === configuredSubPath && segments[1]) {
    return handleSubscriptionRequest(request, env, segments[1]);
  }

  // 3. Hidden Admin Probe (`/<probe_admin_uuid>`) — strictly verified against SSH_SECRET_KV
  if (segments.length === 1 && segments[0]) {
    const candidate = segments[0];
    const expectedUUID = await env.SSH_SECRET_KV.get(SSH_SECRET_KV_KEYS.probeAdminUUID);
    if (expectedUUID && expectedUUID.length >= 16 && constantTimeMatch(candidate, expectedUUID)) {
      const [metaRaw, liveRaw] = await Promise.all([
        env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
        env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
      ]);
      let siteTitle = 'Lite-Plus Next';
      if (metaRaw) {
        try {
          const meta = JSON.parse(metaRaw) as Partial<ProbeMetaKV>;
          if (meta.site_title) siteTitle = meta.site_title;
        } catch {
          // fallback default
        }
      }

      const initialSshStatuses: Record<string, SSHNodeStatusKV> = {};
      if (liveRaw) {
        try {
          const live = JSON.parse(liveRaw) as Partial<ProbeLiveKV>;
          const uuids = (live.nodes ?? []).map((n) => n.uuid);
          const statusRaws = await Promise.all(
            uuids.map((uuid) => env.SSH_SECRET_KV.get(`${SSH_SECRET_KV_KEYS.statusPrefix}${uuid}`)),
          );
          for (let i = 0; i < uuids.length; i += 1) {
            const uuid = uuids[i];
            const raw = statusRaws[i];
            if (uuid && raw) {
              try {
                initialSshStatuses[uuid] = JSON.parse(raw) as SSHNodeStatusKV;
              } catch {
                // skip malformed status
              }
            }
          }
        } catch {
          // ignore malformed live payload
        }
      }

      const html = renderProbePageHtml({
        mode: 'admin',
        siteTitle,
        initialSshStatuses,
      });
      return new Response(html, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Robots-Tag': 'noindex, nofollow',
        },
      });
    }
  }

  return new Response('Not Found', { status: 404 });
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleEdgeRoute(context.request, context.env);
};
