import { handleCfsmConfigApi } from './api/config';
import { handleCfsmHistoryAllApi } from './api/history';
import { handleCfsmServerApi } from './api/server';
import { handleCfsmServersApi } from './api/servers';
import { handleSshKnock } from './api/sshKnock';
import { renderAdminKnockPageHtml } from './lib/adminKnockHtml';
import { jsonResponse, safeParseKV } from './lib/cfsm';
import { handleSubscriptionRequest } from './lib/subscription';
import {
  patchEdgeCFSMHtml,
  proxyOnlineThemeAsset,
  proxyOnlineThemeIndex,
} from './lib/themeProxy';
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

function cleanPathSegment(raw?: string | null): string {
  return String(raw ?? '')
    .trim()
    .replace(/^\/+|\/+$/g, '');
}

async function loadProbeMeta(env: EdgeEnv): Promise<Partial<ProbeMetaKV> | null> {
  if (!env.PUBLIC_KV) return null;
  try {
    const raw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta);
    return safeParseKV<Partial<ProbeMetaKV>>(raw);
  } catch {
    return null;
  }
}

export async function handleWorkerFetch(
  request: Request,
  env: EdgeEnv,
  ctx?: ExecutionContext,
): Promise<Response> {
  const url = new URL(request.url);
  const rawPath = url.pathname || '/';
  const path = rawPath.replace(/\/+$/, '') || '/';
  const method = request.method.toUpperCase();

  // ── 1. API Routes ────────────────────────────────────────────────────────
  if (path === '/api/ssh/knock') {
    return handleSshKnock(request, env);
  }

  if (path === '/api/config') {
    if (method !== 'GET') return jsonResponse({ error: 'Method Not Allowed', code: 405 }, 405);
    return handleCfsmConfigApi(env);
  }
  if (path === '/api/servers') {
    if (method !== 'GET') return jsonResponse({ error: 'Method Not Allowed', code: 405 }, 405);
    return handleCfsmServersApi(env);
  }
  if (path === '/api/server') {
    if (method !== 'GET') return jsonResponse({ error: 'Method Not Allowed', code: 405 }, 405);
    return handleCfsmServerApi(request, env);
  }
  if (path === '/api/history/all') {
    if (method !== 'GET') return jsonResponse({ error: 'Method Not Allowed', code: 405 }, 405);
    return handleCfsmHistoryAllApi(request, env);
  }
  if (path === '/api/ws') {
    // Read-only KV Worker edge has no stateful WebSocket hub; CFSM themes gracefully fall back to polling.
    return jsonResponse(
      { error: 'WebSocket streaming is not enabled on read-only Cloudflare Worker edge', code: 503 },
      503,
    );
  }
  if (path === '/api/theme_options') {
    // Public Cloudflare Worker edge is strictly read-only.
    return jsonResponse({ error: 'Unauthorized', code: 401 }, 401);
  }

  if (method !== 'GET' && method !== 'HEAD') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  // ── 2. Block /login & /admin on Public Edge ──────────────────────────────
  if (path === '/login' || path === '/admin' || path.startsWith('/admin/')) {
    return new Response('Not Found', { status: 404 });
  }

  const segments = path === '/' ? [] : path.slice(1).split('/');

  // ── 3. Static Shared Icons & Favicon (from bundled Worker ASSETS) ────────
  if (
    path.startsWith('/flags/') ||
    path.startsWith('/os-icons/') ||
    path === '/favicon.ico' ||
    path === '/favicon.svg'
  ) {
    if (env.ASSETS) {
      try {
        // Fetch clean canonical asset path (strips query cache-busters & conditional headers)
        // so real bundled SVG flags/icons always return 200 OK instead of falling through on 304.
        const canonicalAssetReq = new Request(new URL(path, url.origin).toString(), {
          method: 'GET',
        });
        const assetRes = await env.ASSETS.fetch(canonicalAssetReq);
        if (assetRes.ok) {
          const headers = new Headers(assetRes.headers);
          headers.set('Cache-Control', 'public, max-age=604800');
          return new Response(assetRes.body, {
            status: 200,
            headers,
          });
        }
      } catch {
        // fall through to clean SVG fallbacks
      }
    }
    const flagMatch = path.match(/^\/flags\/([a-z]{2}(?:-[a-z]{2,3})?)\.svg$/i);
    if (flagMatch?.[1]) {
      const cc = flagMatch[1].toUpperCase();
      return new Response(
        `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="4" fill="#334155"/><text x="16" y="15.5" text-anchor="middle" fill="#f8fafc" font-family="sans-serif" font-size="11" font-weight="700">${cc}</text></svg>`,
        {
          status: 200,
          headers: {
            'Content-Type': 'image/svg+xml; charset=utf-8',
            'Cache-Control': 'no-store',
          },
        },
      );
    }
    if (path.startsWith('/os-icons/')) {
      return new Response(
        `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#334155"/><text x="16" y="20" text-anchor="middle" fill="#fff" font-family="sans-serif" font-size="10" font-weight="700">OS</text></svg>`,
        {
          status: 200,
          headers: {
            'Content-Type': 'image/svg+xml; charset=utf-8',
            'Cache-Control': 'no-store',
          },
        },
      );
    }
    return new Response('Not Found', { status: 404 });
  }

  // Load probe:meta once for dynamic sub_path, site_title, theme_options, and online theme_url.
  const meta = await loadProbeMeta(env);
  const siteTitle = meta?.site_title || 'Lite-Plus Next';
  const onlineThemeUrl = (meta?.theme_url ?? '').trim();
  const themeOptions =
    meta?.theme_options && typeof meta.theme_options === 'object' && !Array.isArray(meta.theme_options)
      ? meta.theme_options
      : meta?.theme_settings && typeof meta.theme_settings === 'object' && !Array.isArray(meta.theme_settings)
        ? meta.theme_settings
        : null;

  // ── 4. Dynamic Subscription Prefix `/<sub_path>/<token>` ─────────────────
  // Reads sub_path automatically from probe:meta.sub_path (synced by Panel), falling back to env.SUB_PATH || 's'.
  if (segments.length === 2 && segments[0] && segments[1]) {
    const metaSubPath = cleanPathSegment(meta?.sub_path);
    const envSubPath = cleanPathSegment(env.SUB_PATH);
    const allowedSubPaths = new Set<string>();
    if (metaSubPath) allowedSubPaths.add(metaSubPath);
    if (envSubPath) allowedSubPaths.add(envSubPath);
    if (allowedSubPaths.size === 0) allowedSubPaths.add('s');

    if (allowedSubPaths.has(segments[0])) {
      return handleSubscriptionRequest(request, env, segments[1]);
    }
  }

  // ── 5. Hidden Admin SSH Knock `/<probe_admin_uuid>` (isolated SSH_SECRET_KV) ─
  if (segments.length === 1 && segments[0] && env.SSH_SECRET_KV) {
    const candidate = segments[0];
    const expectedUUID = await env.SSH_SECRET_KV.get(SSH_SECRET_KV_KEYS.probeAdminUUID);
    if (expectedUUID && expectedUUID.length >= 16 && constantTimeMatch(candidate, expectedUUID)) {
      const liveRaw = env.PUBLIC_KV ? await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive) : null;
      const initialSshStatuses: Record<string, SSHNodeStatusKV> = {};
      if (liveRaw) {
        try {
          const live = JSON.parse(liveRaw) as Partial<ProbeLiveKV>;
          const uuids = (live.nodes ?? []).map((n) => n.uuid);
          const statusRaws = await Promise.all(
            uuids.map((uuid) =>
              env.SSH_SECRET_KV!.get(`${SSH_SECRET_KV_KEYS.statusPrefix}${uuid}`),
            ),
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

      const html = renderAdminKnockPageHtml({ siteTitle, initialSshStatuses });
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

  // ── 6. Public Probe Root `/` (Online theme_url proxy + Edge Cache -> LuminaPlus fallback) ─
  if (path === '/') {
    if (onlineThemeUrl) {
      const proxied = await proxyOnlineThemeIndex(onlineThemeUrl, siteTitle, themeOptions, ctx);
      if (proxied) return proxied;
    }

    if (env.ASSETS) {
      try {
        const assetUrl = new URL('/index.html', url.origin);
        const assetRes = await env.ASSETS.fetch(new Request(assetUrl.toString(), { method: 'GET' }));
        if (assetRes.ok) {
          const text = await assetRes.text();
          return new Response(patchEdgeCFSMHtml(text, siteTitle, themeOptions), {
            status: 200,
            headers: {
              'Content-Type': 'text/html; charset=utf-8',
              'Cache-Control': 'no-store',
              'X-Content-Type-Options': 'nosniff',
            },
          });
        }
      } catch {
        // fall through
      }
    }
    return new Response(
      `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>${siteTitle}</title></head><body><div id="cfsm-probe-root">LuminaPlus static assets missing</div></body></html>`,
      {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      },
    );
  }

  // ── 7. Theme `/assets/*` (Online theme_url proxy + Edge Cache -> LuminaPlus ASSETS fallback) ─
  if (path.startsWith('/assets/')) {
    if (onlineThemeUrl) {
      const proxiedAsset = await proxyOnlineThemeAsset(onlineThemeUrl, rawPath, ctx);
      if (proxiedAsset) return proxiedAsset;
    }
    if (env.ASSETS) {
      try {
        const assetRes = await env.ASSETS.fetch(request);
        if (assetRes.ok || assetRes.status === 304) return assetRes;
      } catch {
        // fall through to 404
      }
    }
  }

  return new Response('Not Found', { status: 404 });
}

export default {
  async fetch(request: Request, env: EdgeEnv, ctx: ExecutionContext): Promise<Response> {
    return handleWorkerFetch(request, env, ctx);
  },
};
