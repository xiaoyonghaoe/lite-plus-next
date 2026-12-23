import { renderProbePageHtml } from './lib/probeHtml';
import { handleSubscriptionRequest } from './lib/subscription';
import {
  PUBLIC_KV_KEYS,
  SSH_SECRET_KV_KEYS,
  type EdgeEnv,
  type ProbeLiveKV,
  type ProbeMetaKV,
  type ProbeThemeActiveKV,
  type SSHNodeStatusKV,
} from './types';

async function loadActiveKVTheme(env: EdgeEnv): Promise<ProbeThemeActiveKV | null> {
  try {
    const raw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeThemeActive);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<ProbeThemeActiveKV>;
    if (!parsed.short || parsed.short === 'default' || !parsed.files) return null;
    return parsed as ProbeThemeActiveKV;
  } catch {
    return null;
  }
}

async function serveKVThemeFile(
  env: EdgeEnv,
  theme: ProbeThemeActiveKV,
  webPath: string,
): Promise<Response | null> {
  const files = theme.files ?? {};
  const contentType = files[webPath];
  if (!contentType) return null;
  const kvKey = `${PUBLIC_KV_KEYS.probeThemeFilePrefix}${theme.short}:${webPath}`;
  const buf = await env.PUBLIC_KV.get(kvKey, 'arrayBuffer');
  if (!buf) return null;
  const isHtml = webPath === '/index.html' || contentType.startsWith('text/html');
  if (isHtml) {
    // On CF Pages public probe, admin/panel login MUST remain disabled (read-only edge isolation).
    const htmlText = new TextDecoder().decode(buf);
    const guardSnippet = `<script>(function(){function isLoginLabel(s){if(!s)return false;var t=String(s).trim().toLowerCase();return /^(登录|登入|管理后台|进入后台|后台管理|后台|控制台|login|log in|sign in|admin|dashboard)$/.test(t);}document.addEventListener('click',function(e){var el=e.target&&e.target.closest?e.target.closest('a[href],button'):null;if(!el)return;var href=(el.getAttribute('href')||'').trim();if(href==='/login'||href==='/admin'||href.indexOf('/admin/')===0){e.preventDefault();e.stopPropagation();return;}if(el.tagName==='BUTTON'&&(isLoginLabel(el.getAttribute('aria-label'))||isLoginLabel(el.getAttribute('title'))||isLoginLabel(el.textContent))){e.preventDefault();e.stopPropagation();}},true);})();</script>`;
    const patched = htmlText.includes('</body>')
      ? htmlText.replace('</body>', `${guardSnippet}</body>`)
      : `${htmlText}${guardSnippet}`;
    return new Response(patched, {
      status: 200,
      headers: {
        'Content-Type': contentType,
        'Cache-Control': 'no-store',
      },
    });
  }
  return new Response(buf, {
    status: 200,
    headers: {
      'Content-Type': contentType,
      'Cache-Control': 'public, max-age=86400',
    },
  });
}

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
  const rawPath = url.pathname || '/';
  const path = rawPath.replace(/\/+$/, '') || '/';
  const segments = path === '/' ? [] : path.slice(1).split('/');

  // 1. Configurable subscription prefix `/<sub_path>/<token>`
  const configuredSubPath = (env.SUB_PATH ?? 's').replace(/^\/+|\/+$/g, '');
  if (segments.length === 2 && segments[0] === configuredSubPath && segments[1]) {
    return handleSubscriptionRequest(request, env, segments[1]);
  }

  // 2. Hidden Admin Probe (`/<probe_admin_uuid>`) — strictly verified against SSH_SECRET_KV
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

  // 3. Dynamically synced Komari theme served directly from PUBLIC_KV (supports live theme switching with zero CF redeploy!)
  // Explicitly block /login and /admin routes on CF Pages so edge probe login is completely non-functional.
  if (path === '/login' || path === '/admin' || path.startsWith('/admin/')) {
    return new Response('Not Found', { status: 404 });
  }
  const kvTheme = await loadActiveKVTheme(env);
  if (kvTheme) {
    // Exact asset match (e.g. /assets/index.js, /_next/..., /favicon.ico, /logo.png)
    if (path !== '/' && kvTheme.files?.[rawPath]) {
      const res = await serveKVThemeFile(env, kvTheme, rawPath);
      if (res) return res;
    }
    if (path !== '/' && path !== rawPath && kvTheme.files?.[path]) {
      const res = await serveKVThemeFile(env, kvTheme, path);
      if (res) return res;
    }
    // Root `/` or Komari SPA route (`/instance/<uuid>`, etc., excluding `/api/*` and missing static files with extensions)
    const lastSeg = segments[segments.length - 1] ?? '';
    const hasFileExt = lastSeg.includes('.');
    if (path === '/' || path.startsWith('/instance/') || (!path.startsWith('/api/') && !hasFileExt)) {
      const indexRes = await serveKVThemeFile(env, kvTheme, '/index.html');
      if (indexRes) return indexRes;
    }
  }

  // 4. Root Public Probe (`/`) or Komari theme SPA `/instance/<uuid>` — strictly read-only, ZERO SSH controls or admin UUID
  if (path === '/' || path.startsWith('/instance/')) {
    // If a Komari theme dist/ was statically bundled into CF Pages assets, serve its index.html directly.
    if (env.ASSETS) {
      try {
        const assetUrl = new URL('/index.html', url.origin);
        const assetRes = await env.ASSETS.fetch(new Request(assetUrl.toString(), { method: 'GET' }));
        if (assetRes.ok) {
          return assetRes;
        }
      } catch {
        // Fall back to built-in probeHtml renderer
      }
    }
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
  }

  // 5. Static assets belonging to a statically bundled Komari theme (e.g. /_next/*, /assets/*, /favicon.ico)
  if (
    env.ASSETS &&
    (path.startsWith('/_next/') ||
      path.startsWith('/assets/') ||
      path.startsWith('/themes/') ||
      path === '/favicon.ico' ||
      path === '/favicon.svg')
  ) {
    try {
      const assetRes = await env.ASSETS.fetch(request);
      if (assetRes.ok) {
        return assetRes;
      }
    } catch {
      // fall through to built-in SVG fallbacks or 404
    }
  }

  // 6. Built-in Komari compatibility SVG fallbacks for OS logos, flags, and favicon
  if (path === '/favicon.ico' || path === '/favicon.svg') {
    return new Response(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#3b82f6"/><stop offset="100%" stop-color="#4f46e5"/></linearGradient></defs><rect width="64" height="64" rx="16" fill="url(#g)"/><path d="M12 36h10l5-15 8 24 6-14 4 5h7" fill="none" stroke="#fff" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="52" cy="36" r="3" fill="#93c5fd"/></svg>`,
      { status: 200, headers: { 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=86400' } },
    );
  }
  if (path.startsWith('/assets/logo/')) {
    const label = path.toLowerCase().includes('debian')
      ? 'DEB'
      : path.toLowerCase().includes('ubuntu')
        ? 'UBU'
        : path.toLowerCase().includes('windows')
          ? 'WIN'
          : path.toLowerCase().includes('macos')
            ? 'MAC'
            : 'LNX';
    return new Response(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#334155"/><text x="16" y="20" text-anchor="middle" fill="#fff" font-family="sans-serif" font-size="10" font-weight="700">${label}</text></svg>`,
      { status: 200, headers: { 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=86400' } },
    );
  }
  const flagMatch = path.match(/^\/images\/flags\/([A-Za-z]{2})\.svg$/);
  if (flagMatch?.[1]) {
    const cc = flagMatch[1].toUpperCase();
    return new Response(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="4" fill="#334155"/><text x="16" y="15.5" text-anchor="middle" fill="#f8fafc" font-family="sans-serif" font-size="11" font-weight="700">${cc}</text></svg>`,
      { status: 200, headers: { 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=86400' } },
    );
  }

  return new Response('Not Found', { status: 404 });
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleEdgeRoute(context.request, context.env);
};
