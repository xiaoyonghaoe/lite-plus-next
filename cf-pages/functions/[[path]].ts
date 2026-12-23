import { renderAdminKnockPageHtml } from './lib/adminKnockHtml';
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

function patchEdgeCFSMHtml(htmlText: string, siteTitle?: string): string {
  let out = htmlText.replace(/\b(src|href)=(["'])\.?\/?assets\//gi, '$1=$2/assets/');
  if (siteTitle) {
    const safeTitle = siteTitle
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
    out = out.replace(/<title>.*?<\/title>/is, `<title>${safeTitle}</title>`);
  }
  // On read-only CF Pages edge probe, disable /admin and /login links cleanly.
  const guardSnippet = `<script>(function(){document.addEventListener('click',function(e){var el=e.target&&e.target.closest?e.target.closest('a[href]'):null;if(!el)return;var href=(el.getAttribute('href')||'').trim();if(href==='/login'||href==='/admin'||href.indexOf('/admin/')===0||href.indexOf('/admin#')===0){e.preventDefault();e.stopPropagation();}},true);})();</script>`;
  return out.includes('</body>') ? out.replace('</body>', `${guardSnippet}</body>`) : `${out}${guardSnippet}`;
}

async function loadActiveKVTheme(env: EdgeEnv): Promise<ProbeThemeActiveKV | null> {
  try {
    const raw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeThemeActive);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<ProbeThemeActiveKV>;
    if (!parsed.short || parsed.short === 'default' || parsed.short === 'luminaplus' || !parsed.files) return null;
    return parsed as ProbeThemeActiveKV;
  } catch {
    return null;
  }
}

async function serveKVThemeFile(
  env: EdgeEnv,
  theme: ProbeThemeActiveKV,
  webPath: string,
  siteTitle?: string,
): Promise<Response | null> {
  const files = theme.files ?? {};
  const contentType = files[webPath];
  if (!contentType) return null;
  const kvKey = `${PUBLIC_KV_KEYS.probeThemeFilePrefix}${theme.short}:${webPath}`;
  const buf = await env.PUBLIC_KV.get(kvKey, 'arrayBuffer');
  if (!buf) return null;
  const isHtml = webPath === '/index.html' || contentType.startsWith('text/html');
  if (isHtml) {
    const htmlText = new TextDecoder().decode(buf);
    return new Response(patchEdgeCFSMHtml(htmlText, siteTitle), {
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

  // 2. Hidden Admin SSH Knock (`/<probe_admin_uuid>`) — strictly verified against SSH_SECRET_KV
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

  // 3. Explicitly block /login and /admin routes on read-only CF Pages edge
  if (path === '/login' || path === '/admin' || path.startsWith('/admin/')) {
    return new Response('Not Found', { status: 404 });
  }

  // 4. Custom CFSM theme dynamically synced to PUBLIC_KV (zero CF Pages redeploy needed!)
  const kvTheme = await loadActiveKVTheme(env);
  if (kvTheme) {
    if (path !== '/' && kvTheme.files?.[rawPath]) {
      const res = await serveKVThemeFile(env, kvTheme, rawPath);
      if (res) return res;
    }
    if (path !== '/' && path !== rawPath && kvTheme.files?.[path]) {
      const res = await serveKVThemeFile(env, kvTheme, path);
      if (res) return res;
    }
    if (path === '/') {
      const metaRaw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta);
      let siteTitle: string | undefined;
      if (metaRaw) {
        try {
          siteTitle = (JSON.parse(metaRaw) as Partial<ProbeMetaKV>).site_title;
        } catch {
          // ignore
        }
      }
      const indexRes = await serveKVThemeFile(env, kvTheme, '/index.html', siteTitle);
      if (indexRes) return indexRes;
    }
  }

  // 5. Statically bundled LuminaPlus CFSM theme (`cf-pages/public/index.html` + `/assets/*`, `/flags/*`, `/os-icons/*`, `/favicon.*`)
  if (path === '/') {
    const metaRaw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta);
    let siteTitle = 'Lite-Plus Next';
    if (metaRaw) {
      try {
        const meta = JSON.parse(metaRaw) as Partial<ProbeMetaKV>;
        if (meta.site_title) siteTitle = meta.site_title;
      } catch {
        // ignore
      }
    }
    if (env.ASSETS) {
      try {
        const assetUrl = new URL('/index.html', url.origin);
        const assetRes = await env.ASSETS.fetch(new Request(assetUrl.toString(), { method: 'GET' }));
        if (assetRes.ok) {
          const text = await assetRes.text();
          return new Response(patchEdgeCFSMHtml(text, siteTitle), {
            status: 200,
            headers: {
              'Content-Type': 'text/html; charset=utf-8',
              'Cache-Control': 'no-store',
            },
          });
        }
      } catch {
        // fall through
      }
    }
    return new Response(
      `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>${siteTitle}</title></head><body><div id="cfsm-probe-root">LuminaPlus static assets missing</div></body></html>`,
      { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } },
    );
  }

  if (
    env.ASSETS &&
    (path.startsWith('/assets/') ||
      path.startsWith('/flags/') ||
      path.startsWith('/os-icons/') ||
      path === '/favicon.ico' ||
      path === '/favicon.svg')
  ) {
    try {
      const assetRes = await env.ASSETS.fetch(request);
      if (assetRes.ok) return assetRes;
    } catch {
      // fall through to SVG fallback
    }
  }

  // 6. Clean SVG fallbacks for rarer flags or missing OS icons
  const flagMatch = path.match(/^\/flags\/([a-z]{2}(?:-[a-z]{2,3})?)\.svg$/i);
  if (flagMatch?.[1]) {
    const cc = flagMatch[1].toUpperCase();
    return new Response(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="4" fill="#334155"/><text x="16" y="15.5" text-anchor="middle" fill="#f8fafc" font-family="sans-serif" font-size="11" font-weight="700">${cc}</text></svg>`,
      { status: 200, headers: { 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=86400' } },
    );
  }
  if (path.startsWith('/os-icons/')) {
    return new Response(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#334155"/><text x="16" y="20" text-anchor="middle" fill="#fff" font-family="sans-serif" font-size="10" font-weight="700">OS</text></svg>`,
      { status: 200, headers: { 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=86400' } },
    );
  }

  return new Response('Not Found', { status: 404 });
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleEdgeRoute(context.request, context.env);
};
