/**
 * Online CF-Server-Monitor (CFSM) theme dynamic proxy & Cloudflare Edge Cache layer.
 *
 * Strictly validates `https://github.com/<owner>/<repo>/tree/<ref>[/subpath]` URLs,
 * proxies `index.html` and `/assets/*` from `raw.githubusercontent.com`, and caches
 * them in Cloudflare `caches.default` (24h for 40-char commit SHAs, 1h for branches).
 */

const GITHUB_TREE_RE = /^\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/tree\/([A-Za-z0-9._-]+)(?:\/(.*))?$/;
const COMMIT_SHA_RE = /^[0-9a-fA-F]{40}$/;

const CACHE_TTL_COMMIT_SEC = 86_400; // 24 hours edge cache for pinned commit SHA
const CACHE_TTL_BRANCH_SEC = 3_600; // 1 hour edge cache for moving branch ref

export interface ParsedGitHubThemeURL {
  normalizedUrl: string;
  rawBase: string;
  isCommitSha: boolean;
}

export function parseGitHubThemeTreeUrl(raw?: string | null): ParsedGitHubThemeURL | null {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed || trimmed.includes('..') || trimmed.includes('\\')) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname.toLowerCase() !== 'github.com' ||
    parsed.search ||
    parsed.hash
  ) {
    return null;
  }
  const match = parsed.pathname.match(GITHUB_TREE_RE);
  if (!match || !match[1] || !match[2] || !match[3]) {
    return null;
  }
  const owner = match[1];
  const repo = match[2];
  const ref = match[3];
  const rawSub = (match[4] ?? '').replace(/^\/+|\/+$/g, '');
  if (rawSub.includes('..') || rawSub.includes('\\')) {
    return null;
  }

  let normalizedUrl = `https://github.com/${owner}/${repo}/tree/${ref}`;
  let rawBase = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(ref)}`;
  if (rawSub) {
    normalizedUrl += `/${rawSub}`;
    rawBase += `/${rawSub
      .split('/')
      .filter(Boolean)
      .map((seg) => encodeURIComponent(seg))
      .join('/')}`;
  }

  return {
    normalizedUrl,
    rawBase,
    isCommitSha: COMMIT_SHA_RE.test(ref),
  };
}

export function contentTypeForPath(pathname: string): string {
  const lower = pathname.toLowerCase();
  if (lower.endsWith('.html') || lower.endsWith('.htm')) return 'text/html; charset=utf-8';
  if (lower.endsWith('.js') || lower.endsWith('.mjs')) return 'application/javascript; charset=utf-8';
  if (lower.endsWith('.css')) return 'text/css; charset=utf-8';
  if (lower.endsWith('.json')) return 'application/json; charset=utf-8';
  if (lower.endsWith('.svg')) return 'image/svg+xml';
  if (lower.endsWith('.png')) return 'image/png';
  if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
  if (lower.endsWith('.webp')) return 'image/webp';
  if (lower.endsWith('.gif')) return 'image/gif';
  if (lower.endsWith('.ico')) return 'image/x-icon';
  if (lower.endsWith('.woff2')) return 'font/woff2';
  if (lower.endsWith('.woff')) return 'font/woff';
  if (lower.endsWith('.ttf')) return 'font/ttf';
  if (lower.endsWith('.wasm')) return 'application/wasm';
  return 'application/octet-stream';
}

function sanitizeBgUrl(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || /["'()<>\\\r\n]/.test(trimmed)) return '';
  if (
    trimmed.startsWith('https://') ||
    trimmed.startsWith('http://') ||
    trimmed.startsWith('/') ||
    trimmed.startsWith('data:image/')
  ) {
    return trimmed;
  }
  return '';
}

export function buildCustomBackgroundStyle(themeOptions?: Record<string, unknown> | null): string {
  if (!themeOptions || typeof themeOptions !== 'object') return '';
  const desktopBg = sanitizeBgUrl(themeOptions['custom_bg']);
  const mobileBg = sanitizeBgUrl(themeOptions['custom_bg_mobile']);
  if (!desktopBg && !mobileBg) return '';

  const rules: string[] = [];
  let effectiveMobile = '';
  if (desktopBg) {
    rules.push(
      `body{background-image:url('${desktopBg}') !important;background-size:cover !important;background-attachment:fixed !important;background-position:center !important;background-repeat:no-repeat !important;}`,
    );
    effectiveMobile = desktopBg;
  }
  if (mobileBg) {
    effectiveMobile = mobileBg;
  }
  if (effectiveMobile) {
    rules.push(
      `@media (max-width: 767px){body{position:relative;min-height:100vh;background-image:none !important;background-color:transparent !important;background-attachment:scroll !important;}body::after{content:"";position:fixed;top:0;left:0;width:100%;height:100vh;height:100lvh;pointer-events:none;z-index:-1;background-image:url('${effectiveMobile}') !important;background-size:cover !important;background-position:center !important;background-repeat:no-repeat !important;}}`,
    );
  }
  return `<style id="cfsm-custom-bg">${rules.join('')}</style>`;
}

export function patchEdgeCFSMHtml(
  htmlText: string,
  siteTitle?: string,
  themeOptions?: Record<string, unknown> | null,
): string {
  let out = htmlText.replace(/\b(src|href)=(["'])\.?\/?assets\//gi, '$1=$2/assets/');
  if (siteTitle) {
    const safeTitle = siteTitle
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
    out = out.replace(/<title>.*?<\/title>/is, `<title>${safeTitle}</title>`);
  }
  const headAdditions: string[] = [];
  if (!/rel=["']icon["']/i.test(out)) {
    headAdditions.push(
      '<link rel="icon" type="image/svg+xml" href="/favicon.svg"><link rel="icon" href="/favicon.ico">',
    );
  }
  const bgStyle = buildCustomBackgroundStyle(themeOptions);
  if (bgStyle) {
    headAdditions.push(bgStyle);
  }
  if (headAdditions.length > 0) {
    const headClose = out.toLowerCase().indexOf('</head>');
    if (headClose >= 0) {
      out = `${out.slice(0, headClose)}${headAdditions.join('\n')}\n${out.slice(headClose)}`;
    } else {
      out = `${headAdditions.join('\n')}\n${out}`;
    }
  }
  // On read-only CF Worker edge probe:
  // 1) cleanly neutralize /admin and /login links;
  // 2) append ?v=2 to /flags/*.svg images to automatically bust any stale browser-cached fallback SVGs.
  const guardSnippet = `<script>(function(){document.addEventListener('click',function(e){var el=e.target&&e.target.closest?e.target.closest('a[href]'):null;if(!el)return;var href=(el.getAttribute('href')||'').trim();if(href==='/login'||href==='/admin'||href.indexOf('/admin/')===0||href.indexOf('/admin#')===0){e.preventDefault();e.stopPropagation();}},true);function bump(root){if(!root||!root.querySelectorAll)return;var imgs=root.querySelectorAll('img[src^="/flags/"]');for(var i=0;i<imgs.length;i++){var s=imgs[i].getAttribute('src')||'';if(s.indexOf('?')===-1)imgs[i].setAttribute('src',s+'?v=2');}}bump(document);new MutationObserver(function(ms){for(var i=0;i<ms.length;i++){var nodes=ms[i].addedNodes;for(var j=0;j<nodes.length;j++){var n=nodes[j];if(n&&n.nodeType===1){if(n.tagName==='IMG'){var s=n.getAttribute('src')||'';if(s.indexOf('/flags/')===0&&s.indexOf('?')===-1)n.setAttribute('src',s+'?v=2');}else bump(n);}}}}).observe(document.documentElement,{childList:true,subtree:true});})();</script>`;
  const bodyClose = out.toLowerCase().lastIndexOf('</body>');
  return bodyClose >= 0
    ? `${out.slice(0, bodyClose)}${guardSnippet}${out.slice(bodyClose)}`
    : `${out}${guardSnippet}`;
}

function getEdgeCache(): Cache | null {
  try {
    const g = globalThis as unknown as { caches?: { default?: Cache } };
    return g.caches?.default ?? null;
  } catch {
    return null;
  }
}

async function fetchWithEdgeCache(
  rawUrl: string,
  contentType: string,
  isCommitSha: boolean,
  isHtml: boolean,
  ctx?: ExecutionContext,
): Promise<Response | null> {
  const edgeCache = getEdgeCache();
  const cacheKey = new Request(rawUrl, { method: 'GET' });
  const edgeTtl = isCommitSha ? CACHE_TTL_COMMIT_SEC : CACHE_TTL_BRANCH_SEC;

  if (edgeCache) {
    const cached = await edgeCache.match(cacheKey);
    if (cached) {
      return cached;
    }
  }

  let upstream: Response;
  try {
    upstream = await fetch(rawUrl, {
      method: 'GET',
      headers: { 'User-Agent': 'Lite-Plus-Next-Worker/2.0' },
    });
  } catch {
    return null;
  }

  if (!upstream.ok) {
    return null;
  }

  const body = await upstream.arrayBuffer();
  const headers = new Headers();
  headers.set('Content-Type', contentType);
  headers.set('X-Content-Type-Options', 'nosniff');
  if (isHtml) {
    headers.set('Cache-Control', `public, max-age=${edgeTtl}`);
  } else {
    headers.set(
      'Cache-Control',
      isCommitSha ? 'public, max-age=31536000, immutable' : `public, max-age=${edgeTtl}`,
    );
  }

  const response = new Response(body, { status: 200, headers });
  if (edgeCache) {
    const putPromise = edgeCache.put(cacheKey, response.clone());
    if (ctx) {
      ctx.waitUntil(putPromise);
    } else {
      await putPromise;
    }
  }
  return response;
}

export async function proxyOnlineThemeIndex(
  themeUrl: string,
  siteTitle: string,
  themeOptions?: Record<string, unknown> | null,
  ctx?: ExecutionContext,
): Promise<Response | null> {
  const parsed = parseGitHubThemeTreeUrl(themeUrl);
  if (!parsed) return null;
  const rawRes = await fetchWithEdgeCache(
    `${parsed.rawBase}/index.html`,
    'text/html; charset=utf-8',
    parsed.isCommitSha,
    true,
    ctx,
  );
  if (!rawRes) return null;
  const htmlText = await rawRes.text();
  if (!htmlText.trim()) return null;
  return new Response(patchEdgeCFSMHtml(htmlText, siteTitle, themeOptions), {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
    },
  });
}

export async function proxyOnlineThemeAsset(
  themeUrl: string,
  assetPath: string,
  ctx?: ExecutionContext,
): Promise<Response | null> {
  const parsed = parseGitHubThemeTreeUrl(themeUrl);
  if (!parsed) return null;
  const cleanRel = assetPath.replace(/^\/+/, '');
  if (!cleanRel.startsWith('assets/') || cleanRel.includes('..') || cleanRel.includes('\\')) {
    return null;
  }
  const encodedRel = cleanRel
    .split('/')
    .filter(Boolean)
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  return fetchWithEdgeCache(
    `${parsed.rawBase}/${encodedRel}`,
    contentTypeForPath(cleanRel),
    parsed.isCommitSha,
    false,
    ctx,
  );
}
