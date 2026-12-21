import {
  PUBLIC_KV_KEYS,
  type EdgeEnv,
  type SubSnapshotKV,
  type SubscriptionTarget,
} from '../types';

export const ALLOWED_TARGETS: readonly SubscriptionTarget[] = [
  'mihomo',
  'clash',
  'stash',
  'loon',
  'surge',
  'surge-mac',
  'sing-box',
  'v2ray',
];

export function isAllowedTarget(raw: string | null): raw is SubscriptionTarget {
  if (!raw) {
    return false;
  }
  return (ALLOWED_TARGETS as readonly string[]).includes(raw);
}

/**
 * 8-level UA priority detection locked by Spec Section 2.8:
 * loon -> surge-mac -> surge -> stash -> sing-box -> v2ray -> mihomo -> clash
 */
export function detectTargetFromUA(userAgent: string): SubscriptionTarget | null {
  const ua = userAgent.toLowerCase();
  if (ua.includes('loon')) return 'loon';
  if (ua.includes('surge') && ua.includes('mac')) return 'surge-mac';
  if (ua.includes('surge')) return 'surge';
  if (ua.includes('stash')) return 'stash';
  if (
    ua.includes('sing-box') ||
    ua.includes('sfa') ||
    ua.includes('sfi') ||
    ua.includes('sfm') ||
    ua.includes('karing') ||
    ua.includes('hiddify') ||
    ua.includes('nekobox')
  ) {
    return 'sing-box';
  }
  if (
    ua.includes('shadowrocket') ||
    ua.includes('v2ray') ||
    ua.includes('happ') ||
    ua.includes('streisand') ||
    ua.includes('foxray') ||
    ua.includes('v2box')
  ) {
    return 'v2ray';
  }
  if (
    ua.includes('mihomo') ||
    ua.includes('clash.meta') ||
    ua.includes('clash-verge') ||
    ua.includes('flclash') ||
    ua.includes('clashmi') ||
    ua.includes('nyanpasu') ||
    ua.includes('sparkle')
  ) {
    return 'mihomo';
  }
  if (ua.includes('clash')) return 'clash';
  return null;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[idx] ?? 'B'}`;
}

function safeNonNegInt(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    return 0;
  }
  return Math.floor(value);
}

export function buildUserinfoHeader(snapshot: SubSnapshotKV): string {
  if (typeof snapshot.userinfo === 'string' && snapshot.userinfo.trim().length > 0) {
    return snapshot.userinfo.trim();
  }
  const upload = safeNonNegInt(snapshot.upload_bytes);
  const used = safeNonNegInt(snapshot.used_bytes);
  const download =
    typeof snapshot.download_bytes === 'number' && Number.isFinite(snapshot.download_bytes)
      ? safeNonNegInt(snapshot.download_bytes)
      : Math.max(0, used - upload);
  const total = safeNonNegInt(snapshot.quota_bytes);
  let expire = 0;
  if (snapshot.expires_at) {
    const ts = Date.parse(snapshot.expires_at);
    if (!Number.isNaN(ts)) {
      expire = Math.floor(ts / 1000);
    }
  }
  return `upload=${upload}; download=${download}; total=${total}; expire=${expire}`;
}

interface ClientImportDef {
  label: string;
  target: SubscriptionTarget;
  schemePrefix: string;
  desc: string;
}

const SIX_CLIENT_IMPORTS: readonly ClientImportDef[] = [
  {
    label: 'Mihomo / Clash Meta',
    target: 'mihomo',
    schemePrefix: 'clash://install-config?url=',
    desc: 'Clash Verge / FlClash / Mihomo Party',
  },
  {
    label: 'sing-box',
    target: 'sing-box',
    schemePrefix: 'sing-box://import-remote-profile?url=',
    desc: 'SFA / SFI / SFM / Karing / Hiddify',
  },
  {
    label: 'Shadowrocket / V2Ray',
    target: 'v2ray',
    schemePrefix: 'shadowrocket://add/sub://',
    desc: 'Shadowrocket / v2rayN / v2rayNG / Streisand',
  },
  {
    label: 'Surge',
    target: 'surge',
    schemePrefix: 'surge:///install-config?url=',
    desc: 'Surge iOS / macOS',
  },
  {
    label: 'Loon',
    target: 'loon',
    schemePrefix: 'loon://import?sub=',
    desc: 'Loon iOS / tvOS',
  },
  {
    label: 'Stash',
    target: 'stash',
    schemePrefix: 'stash://install-config?url=',
    desc: 'Stash iOS / macOS',
  },
];

/**
 * Renders the strictly read-only browser subscription landing page.
 * Hard red line: ZERO token rotation button, ZERO panel origin callbacks.
 */
export function renderReadOnlySubLandingHtml(snapshot: SubSnapshotKV, baseSubUrl: string): string {
  const safeUser = escapeHtml(snapshot.username || 'Subscriber');
  const safeBaseUrl = escapeHtml(baseSubUrl);
  const quotaBytes = safeNonNegInt(snapshot.quota_bytes);
  const usedBytes = safeNonNegInt(snapshot.used_bytes);
  const nodeCount = safeNonNegInt(snapshot.node_count);
  const quotaText = quotaBytes > 0 ? formatBytes(quotaBytes) : '不限';
  const usedText = formatBytes(usedBytes);
  const pct = quotaBytes > 0 ? Math.min(100, Math.round((usedBytes / quotaBytes) * 100)) : 0;
  const expireText = snapshot.expires_at ? escapeHtml(snapshot.expires_at.slice(0, 10)) : '永久有效';

  const cardsHtml = SIX_CLIENT_IMPORTS.map((client) => {
    const targetUrl = `${baseSubUrl}?target=${client.target}`;
    const encodedTarget = encodeURIComponent(targetUrl);
    const importHref =
      client.target === 'v2ray'
        ? `${client.schemePrefix}${btoa(targetUrl)}`
        : `${client.schemePrefix}${encodedTarget}`;

    return `<div class="client-card">
      <div class="client-head">
        <strong>${escapeHtml(client.label)}</strong>
        <span class="badge">${escapeHtml(client.target)}</span>
      </div>
      <p class="desc">${escapeHtml(client.desc)}</p>
      <div class="actions">
        <a class="btn primary" href="${escapeHtml(importHref)}">一键导入</a>
        <button type="button" class="btn" data-copy="${escapeHtml(targetUrl)}">复制直链</button>
      </div>
    </div>`;
  }).join('\n');

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta name="robots" content="noindex,nofollow" />
  <title>Lite-Plus Next · 只读订阅中心</title>
  <style>
    :root { --bg:#f4f6f9; --card:#fff; --fg:#0f172a; --muted:#64748b; --border:#dde3ee; --primary:#2563eb; --success:#16a34a; }
    @media (prefers-color-scheme: dark) {
      :root { --bg:#0b1120; --card:#111a2e; --fg:#f1f5f9; --muted:#94a3b8; --border:#24324f; --primary:#3b82f6; --success:#22c55e; }
    }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); padding:24px 16px; }
    .wrap { max-width:860px; margin:0 auto; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:20px; margin-bottom:16px; }
    .top { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; }
    .title { font-size:18px; font-weight:700; margin:0; }
    .sub { font-size:12px; color:var(--muted); margin:4px 0 0; }
    .stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-top:16px; }
    .stat { padding:12px; border:1px solid var(--border); border-radius:12px; }
    .stat-label { font-size:11px; color:var(--muted); }
    .stat-val { font-size:18px; font-weight:700; margin-top:4px; font-variant-numeric:tabular-nums; }
    .bar { height:8px; border-radius:999px; background:var(--border); overflow:hidden; margin-top:10px; }
    .bar > span { display:block; height:100%; background:var(--primary); width:${pct}%; }
    .universal { display:flex; gap:8px; margin-top:14px; }
    .universal input { flex:1; padding:10px 12px; border-radius:10px; border:1px solid var(--border); background:var(--bg); color:var(--fg); font-family:ui-monospace,monospace; font-size:12px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; }
    .client-card { border:1px solid var(--border); border-radius:12px; padding:14px; background:var(--card); }
    .client-head { display:flex; justify-content:space-between; align-items:center; gap:8px; font-size:13px; }
    .badge { font-size:11px; padding:2px 8px; border-radius:999px; border:1px solid var(--border); color:var(--muted); font-family:ui-monospace,monospace; }
    .desc { font-size:11px; color:var(--muted); margin:6px 0 12px; }
    .actions { display:flex; gap:8px; }
    .btn { display:inline-flex; align-items:center; justify-content:center; padding:7px 12px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--fg); text-decoration:none; font-size:12px; cursor:pointer; font-weight:500; }
    .btn.primary { background:var(--primary); border-color:var(--primary); color:#fff; }
    .foot { text-align:center; font-size:11px; color:var(--muted); margin-top:12px; }
  </style>
</head>
<body>
  <main class="wrap">
    <section class="card">
      <div class="top">
        <div>
          <h1 class="title">Lite-Plus Next · 个人订阅</h1>
          <p class="sub">用户：${safeUser} · 边缘纯只读分发（支持自动识别客户端 UA）</p>
        </div>
        <span class="badge">Profile-Update-Interval: 24h</span>
      </div>
      <div class="stats">
        <div class="stat"><div class="stat-label">已用流量</div><div class="stat-val">${escapeHtml(usedText)}</div></div>
        <div class="stat"><div class="stat-label">流量上限</div><div class="stat-val">${escapeHtml(quotaText)}</div></div>
        <div class="stat"><div class="stat-label">可用节点数</div><div class="stat-val">${nodeCount}</div></div>
        <div class="stat"><div class="stat-label">到期时间</div><div class="stat-val">${expireText}</div></div>
      </div>
      ${quotaBytes > 0 ? '<div class="bar"><span></span></div>' : ''}
      <div class="universal">
        <input id="universal-url" type="text" readonly value="${safeBaseUrl}" />
        <button type="button" class="btn primary" data-copy="${safeBaseUrl}">复制通用链接</button>
      </div>
    </section>
    <section class="grid">
      ${cardsHtml}
    </section>
    <p class="foot">Edge Read-Only Subscription · 如需重置订阅链接请联系管理员在主控后台操作</p>
  </main>
  <script>
    document.querySelectorAll('[data-copy]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var val = btn.getAttribute('data-copy') || '';
        if (navigator.clipboard && val) {
          navigator.clipboard.writeText(val).then(function () {
            var old = btn.textContent;
            btn.textContent = '已复制';
            setTimeout(function () { btn.textContent = old; }, 1400);
          });
        }
      });
    });
  </script>
</body>
</html>`;
}

export async function handleSubscriptionRequest(
  request: Request,
  env: EdgeEnv,
  token: string,
): Promise<Response> {
  if (!token || token.length < 16 || !/^[A-Za-z0-9_-]+$/.test(token)) {
    return new Response('Not Found', { status: 404 });
  }

  const rawSnapshot = await env.PUBLIC_KV.get(`${PUBLIC_KV_KEYS.subPrefix}${token}`);
  if (!rawSnapshot) {
    return new Response('Not Found', { status: 404 });
  }

  let snapshot: SubSnapshotKV;
  try {
    const parsed = JSON.parse(rawSnapshot) as unknown;
    if (typeof parsed !== 'object' || parsed === null) {
      return new Response('Not Found', { status: 404 });
    }
    snapshot = parsed as SubSnapshotKV;
  } catch {
    return new Response('Not Found', { status: 404 });
  }
  const url = new URL(request.url);
  const queryTarget = url.searchParams.get('target');
  const accept = request.headers.get('Accept') ?? '';
  const ua = request.headers.get('User-Agent') ?? '';

  let target: SubscriptionTarget | null = null;
  if (isAllowedTarget(queryTarget)) {
    target = queryTarget;
  } else {
    target = detectTargetFromUA(ua);
  }

  // Browser landing page (strictly read-only, ZERO rotate button, ZERO panel origin)
  if (!target && accept.includes('text/html')) {
    const cleanBaseUrl = `${url.origin}${url.pathname}`;
    const html = renderReadOnlySubLandingHtml(snapshot, cleanBaseUrl);
    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        Vary: 'User-Agent',
        'X-Robots-Tag': 'noindex, nofollow',
      },
    });
  }

  const resolvedTarget: SubscriptionTarget = target ?? 'v2ray';
  const targets = snapshot.targets ?? {};
  const payload = targets[resolvedTarget] ?? targets['v2ray'] ?? '';

  const headers = new Headers({
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    Vary: 'User-Agent',
    'X-Subscription-Client': resolvedTarget,
    'Profile-Update-Interval': '24',
    'Subscription-Userinfo': buildUserinfoHeader(snapshot),
  });

  if (snapshot.profile_title) {
    const trimmedTitle = snapshot.profile_title.trim();
    if (trimmedTitle.startsWith('base64:')) {
      headers.set('Profile-Title', trimmedTitle);
    } else if (trimmedTitle.length > 0) {
      const utf8 = new TextEncoder().encode(trimmedTitle);
      let bin = '';
      for (let i = 0; i < utf8.length; i += 1) {
        const b = utf8[i];
        if (b !== undefined) bin += String.fromCharCode(b);
      }
      headers.set('Profile-Title', `base64:${btoa(bin)}`);
    }
  }

  return new Response(payload, {
    status: 200,
    headers,
  });
}
