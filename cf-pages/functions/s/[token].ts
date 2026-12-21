import {
  PUBLIC_KV_KEYS,
  type EdgeEnv,
  type SubSnapshotKV,
  type SubscriptionTarget,
} from '../types';

const ALLOWED_TARGETS: readonly SubscriptionTarget[] = [
  'mihomo',
  'clash',
  'stash',
  'loon',
  'surge',
  'surge-mac',
  'sing-box',
  'v2ray',
];

function isAllowedTarget(raw: string | null): raw is SubscriptionTarget {
  if (!raw) {
    return false;
  }
  return (ALLOWED_TARGETS as readonly string[]).includes(raw);
}

/**
 * 8-level UA priority detection locked by Spec Section 2.8:
 * loon -> surge-mac -> surge -> stash -> sing-box -> v2ray -> mihomo -> clash
 */
function detectTargetFromUA(userAgent: string): SubscriptionTarget | null {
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

/**
 * Strictly read-only edge subscription endpoint (`/<sub_path>/<token>`).
 * NEVER exposes token rotation or panel origin URLs.
 */
export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  const rawParam = context.params['token'];
  const token = Array.isArray(rawParam) ? rawParam[0] : rawParam;
  if (!token || token.length < 16) {
    return new Response('Not Found', { status: 404 });
  }

  const rawSnapshot = await context.env.PUBLIC_KV.get(`${PUBLIC_KV_KEYS.subPrefix}${token}`);
  if (!rawSnapshot) {
    return new Response('Not Found', { status: 404 });
  }

  const snapshot = JSON.parse(rawSnapshot) as SubSnapshotKV;
  const url = new URL(context.request.url);
  const queryTarget = url.searchParams.get('target');
  const accept = context.request.headers.get('Accept') ?? '';
  const ua = context.request.headers.get('User-Agent') ?? '';

  let target: SubscriptionTarget | null = null;
  if (isAllowedTarget(queryTarget)) {
    target = queryTarget;
  } else {
    target = detectTargetFromUA(ua);
  }

  // Browser landing page (strictly read-only, zero rotate button)
  if (!target && accept.includes('text/html')) {
    const html = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>Subscription</title></head><body><h1>Lite-Plus Next Read-Only Subscription</h1><p>Nodes: ${snapshot.node_count}</p></body></html>`;
    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        Vary: 'User-Agent',
      },
    });
  }

  const resolvedTarget: SubscriptionTarget = target ?? 'v2ray';
  const payload = snapshot.targets[resolvedTarget] ?? snapshot.targets['v2ray'] ?? '';

  return new Response(payload, {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      Vary: 'User-Agent',
      'X-Subscription-Client': resolvedTarget,
      'Profile-Update-Interval': '24',
    },
  });
};
