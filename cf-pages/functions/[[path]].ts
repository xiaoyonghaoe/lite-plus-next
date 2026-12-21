import { SSH_SECRET_KV_KEYS, type EdgeEnv } from './types';

/**
 * Dual-page edge isolation router:
 *   - `/` -> strictly public read-only probe wall (ZERO SSH buttons or admin UUID references)
 *   - `/<probe_admin_uuid>` -> hidden admin probe page with server-side 2FA SSH knock UI
 *   - Any unknown single-segment UUID path -> 404 Not Found
 */
export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  const url = new URL(context.request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';

  if (path === '/') {
    const html = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>Lite-Plus Next · Public Probe</title></head><body><main id="public-probe-root" data-mode="public-readonly"></main></body></html>`;
    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  }

  const segment = path.slice(1);
  if (!segment.includes('/')) {
    const expectedUUID = await context.env.SSH_SECRET_KV.get(SSH_SECRET_KV_KEYS.probeAdminUUID);
    if (expectedUUID && expectedUUID.length >= 16 && segment === expectedUUID) {
      const html = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>Lite-Plus Next · Admin Probe</title></head><body><main id="admin-probe-root" data-mode="admin-ssh-2fa"></main></body></html>`;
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
};
