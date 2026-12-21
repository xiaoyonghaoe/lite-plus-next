import { handleSubscriptionRequest } from '../lib/subscription';
import type { EdgeEnv } from '../types';

export async function handleDefaultSubPath(
  request: Request,
  env: EdgeEnv,
  token: string,
): Promise<Response> {
  const configuredSubPath = (env.SUB_PATH ?? 's').replace(/^\/+|\/+$/g, '');
  if (configuredSubPath !== 's') {
    return new Response('Not Found', { status: 404 });
  }
  return handleSubscriptionRequest(request, env, token);
}

/**
 * Strictly read-only edge subscription endpoint (`/s/<token>`).
 * Enforces `SUB_PATH === 's'` so custom `SUB_PATH` hides `/s/` with 404.
 * NEVER exposes token rotation or panel origin URLs.
 */
export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  const rawParam = context.params['token'];
  const token = Array.isArray(rawParam) ? rawParam[0] : rawParam;
  return handleDefaultSubPath(context.request, context.env, token ?? '');
};
