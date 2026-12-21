import { handleSubscriptionRequest } from '../lib/subscription';
import type { EdgeEnv } from '../types';

/**
 * Strictly read-only edge subscription endpoint (`/s/<token>`).
 * NEVER exposes token rotation or panel origin URLs.
 */
export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  const rawParam = context.params['token'];
  const token = Array.isArray(rawParam) ? rawParam[0] : rawParam;
  return handleSubscriptionRequest(context.request, context.env, token ?? '');
};
