import { jsonResponse } from '../lib/cfsm';
import type { EdgeEnv } from '../types';

/**
 * CF Pages public probe is strictly read-only. Saving theme_options is only allowed on the Panel origin.
 */
export async function handleCfsmThemeOptionsApi(): Promise<Response> {
  return jsonResponse({ error: 'Unauthorized', code: 401 }, 401);
}

export const onRequestPost: PagesFunction<EdgeEnv> = async () => {
  return handleCfsmThemeOptionsApi();
};
