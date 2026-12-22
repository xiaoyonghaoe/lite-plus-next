import type { EdgeEnv } from '../types';

/**
 * Komari theme-compatible read-only `/api/me` endpoint.
 * Public edge always returns an anonymous guest profile (never exposes admin sessions or SSH secrets).
 */
export async function handleMeApi(): Promise<Response> {
  return new Response(
    JSON.stringify({
      logged_in: false,
      sso_id: '',
      sso_type: '',
      username: '',
      uuid: '',
      '2fa_enabled': false,
    }),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    },
  );
}

export const onRequestGet: PagesFunction<EdgeEnv> = async () => {
  return handleMeApi();
};
