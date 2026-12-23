import type { EdgeEnv } from '../types';

export async function handleVersionApi(): Promise<Response> {
  return new Response(
    JSON.stringify({
      status: 'success',
      data: {
        version: '2.0.0-m1',
        hash: 'cf-pages-edge',
      },
    }),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'public, max-age=60',
      },
    },
  );
}

export const onRequestGet: PagesFunction<EdgeEnv> = async () => {
  return handleVersionApi();
};
