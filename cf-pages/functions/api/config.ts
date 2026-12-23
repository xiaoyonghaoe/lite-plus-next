import {
  CFSM_LATENCY_WINDOW_HOURS,
  CFSM_LATENCY_WINDOW_POINTS,
  CFSM_LONG_HISTORY_POINTS,
  CFSM_PROTOCOL_VERSION,
  jsonResponse,
  loadCFSMKVData,
  resolveSlotsFromKV,
} from '../lib/cfsm';
import type { EdgeEnv } from '../types';

export async function handleCfsmConfigApi(env: EdgeEnv): Promise<Response> {
  const { meta, live } = await loadCFSMKVData(env);
  const slots = resolveSlotsFromKV(meta, live);
  const themeOptions =
    meta?.theme_options && typeof meta.theme_options === 'object' && !Array.isArray(meta.theme_options)
      ? meta.theme_options
      : meta?.theme_settings && typeof meta.theme_settings === 'object' && !Array.isArray(meta.theme_settings)
        ? meta.theme_settings
        : {};

  return jsonResponse({
    version: CFSM_PROTOCOL_VERSION,
    is_public: true,
    authorization: false,
    turnstile_enabled: false,
    turnstile_login_enabled: false,
    turnstile_site_key: '',
    custom_ct_name: slots.slotNames['ct'],
    custom_cu_name: slots.slotNames['cu'],
    custom_cm_name: slots.slotNames['cm'],
    custom_bd_name: slots.slotNames['bd'],
    node_1_name: slots.slotNames['node_1'],
    node_2_name: slots.slotNames['node_2'],
    node_3_name: slots.slotNames['node_3'],
    node_4_name: slots.slotNames['node_4'],
    site_title: meta?.site_title || 'Lite-Plus Next',
    preferred_theme: 'auto',
    default_language: 'auto',
    theme_options: themeOptions,
    verified: true,
    turnstile_verified: null,
    frontend_ws_timeout_minutes: 0,
    long_history_points: CFSM_LONG_HISTORY_POINTS,
    latency_window: {
      points: CFSM_LATENCY_WINDOW_POINTS,
      hours: CFSM_LATENCY_WINDOW_HOURS,
    },
  });
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleCfsmConfigApi(context.env);
};
