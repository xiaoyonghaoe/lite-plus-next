import {
  buildCFSMServerFromKV,
  CFSM_LATENCY_WINDOW_HOURS,
  CFSM_LATENCY_WINDOW_POINTS,
  jsonResponse,
  loadCFSMKVData,
  resolveSlotsFromKV,
} from '../lib/cfsm';
import type { EdgeEnv } from '../types';

export async function handleCfsmServersApi(env: EdgeEnv): Promise<Response> {
  const { meta, live, hist } = await loadCFSMKVData(env);
  const slots = resolveSlotsFromKV(meta, live);
  const showThreeNet = slots.configuredSlots.size > 0;
  const updatedAt = live?.updated_at || meta?.updated_at || new Date().toISOString();

  const liveMap = new Map((live?.nodes ?? []).map((n) => [n.uuid, n]));
  const metaNodes = meta?.nodes ?? [];
  const seen = new Set<string>();
  const servers: Array<Record<string, unknown>> = [];

  let online = 0;
  let globalSpeedIn = 0;
  let globalSpeedOut = 0;
  let globalNetRx = 0;
  let globalNetTx = 0;
  const regionStats: Record<string, number> = {};

  const pushServer = (obj: Record<string, unknown>) => {
    servers.push(obj);
    if (obj['is_online']) {
      online += 1;
      globalSpeedIn += Number(obj['net_in_speed'] ?? 0);
      globalSpeedOut += Number(obj['net_out_speed'] ?? 0);
    }
    globalNetRx += Number(obj['net_rx'] ?? 0);
    globalNetTx += Number(obj['net_tx'] ?? 0);
    const region = String(obj['region'] ?? '');
    if (region) {
      regionStats[region] = (regionStats[region] ?? 0) + 1;
    }
  };

  for (const m of metaNodes) {
    seen.add(m.uuid);
    pushServer(buildCFSMServerFromKV(m, liveMap.get(m.uuid), hist, slots, updatedAt, showThreeNet));
  }
  for (const l of live?.nodes ?? []) {
    if (seen.has(l.uuid)) continue;
    pushServer(buildCFSMServerFromKV(undefined, l, hist, slots, updatedAt, showThreeNet));
  }

  return jsonResponse({
    servers,
    latestReportUpdates: [],
    stats: {
      total: servers.length,
      online,
      offline: servers.length - online,
      globalSpeedIn,
      globalSpeedOut,
      globalNetTx,
      globalNetRx,
    },
    regionStats,
    sysConfig: {
      show_price: true,
      show_expire: true,
      show_tf: true,
      show_three_net_details: showThreeNet,
      custom_ct_name: slots.slotNames['ct'],
      custom_cu_name: slots.slotNames['cu'],
      custom_cm_name: slots.slotNames['cm'],
      custom_bd_name: slots.slotNames['bd'],
      node_1_name: slots.slotNames['node_1'],
      node_2_name: slots.slotNames['node_2'],
      node_3_name: slots.slotNames['node_3'],
      node_4_name: slots.slotNames['node_4'],
      display_mode: 'bar',
      latency_window: {
        points: CFSM_LATENCY_WINDOW_POINTS,
        hours: CFSM_LATENCY_WINDOW_HOURS,
      },
    },
  });
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  return handleCfsmServersApi(context.env);
};
