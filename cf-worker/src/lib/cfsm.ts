import {
  PUBLIC_KV_KEYS,
  type EdgeEnv,
  type ProbeHistoryKV,
  type ProbeLiveKV,
  type ProbeLiveNode,
  type ProbeMetaKV,
} from '../types';

export const CFSM_PROTOCOL_VERSION = '2.8.8';
export const CFSM_LATENCY_WINDOW_POINTS = 20;
export const CFSM_LATENCY_WINDOW_HOURS = 2;
export const CFSM_LONG_HISTORY_POINTS = 120;

const SLOT_ORDER = ['ct', 'cu', 'cm', 'bd', 'node_1', 'node_2', 'node_3', 'node_4'] as const;

export function safeParseKV<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function bytesToMiB(bytes: number): number {
  if (!Number.isFinite(bytes) || bytes <= 0) return 0;
  return Math.round((bytes / 1048576) * 100) / 100;
}

function cleanRegionCode(region?: string): string {
  const raw = String(region ?? '').trim();
  if (!raw) return '';
  for (const part of raw.split(/\s+/)) {
    const up = part.toUpperCase();
    if (/^[A-Z]{2}$/.test(up)) return up;
  }
  const head = raw.slice(0, 2).toUpperCase();
  return /^[A-Z]{2}$/.test(head) ? head : '';
}

function parseTsMs(iso?: string, fallback = 0): number {
  if (!iso) return fallback;
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) ? parsed : fallback;
}

export interface SlotMapping {
  slotNames: Record<string, string>;
  targetNameToSlot: Map<string, string>;
  configuredSlots: Set<string>;
}

export function resolveSlotsFromKV(meta: Partial<ProbeMetaKV> | null, live: Partial<ProbeLiveKV> | null): SlotMapping {
  const slotNames: Record<string, string> = {
    ct: meta?.custom_ct_name || '电信',
    cu: meta?.custom_cu_name || '联通',
    cm: meta?.custom_cm_name || '移动',
    bd: meta?.custom_bd_name || 'BGP',
    node_1: 'Node 1',
    node_2: 'Node 2',
    node_3: 'Node 3',
    node_4: 'Node 4',
  };
  const targetNameToSlot = new Map<string, string>();
  const configuredSlots = new Set<string>();
  const seenNames = new Set<string>();
  const targetList: string[] = [];

  for (const n of live?.nodes ?? []) {
    for (const t of n.latency_targets ?? []) {
      const name = String(t.name || t.id || '').trim();
      if (name && !seenNames.has(name)) {
        seenNames.add(name);
        targetList.push(name);
      }
    }
  }

  const assign = (slot: string, name: string): boolean => {
    if (configuredSlots.has(slot)) return false;
    configuredSlots.add(slot);
    targetNameToSlot.set(name, slot);
    slotNames[slot] = name;
    return true;
  };

  const unassigned: string[] = [];
  for (const name of targetList) {
    const lower = name.toLowerCase();
    let matched = false;
    if (lower.includes('电信') || lower.includes('telecom') || lower.includes('-ct-')) {
      matched = assign('ct', name);
    } else if (lower.includes('联通') || lower.includes('unicom') || lower.includes('-cu-')) {
      matched = assign('cu', name);
    } else if (lower.includes('移动') || lower.includes('mobile') || lower.includes('-cm-')) {
      matched = assign('cm', name);
    } else if (lower.includes('bgp') || lower.includes('教育') || lower.includes('cernet')) {
      matched = assign('bd', name);
    }
    if (!matched) unassigned.push(name);
  }
  for (const name of unassigned) {
    for (const slot of SLOT_ORDER) {
      if (assign(slot, name)) break;
    }
  }
  return { slotNames, targetNameToSlot, configuredSlots };
}

export function buildCFSMServerFromKV(
  m: NonNullable<ProbeMetaKV['nodes']>[number] | undefined,
  l: ProbeLiveNode | undefined,
  hist: Partial<ProbeHistoryKV> | null,
  slots: SlotMapping,
  updatedAtIso: string,
  includeLatencyWindow: boolean,
): Record<string, unknown> {
  const uuid = m?.uuid ?? l?.uuid ?? '';
  const lastUpdatedMs = parseTsMs(l?.last_seen_at || updatedAtIso, Date.now());
  const memTotalBytes = m?.mem_total_bytes ?? 0;
  const diskTotalBytes = m?.disk_total_bytes ?? 0;
  const memUsedBytes = l?.mem_used_bytes ?? (memTotalBytes > 0 ? Math.round(((l?.mem_pct ?? 0) / 100) * memTotalBytes) : 0);
  const diskUsedBytes = l?.disk_used_bytes ?? (diskTotalBytes > 0 ? Math.round(((l?.disk_pct ?? 0) / 100) * diskTotalBytes) : 0);
  const swapTotalBytes = l?.swap_total_bytes ?? 0;
  const swapUsedBytes = l?.swap_used_bytes ?? 0;
  const uptimeSec = l?.uptime_sec ?? 0;
  const bootTimeStr = uptimeSec > 0 ? String(Math.max(0, lastUpdatedMs - uptimeSec * 1000)) : '';

  const monthLimitBytes = l?.month_limit_bytes ?? 0;
  const trafficLimitStr =
    monthLimitBytes > 0 ? String(Math.round((monthLimitBytes / (1024 * 1024 * 1024)) * 100) / 100) : '';
  const monthRx = l?.month_rx_bytes ?? l?.month_used_bytes ?? 0;
  const monthTx = l?.month_tx_bytes ?? 0;

  const obj: Record<string, unknown> = {
    id: uuid,
    name: m?.name ?? l?.name ?? uuid,
    server_group: '',
    tags: m?.tags ?? '',
    price: m?.billing_price ?? '',
    billing_cycle: m?.billing_cycle ?? 'month',
    auto_renewal: m?.auto_renewal ? '1' : '0',
    currency: m?.currency ?? '¥',
    expire_date: m?.expire_date ?? '',
    traffic_limit: trafficLimitStr,
    traffic_calc_type: m?.traffic_calc_type ?? 'total',
    reset_day: l?.traffic_reset_day ?? 1,
    report_interval: 60,
    wss_report_interval: 2,
    is_hidden: '0',
    sort_order: m?.weight ?? 0,
    cpu: Math.round((l?.cpu_pct ?? 0) * 100) / 100,
    load_avg: `${(l?.load_1 ?? 0).toFixed(2)} ${(l?.load_5 ?? l?.load_1 ?? 0).toFixed(2)} ${(l?.load_15 ?? l?.load_1 ?? 0).toFixed(2)}`,
    net_in_speed: l?.net_down_bps ?? 0,
    net_out_speed: l?.net_up_bps ?? 0,
    net_rx: l?.total_down_bytes ?? 0,
    net_tx: l?.total_up_bytes ?? 0,
    net_rx_monthly: monthRx,
    net_tx_monthly: monthTx,
    processes: l?.processes ?? 0,
    tcp_conn: l?.tcp_conn ?? 0,
    udp_conn: l?.udp_conn ?? 0,
    ram_total: bytesToMiB(memTotalBytes),
    ram_used: bytesToMiB(memUsedBytes),
    swap_total: bytesToMiB(swapTotalBytes),
    swap_used: bytesToMiB(swapUsedBytes),
    disk_total: bytesToMiB(diskTotalBytes),
    disk_used: bytesToMiB(diskUsedBytes),
    cpu_cores: m?.cpu_cores ?? 0,
    cpu_info: m?.cpu_model ?? '',
    gpu_info: '[]',
    arch: m?.arch ?? l?.arch ?? '',
    os: m?.os ?? l?.os ?? '',
    kernel_version: '',
    region: cleanRegionCode(m?.region ?? l?.region),
    ip_v4: m?.has_ipv4 === false ? '0' : '1',
    ip_v6: m?.has_ipv6 ? '1' : '0',
    boot_time: bootTimeStr,
    agent_version: l?.agent_version ?? '2.0.0',
    last_updated: lastUpdatedMs,
    timestamp: lastUpdatedMs,
    is_online: Boolean(l?.online),
  };

  const slotLat = new Map<string, { rtt: number | null; loss: number }>();
  for (const t of l?.latency_targets ?? []) {
    const slot = slots.targetNameToSlot.get(t.name || t.id);
    if (slot) {
      slotLat.set(slot, { rtt: t.rtt_ms, loss: t.loss_pct });
    }
  }
  for (const slot of SLOT_ORDER) {
    if (!slots.configuredSlots.has(slot)) {
      obj[`ping_${slot}`] = false;
      obj[`loss_${slot}`] = false;
    } else {
      const sample = slotLat.get(slot);
      obj[`ping_${slot}`] = sample ? sample.rtt : null;
      obj[`loss_${slot}`] = sample ? sample.loss : null;
    }
  }

  if (includeLatencyWindow) {
    const pingPts: Array<Record<string, unknown>> = [];
    const lossPts: Array<Record<string, unknown>> = [];
    const nodeHist = hist?.by_node?.[uuid];
    if (nodeHist?.ping?.length) {
      const cutoff = Date.now() - CFSM_LATENCY_WINDOW_HOURS * 3600 * 1000;
      const buckets = new Map<number, { ts: number; ping: Record<string, unknown>; loss: Record<string, unknown> }>();
      for (const pt of nodeHist.ping) {
        const tsMs = parseTsMs(pt.ts);
        if (tsMs <= 0 || tsMs < cutoff) continue;
        const slot = slots.targetNameToSlot.get(pt.target);
        if (!slot || (slot !== 'ct' && slot !== 'cu' && slot !== 'cm' && slot !== 'bd')) continue;
        const bKey = Math.floor(tsMs / 360_000) * 360_000;
        let b = buckets.get(bKey);
        if (!b) {
          b = { ts: tsMs, ping: { ts: tsMs }, loss: { ts: tsMs } };
          buckets.set(bKey, b);
        }
        if (tsMs > b.ts) {
          b.ts = tsMs;
          b.ping['ts'] = tsMs;
          b.loss['ts'] = tsMs;
        }
        b.ping[slot] = pt.loss_pct >= 100 ? null : pt.rtt_ms;
        b.loss[slot] = pt.loss_pct;
      }
      const sortedKeys = Array.from(buckets.keys()).sort((a, b) => a - b).slice(-CFSM_LATENCY_WINDOW_POINTS);
      for (const k of sortedKeys) {
        const b = buckets.get(k)!;
        pingPts.push(b.ping);
        lossPts.push(b.loss);
      }
    }
    obj['ping'] = pingPts;
    obj['loss'] = lossPts;
  }

  return obj;
}

export async function loadCFSMKVData(env: EdgeEnv): Promise<{
  meta: Partial<ProbeMetaKV> | null;
  live: Partial<ProbeLiveKV> | null;
  hist: Partial<ProbeHistoryKV> | null;
}> {
  const [metaRaw, liveRaw, histRaw] = await Promise.all([
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
    env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeHistory),
  ]);
  return {
    meta: safeParseKV<Partial<ProbeMetaKV>>(metaRaw),
    live: safeParseKV<Partial<ProbeLiveKV>>(liveRaw),
    hist: safeParseKV<Partial<ProbeHistoryKV>>(histRaw),
  };
}
