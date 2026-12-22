import {
  PUBLIC_KV_KEYS,
  type EdgeEnv,
  type ProbeHistoryKV,
  type ProbeLiveKV,
  type ProbeMetaKV,
} from '../types';
import { buildKomariPublicData } from './public';

interface JSONRPC2Request {
  jsonrpc?: string;
  method?: string;
  params?: Record<string, unknown>;
  id?: string | number | null;
}

interface JSONRPC2Response {
  jsonrpc: '2.0';
  result?: unknown;
  error?: { code: number; message: string };
  id: string | number | null;
}

function safeParse<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function stableTaskId(name: string): number {
  let h = 2166136261;
  for (let i = 0; i < name.length; i += 1) {
    h ^= name.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const v = (h >>> 0) & 0x7fffffff;
  return v === 0 ? 1 : v;
}

async function dispatchRpc(req: JSONRPC2Request, env: EdgeEnv): Promise<JSONRPC2Response> {
  const id = req.id ?? null;
  const method = req.method ?? '';

  if (method === 'rpc.ping' || method === 'ping') {
    return { jsonrpc: '2.0', result: 'pong', id };
  }
  if (method === 'common:getVersion') {
    return { jsonrpc: '2.0', result: { version: '2.0.0', hash: 'cf-pages-edge' }, id };
  }
  if (method === 'common:getMe') {
    return {
      jsonrpc: '2.0',
      result: {
        logged_in: false,
        sso_id: '',
        sso_type: '',
        username: '',
        uuid: '',
        '2fa_enabled': false,
      },
      id,
    };
  }
  if (method === 'common:getPublicInfo') {
    const meta = safeParse<Partial<ProbeMetaKV>>(await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta));
    return { jsonrpc: '2.0', result: buildKomariPublicData(meta), id };
  }
  if (method === 'common:getNodes') {
    const [metaRaw, liveRaw] = await Promise.all([
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
    ]);
    const meta = safeParse<Partial<ProbeMetaKV>>(metaRaw);
    const live = safeParse<Partial<ProbeLiveKV>>(liveRaw);
    const liveMap = new Map((live?.nodes ?? []).map((n) => [n.uuid, n]));
    const filterUuid = typeof req.params?.uuid === 'string' ? req.params.uuid.trim() : '';

    const nodes: Record<string, unknown> = {};
    for (const m of meta?.nodes ?? []) {
      if (filterUuid && m.uuid !== filterUuid) continue;
      const l = liveMap.get(m.uuid);
      nodes[m.uuid] = {
        uuid: m.uuid,
        name: m.name,
        cpu_name: '',
        virtualization: '',
        arch: m.arch,
        cpu_cores: m.cpu_cores,
        os: m.os,
        kernel_version: '',
        gpu_name: '',
        region: m.region,
        mem_total: m.mem_total_bytes,
        swap_total: 0,
        disk_total: m.disk_total_bytes,
        version: '2.0.0',
        weight: m.weight,
        price: 0,
        tags: m.tags ?? '',
        billing_cycle: 0,
        auto_renewal: false,
        currency: '¥',
        group: '',
        public_remark: m.public_remark ?? '',
        traffic_limit: l?.month_limit_bytes ?? 0,
        traffic_limit_type: 'sum',
        expired_at: '',
        created_at: meta?.updated_at ?? '',
        updated_at: live?.updated_at ?? meta?.updated_at ?? '',
      };
    }
    return { jsonrpc: '2.0', result: nodes, id };
  }
  if (method === 'common:getNodesLatestStatus') {
    const [metaRaw, liveRaw] = await Promise.all([
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
    ]);
    const meta = safeParse<Partial<ProbeMetaKV>>(metaRaw);
    const live = safeParse<Partial<ProbeLiveKV>>(liveRaw);
    const metaMap = new Map((meta?.nodes ?? []).map((m) => [m.uuid, m]));

    const status: Record<string, unknown> = {};
    for (const n of live?.nodes ?? []) {
      const m = metaMap.get(n.uuid);
      const memTotal = m?.mem_total_bytes ?? 0;
      const diskTotal = m?.disk_total_bytes ?? 0;
      const pingMap: Record<string, unknown> = {};
      for (const t of n.latency_targets ?? []) {
        pingMap[String(stableTaskId(t.id || t.name))] = {
          name: t.name,
          latency: t.rtt_ms ?? -1,
          loss: t.loss_pct,
        };
      }
      status[n.uuid] = {
        client: n.uuid,
        time: n.last_seen_at || live?.updated_at || '',
        cpu: n.cpu_pct,
        ram: Math.round((n.mem_pct / 100) * memTotal),
        ram_total: memTotal,
        swap: 0,
        swap_total: 0,
        load: n.load_1,
        load5: n.load_1,
        load15: n.load_1,
        temp: 0,
        disk: Math.round((n.disk_pct / 100) * diskTotal),
        disk_total: diskTotal,
        net_in: n.net_down_bps,
        net_out: n.net_up_bps,
        net_total_up: n.total_up_bytes,
        net_total_out: n.total_up_bytes,
        net_total_down: n.total_down_bytes,
        net_total_in: n.total_down_bytes,
        process: 0,
        connections: 0,
        connections_udp: 0,
        online: n.online,
        uptime: 0,
        ping: Object.keys(pingMap).length > 0 ? pingMap : undefined,
      };
    }
    return { jsonrpc: '2.0', result: status, id };
  }
  if (method === 'common:getRecords') {
    const uuid = typeof req.params?.uuid === 'string' ? req.params.uuid.trim() : '';
    const type = typeof req.params?.type === 'string' ? req.params.type : 'load';
    const [histRaw, metaRaw] = await Promise.all([
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeHistory),
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
    ]);
    const hist = safeParse<Partial<ProbeHistoryKV>>(histRaw);
    const meta = safeParse<Partial<ProbeMetaKV>>(metaRaw);
    const nodeMeta = (meta?.nodes ?? []).find((m) => m.uuid === uuid);
    const nodeHist = uuid ? hist?.by_node?.[uuid] : undefined;

    if (type === 'ping') {
      const taskBuckets = new Map<string, number[]>();
      const records: Array<{ client: string; task_id: number; time: string; value: number }> = [];
      for (const pt of nodeHist?.ping ?? []) {
        const tid = stableTaskId(pt.target);
        const val = pt.loss_pct >= 100 || pt.rtt_ms === null ? -1 : pt.rtt_ms;
        records.push({ client: uuid, task_id: tid, time: pt.ts, value: val });
        const arr = taskBuckets.get(pt.target) ?? [];
        arr.push(val);
        taskBuckets.set(pt.target, arr);
      }
      const tasks = Array.from(taskBuckets.entries()).map(([name, vals]) => {
        const valid = vals.filter((v) => v > 0).sort((a, b) => a - b);
        const lost = vals.length - valid.length;
        const avg = valid.length > 0 ? valid.reduce((a, b) => a + b, 0) / valid.length : 0;
        const p50 = valid.length > 0 ? valid[Math.floor(valid.length / 2)] : 0;
        const p99 = valid.length > 0 ? valid[Math.min(valid.length - 1, Math.ceil(valid.length * 0.99) - 1)] : 0;
        return {
          id: stableTaskId(name),
          name,
          interval: 60,
          loss: vals.length > 0 ? Math.round((lost * 10000) / vals.length) / 100 : 0,
          latest: vals[vals.length - 1] ?? -1,
          value: vals[vals.length - 1] ?? -1,
          min: valid[0] ?? 0,
          max: valid[valid.length - 1] ?? 0,
          avg: Math.round(avg * 100) / 100,
          p50,
          p99,
          total: vals.length,
          type: 'tcping',
        };
      });
      return {
        jsonrpc: '2.0',
        result: { count: records.length, records, tasks },
        id,
      };
    }

    const memTotal = nodeMeta?.mem_total_bytes ?? 0;
    const diskTotal = nodeMeta?.disk_total_bytes ?? 0;
    const records = (nodeHist?.load ?? []).map((pt) => ({
      client: uuid,
      time: pt.ts,
      cpu: pt.cpu,
      gpu: 0,
      ram: Math.round((pt.mem / 100) * memTotal),
      ram_total: memTotal,
      swap: 0,
      swap_total: 0,
      load: pt.load,
      load5: pt.load,
      load15: pt.load,
      temp: 0,
      disk: 0,
      disk_total: diskTotal,
      net_in: 0,
      net_out: 0,
      process: 0,
      connections: 0,
      connections_udp: 0,
    }));
    return {
      jsonrpc: '2.0',
      result: { count: records.length, records, gpu_devices: {} },
      id,
    };
  }

  return {
    jsonrpc: '2.0',
    error: { code: -32601, message: `method "${method}" not found` },
    id,
  };
}

/**
 * Komari-compatible read-only JSON-RPC 2.0 endpoint (`/api/rpc2`).
 * Strictly reads PUBLIC_KV only; never exposes SSH_SECRET_KV or admin methods.
 */
export async function handleRpc2Api(request: Request, env: EdgeEnv): Promise<Response> {
  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method Not Allowed' }), {
      status: 405,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
  }
  let parsed: unknown;
  try {
    parsed = await request.json();
  } catch {
    return new Response(
      JSON.stringify({ jsonrpc: '2.0', error: { code: -32700, message: 'Parse error' }, id: null }),
      { status: 400, headers: { 'Content-Type': 'application/json; charset=utf-8' } },
    );
  }

  if (Array.isArray(parsed)) {
    const out = await Promise.all(parsed.map((item) => dispatchRpc(item as JSONRPC2Request, env)));
    return new Response(JSON.stringify(out), {
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }

  const res = await dispatchRpc(parsed as JSONRPC2Request, env);
  return new Response(JSON.stringify(res), {
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

export const onRequestPost: PagesFunction<EdgeEnv> = async (context) => {
  return handleRpc2Api(context.request, context.env);
};
