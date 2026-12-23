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
  if (method === 'common:getVersion' || method === 'common:getBackendVersion' || method === 'public:getVersion') {
    return { jsonrpc: '2.0', result: { version: '2.0.0', hash: 'cf-pages-edge' }, id };
  }
  if (method === 'common:getMe' || method === 'public:getMe') {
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
  if (method === 'public:recordVisitorEvent') {
    return { jsonrpc: '2.0', result: { ok: true }, id };
  }
  if (method === 'public:getPublicPingTasks' || method === 'common:getPingTasks') {
    const live = safeParse<Partial<ProbeLiveKV>>(await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive));
    const taskMap = new Map<string, { id: number; name: string; interval: number; clients: string[] }>();
    for (const n of live?.nodes ?? []) {
      for (const t of n.latency_targets ?? []) {
        const key = t.id || t.name;
        const existing = taskMap.get(key) ?? { id: stableTaskId(key), name: t.name, interval: 60, clients: [] };
        if (!existing.clients.includes(n.uuid)) existing.clients.push(n.uuid);
        taskMap.set(key, existing);
      }
    }
    return { jsonrpc: '2.0', result: Array.from(taskMap.values()), id };
  }
  if (method === 'common:getPublicInfo' || method === 'public:getPublicSettings') {
    const meta = safeParse<Partial<ProbeMetaKV>>(await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta));
    return { jsonrpc: '2.0', result: buildKomariPublicData(meta), id };
  }
  if (method === 'public:listMetricDefinitions') {
    return {
      jsonrpc: '2.0',
      result: [
        { name: 'cpu.usage', retention_days: 3, unit: '%' },
        { name: 'memory.used', retention_days: 3, unit: 'bytes' },
        { name: 'disk.used', retention_days: 3, unit: 'bytes' },
        { name: 'net.in.rate', retention_days: 3, unit: 'B/s' },
        { name: 'net.out.rate', retention_days: 3, unit: 'B/s' },
        { name: 'ping.latency_ms', retention_days: 3, unit: 'ms' },
      ],
      id,
    };
  }
  if (method === 'common:getNodes' || method === 'public:getNodesInformation') {
    const [metaRaw, liveRaw] = await Promise.all([
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
    ]);
    const meta = safeParse<Partial<ProbeMetaKV>>(metaRaw);
    const live = safeParse<Partial<ProbeLiveKV>>(liveRaw);
    const liveMap = new Map((live?.nodes ?? []).map((n) => [n.uuid, n]));
    const filterUuid = typeof req.params?.uuid === 'string' ? req.params.uuid.trim() : '';

    const nodes: Record<string, unknown> = {};
    const nodesList: unknown[] = [];
    for (const m of meta?.nodes ?? []) {
      if (filterUuid && m.uuid !== filterUuid) continue;
      const l = liveMap.get(m.uuid);
      const entry = {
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
      nodes[m.uuid] = entry;
      nodesList.push(entry);
    }
    return {
      jsonrpc: '2.0',
      result: method === 'public:getNodesInformation' ? nodesList : nodes,
      id,
    };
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
  if (method === 'public:getClientRecentRecords') {
    const uuid = typeof req.params?.uuid === 'string' ? req.params.uuid.trim() : '';
    const [metaRaw, liveRaw] = await Promise.all([
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeLive),
    ]);
    const meta = safeParse<Partial<ProbeMetaKV>>(metaRaw);
    const live = safeParse<Partial<ProbeLiveKV>>(liveRaw);
    const m = (meta?.nodes ?? []).find((x) => x.uuid === uuid);
    const n = (live?.nodes ?? []).find((x) => x.uuid === uuid);
    if (!n) return { jsonrpc: '2.0', result: [], id };
    const memTotal = m?.mem_total_bytes ?? 0;
    const diskTotal = m?.disk_total_bytes ?? 0;
    return {
      jsonrpc: '2.0',
      result: [
        {
          updated_at: n.last_seen_at || live?.updated_at || '',
          cpu: { usage: n.cpu_pct },
          ram: { used: Math.round((n.mem_pct / 100) * memTotal), total: memTotal },
          swap: { used: 0, total: 0 },
          load: { load1: n.load_1, load5: n.load_1, load15: n.load_1 },
          disk: { used: Math.round((n.disk_pct / 100) * diskTotal), total: diskTotal },
          network: {
            up: n.net_up_bps,
            down: n.net_down_bps,
            totalUp: n.total_up_bytes,
            totalDown: n.total_down_bytes,
          },
          connections: { tcp: 0, udp: 0 },
          uptime: 0,
          process: 0,
          message: '',
        },
      ],
      id,
    };
  }
  if (method === 'public:getPingMetricStats') {
    const entityId =
      typeof req.params?.entity_id === 'string'
        ? req.params.entity_id.trim()
        : typeof req.params?.uuid === 'string'
          ? req.params.uuid.trim()
          : '';
    const histRaw = await env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeHistory);
    const hist = safeParse<Partial<ProbeHistoryKV>>(histRaw);
    const nodeHist = entityId ? hist?.by_node?.[entityId] : undefined;
    const counts = new Map<string, { total: number; valid: number }>();
    for (const pt of nodeHist?.ping ?? []) {
      const cur = counts.get(pt.target) ?? { total: 0, valid: 0 };
      cur.total += 1;
      if (pt.loss_pct < 100 && pt.rtt_ms !== null && pt.rtt_ms > 0) cur.valid += 1;
      counts.set(pt.target, cur);
    }
    const stats = Array.from(counts.entries()).map(([target, c]) => ({
      entity_id: entityId,
      task_id: stableTaskId(target),
      total: c.total,
      valid: c.valid,
      loss: c.total > 0 ? Math.round(((c.total - c.valid) * 10000) / c.total) / 100 : 0,
      loss_approximate: false,
    }));
    return { jsonrpc: '2.0', result: { stats }, id };
  }
  if (
    method === 'common:getRecords' ||
    method === 'common:getNodeRecentStatus' ||
    method === 'public:getRecordsByUUID' ||
    method === 'public:getPingRecords'
  ) {
    const uuid = typeof req.params?.uuid === 'string' ? req.params.uuid.trim() : '';
    const type =
      method === 'public:getPingRecords'
        ? 'ping'
        : method === 'public:getRecordsByUUID'
          ? 'load'
          : typeof req.params?.type === 'string'
            ? req.params.type
            : 'load';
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

  if (method === 'public:queryMetrics') {
    const entityId =
      typeof req.params?.entity_id === 'string'
        ? req.params.entity_id.trim()
        : typeof req.params?.uuid === 'string'
          ? req.params.uuid.trim()
          : '';
    const metricKeys = Array.isArray(req.params?.metric_keys)
      ? (req.params.metric_keys.filter((x): x is string => typeof x === 'string'))
      : [];
    const [histRaw, metaRaw] = await Promise.all([
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeHistory),
      env.PUBLIC_KV.get(PUBLIC_KV_KEYS.probeMeta),
    ]);
    const hist = safeParse<Partial<ProbeHistoryKV>>(histRaw);
    const meta = safeParse<Partial<ProbeMetaKV>>(metaRaw);
    const nodeMeta = (meta?.nodes ?? []).find((m) => m.uuid === entityId);
    const nodeHist = entityId ? hist?.by_node?.[entityId] : undefined;
    const memTotal = nodeMeta?.mem_total_bytes ?? 0;

    const series: unknown[] = [];
    for (const mk of metricKeys) {
      if (mk === 'ping.latency_ms' || mk === 'ping' || mk === 'ping.loss') {
        const byTask = new Map<string, Array<{ time: string; value: number | null }>>();
        for (const pt of nodeHist?.ping ?? []) {
          const tid = String(stableTaskId(pt.target));
          const arr = byTask.get(tid) ?? [];
          arr.push({
            time: pt.ts,
            value: mk === 'ping.loss' ? pt.loss_pct : pt.loss_pct >= 100 || pt.rtt_ms === null ? null : pt.rtt_ms,
          });
          byTask.set(tid, arr);
        }
        for (const [tid, points] of byTask.entries()) {
          series.push({
            metric_key: mk,
            entity_id: entityId,
            tag: { task_id: tid },
            tags: { task_id: tid },
            count: points.length,
            points,
          });
        }
        continue;
      }
      const points = (nodeHist?.load ?? []).map((pt) => {
        let value: number = 0;
        if (mk === 'cpu.usage') value = pt.cpu;
        else if (mk === 'memory.used' || mk === 'ram.used') value = Math.round((pt.mem / 100) * memTotal);
        else if (mk === 'memory.total' || mk === 'ram.total') value = memTotal;
        else if (mk === 'load.average' || mk === 'load.1m' || mk === 'load') value = pt.load;
        return { time: pt.ts, value };
      });
      series.push({ metric_key: mk, entity_id: entityId, tag: {}, tags: {}, count: points.length, points });
    }
    return { jsonrpc: '2.0', result: { series }, id };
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
