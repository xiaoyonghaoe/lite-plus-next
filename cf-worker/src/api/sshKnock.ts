import {
  clearIpFailure,
  isIpRateLimited,
  parseGuardRecord,
  recordIpFailure,
  verifyTotpWithReplayGuard,
} from '../lib/totp';
import { SSH_SECRET_KV_KEYS, type EdgeEnv, type SSHCommandQueueItem } from '../types';

const CMD_EXPIRY_MS = 2 * 60 * 1000; // 2 minutes strict command expiry
const MIN_TTL_SEC = 60;
const MAX_TTL_SEC = 21_600; // 6 hours
const DEFAULT_TTL_SEC = 1_800; // 30 minutes

interface KnockRequestPayload {
  node_uuid?: unknown;
  action?: unknown;
  scope?: unknown;
  ttl_sec?: unknown;
  totp_code?: unknown;
}

function jsonResponse(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function generateCmdId(prefix = 'ssh'): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    if (b !== undefined) {
      hex += b.toString(16).padStart(2, '0');
    }
  }
  return `${prefix}_${hex}`;
}

/**
 * Server-side 2FA SSH knock endpoint (`POST /api/ssh/knock`).
 *
 * Security guarantees:
 * - Reads `ssh:totp_secret` ONLY from isolated `SSH_SECRET_KV` and NEVER returns it.
 * - Verifies 6-digit HMAC-SHA1 TOTP (±1 step window) via Web Crypto `crypto.subtle`.
 * - Enforces monotonic slot anti-replay and 3-minute / 5-failure IP rate limiting via `ssh:totp_guard`.
 * - Records unforgeable `CF-Connecting-IP` and writes 2-minute expiring item into `ssh:cmd_queue`.
 */
export async function handleSshKnock(
  request: Request,
  env: EdgeEnv,
  nowMs = Date.now(),
): Promise<Response> {
  if (request.method !== 'POST') {
    return jsonResponse(405, { code: 'METHOD_NOT_ALLOWED', message: 'Only POST is allowed' });
  }

  let body: KnockRequestPayload;
  try {
    body = (await request.json()) as KnockRequestPayload;
  } catch {
    return jsonResponse(400, { code: 'INVALID_ARGUMENT', message: '无效的 JSON 请求体' });
  }

  const action =
    body.action === 'open' ||
    body.action === 'close' ||
    body.action === 'panel_open' ||
    body.action === 'panel_close'
      ? body.action
      : null;
  const isPanelAction = action === 'panel_open' || action === 'panel_close';
  const nodeUuid = isPanelAction
    ? '__panel__'
    : typeof body.node_uuid === 'string'
      ? body.node_uuid.trim()
      : '';
  const scope = body.scope === 'my_ip' || body.scope === 'all' ? body.scope : 'my_ip';
  const rawTtl = typeof body.ttl_sec === 'number' ? Math.floor(body.ttl_sec) : DEFAULT_TTL_SEC;
  const ttlSec = Math.min(MAX_TTL_SEC, Math.max(MIN_TTL_SEC, rawTtl));
  const totpCode = typeof body.totp_code === 'string' ? body.totp_code.trim() : '';

  if (!action) {
    return jsonResponse(400, {
      code: 'INVALID_ARGUMENT',
      field: 'action',
      message: '操作动作必须为 open、close、panel_open 或 panel_close',
    });
  }
  if (!isPanelAction && !nodeUuid) {
    return jsonResponse(400, { code: 'INVALID_ARGUMENT', field: 'node_uuid', message: '缺少目标节点 UUID' });
  }

  if (!env.SSH_SECRET_KV) {
    return jsonResponse(503, {
      code: 'SSH_2FA_NOT_CONFIGURED',
      message: '未绑定 SSH_SECRET_KV 命名空间，SSH 2FA 敲门未启用',
    });
  }

  const clientIp = request.headers.get('CF-Connecting-IP')?.trim() || 'unknown';

  const [totpSecret, guardRaw] = await Promise.all([
    env.SSH_SECRET_KV.get(SSH_SECRET_KV_KEYS.totpSecret),
    env.SSH_SECRET_KV.get(SSH_SECRET_KV_KEYS.totpGuard),
  ]);

  if (!totpSecret || totpSecret.trim().length < 8) {
    return jsonResponse(503, {
      code: 'SSH_2FA_NOT_CONFIGURED',
      message: '服务端尚未配置 SSH 2FA 密钥',
    });
  }

  const guard = parseGuardRecord(guardRaw);
  if (isIpRateLimited(guard, clientIp, nowMs)) {
    return jsonResponse(429, {
      code: 'AUTH_RATE_LIMITED',
      message: '验证失败次数过多，当前 IP 已临时锁定 3 分钟',
    });
  }

  const verifyResult = await verifyTotpWithReplayGuard(
    totpSecret,
    totpCode,
    guard.last_used_slot,
    nowMs,
  );

  if (verifyResult.replayed) {
    const nextGuard = recordIpFailure(guard, clientIp, nowMs);
    await env.SSH_SECRET_KV.put(SSH_SECRET_KV_KEYS.totpGuard, JSON.stringify(nextGuard));
    return jsonResponse(401, {
      code: 'AUTH_TOTP_REPLAYED',
      message: '该动态验证码已被使用，请等待下一个 30 秒周期',
    });
  }

  if (!verifyResult.valid || verifyResult.matchedSlot === undefined) {
    const nextGuard = recordIpFailure(guard, clientIp, nowMs);
    await env.SSH_SECRET_KV.put(SSH_SECRET_KV_KEYS.totpGuard, JSON.stringify(nextGuard));
    return jsonResponse(401, {
      code: 'AUTH_TOTP_INVALID',
      message: '6 位 TOTP 验证码无效',
    });
  }

  const updatedGuard = clearIpFailure(guard, clientIp, verifyResult.matchedSlot);

  const queueRaw = await env.SSH_SECRET_KV.get(SSH_SECRET_KV_KEYS.cmdQueue);
  let queue: SSHCommandQueueItem[] = [];
  if (queueRaw) {
    try {
      const parsed = JSON.parse(queueRaw) as unknown;
      if (Array.isArray(parsed)) {
        queue = (parsed as SSHCommandQueueItem[]).filter((item) => {
          const exp = Date.parse(item.expires_at);
          return !Number.isNaN(exp) && exp > nowMs;
        });
      }
    } catch {
      queue = [];
    }
  }

  const createdAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + CMD_EXPIRY_MS).toISOString();
  const cmdItem: SSHCommandQueueItem = {
    cmd_id: generateCmdId(isPanelAction ? 'panel' : 'ssh'),
    node_uuid: nodeUuid,
    action,
    scope: isPanelAction ? 'all' : scope,
    client_ip: clientIp,
    ttl_sec: action === 'open' ? ttlSec : 0,
    created_at: createdAt,
    expires_at: expiresAt,
  };
  queue.push(cmdItem);

  await Promise.all([
    env.SSH_SECRET_KV.put(SSH_SECRET_KV_KEYS.totpGuard, JSON.stringify(updatedGuard)),
    env.SSH_SECRET_KV.put(SSH_SECRET_KV_KEYS.cmdQueue, JSON.stringify(queue)),
  ]);

  const successMsg =
    action === 'panel_open'
      ? '开启面板公网访问指令已入队（预计 10~15 秒内生效，将自动解除防火墙 DROP 限制）'
      : action === 'panel_close'
        ? '关闭面板公网访问指令已入队（预计 10~15 秒内生效，公网直连将被静默丢弃）'
        : action === 'open'
          ? `指令已入队（预计 10~15 秒内生效，对 ${scope === 'my_ip' ? clientIp : '全公网'} 开放 ${Math.round(ttlSec / 60)} 分钟）`
          : '关闭指令已入队，预计 10~15 秒内清空临时 SSH 放行集合';

  return jsonResponse(200, {
    ok: true,
    cmd_id: cmdItem.cmd_id,
    action: cmdItem.action,
    scope: cmdItem.scope,
    client_ip: cmdItem.client_ip,
    ttl_sec: cmdItem.ttl_sec,
    expires_at: cmdItem.expires_at,
    message: successMsg,
  });
}
