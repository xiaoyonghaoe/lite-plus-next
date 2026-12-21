/**
 * Locked Cloudflare KV key contracts & strict binding isolation for Lite-Plus Next Edge.
 *
 * Hard Security Red Lines:
 * - Public subscription page `/<sub_path>/<token>` is strictly read-only (ZERO token rotation,
 *   ZERO panel origin callbacks).
 * - Public probe wall `/` NEVER renders SSH controls or leaks `probe_admin_uuid`.
 * - `SSH_SECRET_KV` (`ssh:totp_secret`, `ssh:totp_guard`, `ssh:cmd_queue`, `probe:admin_uuid`)
 *   is isolated from `PUBLIC_KV` and NEVER exposed to client JS.
 */

export const PUBLIC_KV_KEYS = {
  subPrefix: 'sub:',
  probeLive: 'probe:live',
  probeHistory: 'probe:history',
  probeMeta: 'probe:meta',
} as const;

export const SSH_SECRET_KV_KEYS = {
  probeAdminUUID: 'probe:admin_uuid',
  totpSecret: 'ssh:totp_secret',
  totpGuard: 'ssh:totp_guard',
  cmdQueue: 'ssh:cmd_queue',
  statusPrefix: 'ssh:status:',
} as const;

export type SubscriptionTarget =
  | 'mihomo'
  | 'clash'
  | 'stash'
  | 'loon'
  | 'surge'
  | 'surge-mac'
  | 'sing-box'
  | 'v2ray';

export interface EdgeEnv {
  PUBLIC_KV: KVNamespace;
  SSH_SECRET_KV: KVNamespace;
  SUB_PATH?: string;
}

export interface SubSnapshotKV {
  username: string;
  used_bytes: number;
  quota_bytes: number;
  expires_at: string | null;
  node_count: number;
  targets: Partial<Record<SubscriptionTarget, string>>;
  updated_at: string;
}

export interface SSHCommandQueueItem {
  cmd_id: string;
  node_uuid: string;
  action: 'open' | 'close';
  scope: 'my_ip' | 'all';
  client_ip: string;
  ttl_sec: number;
  created_at: string;
  expires_at: string;
}
