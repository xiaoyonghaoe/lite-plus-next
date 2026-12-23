/**
 * Locked Cloudflare KV key contracts & strict binding isolation for Lite-Plus Next Edge.
 *
 * Hard Security Red Lines:
 * - Public subscription page `/<sub_path>/<token>` is strictly read-only (ZERO token rotation,
 *   ZERO panel origin callbacks).
 * - Public CFSM probe `/` NEVER renders SSH controls or leaks `probe_admin_uuid`, and `/admin` & `/login` return 404.
 * - `SSH_SECRET_KV` (`ssh:totp_secret`, `ssh:totp_guard`, `ssh:cmd_queue`, `probe:admin_uuid`)
 *   is isolated from `PUBLIC_KV` and NEVER exposed to client JS.
 */

export const PUBLIC_KV_KEYS = {
  subPrefix: 'sub:',
  probeLive: 'probe:live',
  probeHistory: 'probe:history',
  probeMeta: 'probe:meta',
  probeThemeActive: 'probe:theme:active',
  probeThemeFilePrefix: 'probe:theme:file:',
} as const;

export interface ProbeThemeActiveKV {
  short: string;
  version?: string;
  bundle_sha256?: string;
  files?: Record<string, string>;
  updated_at?: string;
}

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
  ASSETS?: {
    fetch: (input: Request | string) => Promise<Response>;
  };
}

export interface SubNodePreview {
  name: string;
  protocol: string;
  security: string;
  transport: string;
  address: string;
  port: number;
  uri: string;
}

export interface SubSnapshotKV {
  username: string;
  upload_bytes?: number;
  download_bytes?: number;
  used_bytes?: number;
  quota_bytes?: number;
  expires_at?: string | null;
  node_count?: number;
  userinfo?: string;
  profile_title?: string;
  nodes_preview?: SubNodePreview[];
  targets?: Partial<Record<SubscriptionTarget, string>>;
  updated_at?: string;
}

export type KVSubPayload = SubSnapshotKV;

export interface ProbeLatencyTarget {
  id: string;
  name: string;
  rtt_ms: number | null;
  loss_pct: number;
  bars_1h: Array<'ok' | 'warn' | 'down'>;
}

export interface ProbeLiveNode {
  uuid: string;
  name: string;
  region: string;
  os: string;
  arch: string;
  online: boolean;
  last_seen_at: string;
  cpu_pct: number;
  mem_pct: number;
  mem_used_bytes?: number;
  swap_pct: number;
  swap_used_bytes?: number;
  swap_total_bytes?: number;
  disk_pct: number;
  disk_used_bytes?: number;
  load_1: number;
  load_5?: number;
  load_15?: number;
  net_up_bps: number;
  net_down_bps: number;
  total_up_bytes: number;
  total_down_bytes: number;
  month_used_bytes: number;
  month_rx_bytes?: number;
  month_tx_bytes?: number;
  month_limit_bytes: number;
  traffic_reset_day?: number;
  uptime_sec?: number;
  processes?: number;
  tcp_conn?: number;
  udp_conn?: number;
  agent_version?: string;
  latency_targets: ProbeLatencyTarget[];
  return_routes?: Array<{ isp: string; route: string; ok: boolean }>;
}

export interface ProbeLiveKV {
  updated_at: string;
  nodes: ProbeLiveNode[];
}

export interface ProbeHistoryPoint {
  ts: string;
  up_bps: number;
  down_bps: number;
  cpu_pct?: number;
  mem_pct?: number;
  avg_rtt_ms?: number;
}

export interface ProbeHistoryKV {
  updated_at: string;
  aggregate: ProbeHistoryPoint[];
  by_node: Record<
    string,
    {
      load: Array<{
        ts: string;
        cpu: number;
        mem: number;
        load: number;
        net_in_bps?: number;
        net_out_bps?: number;
      }>;
      ping: Array<{ ts: string; target: string; rtt_ms: number | null; loss_pct: number }>;
    }
  >;
}

export interface ProbeMetaKV {
  site_title: string;
  site_description?: string;
  theme?: string;
  theme_options?: Record<string, unknown>;
  theme_settings?: Record<string, unknown>;
  custom_ct_name?: string;
  custom_cu_name?: string;
  custom_cm_name?: string;
  custom_bd_name?: string;
  updated_at: string;
  nodes: Array<{
    uuid: string;
    name: string;
    tags?: string;
    public_remark?: string;
    region: string;
    os: string;
    arch: string;
    cpu_cores: number;
    cpu_model?: string;
    mem_total_bytes: number;
    disk_total_bytes: number;
    bandwidth_text: string;
    weight: number;
    has_ipv4?: boolean;
    has_ipv6?: boolean;
    traffic_calc_type?: string;
    billing_price?: string;
    billing_cycle?: string;
    currency?: string;
    expire_date?: string;
    auto_renewal?: boolean;
  }>;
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

export interface SSHNodeStatusKV {
  node_uuid: string;
  open: boolean;
  scope?: 'my_ip' | 'all';
  client_ip?: string;
  expires_at?: string;
  updated_at: string;
}

export interface TOTPGuardRecord {
  last_used_slot: number;
  ip_failures: Record<string, { count: number; window_start_ms: number; locked_until_ms: number }>;
}
