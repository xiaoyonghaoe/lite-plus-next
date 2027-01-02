import type {
  AddressStack,
  InboundSecurity,
  InboundTransport,
  ProxyCore,
  ProxyProtocol,
  SsNetwork,
} from '../lib/inboundRules';

export interface AgentCapabilities {
  remote_protocol?: number;
  firewall?: boolean;
  firewall_version?: number;
  protection?: boolean;
  dual_stack_listen?: boolean;
  self_upgrade?: boolean;
}

export type ServerUpgradeMode = 'manual' | 'idle' | 'window' | 'window_idle' | 'immediate';
export type ServerUpgradeStatus =
  | 'idle'
  | 'staging'
  | 'staged'
  | 'waiting_idle'
  | 'applying'
  | 'verifying'
  | 'rolled_back'
  | 'failed';

export interface ServerLatencySample {
  target_id: string;
  target_name: string;
  avg_rtt_ms: number;
  loss_pct: number;
  updated_at: string;
}

export interface ServerItem {
  uuid: string;
  name: string;
  tags: string;
  weight: number;
  region: string;
  region_override: string;
  public_remark: string;
  private_remark: string;
  hidden: boolean;
  bandwidth_text: string;
  ipv4: string;
  ipv6: string;
  dial_stack: 'dual' | 'ipv4' | 'ipv6' | 'prefer_ipv4' | 'prefer_ipv6';
  ssh_port: number;
  ssh_whitelist_enabled: boolean;
  traffic_limit_bytes: number;
  traffic_limit_type: 'sum' | 'max' | 'min' | 'up' | 'down';
  traffic_reset_day: number;
  traffic_reset_time?: string;
  traffic_reset_tz?: string;
  billing_price_micros: number;
  billing_currency: string;
  billing_cycle_days: number;
  billing_expired_at: string | null;
  auto_renewal: boolean;
  online: boolean;
  last_seen_at: string | null;
  // Live metrics attached by server list / summary endpoint
  cpu_pct?: number;
  mem_pct?: number;
  mem_used_bytes?: number;
  mem_total_bytes?: number;
  disk_pct?: number;
  disk_used_bytes?: number;
  disk_total_bytes?: number;
  load_1?: number;
  load_5?: number;
  load_15?: number;
  net_up_bps?: number;
  net_down_bps?: number;
  net_in_total?: number;
  net_out_total?: number;
  month_used_bytes?: number;
  os?: string;
  arch?: string;
  cpu_cores?: number;
  cpu_model?: string;
  uptime_sec?: number;
  tcp_conns?: number;
  udp_conns?: number;
  processes?: number;
  agent_version?: string;
  panel_version?: string;
  upgrade_available?: boolean;
  upgrade_mode?: ServerUpgradeMode;
  upgrade_auto_stage?: boolean;
  upgrade_idle_seconds?: number;
  upgrade_window_start?: string;
  upgrade_window_end?: string;
  upgrade_timezone?: string;
  upgrade_status?: ServerUpgradeStatus;
  upgrade_staged_version?: string;
  upgrade_error?: string;
  upgrade_rolled_back_version?: string;
  has_upgrade_backup?: boolean;
  active_proxy_conns?: number;
  idle_seconds?: number;
  avg_latency_ms?: number;
  latencies?: ServerLatencySample[];
  token_grace_expires_at?: string | null;
  previous_token_expires_at?: string | null;
  capabilities?: AgentCapabilities;
}

export interface TriggerServerUpgradeRequest {
  uuid: string;
  action: 'stage' | 'apply' | 'cancel' | 'rollback' | 'reset';
  force?: boolean;
  allow_downgrade?: boolean;
  target_version?: string;
  reason?: string;
}

export interface TriggerServerUpgradeResponse {
  server_uuid: string;
  action: string;
  target_version: string;
  ack: {
    ok: boolean;
    error_code?: string;
    state: string;
    current_version?: string;
    staged_version?: string;
    has_backup?: boolean;
    active_proxy_conns?: number;
    idle_seconds?: number;
    detail?: string;
  };
}

export interface BatchUpgradeServersRequest {
  uuids?: string[];
  action: 'stage' | 'apply' | 'cancel';
  force?: boolean;
  allow_downgrade?: boolean;
  target_version?: string;
}

export interface BatchUpgradeServersResponse {
  items: Array<{
    server_uuid: string;
    server_name: string;
    ok: boolean;
    state?: string;
    detail?: string;
  }>;
}

export interface AgentUpgradeHistoryItem {
  id: number;
  server_uuid: string;
  action: string;
  from_version: string;
  to_version: string;
  status: string;
  detail: string;
  actor: string;
  created_at: string;
}

export interface ServerInstallCommandResponse {
  server_uuid: string;
  agent_token?: string;
  token_masked: string;
  previous_token_expires_at: string | null;
  replaced_grace?: boolean;
  linux_cmd: string;
  docker_cmd: string;
  macos_cmd?: string;
  windows_cmd?: string;
  upgrade_cmd?: string;
}

export interface VirtualInboundItem {
  id: number;
  inbound_id: string;
  name: string;
  grant_count?: number;
  created_at: string;
}

export interface InboundStaticAccount {
  user: string;
  pass: string;
}

export interface InboundSettings {
  ss_method?: string;
  ss_network?: SsNetwork;
  tcp_header?: 'none' | 'http';
  tcp_host?: string;
  ws_path?: string;
  ws_host?: string;
  grpc_service?: string;
  grpc_multi?: boolean;
  http_path?: string;
  http_host?: string;
  http_mode?: 'auto' | 'packet-up' | 'stream-up' | 'stream-one';
  alpn?: string;
  sni?: string;
  tls_domain?: string;
  fingerprint?: string;
  spider_x?: string;
  fallback?: string;
  masquerade?: string;
  fallback_enabled?: boolean;
  fallback_dest?: string;
  reality_dest?: string;
  reality_sni?: string;
  reality_fingerprint?: string;
  reality_short_id?: string;
  reality_public_key?: string;
  reality_spider_x?: string;
  sniffing?: boolean;
  dest_override?: string[];
  route_only?: boolean;
  udp_fragment?: boolean;
  anytls_keepalive?: string;
  padding_scheme?: string;
  up_mbps?: number;
  down_mbps?: number;
  obfs_type?: '' | 'salamander';
  obfs_password?: string;
  port_hopping_ports?: string;
  hop_interval_sec?: number;
  congestion_control?: 'bbr' | 'cubic' | 'new_reno';
  zero_rtt_handshake?: boolean;
  heartbeat?: string;
  allow_transparent?: boolean;
  accounts_user?: string;
  mtproto_domain?: string;
  mtproto_ad_tag?: string;
  mtproto_outbound_tag?: string;
  vless_encryption?: string;
  xhttp_extra?: string;
  insecure?: boolean;
  egress_ips?: string[];
  external_remark?: string;
}

export interface InboundLinkedRelayNode {
  uuid: string;
  name: string;
  ipv4?: string;
  ipv6?: string;
}

export interface InboundLinkedOutbound {
  outbound_id: string;
  tag: string;
  enabled: boolean;
  nodes: InboundLinkedRelayNode[];
}

export interface FirewallGeoRule {
  mode: 'include' | 'exclude';
  code: string;
}

export interface InboundItem {
  id: string;
  source_type?: 'managed' | 'external';
  node_uuid: string;
  node_name?: string;
  name: string;
  enabled: boolean;
  sort_index: number;
  protocol: ProxyProtocol;
  core: ProxyCore;
  listen: string;
  stack: AddressStack;
  port: number;
  transport: InboundTransport;
  security: InboundSecurity;
  cert_id: string | null;
  flow: string;
  share_strategy: 'node' | 'listen' | 'other' | 'none';
  public_host: string;
  public_port: number;
  firewall_allow: boolean;
  firewall_public?: boolean;
  firewall_allow_nodes: string[];
  firewall_allow_external_inbounds?: string[];
  firewall_geo_rules?: FirewallGeoRule[];
  firewall_linked_outbounds?: InboundLinkedOutbound[];
  max_conns_per_ip: number;
  settings: InboundSettings;
  accounts?: InboundStaticAccount[];
  accounts_count?: number;
  has_ss_server_key?: boolean;
  has_external_secret?: boolean;
  reality_public_key?: string;
  mtproto_secret?: string;
  sync_status?: 'synced' | 'syncing' | 'failed' | 'offline' | 'pending';
  sync_detail?: string;
  synced_at?: string;
  virtual_inbounds: VirtualInboundItem[];
  created_at: string;
  updated_at: string;
}

export type InboundUpsertPayload = Partial<InboundItem> & {
  id?: string;
  ss_server_key?: string;
  mtproto_secret?: string;
  external_uuid?: string;
  external_password?: string;
  external_username?: string;
};

export interface RealityScanTargetResult extends RealityProbeResult {
  target: string;
  host: string;
}

export interface RealityProbeResult {
  ok: boolean;
  rtt_ms: number;
  tls_version?: string;
  tls13: boolean;
  alpn: string;
  san: string[];
  error?: string;
}

export interface RealitySniItem {
  domain: string;
  desc: string;
}

export interface RealitySniGroup {
  code: string;
  label: string;
  items: RealitySniItem[];
}

export interface RealitySniCatalog {
  source_url: string;
  synced_at?: string;
  sync_interval_hours: number;
  from_remote: boolean;
  last_error?: string;
  groups: RealitySniGroup[];
}

export interface OutboundItem {
  id: string;
  tag: string;
  protocol: ProxyProtocol | 'freedom';
  address: string;
  port: number;
  source_inbound_id: string | null;
  source_virtual_inbound_id?: number | null;
  via_outbound_id?: string | null;
  via_outbound_tag?: string;
  firewall_auto_allow?: boolean;
  node_uuids: string[];
  settings: Record<string, string | number | boolean>;
  secrets?: Record<string, string | number | boolean>;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface OutboundProbeNodeResult {
  node_uuid: string;
  node_name: string;
  ok: boolean;
  tcp_rtt_ms: number | null;
  http_rtt_ms: number | null;
  egress_ip: string;
  error_category: string;
  error_detail: string;
}

export interface RouteSourceRef {
  inbound_id: string;
  inbound_name?: string;
  virtual_inbound_id: number | null;
  virtual_inbound_name?: string;
  core?: ProxyCore;
}

export interface RouteItem {
  id: string;
  name: string;
  priority: number;
  enabled: boolean;
  system_managed?: boolean;
  system_kind?: string;
  user_ids?: string[];
  user_names?: string[];
  node_uuids: string[];
  sources: RouteSourceRef[];
  domains: string[];
  ips: string[];
  ports: string;
  network: string;
  protocols: string[];
  source_cidrs: string[];
  target_outbound_tag: string;
  failover_policy: 'none' | 'failover';
  backup_outbound_tag: string;
  created_at: string;
}

export interface GeoCatalogEntry {
  kind: 'geosite' | 'geoip';
  code: string;
  category: string;
  label: string;
}

export interface GeoRuleContentItem {
  type: 'domain' | 'full' | 'keyword' | 'regexp' | 'ip_cidr' | 'ip_range' | string;
  value: string;
}

export interface GeoRuleContentResponse {
  kind: 'geosite' | 'geoip';
  code: string;
  token: string;
  source: 'srs' | 'builtin' | string;
  version?: string;
  total: number;
  filtered: number;
  offset: number;
  limit: number;
  type_counts: Record<string, number>;
  items: GeoRuleContentItem[];
}

export interface GeoDataSourceConfig {
  repo: string;
  branch: string;
  path_prefix: string;
  mirror_base_url: string;
  refresh_interval_hours: number;
  strict_parity: boolean;
  last_tag?: string;
  last_sha256?: string;
  last_checked_at?: string;
  catalog?: GeoCatalogEntry[];
}

export interface RouteTraceHop {
  hop_index: number;
  kind: 'firewall' | 'inbound' | 'router' | 'rule' | 'outbound' | 'server' | 'external' | 'direct' | 'block' | string;
  node_uuid?: string;
  node_name?: string;
  inbound_id?: string;
  virtual_inbound_id?: number | null;
  group_id?: string;
  route_id?: string;
  outbound_id?: string;
  outbound_tag?: string;
  label: string;
  status: 'ok' | 'hit' | 'warn' | 'blocked' | string;
}

export interface RouteHitTestResult {
  final_outbound: string;
  matched_rule_id: string | null;
  matched_rule_name: string | null;
  matched_group_id?: string | null;
  dns_ips: string[];
  user_authorized: boolean | null;
  warnings: string[];
  trace: Array<{
    rule_id: string;
    rule_name: string;
    priority: number;
    matched: boolean;
    reason: string;
  }>;
  trace_hops?: RouteTraceHop[];
}

export interface UserExtraLinkItem {
  id: string;
  kind: 'link' | 'subscription';
  url: string;
  remark: string;
  name_prefix: string;
  enabled: boolean;
  expires_at: string | null;
  last_error: string;
}

export interface UserGrantRef {
  inbound_id: string;
  virtual_inbound_id: number | null;
}

export interface OnlineIpEntry {
  user_id?: string;
  node_uuid: string;
  node_name?: string;
  ip: string;
  last_seen_at: string;
}

export interface ProxyUserItem {
  id: string;
  username: string;
  status: 'active' | 'disabled' | 'expired';
  quota_bytes: number;
  used_bytes: number;
  traffic_reset_day: number;
  expires_at: string | null;
  rate_limit_bps: number;
  device_limit: number;
  remark: string;
  grants: UserGrantRef[];
  online_ips: OnlineIpEntry[];
  extra_links: UserExtraLinkItem[];
  subscription_token?: string;
  subscription_url?: string;
  created_at: string;
}

export interface DecoySiteItem {
  id: string;
  node_uuid: string;
  node_name?: string;
  domain: string;
  cert_id: string | null;
  cf_credential_id: string | null;
  template: string;
  enable_http80: boolean;
  max_conns: number;
  enabled: boolean;
  created_at: string;
}

export interface DecoyTemplateItem {
  id: string;
  slug: string;
  name: string;
  description?: string;
  builtin: boolean;
  file_count: number;
  size_bytes: number;
  sha256?: string;
  usage_count: number;
  created_at?: string;
  updated_at?: string;
}

export interface CertItem {
  id: string;
  mode: 'root' | 'acme' | 'file';
  domain: string;
  node_uuid: string | null;
  node_name?: string;
  root_cert_id: string | null;
  share_domain: string;
  cf_credential_id: string | null;
  cert_path: string;
  key_path: string;
  fingerprint_sha256: string;
  issuer: string;
  status: 'pending' | 'issued' | 'failed';
  auto_renew: boolean;
  expires_at: string | null;
  last_error: string;
  bound_count?: number;
}

export interface StatsOverviewResponse {
  stats_enabled: boolean;
  updated_at: string;
  node_usage: Array<{
    node_uuid: string;
    node_name: string;
    inbound_id: string;
    inbound_name: string;
    virtual_inbound_id: number | null;
    virtual_inbound_name: string | null;
    upload_bytes: number;
    download_bytes: number;
  }>;
  domain_granularity: '5m' | '30m' | '1d';
  time_buckets: Array<{
    bucket_start?: string;
    label: string;
    upload_bytes: number;
    download_bytes: number;
  }>;
  top_domains: Array<{
    rank: number;
    root_domain: string;
    upload_bytes: number;
    download_bytes: number;
    total_bytes: number;
    bucket_bytes: number[];
  }>;
}

export interface MonitorNodeReading {
  avg_rtt_ms?: number;
  loss_pct?: number;
  updated_at?: string;
  current_route?: string;
  route_state?: string;
}

export interface MonitorTargetItem {
  id: string;
  kind: 'latency' | 'return_route';
  name: string;
  target: string;
  mode: 'icmp' | 'tcping' | 'httping' | 'traceroute';
  ip_version: 4 | 6;
  isp: string;
  expected_route: string;
  default_on: boolean;
  apply_to_new: boolean;
  interval_sec: number;
  bound_node_uuids: string[];
  cn_reachability_nodes?: string[];
  node_metrics?: Record<string, MonitorNodeReading>;
}

export interface PingProbeResult {
  target: string;
  ok: boolean;
  avg_rtt_ms: number;
  min_rtt_ms: number;
  max_rtt_ms: number;
  loss_pct: number;
  error?: string;
}

export type TracerouteNetworkRole =
  | 'tier1'
  | 'transit'
  | 'ix'
  | 'cdn'
  | 'cn_backbone'
  | 'cn_prov'
  | 'unknown';

export interface TracerouteHopItem {
  ttl: number;
  ip?: string;
  rtt_ms?: number;
  asn?: string;
  org?: string;
  asn_source?: string;
  ptr?: string;
  backbone?: string;
  network_role?: TracerouteNetworkRole;
}

export interface TracerouteProbeResult {
  target: string;
  reached: boolean;
  hops: TracerouteHopItem[];
  error?: string;
  detected_route?: string;
  confidence?: 'high' | 'partial' | 'none';
  reason?: string;
  protocol_used?: string;
  packet_size_used?: number;
  transit_path?: string[];
}

export type ConnectivityServerProbeMode = 'directional' | 'matrix';
export type ConnectivityProbeType = 'ping' | 'traceroute' | 'both';
export type ConnectivityPingMode = 'tcping' | 'icmp' | 'httping';
export type ConnectivityTraceProtocol = 'icmp' | 'tcp' | 'auto';

export interface ConnectivityCapabilities {
  asn_mmdb_loaded: boolean;
  max_matrix_nodes: number;
  max_matrix_nodes_ping: number;
  max_matrix_nodes_trace: number;
  max_pairs: number;
  max_pairs_ping: number;
  max_pairs_trace: number;
  max_directional_pairs: number;
  max_external_sources: number;
  max_active_jobs: number;
  per_node_concurrency: number;
}

export interface ConnectivityServerProbeRequest {
  mode: ConnectivityServerProbeMode;
  source_uuids: string[];
  target_uuids?: string[];
  include_return?: boolean;
  ip_version?: 0 | 4 | 6;
  probe_type?: ConnectivityProbeType;
  ping_mode?: ConnectivityPingMode;
  trace_protocol?: ConnectivityTraceProtocol;
  port?: number;
  packet_size?: number;
}

export interface ConnectivityExternalProbeRequest {
  source_uuids: string[];
  target: string;
  ip_version?: 0 | 4 | 6;
  probe_type?: ConnectivityProbeType;
  ping_mode?: ConnectivityPingMode;
  trace_protocol?: ConnectivityTraceProtocol;
  port?: number;
  packet_size?: number;
}

export interface ConnectivityJobCreated {
  job_id: string;
  status: 'running' | 'completed' | 'canceled';
  target?: string;
  resolved_ip?: string;
  ip_version?: number;
  total: number;
  created_at: string;
}

export interface ConnectivityJobItem {
  source_uuid: string;
  source_name?: string;
  target_uuid?: string;
  target_name?: string;
  target_ip?: string;
  status: 'pending' | 'running' | 'completed' | 'error' | 'canceled';
  error_code?: string;
  error?: string;
  ping?: PingProbeResult;
  traceroute?: TracerouteProbeResult;
  finished_at?: string;
}

export interface ConnectivityJobSnapshot {
  job_id: string;
  kind: 'server' | 'external';
  mode: ConnectivityServerProbeMode | 'external';
  include_return?: boolean;
  status: 'running' | 'completed' | 'canceled';
  total: number;
  completed: number;
  target?: string;
  resolved_ip?: string;
  ip_version?: number;
  symmetric: boolean | null;
  symmetry_reason?: string;
  created_at: string;
  finished_at?: string;
  items: ConnectivityJobItem[];
}

export interface ConnectivityCancelResult {
  ok: boolean;
  status: 'canceled' | 'completed';
}

export interface NotifyTelegramConfig {
  enabled: boolean;
  bot_token_masked: string;
  has_bot_token: boolean;
  credential_error?: boolean;
  chat_id: string;
  message_thread_id: string;
  api_base_url: string;
  event_login: boolean;
  event_node_online_offline: boolean;
  event_renewal_expiry: boolean;
  event_return_route: boolean;
  enable_inline_actions?: boolean;
  silence_mode: 'off' | '24h' | '3d' | '7d' | 'forever';
  silence_until: string | null;
}

export interface NotifyServerChanConfig {
  enabled: boolean;
  has_send_key: boolean;
  send_key_masked: string;
  credential_error?: boolean;
  detected_edition?: 'max' | 'sc3' | 'turbo' | '';
  api_base_url: string;
  channel: string;
  openid: string;
  tags: string;
  noip: boolean;
  updated_at?: string;
}

export interface NotifyQQBotConfig {
  enabled: boolean;
  app_id: string;
  has_client_secret: boolean;
  client_secret_masked: string;
  credential_error?: boolean;
  target_type: 'c2c' | 'group' | 'channel';
  target_id: string;
  api_base_url: string;
  token_url: string;
  updated_at?: string;
}

export interface QQBotDiscoveredTarget {
  target_type: 'c2c' | 'group' | 'channel';
  target_id: string;
  event_type: string;
  sender_name?: string;
  guild_id?: string;
  message_preview?: string;
  replied: boolean;
  seen_at: string;
}

export interface QQBotDiscoverStatus {
  state: 'idle' | 'connecting' | 'listening' | 'completed' | 'error';
  session_id?: string;
  bot_name?: string;
  target_hint?: 'c2c' | 'group' | 'channel';
  active_intents?: number;
  error?: string;
  started_at?: string;
  expires_at?: string;
  targets: QQBotDiscoveredTarget[];
}

export interface NotifyNodeSilence {
  node_uuid: string;
  node_name: string;
  scope: 'all' | 'latency';
  until_at?: string | null;
  reason?: string;
  created_by: string;
  updated_at: string;
}

export interface AlertEventItem {
  id: number;
  kind: string;
  node_uuid?: string | null;
  severity: string;
  title: string;
  body: string;
  created_at: string;
}

export interface BillingRecordItem {
  id: string;
  server_uuid: string | null;
  server_name: string;
  paid_date: string; // YYYY-MM-DD
  type: 'renewal' | 'ip_change' | 'traffic_reset' | 'one_time';
  amount_micros: number;
  currency: string;
  fx_rate_usd: string;
  display_currency?: string;
  display_amount_micros?: number;
  note: string;
  created_at: string;
}

export interface FxRateSnapshot {
  base_currency: string;
  rates: Record<string, number>;
  freshness: 'latest' | 'cached' | 'expired' | 'unavailable';
  fetched_at: string | null;
}

export interface RenewalPlanItem {
  server_uuid: string;
  server_name: string;
  currency: string;
  unit_price_micros: number;
  renewal_count: number;
  total_native_micros: number;
  total_display_micros: number;
  billing_cycle_days: number;
  expired_at: string;
  renewal_dates: string[];
  overdue: boolean;
  projected: boolean;
  auto_renewal: boolean;
  selected: boolean;
  price_per_tb_cny_micros?: number | null;
}

export interface RenewalPlanResponse {
  target_month: string;
  display_currency: string;
  fx: FxRateSnapshot;
  available_months: string[];
  payable_total_micros: number;
  full_total_micros: number;
  saved_total_micros: number;
  original_currency_totals: Record<string, number>;
  selected_count: number;
  total_count: number;
  items: RenewalPlanItem[];
}

export interface McpSchemaProperty {
  type?: string;
  description?: string;
  enum?: string[];
  minimum?: number;
  maximum?: number;
  items?: { type?: string };
}

export interface McpJsonSchema {
  type?: string;
  required?: string[];
  properties?: Record<string, McpSchemaProperty>;
}

export interface AiToolDefinition {
  name: string;
  description: string;
  required_scope: string;
  mutating: boolean;
  inputSchema?: McpJsonSchema;
  outputSchema?: McpJsonSchema;
}

export interface McpJsonRpcResponse {
  jsonrpc: string;
  id?: number | string | null;
  result?: {
    content?: Array<{ type: string; text: string }>;
    structuredContent?: unknown;
    isError?: boolean;
  };
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface ProtectionLogSource {
  id: string;
  parser: 'caddy_json' | 'nginx_combined' | 'nginx_json' | 'sshd';
  path: string;
  deploy_mode: 'direct' | 'proxy';
}

export interface ProtectionPolicy {
  id: string;
  name?: string;
  origin?: 'inbound' | 'manual';
  inbound_id?: string;
  mode: 'observe' | 'enforce';
  protocol: 'tcp' | 'udp';
  port: number;
  syn_rate?: number;
  syn_burst?: number;
  conn_limit?: number;
  log_source_id?: string;
  request_threshold?: number;
  request_window_sec?: number;
  paths?: string[];
  path_status?: number[];
  path_threshold?: number;
  path_window_sec?: number;
  ban_duration_sec?: number;
  group_id?: string;
}

export interface ProtectionNodeConfig {
  node_uuid: string;
  revision: number;
  enabled: boolean;
  runtime_enabled: boolean;
  whitelist: string[];
  policies: ProtectionPolicy[];
  log_sources: ProtectionLogSource[];
  updated_at?: string;
}

export interface ProtectionBan {
  id: string;
  node_uuid: string;
  group_id?: string | null;
  ip: string;
  reason_type: 'local' | 'shared' | 'manual' | string;
  detail: string;
  expires_at: string;
  revoked_at?: string | null;
  created_at: string;
}

export interface ProtectionGroup {
  id: string;
  name: string;
  revision: number;
  members: string[];
  created_at: string;
  updated_at: string;
}

export interface FirewallNodePolicy {
  node_uuid: string;
  revision: number;
  default_deny_v4: boolean;
  default_deny_v6: boolean;
  block_ping_v4: boolean;
  block_ping_v6: boolean;
  protection_enabled?: boolean;
}

export interface FirewallRuleItem {
  id: string;
  node_uuid: string;
  origin: 'web' | 'imported' | 'inbound' | 'outbound' | 'file' | 'host';
  inbound_id: string | null;
  inbound_name?: string;
  outbound_id?: string | null;
  outbound_tag?: string;
  source_inbound_id?: string | null;
  source_inbound_name?: string;
  action: 'allow' | 'deny';
  protocol: 'tcp' | 'udp';
  port: string;
  source: string;
  source_kind?: 'any' | 'cidr' | 'geoip' | 'geoip_not' | string;
  source_ref?: string;
  stack: 'v4' | 'v6';
  priority: number;
  enabled: boolean;
  comment: string;
}

export interface SshWhitelistEntry {
  id: string;
  scope: 'global' | 'node';
  node_uuid: string | null;
  cidr: string;
  note: string;
  created_at: string;
}

export interface SshTempGrant {
  id: string;
  node_uuid: string;
  scope: 'my_ip' | 'all';
  client_ip: string;
  ttl_sec: number;
  source: 'panel' | 'cf_2fa';
  expires_at: string;
  revoked_at: string | null;
}

export interface CfCredentialItem {
  id: string;
  name: string;
  root_domain: string;
  zone_id: string;
  account_id: string;
  token_masked: string;
  status: 'ok' | 'failed' | 'unknown';
  last_verified_at: string | null;
}

export interface CfEdgeConfig {
  probe_enabled: boolean;
  sub_enabled: boolean;
  sub_mode: 'panel' | 'cf_kv';
  sub_base_url: string;
  sub_path: string;
  public_kv_account_id: string;
  public_kv_namespace_id: string;
  has_public_kv_token: boolean;
  public_kv_token_masked?: string;
  probe_push_interval_min: number;
  probe_admin_uuid: string;
  ssh_kv_account_id: string;
  ssh_kv_namespace_id: string;
  has_ssh_kv_token: boolean;
  ssh_kv_token_masked?: string;
  admin_totp_enabled?: boolean;
  has_ssh_totp_secret: boolean;
  ssh_totp_synced_at?: string;
  ssh_poll_interval_sec?: number;
  ssh_poll_max_daily?: number;
  ssh_poll_today_count?: number;
  ssh_poll_last_at?: string;
  updated_at?: string;
}

export interface PanelAccessUserRef {
  id: string;
  username: string;
}

export interface PanelAccessConfig {
  block_public_panel: boolean;
  admin_proxy_only: boolean;
  admin_proxy_user_ids: string[];
  admin_proxy_users: PanelAccessUserRef[];
  panel_host_override?: string;
  trust_proxy_headers: boolean;
  trusted_proxy_cidrs?: string;
  effective_port: number;
  effective_domains: string[];
  effective_ips: string[];
  firewall_enforced?: boolean;
  panel_host_node_uuid?: string;
  panel_host_node_name?: string;
  updated_at?: string;
}

export interface DashboardSummary {
  db_size_bytes: number;
  db_file_bytes: number;
  db_wal_shm_bytes: number;
  month_billing?: {
    year: number;
    month: number;
    currency: string;
    paid_micros: number;
    year_paid_micros: number;
    remaining_prepaid_micros: number;
    pending_micros: number;
    expiring_soon: number;
  };
  today_upload_bytes: number;
  today_download_bytes: number;
  avg_latency_ms: number;
  monitor_target_count: number;
  loss_alert_count: number;
  latency_trend_6h: number[];
  alerts: {
    offline: number;
    load: number;
    latency: number;
    expiring_soon: number;
  };
  today_hourly: Array<{ hour: string; up_gib: number; down_gib: number }>;
  daily_billed_30d: Array<{ date: string; gib: number }>;
}

export interface CFSMMarketTheme {
  id: string;
  short: string;
  name: string;
  title: string;
  description: string;
  author: string;
  url: string;
  branch: string;
  tree_url: string;
  cover: string;
  preview: string;
  tags?: string[];
  stars?: number;
}

export interface CFSMThemeMarketResponse {
  schema: number;
  source_url: string;
  themes: CFSMMarketTheme[];
}

export interface CFSMThemeCommit {
  commit_id: string;
  short_sha: string;
  release_date: string;
  message: string;
  tree_url: string;
}

export interface ProbeThemesListResponse {
  active_theme: string;
  active_theme_url: string;
  builtin_url?: string;
  is_builtin: boolean;
  probe_url: string;
  market_url?: string;
  theme_options?: Record<string, unknown>;
}

// ============================================================================
// Infinite Topology Canvas & Virtual Route Groups (1:1 Binding)
// ============================================================================
export interface RouteGroupRule {
  id: string;
  name: string;
  priority: number;
  enabled: boolean;
  domains: string[];
  ips: string[];
  ports?: string;
  network?: string;
  protocols: string[];
  sources?: string[];
  user_ids?: string[];
  user_names?: string[];
  target_outbound_tag: string;
  failover_policy: 'none' | 'failover';
  backup_outbound_tag?: string;
}

export interface RouteGroup {
  id: string;
  name: string;
  description?: string;
  inherit_global_base: boolean;
  final_outbound_tag: string;
  is_global_base: boolean;
  bindings: RouteSourceRef[];
  rules: RouteGroupRule[];
  created_at: string;
  updated_at: string;
}

export interface RouteGroupRuleInput {
  id?: string;
  name: string;
  priority?: number;
  enabled?: boolean;
  domains?: string[];
  ips?: string[];
  ports?: string;
  network?: string;
  protocols?: string[];
  sources?: string[];
  user_ids?: string[];
  target_outbound_tag: string;
  failover_policy?: 'none' | 'failover';
  backup_outbound_tag?: string;
}

export interface RouteGroupInput {
  name: string;
  description?: string;
  inherit_global_base?: boolean;
  final_outbound_tag?: string;
  is_global_base?: boolean;
  bindings?: RouteSourceRef[];
  rules?: RouteGroupRuleInput[];
}

export interface TopologyServerSummary {
  uuid: string;
  name: string;
  region: string;
  ipv4?: string;
  ipv6?: string;
  online: boolean;
  ssh_port: number;
  ssh_whitelist_enabled: boolean;
  default_deny: boolean;
  block_ping: boolean;
  protection_enabled: boolean;
  firewall_supported: boolean;
  firewall_geoip_supported: boolean;
}

export interface TopologyInboundItem extends InboundItem {
  physical_user_count: number;
  virtual_user_counts: Record<string, number>;
  bound_group_id?: string;
  virtual_group_ids?: Record<string, string>;
}

export interface TopologyManualFirewallRule {
  id: string;
  node_uuid: string;
  origin: string;
  action: 'allow' | 'deny';
  protocol: 'tcp' | 'udp';
  port: string;
  source: string;
  source_kind: 'any' | 'cidr' | 'geoip' | 'geoip_not' | string;
  source_ref: string;
  stack: 'v4' | 'v6';
  priority: number;
  enabled: boolean;
  comment: string;
}

export interface TopologyUserSummary {
  id: string;
  username: string;
  status: 'active' | 'disabled' | 'expired';
  grants: RouteSourceRef[];
}

export interface TopologyLayout {
  view_key: string;
  viewport: { x?: number; y?: number; zoom?: number };
  positions: Record<string, { x: number; y: number }>;
  ui_prefs: Record<string, unknown>;
  updated_at?: string;
}

export interface TopologyGeoCatalogItem {
  type: 'geosite' | 'geoip';
  code: string;
  category: string;
  description: string;
}

export interface TopologyGraphSnapshot {
  servers: TopologyServerSummary[];
  inbounds: TopologyInboundItem[];
  external_inbounds: InboundItem[];
  manual_firewall_rules: TopologyManualFirewallRule[];
  outbounds: OutboundItem[];
  route_groups: RouteGroup[];
  legacy_routes: RouteItem[];
  geo_catalog: {
    geosites: TopologyGeoCatalogItem[];
    geoips: TopologyGeoCatalogItem[];
    manifest?: { version?: string; built_at?: string };
  };
  users: TopologyUserSummary[];
  layout: TopologyLayout;
}

export interface TopologyOperation {
  kind:
    | 'set_inbound_firewall'
    | 'set_host_policy'
    | 'link_relay_to_landing'
    | 'unlink_outbound_firewall'
    | 'set_outbound_chain'
    | 'bind_route_group'
    | 'set_direct_outbound'
    | 'upsert_route_group'
    | 'delete_route_group'
    | 'create_manual_fw_rule'
    | 'delete_manual_fw_rule';
  inbound_id?: string;
  firewall_public?: boolean;
  firewall_geo_rules?: FirewallGeoRule[];
  firewall_allow_external_inbounds?: string[];
  firewall_allow_nodes?: string[];
  node_uuid?: string;
  default_deny?: boolean;
  block_ping?: boolean;
  relay_node_uuid?: string;
  landing_inbound_id?: string;
  landing_virtual_inbound_id?: number | null;
  outbound_id?: string;
  outbound_tag?: string;
  via_outbound_id?: string;
  firewall_auto_allow?: boolean;
  source?: RouteSourceRef;
  group_id?: string;
  target_outbound_tag?: string;
  route_group?: RouteGroupInput;
  rule_id?: string;
  action?: 'allow' | 'deny';
  protocol?: 'tcp' | 'udp';
  port?: string;
  source_cidr?: string;
  source_kind?: 'any' | 'cidr' | 'geoip' | 'geoip_not';
  source_ref?: string;
  stack?: 'v4' | 'v6';
  comment?: string;
}

export interface LegacyRouteMigrationItem {
  route_id: string;
  route_name: string;
  action: 'migrated_active' | 'shadowed_disabled' | 'partial_shadowed_disabled' | 'skipped_orphan';
  target_group_ids?: string[];
  target_group_names?: string[];
  active_slot_count: number;
  shadowed_slot_count: number;
  detail?: string;
}

export interface LegacyRouteMigrationGroupSummary {
  group_id: string;
  name: string;
  binding_count: number;
  rule_count: number;
}

export interface LegacyRouteMigrationResult {
  dry_run: boolean;
  total: number;
  migrated_count: number;
  shadowed_disabled_count: number;
  skipped_count: number;
  created_groups: LegacyRouteMigrationGroupSummary[];
  items: LegacyRouteMigrationItem[];
  affected_nodes: string[];
}

export interface TopologyDiffItem {
  index: number;
  kind: string;
  summary: string;
  detail?: string;
  affected_nodes?: string[];
}

export interface TopologyApplyResult {
  dry_run: boolean;
  applied_count: number;
  changes: TopologyDiffItem[];
  affected_nodes: string[];
  warnings?: string[];
}
