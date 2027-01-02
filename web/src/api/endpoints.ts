import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { registerPasskey } from './auth';
import { apiRequest, apiRequestText } from './client';
import { formatStatsBucketLabel } from '../lib/statsFormat';
import type { components } from './generated/schema';
import type {
  AgentUpgradeHistoryItem,
  AiToolDefinition,
  AlertEventItem,
  BatchUpgradeServersRequest,
  BatchUpgradeServersResponse,
  BillingRecordItem,
  CertItem,
  CfCredentialItem,
  CfEdgeConfig,
  ConnectivityCancelResult,
  ConnectivityCapabilities,
  ConnectivityExternalProbeRequest,
  ConnectivityJobCreated,
  ConnectivityJobSnapshot,
  ConnectivityServerProbeRequest,
  DashboardSummary,
  DecoySiteItem,
  DecoyTemplateItem,
  FirewallNodePolicy,
  FirewallRuleItem,
  FxRateSnapshot,
  GeoDataSourceConfig,
  GeoRuleContentResponse,
  InboundItem,
  InboundUpsertPayload,
  LegacyRouteMigrationResult,
  CFSMThemeCommit,
  CFSMThemeMarketResponse,
  McpJsonRpcResponse,
  MonitorNodeReading,
  MonitorTargetItem,
  NotifyNodeSilence,
  NotifyQQBotConfig,
  QQBotDiscoverStatus,
  NotifyServerChanConfig,
  NotifyTelegramConfig,
  OnlineIpEntry,
  OutboundItem,
  OutboundProbeNodeResult,
  PanelAccessConfig,
  PingProbeResult,
  ProbeThemesListResponse,
  ProtectionBan,
  ProtectionGroup,
  ProtectionNodeConfig,
  ProxyUserItem,
  RealityProbeResult,
  RealityScanTargetResult,
  RealitySniCatalog,
  RenewalPlanResponse,
  RouteGroup,
  RouteGroupInput,
  RouteHitTestResult,
  RouteItem,
  RouteSourceRef,
  RouteTraceHop,
  ServerInstallCommandResponse,
  ServerItem,
  SshTempGrant,
  SshWhitelistEntry,
  StatsOverviewResponse,
  TopologyApplyResult,
  TopologyGraphSnapshot,
  TopologyLayout,
  TopologyOperation,
  TracerouteProbeResult,
  TriggerServerUpgradeRequest,
  TriggerServerUpgradeResponse,
  VirtualInboundItem,
} from './types';

export type APITokenSummary = components['schemas']['APITokenSummary'];
export type CreateTokenRequest = components['schemas']['CreateTokenRequest'];
export type CreateTokenResult = components['schemas']['CreateTokenResult'];
export type AuditLogEntry = components['schemas']['AuditLogEntry'];
export type PasskeySummary = components['schemas']['PasskeySummary'];
export type TOTPSetupResult = components['schemas']['TOTPSetupResult'];

interface ListWrap<T> {
  items: T[];
}

function unwrapList<T>(res: T[] | ListWrap<T> | null | undefined): T[] {
  if (!res) return [];
  if (Array.isArray(res)) return res;
  return Array.isArray(res.items) ? res.items : [];
}

// ── Backend wire DTOs for lossless adapter normalization (zero `any`) ──

interface BackendDashboardSummary {
  database_bytes: number;
  database_file_bytes?: number;
  database_wal_shm_bytes?: number;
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
  today_traffic: {
    upload_bytes: number;
    download_bytes: number;
    total_bytes: number;
    in_rate_bps: number;
    out_rate_bps: number;
  };
  latency_overview: {
    avg_rtt_ms: number;
    target_count: number;
    loss_alert_count: number;
    latency_trend_6h?: number[];
  };
  alert_overview: {
    offline_count: number;
    load_count: number;
    latency_count: number;
    expiring_count: number;
  };
  hourly_today: Array<{ hour: number; upload_bytes: number; download_bytes: number }>;
  daily_billed_30d: Array<{ biz_date: string; net_billed_bytes?: number; effective_bytes?: number }>;
}

interface BackendCreateServerResult {
  server?: ServerItem;
  agent_token?: string;
}

interface BackendInstallCommandsResult {
  server_uuid: string;
  commands: Record<string, string>;
  upgrade_command?: string;
}

interface BackendRotateServerTokenResult {
  server_uuid: string;
  agent_token: string;
  previous_grace_until: string;
  replaced_grace?: boolean;
}

interface BackendRouteItem {
  id: string;
  name: string;
  priority: number;
  enabled: boolean;
  system_managed?: boolean;
  system_kind?: string;
  user_ids?: string[];
  user_names?: string[];
  node_uuids: string[];
  route_sources?: RouteSourceRef[];
  domains: string[];
  ips: string[];
  ports?: string;
  network?: string;
  protocols: string[];
  sources?: string[];
  target_outbound_tag: string;
  failover_policy: 'none' | 'failover';
  backup_outbound_tag?: string;
  created_at: string;
}

interface BackendRouteTestResult {
  final_outbound: string;
  matched_route_id?: string;
  matched_route_name?: string;
  matched_group_id?: string;
  resolved_ips?: string[];
  grant_check?: { checked: boolean; allowed: boolean; reason?: string };
  warnings?: string[];
  trace: Array<{
    route_id: string;
    route_name: string;
    priority: number;
    matched: boolean;
    reason: string;
  }>;
  trace_hops?: RouteTraceHop[];
}

interface BackendGeoDataConfig {
  owner_repo: string;
  branch: string;
  path_prefix: string;
  mirror_base_url: string;
  refresh_interval_hours: number;
}

interface BackendGeoCatalogEntry {
  code: string;
  category: string;
  label?: string;
  description?: string;
}

interface BackendGeoCatalogResponse {
  geosites?: BackendGeoCatalogEntry[];
  geoips?: BackendGeoCatalogEntry[];
  config: BackendGeoDataConfig;
  manifest?: {
    version?: string;
    content_sha256?: string;
    strict_parity?: boolean;
    built_at?: string;
  } | null;
}

interface BackendRealityProbeResponse {
  ok: boolean;
  rtt_ms: number;
  tls_version?: string;
  tls13?: boolean;
  alpn?: string;
  cert_sans?: string[];
  san?: string[];
  error?: string;
}

interface BackendProxyUser extends Omit<ProxyUserItem, 'online_ips' | 'subscription_token'> {
  subscriptions?: Array<{ id: string; token?: string; enabled: boolean }>;
  online_ips?: ProxyUserItem['online_ips'];
  subscription_token?: string;
}

interface BackendFxSnapshot {
  base_currency: string;
  rates: Record<string, string | number>;
  freshness: FxRateSnapshot['freshness'];
  fetched_at?: string | null;
}

interface BackendTargetBindingView {
  target: Omit<MonitorTargetItem, 'bound_node_uuids' | 'cn_reachability_nodes' | 'node_metrics'>;
  bindings: Array<{
    server_uuid: string;
    check_cn_reachability: boolean;
    avg_rtt_ms?: number;
    loss_pct?: number;
    updated_at?: string;
    current_route?: string;
    route_state?: string;
  }>;
}

interface BackendSSHNodeState {
  server_uuid: string;
  server_name: string;
  online: boolean;
  ssh_port: number;
  ssh_whitelist_enabled: boolean;
  effective_cidr_count: number;
  active_temp_grants: SshTempGrant[];
}

interface BackendStatsNodeUsage {
  range: string;
  items: Array<{
    node_uuid: string;
    node_name: string;
    inbound_id: string;
    inbound_name: string;
    virtual_inbound_id?: number | null;
    virtual_inbound_name?: string;
    upload_bytes: number;
    download_bytes: number;
  }>;
}

interface BackendStatsDomains {
  window: string;
  granularity: '5m' | '30m' | '1d';
  series: Array<{ bucket_start: string; upload_bytes: number; download_bytes: number }>;
  top_domains: Array<{
    root_domain: string;
    upload_bytes: number;
    download_bytes: number;
    total_bytes: number;
    buckets: Record<string, number>;
  }>;
}

interface BackendCfCredential {
  id: string;
  name: string;
  root_domain: string;
  zone_id: string;
  account_id?: string;
  token_masked: string;
  status: 'valid' | 'invalid' | 'ok' | 'failed' | 'unknown';
  last_verified_at?: string | null;
}

interface BackendCfEdgeConfig {
  probe_enabled?: boolean;
  sub_enabled?: boolean;
  sub_mode: 'panel' | 'cf_kv';
  sub_base_url: string;
  sub_path: string;
  public_kv_account_id: string;
  public_kv_namespace_id: string;
  public_kv_token_set?: boolean;
  has_public_kv_token?: boolean;
  public_kv_token_masked?: string;
  probe_push_interval_min: number;
  probe_admin_uuid: string;
  ssh_kv_account_id: string;
  ssh_kv_namespace_id: string;
  ssh_kv_token_set?: boolean;
  has_ssh_kv_token?: boolean;
  ssh_kv_token_masked?: string;
  admin_totp_enabled?: boolean;
  ssh_totp_configured?: boolean;
  has_ssh_totp_secret?: boolean;
  ssh_totp_synced_at?: string;
  ssh_poll_interval_sec?: number;
  ssh_poll_max_daily?: number;
  ssh_poll_today_count?: number;
  ssh_poll_last_at?: string;
  updated_at?: string;
}

function mapBackendRoute(r: BackendRouteItem): RouteItem {
  return {
    id: r.id,
    name: r.name,
    priority: r.priority,
    enabled: r.enabled,
    system_managed: Boolean(r.system_managed),
    system_kind: r.system_kind ?? '',
    user_ids: r.user_ids ?? [],
    user_names: r.user_names ?? [],
    node_uuids: r.node_uuids ?? [],
    sources: r.route_sources ?? [],
    domains: r.domains ?? [],
    ips: r.ips ?? [],
    ports: r.ports ?? '',
    network: r.network ?? '',
    protocols: r.protocols ?? [],
    source_cidrs: r.sources ?? [],
    target_outbound_tag: r.target_outbound_tag,
    failover_policy: r.failover_policy,
    backup_outbound_tag: r.backup_outbound_tag ?? '',
    created_at: r.created_at,
  };
}

function mapCfCredential(c: BackendCfCredential): CfCredentialItem {
  const mappedStatus: CfCredentialItem['status'] =
    c.status === 'valid' || c.status === 'ok'
      ? 'ok'
      : c.status === 'invalid' || c.status === 'failed'
        ? 'failed'
        : 'unknown';
  return {
    id: c.id,
    name: c.name,
    root_domain: c.root_domain,
    zone_id: c.zone_id,
    account_id: c.account_id ?? '',
    token_masked: c.token_masked,
    status: mappedStatus,
    last_verified_at: c.last_verified_at ?? null,
  };
}

function mapCfEdgeConfig(cfg: BackendCfEdgeConfig): CfEdgeConfig {
  return {
    probe_enabled: cfg.probe_enabled !== false,
    sub_enabled: cfg.sub_enabled !== false,
    sub_mode: cfg.sub_mode,
    sub_base_url: cfg.sub_base_url,
    sub_path: cfg.sub_path,
    public_kv_account_id: cfg.public_kv_account_id,
    public_kv_namespace_id: cfg.public_kv_namespace_id,
    has_public_kv_token: Boolean(cfg.public_kv_token_set ?? cfg.has_public_kv_token),
    public_kv_token_masked: cfg.public_kv_token_masked ?? '',
    probe_push_interval_min: cfg.probe_push_interval_min,
    probe_admin_uuid: cfg.probe_admin_uuid,
    ssh_kv_account_id: cfg.ssh_kv_account_id,
    ssh_kv_namespace_id: cfg.ssh_kv_namespace_id,
    has_ssh_kv_token: Boolean(cfg.ssh_kv_token_set ?? cfg.has_ssh_kv_token),
    ssh_kv_token_masked: cfg.ssh_kv_token_masked ?? '',
    admin_totp_enabled: Boolean(cfg.admin_totp_enabled),
    has_ssh_totp_secret: Boolean(cfg.ssh_totp_configured ?? cfg.has_ssh_totp_secret),
    ssh_totp_synced_at: cfg.ssh_totp_synced_at ?? '',
    ssh_poll_interval_sec: cfg.ssh_poll_interval_sec ?? 15,
    ssh_poll_max_daily: cfg.ssh_poll_max_daily ?? 0,
    ssh_poll_today_count: cfg.ssh_poll_today_count ?? 0,
    ssh_poll_last_at: cfg.ssh_poll_last_at ?? '',
    updated_at: cfg.updated_at,
  };
}

// ============================================================================
// Servers & Dashboard
// ============================================================================
export function useServers() {
  return useQuery({
    queryKey: ['servers'],
    queryFn: async () =>
      unwrapList(await apiRequest<ServerItem[] | ListWrap<ServerItem>>('/api/v1/servers')).map(
        (s) => ({
          ...s,
          previous_token_expires_at: s.previous_token_expires_at ?? s.token_grace_expires_at ?? null,
        }),
      ),
    refetchInterval: 10_000,
    retry: false,
  });
}

export function useDashboardSummary() {
  return useQuery({
    queryKey: ['dashboard', 'summary'],
    queryFn: async (): Promise<DashboardSummary> => {
      const raw = await apiRequest<BackendDashboardSummary>('/api/v1/dashboard/summary');
      const GIB = 1024 * 1024 * 1024;
      return {
        db_size_bytes: raw.database_bytes ?? 0,
        db_file_bytes: raw.database_file_bytes ?? raw.database_bytes ?? 0,
        db_wal_shm_bytes: raw.database_wal_shm_bytes ?? 0,
        month_billing: raw.month_billing,
        today_upload_bytes: raw.today_traffic?.upload_bytes ?? 0,
        today_download_bytes: raw.today_traffic?.download_bytes ?? 0,
        avg_latency_ms: raw.latency_overview?.avg_rtt_ms ?? 0,
        monitor_target_count: raw.latency_overview?.target_count ?? 0,
        loss_alert_count: raw.latency_overview?.loss_alert_count ?? 0,
        latency_trend_6h: raw.latency_overview?.latency_trend_6h ?? [],
        alerts: {
          offline: raw.alert_overview?.offline_count ?? 0,
          load: raw.alert_overview?.load_count ?? 0,
          latency: raw.alert_overview?.latency_count ?? 0,
          expiring_soon: raw.alert_overview?.expiring_count ?? 0,
        },
        today_hourly: (raw.hourly_today ?? []).map((pt) => ({
          hour: `${String(pt.hour).padStart(2, '0')}:00`,
          up_gib: Number((pt.upload_bytes / GIB).toFixed(3)),
          down_gib: Number((pt.download_bytes / GIB).toFixed(3)),
        })),
        daily_billed_30d: (raw.daily_billed_30d ?? []).map((pt) => {
          const bytes = pt.net_billed_bytes ?? pt.effective_bytes ?? 0;
          return {
            date: pt.biz_date,
            gib: Number((bytes / GIB).toFixed(3)),
          };
        }),
      };
    },
    refetchInterval: 10_000,
    retry: false,
  });
}

export function useUpsertServerMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (
      payload: Partial<ServerItem> & { uuid?: string },
    ): Promise<ServerItem & { agent_token?: string }> => {
      if (payload.uuid) {
        const { uuid, ssh_whitelist_enabled, ...serverFields } = payload;
        const hasServerFields = Object.keys(serverFields).some(
          (k) => serverFields[k as keyof typeof serverFields] !== undefined,
        );
        let updated: ServerItem | null = null;
        if (hasServerFields || ssh_whitelist_enabled === undefined) {
          updated = await apiRequest<ServerItem>(`/api/v1/servers/${encodeURIComponent(uuid)}`, {
            method: 'PUT',
            body: serverFields,
          });
        }
        if (ssh_whitelist_enabled !== undefined) {
          await apiRequest<BackendSSHNodeState>(
            `/api/v1/firewall/ssh/nodes/${encodeURIComponent(uuid)}`,
            {
              method: 'PUT',
              body: {
                ssh_port: payload.ssh_port,
                ssh_whitelist_enabled,
              },
            },
          );
          if (!updated) {
            updated = await apiRequest<ServerItem>(`/api/v1/servers/${encodeURIComponent(uuid)}`);
          } else {
            updated = { ...updated, ssh_whitelist_enabled };
          }
        }
        return updated as ServerItem;
      }
      const res = await apiRequest<BackendCreateServerResult | ServerItem>('/api/v1/servers', {
        method: 'POST',
        body: payload,
      });
      if ('server' in res && res.server) {
        return {
          ...res.server,
          previous_token_expires_at:
            res.server.previous_token_expires_at ?? res.server.token_grace_expires_at ?? null,
          agent_token: res.agent_token,
        };
      }
      return res as ServerItem;
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['servers'] });
      void qc.invalidateQueries({ queryKey: ['firewall', 'ssh'] });
      void qc.invalidateQueries({ queryKey: ['dashboard'] });
    },
  });
}

export function useDeleteServerMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (uuid: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/servers/${encodeURIComponent(uuid)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['servers'] }),
  });
}

export function useCalibrateTrafficMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { uuid: string; target_bytes: number; note: string }) =>
      apiRequest<{ ok: boolean }>(
        `/api/v1/servers/${encodeURIComponent(payload.uuid)}/traffic/calibrate`,
        {
          method: 'POST',
          body: { target_bytes: payload.target_bytes, note: payload.note },
        },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['servers'] });
      void qc.invalidateQueries({ queryKey: ['dashboard'] });
    },
  });
}

export function useResetTrafficCalibrationMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (uuid: string) =>
      apiRequest<{ server_uuid: string; effective_bytes: number }>(
        `/api/v1/servers/${encodeURIComponent(uuid)}/traffic/calibrate`,
        { method: 'DELETE' },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['servers'] });
      void qc.invalidateQueries({ queryKey: ['dashboard'] });
    },
  });
}

export function useServerInstallCommand(uuid: string | null, rawToken?: string | null) {
  return useQuery({
    queryKey: ['servers', uuid, 'install', rawToken ?? ''],
    enabled: Boolean(uuid),
    queryFn: async (): Promise<ServerInstallCommandResponse> => {
      const qs = rawToken ? `?token=${encodeURIComponent(rawToken)}` : '';
      const res = await apiRequest<BackendInstallCommandsResult>(
        `/api/v1/servers/${encodeURIComponent(uuid ?? '')}/install-commands${qs}`,
      );
      return {
        server_uuid: res.server_uuid,
        agent_token: rawToken ?? undefined,
        token_masked: rawToken ? `${rawToken.slice(0, 4)}••••` : '未携带明文（可点击轮换生成）',
        previous_token_expires_at: null,
        linux_cmd: res.commands['linux'] ?? '',
        docker_cmd: res.commands['docker'] ?? '',
        macos_cmd: res.commands['macos'] ?? '',
        windows_cmd: res.commands['windows'] ?? '',
        upgrade_cmd: res.upgrade_command ?? res.commands['upgrade'] ?? '',
      };
    },
    retry: false,
  });
}

export function useDetectServerRegionsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiRequest<{ updated: number; results: Record<string, string> }>(
        '/api/v1/servers/detect-regions',
        { method: 'POST' },
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['servers'] }),
  });
}

export function useTriggerServerUpgradeMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ uuid, ...body }: TriggerServerUpgradeRequest) =>
      apiRequest<TriggerServerUpgradeResponse>(
        `/api/v1/servers/${encodeURIComponent(uuid)}/upgrade`,
        {
          method: 'POST',
          body,
        },
      ),
    onSettled: (_data, _err, vars) => {
      void qc.invalidateQueries({ queryKey: ['servers'] });
      void qc.invalidateQueries({ queryKey: ['servers', vars.uuid, 'upgrade-history'] });
    },
  });
}

export function useBatchUpgradeServersMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: BatchUpgradeServersRequest) =>
      apiRequest<BatchUpgradeServersResponse>('/api/v1/servers/upgrade-batch', {
        method: 'POST',
        body,
      }),
    onSettled: () => void qc.invalidateQueries({ queryKey: ['servers'] }),
  });
}

export function useServerUpgradeHistory(uuid: string | null | undefined, enabled = true) {
  return useQuery({
    queryKey: ['servers', uuid ?? '', 'upgrade-history'],
    enabled: Boolean(uuid) && enabled,
    queryFn: async () => {
      const res = await apiRequest<ListWrap<AgentUpgradeHistoryItem>>(
        `/api/v1/servers/${encodeURIComponent(uuid ?? '')}/upgrade-history?limit=20`,
      );
      return unwrapList(res);
    },
  });
}

export function useClearUpgradeCacheMutation() {
  return useMutation({
    mutationFn: () =>
      apiRequest<{ ok: boolean }>('/api/v1/servers/upgrade-cache/clear', {
        method: 'POST',
      }),
  });
}

export function useRotateAgentTokenMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (
      input: string | { uuid: string; force?: boolean },
    ): Promise<ServerInstallCommandResponse> => {
      const uuid = typeof input === 'string' ? input : input.uuid;
      const force = typeof input === 'string' ? false : Boolean(input.force);
      const rot = await apiRequest<BackendRotateServerTokenResult>(
        `/api/v1/servers/${encodeURIComponent(uuid)}/rotate-token${force ? '?force=true' : ''}`,
        { method: 'POST' },
      );
      const qs = rot.agent_token ? `?token=${encodeURIComponent(rot.agent_token)}` : '';
      const cmds = await apiRequest<BackendInstallCommandsResult>(
        `/api/v1/servers/${encodeURIComponent(uuid)}/install-commands${qs}`,
      );
      return {
        server_uuid: rot.server_uuid,
        agent_token: rot.agent_token,
        token_masked: rot.agent_token ? `${rot.agent_token.slice(0, 4)}••••` : '••••••',
        previous_token_expires_at: rot.previous_grace_until ?? null,
        replaced_grace: rot.replaced_grace,
        linux_cmd: cmds.commands['linux'] ?? '',
        docker_cmd: cmds.commands['docker'] ?? '',
        macos_cmd: cmds.commands['macos'] ?? '',
        windows_cmd: cmds.commands['windows'] ?? '',
        upgrade_cmd: cmds.upgrade_command ?? '',
      };
    },
    onSuccess: (data, input) => {
      const uuid = typeof input === 'string' ? input : input.uuid;
      qc.setQueryData(['servers', uuid, 'install', data.agent_token ?? ''], data);
      void qc.invalidateQueries({ queryKey: ['servers'] });
    },
  });
}

// ============================================================================
// Inbounds & Virtual Inbounds
// ============================================================================
export function useInbounds() {
  return useQuery({
    queryKey: ['inbounds'],
    queryFn: async () =>
      unwrapList(await apiRequest<InboundItem[] | ListWrap<InboundItem>>('/api/v1/inbounds')),
    refetchInterval: (query) =>
      query.state.data?.some((item) => item.sync_status === 'syncing') ? 1500 : false,
    retry: false,
  });
}

export function useUpsertInboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: InboundUpsertPayload) =>
      payload.id
        ? apiRequest<InboundItem>(`/api/v1/inbounds/${encodeURIComponent(payload.id)}`, {
            method: 'PUT',
            body: payload,
          })
        : apiRequest<InboundItem>('/api/v1/inbounds', {
            method: 'POST',
            body: payload,
          }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['inbounds'] });
      void qc.invalidateQueries({ queryKey: ['firewall'] });
    },
  });
}

export function useReorderInboundsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (ids: string[]) =>
      apiRequest<{ ok: boolean }>('/api/v1/inbounds/reorder', {
        method: 'POST',
        body: { ids },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['inbounds'] }),
  });
}

export function useToggleInboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { id: string; enabled: boolean }) =>
      apiRequest<InboundItem>(`/api/v1/inbounds/${encodeURIComponent(payload.id)}`, {
        method: 'PUT',
        body: { enabled: payload.enabled },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['inbounds'] }),
  });
}

export function useDeleteInboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/inbounds/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['inbounds'] });
      void qc.invalidateQueries({ queryKey: ['firewall'] });
    },
  });
}

export function useParseInboundUriMutation() {
  return useMutation({
    mutationFn: (uri: string) =>
      apiRequest<InboundUpsertPayload>('/api/v1/inbounds/parse-uri', {
        method: 'POST',
        body: { uri },
      }),
  });
}

export function useCreateVirtualInboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { inbound_id: string; name: string }) =>
      apiRequest<VirtualInboundItem>(
        `/api/v1/inbounds/${encodeURIComponent(payload.inbound_id)}/virtual-inbounds`,
        {
          method: 'POST',
          body: { name: payload.name },
        },
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['inbounds'] }),
  });
}

export function useRenameVirtualInboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { inbound_id: string; vid: number; name: string }) =>
      apiRequest<VirtualInboundItem>(
        `/api/v1/inbounds/${encodeURIComponent(payload.inbound_id)}/virtual-inbounds/${payload.vid}`,
        {
          method: 'PATCH',
          body: { name: payload.name },
        },
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['inbounds'] }),
  });
}

export function useDeleteVirtualInboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { inbound_id: string; vid: number }) =>
      apiRequest<{ ok: boolean }>(
        `/api/v1/inbounds/${encodeURIComponent(payload.inbound_id)}/virtual-inbounds/${payload.vid}`,
        { method: 'DELETE' },
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['inbounds'] }),
  });
}

export function useCheckInboundMutation() {
  return useMutation({
    mutationFn: async (payload: {
      id: string;
      node_uuid: string;
    }): Promise<{ ok: boolean; rtt_ms: number | null; detail: string }> => {
      const draft = await apiRequest<Partial<OutboundItem>>('/api/v1/outbounds/from-inbound', {
        method: 'POST',
        body: { inbound_id: payload.id },
      });
      const probe = await apiRequest<{ results: OutboundProbeNodeResult[] }>('/api/v1/outbounds/probe', {
        method: 'POST',
        body: { draft, node_uuids: [payload.node_uuid] },
      });
      const first = probe.results[0];
      if (!first) {
        return { ok: false, rtt_ms: null, detail: '无在线节点可执行连通性探测' };
      }
      const rtt =
        typeof first.http_rtt_ms === 'number'
          ? Math.round(first.http_rtt_ms)
          : typeof first.tcp_rtt_ms === 'number'
            ? Math.round(first.tcp_rtt_ms)
            : null;
      return {
        ok: first.ok,
        rtt_ms: rtt,
        detail: first.ok ? `egress=${first.egress_ip || 'ok'}` : first.error_detail || first.error_category,
      };
    },
  });
}

export function useResyncInboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<InboundItem>(`/api/v1/inbounds/${encodeURIComponent(id)}/resync`, {
        method: 'POST',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['inbounds'] }),
  });
}

export function useRealitySniCatalog() {
  return useQuery({
    queryKey: ['inbounds', 'reality-sni-catalog'],
    queryFn: () => apiRequest<RealitySniCatalog>('/api/v1/inbounds/reality-sni-catalog'),
    staleTime: 5 * 60_000,
    retry: false,
  });
}

export function useRefreshRealitySniCatalogMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiRequest<RealitySniCatalog>('/api/v1/inbounds/reality-sni-catalog/refresh', {
        method: 'POST',
      }),
    onSuccess: (data) => {
      qc.setQueryData(['inbounds', 'reality-sni-catalog'], data);
    },
  });
}

export function useRealityProbeMutation() {
  return useMutation({
    mutationFn: async (payload: {
      node_uuid: string;
      target: string;
      server_name?: string;
    }): Promise<RealityProbeResult> => {
      const raw = await apiRequest<BackendRealityProbeResponse>('/api/v1/inbounds/reality-probe', {
        method: 'POST',
        body: payload,
      });
      const tlsVer = raw.tls_version ?? '';
      return {
        ok: raw.ok,
        rtt_ms: raw.rtt_ms,
        tls_version: tlsVer,
        tls13: raw.tls13 ?? tlsVer.includes('1.3'),
        alpn: raw.alpn ?? '',
        san: raw.cert_sans ?? raw.san ?? [],
        error: raw.error,
      };
    },
  });
}

export function useRealityBatchProbeMutation() {
  return useMutation({
    mutationFn: async (payload: {
      node_uuid: string;
      targets: readonly string[];
    }): Promise<RealityScanTargetResult[]> => {
      const results = await Promise.all(
        payload.targets.map(async (target): Promise<RealityScanTargetResult> => {
          const host = target.replace(/:\d+$/, '');
          try {
            const raw = await apiRequest<BackendRealityProbeResponse>(
              '/api/v1/inbounds/reality-probe',
              {
                method: 'POST',
                body: {
                  node_uuid: payload.node_uuid,
                  target,
                  server_name: host,
                },
              },
            );
            const tlsVer = raw.tls_version ?? '';
            return {
              target,
              host,
              ok: raw.ok,
              rtt_ms: raw.rtt_ms,
              tls_version: tlsVer,
              tls13: raw.tls13 ?? tlsVer.includes('1.3'),
              alpn: raw.alpn ?? '',
              san: raw.cert_sans ?? raw.san ?? [],
              error: raw.error,
            };
          } catch (err) {
            return {
              target,
              host,
              ok: false,
              rtt_ms: 0,
              tls_version: '',
              tls13: false,
              alpn: '',
              san: [],
              error: err instanceof Error ? err.message : '探测失败',
            };
          }
        }),
      );
      return results.sort((a, b) => {
        if (a.ok !== b.ok) return a.ok ? -1 : 1;
        return a.rtt_ms - b.rtt_ms;
      });
    },
  });
}

// ============================================================================
// Outbounds & Multi-Node 204 Probe
// ============================================================================
export function useOutbounds() {
  return useQuery({
    queryKey: ['outbounds'],
    queryFn: async () =>
      unwrapList(await apiRequest<OutboundItem[] | ListWrap<OutboundItem>>('/api/v1/outbounds')),
    retry: false,
  });
}

export function useUpsertOutboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: Partial<OutboundItem> & { id?: string }) =>
      payload.id
        ? apiRequest<OutboundItem>(`/api/v1/outbounds/${encodeURIComponent(payload.id)}`, {
            method: 'PUT',
            body: payload,
          })
        : apiRequest<OutboundItem>('/api/v1/outbounds', {
            method: 'POST',
            body: payload,
          }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['outbounds'] });
      void qc.invalidateQueries({ queryKey: ['inbounds'] });
      void qc.invalidateQueries({ queryKey: ['firewall'] });
    },
  });
}

export function useDeleteOutboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/outbounds/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['outbounds'] });
      void qc.invalidateQueries({ queryKey: ['inbounds'] });
      void qc.invalidateQueries({ queryKey: ['firewall'] });
    },
  });
}

export function useParseOutboundUriMutation() {
  return useMutation({
    mutationFn: (uri: string) =>
      apiRequest<Partial<OutboundItem>>('/api/v1/outbounds/parse-uri', {
        method: 'POST',
        body: { uri },
      }),
  });
}

export function useOutboundFromInboundMutation() {
  return useMutation({
    mutationFn: (inboundId: string) =>
      apiRequest<Partial<OutboundItem>>('/api/v1/outbounds/from-inbound', {
        method: 'POST',
        body: { inbound_id: inboundId },
      }),
  });
}

export function useProbeOutboundMutation() {
  return useMutation({
    mutationFn: (payload: {
      outbound_id?: string;
      spec?: Partial<OutboundItem>;
      node_uuids?: string[];
      probe_url?: string;
    }) =>
      apiRequest<{ results: OutboundProbeNodeResult[] }>('/api/v1/outbounds/probe', {
        method: 'POST',
        body: {
          outbound_id: payload.outbound_id,
          draft: payload.spec,
          node_uuids: payload.node_uuids,
          test_url: payload.probe_url,
        },
      }),
  });
}

// ============================================================================
// Routes & GeoData
// ============================================================================
export function useRoutes() {
  return useQuery({
    queryKey: ['routes'],
    queryFn: async (): Promise<RouteItem[]> => {
      const raw = unwrapList(
        await apiRequest<BackendRouteItem[] | ListWrap<BackendRouteItem>>('/api/v1/routes'),
      );
      return raw.map(mapBackendRoute);
    },
    retry: false,
  });
}

export function useUpsertRouteMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: Partial<RouteItem> & { id?: string }): Promise<RouteItem> => {
      const wireBody = {
        name: payload.name,
        priority: payload.priority,
        enabled: payload.enabled,
        node_uuids: payload.node_uuids,
        route_sources: payload.sources,
        domains: payload.domains,
        ips: payload.ips,
        ports: payload.ports,
        network: payload.network,
        protocols: payload.protocols,
        sources: payload.source_cidrs,
        user_ids: payload.user_ids,
        target_outbound_tag: payload.target_outbound_tag,
        failover_policy: payload.failover_policy,
        backup_outbound_tag: payload.backup_outbound_tag,
      };
      const res = payload.id
        ? await apiRequest<BackendRouteItem>(`/api/v1/routes/${encodeURIComponent(payload.id)}`, {
            method: 'PUT',
            body: wireBody,
          })
        : await apiRequest<BackendRouteItem>('/api/v1/routes', {
            method: 'POST',
            body: wireBody,
          });
      return mapBackendRoute(res);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['routes'] });
      void qc.invalidateQueries({ queryKey: ['route-groups'] });
      void qc.invalidateQueries({ queryKey: ['topology'] });
    },
  });
}

export function useDeleteRouteMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/routes/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['routes'] });
      void qc.invalidateQueries({ queryKey: ['route-groups'] });
      void qc.invalidateQueries({ queryKey: ['topology'] });
    },
  });
}

export function useReorderRoutesMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (ids: string[]) =>
      apiRequest<{ ok: boolean }>('/api/v1/routes/reorder', {
        method: 'POST',
        body: { ids },
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['routes'] });
      void qc.invalidateQueries({ queryKey: ['route-groups'] });
      void qc.invalidateQueries({ queryKey: ['topology'] });
    },
  });
}

export function useMigrateLegacyRoutesMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (dryRun: boolean) =>
      apiRequest<LegacyRouteMigrationResult>('/api/v1/routes/migrate-to-groups', {
        method: 'POST',
        body: { dry_run: dryRun },
      }),
    onSuccess: (_res, dryRun) => {
      if (!dryRun) {
        void qc.invalidateQueries({ queryKey: ['routes'] });
        void qc.invalidateQueries({ queryKey: ['route-groups'] });
        void qc.invalidateQueries({ queryKey: ['topology'] });
      }
    },
  });
}

export function useGeoDataConfig() {
  return useQuery({
    queryKey: ['geodata', 'config'],
    queryFn: async (): Promise<GeoDataSourceConfig> => {
      const catalog = await apiRequest<BackendGeoCatalogResponse>('/api/v1/geodata/catalog');
      const raw = catalog.config;
      const manifest = catalog.manifest;
      const entries = [
        ...(catalog.geosites ?? []).map((g) => ({
          kind: 'geosite' as const,
          code: g.code,
          category: g.category,
          label: g.label || g.description || g.code,
        })),
        ...(catalog.geoips ?? []).map((g) => ({
          kind: 'geoip' as const,
          code: g.code,
          category: g.category,
          label: g.label || g.description || g.code,
        })),
      ];
      return {
        repo: raw.owner_repo,
        branch: raw.branch,
        path_prefix: raw.path_prefix,
        mirror_base_url: raw.mirror_base_url,
        refresh_interval_hours: raw.refresh_interval_hours,
        strict_parity: manifest?.strict_parity ?? true,
        last_tag: manifest?.version || undefined,
        last_sha256: manifest?.content_sha256 || undefined,
        last_checked_at: manifest?.built_at || undefined,
        catalog: entries.length > 0 ? entries : undefined,
      };
    },
    retry: false,
  });
}

export function useGeoRuleContent(
  kind: 'geosite' | 'geoip' | null,
  code: string | null,
  q: string,
  offset: number,
  limit = 100,
) {
  return useQuery({
    queryKey: ['geodata', 'rule', kind, code, q, offset, limit],
    enabled: Boolean(kind && code),
    queryFn: () => {
      const params = new URLSearchParams();
      if (q.trim()) params.set('q', q.trim());
      if (offset > 0) params.set('offset', String(offset));
      params.set('limit', String(limit));
      return apiRequest<GeoRuleContentResponse>(
        `/api/v1/geodata/rules/${encodeURIComponent(kind ?? '')}/${encodeURIComponent(code ?? '')}?${params.toString()}`,
      );
    },
    retry: false,
  });
}

export function useExportShadowrocketMutation() {
  return useMutation({
    mutationFn: (kind?: 'ruleset' | 'domainset') =>
      apiRequestText(
        `/api/v1/geodata/export/shadowrocket${kind ? `?kind=${encodeURIComponent(kind)}` : ''}`,
      ),
  });
}

export function useSaveGeoDataConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: GeoDataSourceConfig): Promise<GeoDataSourceConfig> => {
      const raw = await apiRequest<BackendGeoDataConfig>('/api/v1/geodata/config', {
        method: 'PUT',
        body: {
          owner_repo: payload.repo,
          branch: payload.branch,
          path_prefix: payload.path_prefix,
          mirror_base_url: payload.mirror_base_url,
          refresh_interval_hours: payload.refresh_interval_hours,
        },
      });
      return {
        repo: raw.owner_repo,
        branch: raw.branch,
        path_prefix: raw.path_prefix,
        mirror_base_url: raw.mirror_base_url,
        refresh_interval_hours: raw.refresh_interval_hours,
        strict_parity: payload.strict_parity,
      };
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['geodata', 'config'] });
      void qc.invalidateQueries({ queryKey: ['geodata', 'rule'] });
    },
  });
}

export function useRefreshGeoDataMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (): Promise<{ ok: boolean; tag?: string }> => {
      const res = await apiRequest<{ changed: boolean; manifest?: { version?: string } }>(
        '/api/v1/geodata/sync',
        { method: 'POST' },
      );
      return { ok: true, tag: res.manifest?.version };
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['geodata', 'config'] });
      void qc.invalidateQueries({ queryKey: ['geodata', 'rule'] });
    },
  });
}

export function useRouteHitTestMutation() {
  return useMutation({
    mutationFn: async (payload: {
      node_uuid: string;
      inbound_id: string;
      virtual_inbound_id?: number | null;
      user_id?: string;
      target: string;
      port: number;
      network: 'tcp' | 'udp';
    }): Promise<RouteHitTestResult> => {
      const res = await apiRequest<BackendRouteTestResult>('/api/v1/routes/test', {
        method: 'POST',
        body: payload,
      });
      return {
        final_outbound: res.final_outbound,
        matched_rule_id: res.matched_route_id ?? null,
        matched_rule_name: res.matched_route_name ?? null,
        matched_group_id: res.matched_group_id ?? null,
        dns_ips: res.resolved_ips ?? [],
        user_authorized: res.grant_check?.checked ? res.grant_check.allowed : null,
        warnings: res.warnings ?? [],
        trace: (res.trace ?? []).map((t) => ({
          rule_id: t.route_id,
          rule_name: t.route_name,
          priority: t.priority,
          matched: t.matched,
          reason: t.reason,
        })),
        trace_hops: res.trace_hops ?? [],
      };
    },
  });
}

// ============================================================================
// Users (Direct Quota, Grants, Extra Links, Online IPs, Admin Token Rotate)
// ============================================================================
export function useProxyUsers() {
  return useQuery({
    queryKey: ['users'],
    queryFn: async (): Promise<ProxyUserItem[]> => {
      const raw = unwrapList(
        await apiRequest<BackendProxyUser[] | ListWrap<BackendProxyUser>>('/api/v1/users'),
      );
      return raw.map((u) => ({
        ...u,
        remark: u.remark ?? '',
        grants: u.grants ?? [],
        extra_links: (u.extra_links ?? []).map((el) => ({
          ...el,
          url: el.url ?? '',
          remark: el.remark ?? '',
          name_prefix: el.name_prefix ?? '',
        })),
        online_ips: u.online_ips ?? [],
        subscription_token: u.subscription_token ?? u.subscriptions?.[0]?.token,
      }));
    },
    retry: false,
  });
}

export function useUpsertProxyUserMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: Partial<ProxyUserItem> & { id?: string }) =>
      payload.id
        ? apiRequest<ProxyUserItem>(`/api/v1/users/${encodeURIComponent(payload.id)}`, {
            method: 'PUT',
            body: payload,
          })
        : apiRequest<ProxyUserItem>('/api/v1/users', {
            method: 'POST',
            body: payload,
          }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

export function useDeleteProxyUserMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/users/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

export function useRotateUserSubTokenMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (userId: string) => {
      const res = await apiRequest<{ token?: string; subscription_token?: string; subscription_url?: string }>(
        `/api/v1/users/${encodeURIComponent(userId)}/subscriptions/rotate`,
        { method: 'POST' },
      );
      const token = res.subscription_token ?? res.token ?? '';
      return {
        subscription_token: token,
        subscription_url: res.subscription_url,
      };
    },
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

export function useUserOnlineIps(userId: string | null) {
  return useQuery({
    queryKey: ['users', userId, 'online-ips'],
    enabled: Boolean(userId),
    queryFn: async () =>
      unwrapList(
        await apiRequest<OnlineIpEntry[] | ListWrap<OnlineIpEntry>>(
          `/api/v1/users/${encodeURIComponent(userId ?? '')}/online-ips`,
        ),
      ),
    retry: false,
  });
}

export function useClearUserIpsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (userId: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/users/${encodeURIComponent(userId)}/clear-ips`, {
        method: 'POST',
      }),
    onSuccess: (_d, userId) => {
      void qc.invalidateQueries({ queryKey: ['users'] });
      void qc.invalidateQueries({ queryKey: ['users', userId, 'online-ips'] });
    },
  });
}

export function useRotateUserCredentialsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (userId: string) =>
      apiRequest<{ rotated: number }>(
        `/api/v1/users/${encodeURIComponent(userId)}/credentials/rotate`,
        { method: 'POST', body: {} },
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

export function useResetUserUsageMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (userId: string) =>
      apiRequest<ProxyUserItem>(`/api/v1/users/${encodeURIComponent(userId)}/reset-usage`, {
        method: 'POST',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

export function useKickUserMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (userId: string) =>
      apiRequest<{ ok: boolean; nodes: number }>(
        `/api/v1/users/${encodeURIComponent(userId)}/kick`,
        { method: 'POST' },
      ),
    onSuccess: (_d, userId) => {
      void qc.invalidateQueries({ queryKey: ['users'] });
      void qc.invalidateQueries({ queryKey: ['users', userId, 'online-ips'] });
    },
  });
}

// ============================================================================
// Decoy Sites & Certificates
// ============================================================================
export function useDecoySites(pollInterval?: number | false) {
  return useQuery({
    queryKey: ['decoys'],
    queryFn: async () =>
      unwrapList(await apiRequest<DecoySiteItem[] | ListWrap<DecoySiteItem>>('/api/v1/decoys')),
    refetchInterval: pollInterval ?? false,
    retry: false,
  });
}

export function useUpsertDecoyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (
      payload: Partial<DecoySiteItem> & {
        id?: string;
        disable_cf_auto?: boolean;
        sync_dns?: boolean;
        clear_cert?: boolean;
        auto_cert?: boolean;
      },
    ) =>
      payload.id
        ? apiRequest<DecoySiteItem>(`/api/v1/decoys/${encodeURIComponent(payload.id)}`, {
            method: 'PUT',
            body: payload,
          })
        : apiRequest<DecoySiteItem>('/api/v1/decoys', { method: 'POST', body: payload }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['decoys'] });
      void qc.invalidateQueries({ queryKey: ['decoy-templates'] });
      void qc.invalidateQueries({ queryKey: ['certs'] });
    },
  });
}

export function useDeleteDecoyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: string | { id: string; delete_dns?: boolean }) => {
      const id = typeof payload === 'string' ? payload : payload.id;
      const deleteDNS = typeof payload === 'string' ? false : Boolean(payload.delete_dns);
      const qs = deleteDNS ? '?delete_dns=true' : '';
      return apiRequest<{ ok: boolean; delete_dns?: boolean }>(
        `/api/v1/decoys/${encodeURIComponent(id)}${qs}`,
        { method: 'DELETE' },
      );
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['decoys'] });
      void qc.invalidateQueries({ queryKey: ['decoy-templates'] });
      void qc.invalidateQueries({ queryKey: ['certs'] });
    },
  });
}

export function useDecoyTemplates() {
  return useQuery({
    queryKey: ['decoy-templates'],
    queryFn: async () =>
      unwrapList(
        await apiRequest<DecoyTemplateItem[] | ListWrap<DecoyTemplateItem>>(
          '/api/v1/decoy-templates',
        ),
      ),
    retry: false,
  });
}

export function useUploadDecoyTemplateMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      file: File;
      name?: string;
      slug?: string;
      description?: string;
    }) => {
      const fd = new FormData();
      fd.append('file', payload.file);
      if (payload.name?.trim()) fd.append('name', payload.name.trim());
      if (payload.slug?.trim()) fd.append('slug', payload.slug.trim());
      if (payload.description?.trim()) fd.append('description', payload.description.trim());
      const res = await fetch('/api/v1/decoy-templates/upload', {
        method: 'POST',
        credentials: 'include',
        body: fd,
      });
      const text = await res.text();
      const parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
      if (!res.ok) {
        const msg =
          typeof parsed.message === 'string' && parsed.message
            ? parsed.message
            : `上传模板失败 (HTTP ${res.status})`;
        throw new Error(msg);
      }
      return parsed as unknown as DecoyTemplateItem;
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['decoy-templates'] });
      void qc.invalidateQueries({ queryKey: ['decoys'] });
    },
  });
}

export function useDeleteDecoyTemplateMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (slug: string) =>
      apiRequest<{ deleted: string }>(`/api/v1/decoy-templates/${encodeURIComponent(slug)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['decoy-templates'] });
      void qc.invalidateQueries({ queryKey: ['decoys'] });
    },
  });
}

export function useCerts(pollInterval?: number | false) {
  return useQuery({
    queryKey: ['certs'],
    queryFn: async () =>
      unwrapList(await apiRequest<CertItem[] | ListWrap<CertItem>>('/api/v1/certs')),
    refetchInterval: (query) => {
      if (pollInterval) return pollInterval;
      const list = query.state.data;
      return list?.some((c) => c.status === 'pending') ? 2500 : false;
    },
    retry: false,
  });
}

export function useCreateCertMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: Partial<CertItem>) =>
      apiRequest<CertItem>('/api/v1/certs', { method: 'POST', body: payload }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['certs'] });
      void qc.invalidateQueries({ queryKey: ['decoys'] });
    },
  });
}

export function useBindRootCertMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { root_cert_id: string; node_uuid: string; share_domain: string }) =>
      apiRequest<CertItem>(`/api/v1/certs/${encodeURIComponent(payload.root_cert_id)}/bind`, {
        method: 'POST',
        body: {
          node_uuid: payload.node_uuid,
          share_domain: payload.share_domain,
        },
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['certs'] });
      void qc.invalidateQueries({ queryKey: ['decoys'] });
    },
  });
}

export function useRenewCertMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean; cert?: CertItem }>(`/api/v1/certs/${encodeURIComponent(id)}/renew`, {
        method: 'POST',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['certs'] });
      void qc.invalidateQueries({ queryKey: ['decoys'] });
    },
  });
}

export function useDeleteCertMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/certs/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['certs'] }),
  });
}

// ============================================================================
// Traffic & Domain Stats
// ============================================================================
export function useStatsOverview(params: {
  usageRange: '7d' | '3d' | '1d';
  domainWindow: '30m' | '24h' | '7d' | 'custom';
  userId?: string;
  nodeUuid?: string;
  domainSearch?: string;
  from?: string;
  to?: string;
}) {
  const nodeQs = new URLSearchParams({ range: params.usageRange });
  if (params.userId) nodeQs.set('user_id', params.userId);

  const domQs = new URLSearchParams({ window: params.domainWindow });
  if (params.userId) domQs.set('user_id', params.userId);
  if (params.nodeUuid) domQs.set('node_uuid', params.nodeUuid);
  if (params.domainSearch) domQs.set('domain', params.domainSearch);
  if (params.domainWindow === 'custom') {
    if (params.from) domQs.set('from', params.from);
    if (params.to) domQs.set('to', params.to);
  }

  return useQuery({
    queryKey: ['stats', params],
    queryFn: async (): Promise<StatsOverviewResponse> => {
      const [cfg, nodes, domains] = await Promise.all([
        apiRequest<{ stats_enabled: boolean }>('/api/v1/stats/config'),
        apiRequest<BackendStatsNodeUsage>(`/api/v1/stats/nodes?${nodeQs.toString()}`),
        apiRequest<BackendStatsDomains>(`/api/v1/stats/domains?${domQs.toString()}`),
      ]);
      const series = domains.series ?? [];
      return {
        stats_enabled: Boolean(cfg.stats_enabled),
        updated_at: new Date().toISOString(),
        node_usage: (nodes.items ?? []).map((item) => ({
          node_uuid: item.node_uuid,
          node_name: item.node_name,
          inbound_id: item.inbound_id,
          inbound_name: item.inbound_name,
          virtual_inbound_id: item.virtual_inbound_id ?? null,
          virtual_inbound_name: item.virtual_inbound_name || null,
          upload_bytes: item.upload_bytes,
          download_bytes: item.download_bytes,
        })),
        domain_granularity: domains.granularity,
        time_buckets: series.map((pt) => ({
          bucket_start: pt.bucket_start,
          label: formatStatsBucketLabel(pt.bucket_start, domains.granularity),
          upload_bytes: pt.upload_bytes,
          download_bytes: pt.download_bytes,
        })),
        top_domains: (domains.top_domains ?? []).map((row, idx) => ({
          rank: idx + 1,
          root_domain: row.root_domain,
          upload_bytes: row.upload_bytes,
          download_bytes: row.download_bytes,
          total_bytes: row.total_bytes,
          bucket_bytes: series.map((pt) => row.buckets[pt.bucket_start] ?? 0),
        })),
      };
    },
    retry: false,
  });
}

export function useStatsConfig() {
  return useQuery({
    queryKey: ['stats', 'config'],
    queryFn: () => apiRequest<{ stats_enabled: boolean }>('/api/v1/stats/config'),
    retry: false,
  });
}

export function useToggleStatsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (statsEnabled: boolean) =>
      apiRequest<{ stats_enabled: boolean }>('/api/v1/stats/config', {
        method: 'PUT',
        body: { stats_enabled: statsEnabled },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['stats'] }),
  });
}

// ============================================================================
// Network Monitor
// ============================================================================
export function useMonitorTargets(kind: 'latency' | 'return_route') {
  return useQuery({
    queryKey: ['monitor', kind],
    queryFn: async (): Promise<MonitorTargetItem[]> => {
      const views = unwrapList(
        await apiRequest<BackendTargetBindingView[] | ListWrap<BackendTargetBindingView>>(
          `/api/v1/monitor/bindings/by-target?kind=${kind}`,
        ),
      );
      return views.map((v) => {
        const nodeMetrics: Record<string, MonitorNodeReading> = {};
        for (const b of v.bindings ?? []) {
          if (
            b.avg_rtt_ms !== undefined ||
            b.loss_pct !== undefined ||
            b.current_route !== undefined
          ) {
            nodeMetrics[b.server_uuid] = {
              avg_rtt_ms: b.avg_rtt_ms,
              loss_pct: b.loss_pct,
              updated_at: b.updated_at,
              current_route: b.current_route,
              route_state: b.route_state,
            };
          }
        }
        return {
          ...v.target,
          bound_node_uuids: (v.bindings ?? []).map((b) => b.server_uuid),
          cn_reachability_nodes: (v.bindings ?? [])
            .filter((b) => b.check_cn_reachability)
            .map((b) => b.server_uuid),
          node_metrics: nodeMetrics,
        };
      });
    },
    refetchInterval: 15_000,
    retry: false,
  });
}

export function useRunPingMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      node_uuid: string;
      target_id?: string;
      target: string;
      mode: 'icmp' | 'tcping' | 'httping';
      timeout_sec?: number;
      count?: number;
    }) =>
      apiRequest<PingProbeResult>('/api/v1/monitor/ping', {
        method: 'POST',
        body: payload,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['monitor'] });
      void qc.invalidateQueries({ queryKey: ['servers'] });
      void qc.invalidateQueries({ queryKey: ['dashboard'] });
    },
  });
}

export function useRunTracerouteMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      node_uuid: string;
      target_id?: string;
      target: string;
      ip_version: 4 | 6;
      isp?: string;
      expected_route?: string;
      max_hops?: number;
      timeout_ms?: number;
      protocol?: 'auto' | 'icmp' | 'tcp';
      port?: number;
      packet_size?: number;
    }) =>
      apiRequest<TracerouteProbeResult>('/api/v1/monitor/traceroute', {
        method: 'POST',
        body: payload,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['monitor'] });
    },
  });
}

export function useUpsertMonitorTargetMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: Partial<MonitorTargetItem> & { id?: string }) =>
      payload.id
        ? apiRequest<MonitorTargetItem>(`/api/v1/monitor/targets/${encodeURIComponent(payload.id)}`, {
            method: 'PUT',
            body: payload,
          })
        : apiRequest<MonitorTargetItem>('/api/v1/monitor/targets', {
            method: 'POST',
            body: payload,
          }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['monitor'] }),
  });
}

export function useDeleteMonitorTargetMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/monitor/targets/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['monitor'] }),
  });
}

export function useUpdateMonitorBindingsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      target_id: string;
      node_uuids: string[];
      cn_reachability_nodes?: string[];
    }) => {
      const cnSet = new Set(payload.cn_reachability_nodes ?? []);
      return apiRequest<{ ok: boolean }>(
        `/api/v1/monitor/bindings/by-target/${encodeURIComponent(payload.target_id)}`,
        {
          method: 'PUT',
          body: {
            bindings: payload.node_uuids.map((u) => ({
              server_uuid: u,
              check_cn_reachability: cnSet.has(u),
            })),
          },
        },
      );
    },
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['monitor'] }),
  });
}

export function useConnectivityCapabilities() {
  return useQuery({
    queryKey: ['monitor', 'connectivity', 'capabilities'],
    queryFn: () =>
      apiRequest<ConnectivityCapabilities>('/api/v1/monitor/connectivity/capabilities'),
    staleTime: 60_000,
    retry: false,
  });
}

export function useCreateServerConnectivityJobMutation() {
  return useMutation({
    mutationFn: (payload: ConnectivityServerProbeRequest) =>
      apiRequest<ConnectivityJobCreated>('/api/v1/monitor/connectivity/server-probe', {
        method: 'POST',
        body: payload,
      }),
  });
}

export function useCreateExternalConnectivityJobMutation() {
  return useMutation({
    mutationFn: (payload: ConnectivityExternalProbeRequest) =>
      apiRequest<ConnectivityJobCreated>('/api/v1/monitor/connectivity/external-probe', {
        method: 'POST',
        body: payload,
      }),
  });
}

export function fetchConnectivityJob(
  jobId: string,
  signal?: AbortSignal,
): Promise<ConnectivityJobSnapshot> {
  return apiRequest<ConnectivityJobSnapshot>(
    `/api/v1/monitor/connectivity/jobs/${encodeURIComponent(jobId)}`,
    { signal },
  );
}

export function cancelConnectivityJob(jobId: string): Promise<ConnectivityCancelResult> {
  return apiRequest<ConnectivityCancelResult>(
    `/api/v1/monitor/connectivity/jobs/${encodeURIComponent(jobId)}`,
    { method: 'DELETE' },
  );
}

// ============================================================================
// Telegram Notify
// ============================================================================
export function useNotifyConfig() {
  return useQuery({
    queryKey: ['notify', 'telegram'],
    queryFn: () => apiRequest<NotifyTelegramConfig>('/api/v1/notify/telegram'),
    retry: false,
  });
}

export function useSaveNotifyConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (
      payload: Partial<NotifyTelegramConfig> & { bot_token?: string },
    ) => apiRequest<NotifyTelegramConfig>('/api/v1/notify/telegram', { method: 'PUT', body: payload }),
    onSuccess: (data) => {
      qc.setQueryData(['notify', 'telegram'], data);
      void qc.invalidateQueries({ queryKey: ['notify', 'telegram'] });
    },
  });
}

export function useTestTelegramNotifyMutation() {
  return useMutation({
    mutationFn: (payload?: {
      bot_token?: string;
      chat_id?: string;
      message_thread_id?: string;
      api_base_url?: string;
      message?: string;
    }) =>
      apiRequest<{ ok: boolean; message?: string }>('/api/v1/notify/telegram/test', {
        method: 'POST',
        ...(payload ? { body: payload } : {}),
      }),
  });
}

export function useTelegramPreview(
  eventType: 'login' | 'node_online_offline' | 'renewal_expiry' | 'return_route',
) {
  return useQuery({
    queryKey: ['notify', 'telegram', 'preview', eventType],
    queryFn: () =>
      apiRequest<{
        event_type: string;
        text: string;
        serverchan_title?: string;
        serverchan_desp?: string;
      }>('/api/v1/notify/telegram/preview', {
        method: 'POST',
        body: { event_type: eventType },
      }),
    retry: false,
  });
}

// ============================================================================
// ServerChan Notify
// ============================================================================
export function useServerChanConfig() {
  return useQuery({
    queryKey: ['notify', 'serverchan'],
    queryFn: () => apiRequest<NotifyServerChanConfig>('/api/v1/notify/serverchan'),
    retry: false,
  });
}

export function useSaveServerChanConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (
      payload: Partial<NotifyServerChanConfig> & { send_key?: string },
    ) =>
      apiRequest<NotifyServerChanConfig>('/api/v1/notify/serverchan', {
        method: 'PUT',
        body: payload,
      }),
    onSuccess: (data) => {
      qc.setQueryData(['notify', 'serverchan'], data);
      void qc.invalidateQueries({ queryKey: ['notify', 'serverchan'] });
    },
  });
}

export function useTestServerChanNotifyMutation() {
  return useMutation({
    mutationFn: (payload?: {
      send_key?: string;
      api_base_url?: string;
      channel?: string;
      openid?: string;
      tags?: string;
      noip?: boolean;
      message?: string;
    }) =>
      apiRequest<{ ok: boolean; message?: string }>('/api/v1/notify/serverchan/test', {
        method: 'POST',
        ...(payload ? { body: payload } : {}),
      }),
  });
}

// ============================================================================
// QQBot Notify
// ============================================================================
export function useQQBotConfig() {
  return useQuery({
    queryKey: ['notify', 'qqbot'],
    queryFn: () => apiRequest<NotifyQQBotConfig>('/api/v1/notify/qqbot'),
    retry: false,
  });
}

export function useSaveQQBotConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (
      payload: Partial<NotifyQQBotConfig> & { client_secret?: string },
    ) =>
      apiRequest<NotifyQQBotConfig>('/api/v1/notify/qqbot', {
        method: 'PUT',
        body: payload,
      }),
    onSuccess: (data) => {
      qc.setQueryData(['notify', 'qqbot'], data);
      void qc.invalidateQueries({ queryKey: ['notify', 'qqbot'] });
      void qc.invalidateQueries({ queryKey: ['notify', 'qqbot', 'discover'] });
    },
  });
}

export function useTestQQBotNotifyMutation() {
  return useMutation({
    mutationFn: (payload?: {
      app_id?: string;
      client_secret?: string;
      target_type?: 'c2c' | 'group' | 'channel';
      target_id?: string;
      api_base_url?: string;
      token_url?: string;
      message?: string;
    }) =>
      apiRequest<{ ok: boolean; message?: string }>('/api/v1/notify/qqbot/test', {
        method: 'POST',
        ...(payload ? { body: payload } : {}),
      }),
  });
}

export function useQQBotDiscoverStatus(enabled: boolean) {
  return useQuery({
    queryKey: ['notify', 'qqbot', 'discover'],
    queryFn: () => apiRequest<QQBotDiscoverStatus>('/api/v1/notify/qqbot/discover'),
    enabled,
    retry: false,
    refetchInterval: (query) => {
      if (query.state.errorUpdateCount >= 3) return false;
      const st = query.state.data?.state;
      return st === 'connecting' || st === 'listening' ? 1500 : false;
    },
  });
}

export function useStartQQBotDiscoverMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload?: {
      app_id?: string;
      client_secret?: string;
      target_type?: 'c2c' | 'group' | 'channel';
      api_base_url?: string;
      token_url?: string;
      reply_in_qq?: boolean;
    }) =>
      apiRequest<QQBotDiscoverStatus>('/api/v1/notify/qqbot/discover/start', {
        method: 'POST',
        ...(payload ? { body: payload } : {}),
      }),
    onSuccess: (data) => {
      qc.setQueryData(['notify', 'qqbot', 'discover'], data);
    },
  });
}

export function useStopQQBotDiscoverMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiRequest<QQBotDiscoverStatus>('/api/v1/notify/qqbot/discover/stop', {
        method: 'POST',
      }),
    onSuccess: (data) => {
      qc.setQueryData(['notify', 'qqbot', 'discover'], data);
    },
  });
}

export function useClearQQBotDiscoverMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiRequest<QQBotDiscoverStatus>('/api/v1/notify/qqbot/discover', {
        method: 'DELETE',
      }),
    onSuccess: (data) => {
      qc.setQueryData(['notify', 'qqbot', 'discover'], data);
    },
  });
}

export function useAlertEvents(limit = 20) {
  return useQuery({
    queryKey: ['notify', 'alert-events', limit],
    queryFn: async () =>
      unwrapList(
        await apiRequest<AlertEventItem[] | ListWrap<AlertEventItem>>(
          `/api/v1/monitor/alerts/events?limit=${encodeURIComponent(String(limit))}`,
        ),
      ),
    retry: false,
  });
}

export function useNotifyNodeSilences() {
  return useQuery({
    queryKey: ['notify', 'silences'],
    queryFn: async () =>
      unwrapList(
        await apiRequest<NotifyNodeSilence[] | ListWrap<NotifyNodeSilence>>(
          '/api/v1/notify/silences',
        ),
      ),
    retry: false,
    refetchInterval: 30_000,
  });
}

export function useUpsertNotifyNodeSilenceMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      node_uuid: string;
      scope: 'all' | 'latency';
      duration: '1h' | '6h' | '24h' | '3d' | '7d' | 'forever';
      reason?: string;
    }) =>
      apiRequest<NotifyNodeSilence>('/api/v1/notify/silences', {
        method: 'POST',
        body: payload,
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['notify', 'silences'] }),
  });
}

export function useDeleteNotifyNodeSilenceMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ node_uuid, scope }: { node_uuid: string; scope: 'all' | 'latency' }) =>
      apiRequest<{ ok: boolean }>(
        `/api/v1/notify/silences/${encodeURIComponent(node_uuid)}/${encodeURIComponent(scope)}`,
        { method: 'DELETE' },
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['notify', 'silences'] }),
  });
}

// ============================================================================
// Billing Cost Center
// ============================================================================
export function useBillingRecords(displayCurrency?: 'CNY' | 'USD') {
  const qs = displayCurrency ? `?currency=${encodeURIComponent(displayCurrency)}` : '';
  return useQuery({
    queryKey: ['billing', 'records', displayCurrency ?? 'default'],
    queryFn: async () =>
      unwrapList(
        await apiRequest<BillingRecordItem[] | ListWrap<BillingRecordItem>>(
          `/api/v1/billing/records${qs}`,
        ),
      ),
    retry: false,
  });
}

export function useFxRates() {
  return useQuery({
    queryKey: ['billing', 'fx'],
    queryFn: async (): Promise<FxRateSnapshot> => {
      const raw = await apiRequest<BackendFxSnapshot>('/api/v1/billing/fx');
      const numericRates: Record<string, number> = {};
      for (const [k, v] of Object.entries(raw.rates ?? {})) {
        const parsed = typeof v === 'number' ? v : Number(v);
        if (Number.isFinite(parsed) && parsed > 0) {
          numericRates[k] = parsed;
        }
      }
      return {
        base_currency: raw.base_currency,
        rates: numericRates,
        freshness: raw.freshness,
        fetched_at: raw.fetched_at ?? null,
      };
    },
    retry: false,
  });
}

export function useRefreshFxRatesMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (): Promise<FxRateSnapshot> => {
      const raw = await apiRequest<BackendFxSnapshot>('/api/v1/billing/fx/refresh', {
        method: 'POST',
      });
      const numericRates: Record<string, number> = {};
      for (const [k, v] of Object.entries(raw.rates ?? {})) {
        const parsed = typeof v === 'number' ? v : Number(v);
        if (Number.isFinite(parsed) && parsed > 0) {
          numericRates[k] = parsed;
        }
      }
      return {
        base_currency: raw.base_currency,
        rates: numericRates,
        freshness: raw.freshness,
        fetched_at: raw.fetched_at ?? null,
      };
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['billing', 'fx'] });
      void qc.invalidateQueries({ queryKey: ['billing', 'renewal-plan'] });
    },
  });
}

export function useBillingRenewalPlan(month: string | null, currency: 'CNY' | 'USD') {
  return useQuery({
    queryKey: ['billing', 'renewal-plan', month ?? '', currency],
    enabled: Boolean(month),
    queryFn: () => {
      const qs = new URLSearchParams({ month: month ?? '', currency });
      return apiRequest<RenewalPlanResponse>(`/api/v1/billing/renewal-plan?${qs.toString()}`);
    },
    retry: false,
  });
}

export function useUpdateRenewalSelectionsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      target_month: string;
      selections: Array<{ server_uuid: string; selected: boolean }>;
    }) =>
      apiRequest<{ ok: boolean }>('/api/v1/billing/renewal-plan/selections', {
        method: 'PUT',
        body: payload,
      }),
    onSuccess: (_d, vars) => {
      void qc.invalidateQueries({ queryKey: ['billing', 'renewal-plan', vars.target_month] });
    },
  });
}

export function useCreateBillingRecordMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      server_uuid?: string | null;
      server_name?: string;
      paid_date: string;
      type: BillingRecordItem['type'];
      amount_micros: number;
      currency: string;
      note: string;
    }) => apiRequest<BillingRecordItem>('/api/v1/billing/records', { method: 'POST', body: payload }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['billing'] });
      void qc.invalidateQueries({ queryKey: ['dashboard'] });
    },
  });
}

export function useDeleteBillingRecordMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/billing/records/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['billing'] });
      void qc.invalidateQueries({ queryKey: ['dashboard'] });
    },
  });
}

export function useRenewServerBillingMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      server_uuid: string;
      period: 'monthly' | 'quarterly' | 'yearly';
      discount_percent: number;
      paid_date: string;
      amount_micros?: number;
      currency?: string;
      note?: string;
    }) =>
      apiRequest<{
        server_uuid: string;
        server_name: string;
        period: string;
        months: number;
        discount_percent: number;
        old_expired_at?: string;
        new_expired_at: string;
        record: BillingRecordItem;
      }>(`/api/v1/billing/servers/${encodeURIComponent(payload.server_uuid)}/renew`, {
        method: 'POST',
        body: {
          period: payload.period,
          discount_percent: payload.discount_percent,
          paid_date: payload.paid_date,
          ...(payload.amount_micros !== undefined ? { amount_micros: payload.amount_micros } : {}),
          ...(payload.currency ? { currency: payload.currency } : {}),
          note: payload.note ?? '',
        },
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['billing'] });
      void qc.invalidateQueries({ queryKey: ['servers'] });
      void qc.invalidateQueries({ queryKey: ['dashboard'] });
    },
  });
}

// ============================================================================
// Firewall & SSH Open Rules
// ============================================================================
export function useFirewallNode(nodeUuid: string | null) {
  return useQuery({
    queryKey: ['firewall', nodeUuid],
    enabled: Boolean(nodeUuid),
    queryFn: async (): Promise<{ policy: FirewallNodePolicy; rules: FirewallRuleItem[] }> => {
      const enc = encodeURIComponent(nodeUuid ?? '');
      const [policy, rulesWrap] = await Promise.all([
        apiRequest<FirewallNodePolicy>(`/api/v1/firewall/nodes/${enc}/policy`),
        apiRequest<FirewallRuleItem[] | ListWrap<FirewallRuleItem>>(
          `/api/v1/firewall/nodes/${enc}/rules`,
        ),
      ]);
      return { policy, rules: unwrapList(rulesWrap) };
    },
    retry: false,
  });
}

export function useUpdateFirewallPolicyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: FirewallNodePolicy) =>
      apiRequest<FirewallNodePolicy>(
        `/api/v1/firewall/nodes/${encodeURIComponent(payload.node_uuid)}/policy`,
        { method: 'PUT', body: payload },
      ),
    onSuccess: (_d, vars) => void qc.invalidateQueries({ queryKey: ['firewall', vars.node_uuid] }),
  });
}

export function useUpsertFirewallRuleMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (
      payload: Omit<Partial<FirewallRuleItem>, 'protocol' | 'stack'> & {
        node_uuid: string;
        id?: string;
        protocol?: 'tcp' | 'udp' | 'both';
        stack?: 'v4' | 'v6' | 'dual';
      },
    ): Promise<FirewallRuleItem[]> => {
      if (payload.id) {
        const updated = await apiRequest<FirewallRuleItem>(
          `/api/v1/firewall/nodes/${encodeURIComponent(payload.node_uuid)}/rules/${encodeURIComponent(payload.id)}`,
          { method: 'PUT', body: payload },
        );
        return [updated];
      }
      const created = await apiRequest<ListWrap<FirewallRuleItem> | FirewallRuleItem>(
        `/api/v1/firewall/nodes/${encodeURIComponent(payload.node_uuid)}/rules`,
        { method: 'POST', body: payload },
      );
      return 'items' in created && Array.isArray(created.items) ? created.items : [created as FirewallRuleItem];
    },
    onSuccess: (_d, vars) => void qc.invalidateQueries({ queryKey: ['firewall', vars.node_uuid] }),
  });
}

export function useProtectionConfig(nodeUuid: string | null) {
  return useQuery({
    queryKey: ['protection', nodeUuid],
    enabled: Boolean(nodeUuid),
    queryFn: () =>
      apiRequest<ProtectionNodeConfig>(
        `/api/v1/protection/nodes/${encodeURIComponent(nodeUuid ?? '')}`,
      ),
    retry: false,
  });
}

export function useUpdateProtectionConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: ProtectionNodeConfig) =>
      apiRequest<ProtectionNodeConfig>(
        `/api/v1/protection/nodes/${encodeURIComponent(payload.node_uuid)}`,
        { method: 'PUT', body: payload },
      ),
    onSuccess: (_d, vars) => {
      void qc.invalidateQueries({ queryKey: ['protection', vars.node_uuid] });
      void qc.invalidateQueries({ queryKey: ['protection', vars.node_uuid, 'bans'] });
      void qc.invalidateQueries({ queryKey: ['protection', 'groups'] });
    },
  });
}

export function useProtectionBans(nodeUuid: string | null, includeRevoked = false) {
  return useQuery({
    queryKey: ['protection', nodeUuid, 'bans', includeRevoked],
    enabled: Boolean(nodeUuid),
    queryFn: async () =>
      unwrapList(
        await apiRequest<ProtectionBan[] | ListWrap<ProtectionBan>>(
          `/api/v1/protection/nodes/${encodeURIComponent(nodeUuid ?? '')}/bans${includeRevoked ? '?include_revoked=true' : ''}`,
        ),
      ),
    retry: false,
  });
}

export function useCreateProtectionBanMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      node_uuid: string;
      ip: string;
      duration_sec: number;
      detail?: string;
      group_id?: string;
    }) =>
      apiRequest<ProtectionBan>(
        `/api/v1/protection/nodes/${encodeURIComponent(payload.node_uuid)}/bans`,
        {
          method: 'POST',
          body: {
            ip: payload.ip,
            duration_sec: payload.duration_sec,
            detail: payload.detail ?? '',
            group_id: payload.group_id ?? '',
          },
        },
      ),
    onSuccess: (_d, vars) =>
      void qc.invalidateQueries({ queryKey: ['protection', vars.node_uuid, 'bans'] }),
  });
}

export function useBroadcastGroupBanMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      group_id: string;
      source_node_uuid?: string;
      ip: string;
      duration_sec: number;
      detail?: string;
    }) =>
      apiRequest<{ ok: boolean; broadcast_count: number }>(
        `/api/v1/protection/groups/${encodeURIComponent(payload.group_id)}/broadcast-ban`,
        {
          method: 'POST',
          body: {
            source_node_uuid: payload.source_node_uuid ?? '',
            ip: payload.ip,
            duration_sec: payload.duration_sec,
            detail: payload.detail ?? '',
          },
        },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['protection'] });
    },
  });
}

export function useRevokeProtectionBanMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { node_uuid: string; id: string }) =>
      apiRequest<{ ok: boolean }>(
        `/api/v1/protection/nodes/${encodeURIComponent(payload.node_uuid)}/bans/${encodeURIComponent(payload.id)}`,
        { method: 'DELETE' },
      ),
    onSuccess: (_d, vars) => {
      void qc.invalidateQueries({ queryKey: ['protection', vars.node_uuid, 'bans'] });
      void qc.invalidateQueries({ queryKey: ['protection', 'groups'] });
    },
  });
}

export function useProtectionGroups() {
  return useQuery({
    queryKey: ['protection', 'groups'],
    queryFn: async () =>
      unwrapList(
        await apiRequest<ProtectionGroup[] | ListWrap<ProtectionGroup>>('/api/v1/protection/groups'),
      ),
    retry: false,
  });
}

export function useCreateProtectionGroupMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) =>
      apiRequest<ProtectionGroup>('/api/v1/protection/groups', {
        method: 'POST',
        body: { name },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['protection', 'groups'] }),
  });
}

export function useDeleteProtectionGroupMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/protection/groups/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['protection', 'groups'] });
      void qc.invalidateQueries({ queryKey: ['protection'] });
    },
  });
}

export function useLeaveProtectionGroupMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { group_id: string; node_uuid: string }) =>
      apiRequest<{ ok: boolean }>(
        `/api/v1/protection/groups/${encodeURIComponent(payload.group_id)}/members/${encodeURIComponent(payload.node_uuid)}/leave`,
        { method: 'POST' },
      ),
    onSuccess: (_d, vars) => {
      void qc.invalidateQueries({ queryKey: ['protection', 'groups'] });
      void qc.invalidateQueries({ queryKey: ['protection', vars.node_uuid] });
    },
  });
}

export function useDeleteFirewallRuleMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { node_uuid: string; id: string }) =>
      apiRequest<{ ok: boolean }>(
        `/api/v1/firewall/nodes/${encodeURIComponent(payload.node_uuid)}/rules/${encodeURIComponent(payload.id)}`,
        { method: 'DELETE' },
      ),
    onSuccess: (_d, vars) => void qc.invalidateQueries({ queryKey: ['firewall', vars.node_uuid] }),
  });
}

export function useSshAccessState() {
  return useQuery({
    queryKey: ['firewall', 'ssh'],
    queryFn: async (): Promise<{
      whitelist: SshWhitelistEntry[];
      temp_grants: SshTempGrant[];
    }> => {
      const [wlWrap, nodesWrap] = await Promise.all([
        apiRequest<SshWhitelistEntry[] | ListWrap<SshWhitelistEntry>>(
          '/api/v1/firewall/ssh/whitelist',
        ),
        apiRequest<BackendSSHNodeState[] | ListWrap<BackendSSHNodeState>>(
          '/api/v1/firewall/ssh/nodes',
        ),
      ]);
      const nodes = unwrapList(nodesWrap);
      const tempGrants: SshTempGrant[] = [];
      for (const n of nodes) {
        if (Array.isArray(n.active_temp_grants)) {
          tempGrants.push(...n.active_temp_grants);
        }
      }
      return {
        whitelist: unwrapList(wlWrap),
        temp_grants: tempGrants,
      };
    },
    retry: false,
  });
}

export function useAddSshWhitelistMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { scope: 'global' | 'node'; node_uuid?: string | null; cidr: string; note: string }) =>
      apiRequest<SshWhitelistEntry>('/api/v1/firewall/ssh/whitelist', { method: 'POST', body: payload }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['firewall', 'ssh'] }),
  });
}

export function useDeleteSshWhitelistMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/firewall/ssh/whitelist/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['firewall', 'ssh'] }),
  });
}

export function useSshTempActionMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      node_uuid: string;
      action: 'open' | 'close';
      scope?: 'my_ip' | 'all';
      ttl_sec?: number;
    }) =>
      apiRequest<{ ok: boolean }>(`/api/v1/firewall/ssh/nodes/${encodeURIComponent(payload.node_uuid)}/temp`, {
        method: 'POST',
        body: payload,
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['firewall', 'ssh'] }),
  });
}

export function useSshKnockTestMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      node_uuid: string;
      action: 'open' | 'close';
      scope?: 'my_ip' | 'all';
      ttl_sec?: number;
      totp_code: string;
    }) =>
      apiRequest<SshTempGrant>(
        `/api/v1/firewall/ssh/nodes/${encodeURIComponent(payload.node_uuid)}/knock-test`,
        {
          method: 'POST',
          body: {
            action: payload.action,
            scope: payload.scope ?? 'my_ip',
            ttl_sec: payload.ttl_sec ?? 1800,
            totp_code: payload.totp_code,
          },
        },
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['firewall', 'ssh'] }),
  });
}

// ============================================================================
// AI Control Layer (Tokens & Audit Logs — Milestone 1 + M7.1 MCP)
// ============================================================================
export function useAiTools() {
  return useQuery({
    queryKey: ['ai', 'tools'],
    queryFn: async (): Promise<AiToolDefinition[]> => {
      const res = await apiRequest<{ tools?: AiToolDefinition[] }>('/api/v1/ai/tools');
      return Array.isArray(res.tools) ? res.tools : [];
    },
    retry: false,
  });
}

export function useMcpToolCallMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { name: string; arguments: Record<string, unknown> }) =>
      apiRequest<McpJsonRpcResponse>('/api/v1/ai/mcp', {
        method: 'POST',
        body: {
          jsonrpc: '2.0',
          id: Date.now(),
          method: 'tools/call',
          params: {
            name: payload.name,
            arguments: payload.arguments,
          },
        },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['audit-logs'] }),
  });
}

export function useApiTokens() {
  return useQuery({
    queryKey: ['tokens'],
    queryFn: async () => {
      const res = await apiRequest<{ items: APITokenSummary[] }>('/api/v1/tokens');
      return res.items ?? [];
    },
    retry: false,
  });
}

export function useCreateApiTokenMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: CreateTokenRequest) =>
      apiRequest<CreateTokenResult>('/api/v1/tokens', { method: 'POST', body: payload }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['tokens'] }),
  });
}

export function useRevokeApiTokenMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['tokens'] }),
  });
}

export function useAuditLogs(actorType: string) {
  const qs = new URLSearchParams({ limit: '50' });
  if (actorType && actorType !== 'all') qs.set('actor_type', actorType);
  return useQuery({
    queryKey: ['audit-logs', actorType],
    queryFn: () =>
      apiRequest<{ items: AuditLogEntry[]; total: number }>(`/api/v1/audit-logs?${qs.toString()}`),
    retry: false,
  });
}

// ============================================================================
// CF Credentials Pool, Edge KV Config & Account 2FA/Passkey Security
// ============================================================================
export function useCfCredentials() {
  return useQuery({
    queryKey: ['cf', 'credentials'],
    queryFn: async (): Promise<CfCredentialItem[]> => {
      const raw = unwrapList(
        await apiRequest<BackendCfCredential[] | ListWrap<BackendCfCredential>>(
          '/api/v1/cf/credentials',
        ),
      );
      return raw.map(mapCfCredential);
    },
    retry: false,
  });
}

export function useUpsertCfCredentialMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      id?: string;
      name: string;
      root_domain: string;
      zone_id: string;
      account_id?: string;
      api_token?: string;
    }): Promise<CfCredentialItem> => {
      const body = {
        name: payload.name,
        root_domain: payload.root_domain,
        zone_id: payload.zone_id,
        account_id: payload.account_id ?? '',
        token: payload.api_token ?? '',
      };
      const raw = payload.id
        ? await apiRequest<BackendCfCredential>(
            `/api/v1/cf/credentials/${encodeURIComponent(payload.id)}`,
            { method: 'PUT', body },
          )
        : await apiRequest<BackendCfCredential>('/api/v1/cf/credentials', {
            method: 'POST',
            body,
          });
      return mapCfCredential(raw);
    },
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'credentials'] }),
  });
}

export function useVerifyCfCredentialMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string): Promise<{ ok: boolean; valid: boolean; status: string; message?: string }> => {
      const res = await apiRequest<{ valid: boolean; status: string; message?: string }>(
        `/api/v1/cf/credentials/${encodeURIComponent(id)}/verify`,
        { method: 'POST' },
      );
      return { ok: Boolean(res.valid), valid: Boolean(res.valid), status: res.status, message: res.message };
    },
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'credentials'] }),
  });
}

export function useDeleteCfCredentialMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/cf/credentials/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'credentials'] }),
  });
}

export function useCfEdgeConfig() {
  return useQuery({
    queryKey: ['cf', 'edge-config'],
    queryFn: async () => mapCfEdgeConfig(await apiRequest<BackendCfEdgeConfig>('/api/v1/cf/edge-config')),
    retry: false,
  });
}

export function useSaveCfEdgeConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (
      payload: Partial<CfEdgeConfig> & {
        public_kv_token?: string;
        ssh_kv_token?: string;
      },
    ): Promise<CfEdgeConfig> => {
      const raw = await apiRequest<BackendCfEdgeConfig>('/api/v1/cf/edge-config', {
        method: 'PUT',
        body: payload,
      });
      return mapCfEdgeConfig(raw);
    },
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'edge-config'] }),
  });
}

export function useGenerateProbeUuidMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (): Promise<CfEdgeConfig> =>
      mapCfEdgeConfig(
        await apiRequest<BackendCfEdgeConfig>('/api/v1/cf/edge-config/probe-uuid', {
          method: 'POST',
        }),
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'edge-config'] }),
  });
}

export function usePushSshTotpMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiRequest<{ ok: boolean }>('/api/v1/cf/edge-config/ssh-totp/push', {
        method: 'POST',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'edge-config'] }),
  });
}

export function usePollSshQueueNowMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiRequest<{
        ok: boolean;
        today_count: number;
        last_at?: string;
        max_daily: number;
        interval_sec: number;
      }>('/api/v1/cf/ssh-2fa/poll-now', {
        method: 'POST',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'edge-config'] }),
  });
}

export function usePanelAccessConfig() {
  return useQuery({
    queryKey: ['settings', 'panel-access'],
    queryFn: () => apiRequest<PanelAccessConfig>('/api/v1/settings/panel-access'),
    retry: false,
  });
}

export function useUpdatePanelAccessConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      block_public_panel?: boolean;
      admin_proxy_only?: boolean;
      admin_proxy_user_ids?: string[];
      panel_host_override?: string;
      trust_proxy_headers?: boolean;
      trusted_proxy_cidrs?: string;
    }) =>
      apiRequest<PanelAccessConfig>('/api/v1/settings/panel-access', {
        method: 'PUT',
        body: payload,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['settings', 'panel-access'] });
      void qc.invalidateQueries({ queryKey: ['routes'] });
    },
  });
}

export function useSyncSubKvMutation() {
  return useMutation({
    mutationFn: (userId?: string) =>
      apiRequest<{ pushed?: boolean; pushed_count?: number }>('/api/v1/sub/sync-kv', {
        method: 'POST',
        body: userId ? { user_id: userId } : {},
      }),
  });
}

export function useGenerateSshTotpMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (
      pushToKv: boolean,
    ): Promise<{ secret: string; otpauth_url: string; pushed: boolean }> => {
      const gen = await apiRequest<{ secret: string; otpauth_url: string }>(
        '/api/v1/cf/edge-config/ssh-totp/generate',
        { method: 'POST', body: {} },
      );
      let pushed = false;
      if (pushToKv) {
        await apiRequest<{ ok: boolean }>('/api/v1/cf/edge-config/ssh-totp/push', {
          method: 'POST',
        });
        pushed = true;
      }
      return { secret: gen.secret, otpauth_url: gen.otpauth_url, pushed };
    },
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'edge-config'] }),
  });
}

export function usePasskeys() {
  return useQuery({
    queryKey: ['auth', 'passkeys'],
    queryFn: async () => {
      const res = await apiRequest<{ items: PasskeySummary[] }>('/api/v1/auth/passkeys');
      return res.items ?? [];
    },
    retry: false,
  });
}

export function useRegisterPasskeyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) => registerPasskey(name),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['auth', 'passkeys'] });
      void qc.invalidateQueries({ queryKey: ['auth', 'me'] });
    },
  });
}

export function useRenamePasskeyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { id: string; name: string }) =>
      apiRequest<{ ok: boolean }>(`/api/v1/auth/passkeys/${encodeURIComponent(payload.id)}`, {
        method: 'PATCH',
        body: { name: payload.name },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['auth', 'passkeys'] }),
  });
}

export function useDeletePasskeyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/auth/passkeys/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['auth', 'passkeys'] });
      void qc.invalidateQueries({ queryKey: ['auth', 'me'] });
    },
  });
}

export function useTotpSetupMutation() {
  return useMutation({
    mutationFn: () => apiRequest<TOTPSetupResult>('/api/v1/auth/totp/setup', { method: 'POST' }),
  });
}

export function useTotpConfirmMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (code: string) =>
      apiRequest<{ ok: boolean }>('/api/v1/auth/totp/confirm', { method: 'POST', body: { code } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['auth', 'me'] });
      void qc.invalidateQueries({ queryKey: ['cf', 'edge-config'] });
    },
  });
}

export function useTotpDisableMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (stepUpCode: string) => {
      await apiRequest<{ ok: boolean }>('/api/v1/auth/step-up/totp', {
        method: 'POST',
        body: { code: stepUpCode },
      });
      return apiRequest<{ ok: boolean }>('/api/v1/auth/totp/disable', { method: 'POST' });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['auth', 'me'] });
      void qc.invalidateQueries({ queryKey: ['cf', 'edge-config'] });
    },
  });
}

// ============================================================================
// CF-Server-Monitor (CFSM) Probe Theme Management
// ============================================================================
export function useProbeThemes() {
  return useQuery({
    queryKey: ['probe', 'themes'],
    queryFn: () => apiRequest<ProbeThemesListResponse>('/api/v1/probe/themes'),
    retry: false,
  });
}

export function useProbeThemeMarket(enabled = true) {
  return useQuery({
    queryKey: ['probe', 'themes', 'market'],
    queryFn: () => apiRequest<CFSMThemeMarketResponse>('/api/v1/probe/themes/market'),
    enabled,
    staleTime: 5 * 60_000,
    retry: false,
  });
}

export function fetchProbeThemeCommits(url: string, branch?: string) {
  const qs = new URLSearchParams({ url });
  if (branch) qs.set('branch', branch);
  return apiRequest<{ commits: CFSMThemeCommit[] }>(`/api/v1/probe/themes/commits?${qs.toString()}`);
}

export function useSetProbeThemeMarketSourceMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (url: string) =>
      apiRequest<{ market_url: string }>('/api/v1/probe/themes/market-source', {
        method: 'PUT',
        body: { url },
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['probe', 'themes'] });
      void qc.invalidateQueries({ queryKey: ['probe', 'themes', 'market'] });
    },
  });
}

export function useActivateProbeThemeMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { theme_url: string; name?: string }) =>
      apiRequest<ProbeThemesListResponse>('/api/v1/probe/themes/active', {
        method: 'PUT',
        body: payload,
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['probe', 'themes'] }),
  });
}

export function useSaveProbeThemeSettingsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (settings: Record<string, unknown>) =>
      apiRequest<{ theme_options: Record<string, unknown>; settings: Record<string, unknown> }>(
        '/api/v1/probe/themes/options',
        {
          method: 'PUT',
          body: settings,
        },
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['probe', 'themes'] }),
  });
}

// ============================================================================
// Infinite Topology Canvas & Virtual Route Groups
// ============================================================================
export function useTopologyGraph(viewKey = 'default') {
  return useQuery({
    queryKey: ['topology', 'graph', viewKey],
    queryFn: () =>
      apiRequest<TopologyGraphSnapshot>(
        `/api/v1/topology/graph?view_key=${encodeURIComponent(viewKey)}`,
      ),
    retry: false,
  });
}

export function useSaveTopologyLayoutMutation() {
  return useMutation({
    mutationFn: (layout: TopologyLayout) =>
      apiRequest<TopologyLayout>('/api/v1/topology/layout', {
        method: 'PUT',
        body: layout,
      }),
  });
}

export function useTopologyInboundPortCheckMutation() {
  return useMutation({
    mutationFn: (payload: { node_uuid: string; inbound_id: string }) =>
      apiRequest<PingProbeResult>('/api/v1/topology/inbound-port-check', {
        method: 'POST',
        body: payload,
      }),
  });
}

export function useApplyTopologyBatchMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { dry_run: boolean; operations: TopologyOperation[] }) =>
      apiRequest<TopologyApplyResult>('/api/v1/topology/apply', {
        method: 'POST',
        body: payload,
      }),
    onSuccess: (res) => {
      if (!res.dry_run) {
        void qc.invalidateQueries({ queryKey: ['topology'] });
        void qc.invalidateQueries({ queryKey: ['inbounds'] });
        void qc.invalidateQueries({ queryKey: ['outbounds'] });
        void qc.invalidateQueries({ queryKey: ['routes'] });
        void qc.invalidateQueries({ queryKey: ['route-groups'] });
        void qc.invalidateQueries({ queryKey: ['firewall'] });
      }
    },
  });
}

export function useRouteGroups() {
  return useQuery({
    queryKey: ['route-groups'],
    queryFn: async () =>
      unwrapList(await apiRequest<RouteGroup[] | ListWrap<RouteGroup>>('/api/v1/route-groups')),
    retry: false,
  });
}

export function useUpsertRouteGroupMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, input }: { id?: string; input: RouteGroupInput }) =>
      id
        ? apiRequest<RouteGroup>(`/api/v1/route-groups/${id}`, { method: 'PUT', body: input })
        : apiRequest<RouteGroup>('/api/v1/route-groups', { method: 'POST', body: input }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['route-groups'] });
      void qc.invalidateQueries({ queryKey: ['topology'] });
      void qc.invalidateQueries({ queryKey: ['routes'] });
    },
  });
}

export function useDeleteRouteGroupMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/route-groups/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['route-groups'] });
      void qc.invalidateQueries({ queryKey: ['topology'] });
      void qc.invalidateQueries({ queryKey: ['routes'] });
    },
  });
}

export function useBindRouteGroupMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: { source: RouteSourceRef; group_id: string }) =>
      apiRequest<{ ok: boolean }>('/api/v1/route-groups/bind', { method: 'POST', body: payload }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['route-groups'] });
      void qc.invalidateQueries({ queryKey: ['topology'] });
      void qc.invalidateQueries({ queryKey: ['routes'] });
    },
  });
}
