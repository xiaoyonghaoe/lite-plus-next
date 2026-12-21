import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from './client';
import type { components } from './generated/schema';
import type {
  BillingRecordItem,
  CertItem,
  CfCredentialItem,
  CfEdgeConfig,
  DashboardSummary,
  DecoySiteItem,
  FirewallNodePolicy,
  FirewallRuleItem,
  FxRateSnapshot,
  GeoDataSourceConfig,
  InboundItem,
  MonitorNodeReading,
  MonitorTargetItem,
  NotifyTelegramConfig,
  OutboundItem,
  OutboundProbeNodeResult,
  PingProbeResult,
  ProxyUserItem,
  RealityProbeResult,
  RouteHitTestResult,
  RouteItem,
  RouteSourceRef,
  ServerInstallCommandResponse,
  ServerItem,
  SshTempGrant,
  SshWhitelistEntry,
  StatsOverviewResponse,
  TracerouteProbeResult,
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
  daily_billed_30d: Array<{ biz_date: string; effective_bytes: number }>;
}

interface BackendCreateServerResult {
  server?: ServerItem;
  agent_token?: string;
}

interface BackendInstallCommandsResult {
  server_uuid: string;
  commands: Record<string, string>;
}

interface BackendRotateServerTokenResult {
  server_uuid: string;
  agent_token: string;
  previous_grace_until: string;
}

interface BackendRouteItem {
  id: string;
  name: string;
  priority: number;
  enabled: boolean;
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
}

interface BackendGeoDataConfig {
  owner_repo: string;
  branch: string;
  path_prefix: string;
  mirror_base_url: string;
  refresh_interval_hours: number;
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
  sub_mode: 'panel' | 'cf_kv';
  sub_base_url: string;
  sub_path: string;
  public_kv_account_id: string;
  public_kv_namespace_id: string;
  public_kv_token_set?: boolean;
  has_public_kv_token?: boolean;
  probe_push_interval_min: number;
  probe_admin_uuid: string;
  ssh_kv_account_id: string;
  ssh_kv_namespace_id: string;
  ssh_kv_token_set?: boolean;
  has_ssh_kv_token?: boolean;
  ssh_totp_configured?: boolean;
  has_ssh_totp_secret?: boolean;
}

function mapBackendRoute(r: BackendRouteItem): RouteItem {
  return {
    id: r.id,
    name: r.name,
    priority: r.priority,
    enabled: r.enabled,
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
    sub_mode: cfg.sub_mode,
    sub_base_url: cfg.sub_base_url,
    sub_path: cfg.sub_path,
    public_kv_account_id: cfg.public_kv_account_id,
    public_kv_namespace_id: cfg.public_kv_namespace_id,
    has_public_kv_token: Boolean(cfg.public_kv_token_set ?? cfg.has_public_kv_token),
    probe_push_interval_min: cfg.probe_push_interval_min,
    probe_admin_uuid: cfg.probe_admin_uuid,
    ssh_kv_account_id: cfg.ssh_kv_account_id,
    ssh_kv_namespace_id: cfg.ssh_kv_namespace_id,
    has_ssh_kv_token: Boolean(cfg.ssh_kv_token_set ?? cfg.has_ssh_kv_token),
    has_ssh_totp_secret: Boolean(cfg.ssh_totp_configured ?? cfg.has_ssh_totp_secret),
  };
}

// ============================================================================
// Servers & Dashboard
// ============================================================================
export function useServers() {
  return useQuery({
    queryKey: ['servers'],
    queryFn: async () =>
      unwrapList(await apiRequest<ServerItem[] | ListWrap<ServerItem>>('/api/v1/servers')),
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
        daily_billed_30d: (raw.daily_billed_30d ?? []).map((pt) => ({
          date: pt.biz_date,
          gib: Number((pt.effective_bytes / GIB).toFixed(3)),
        })),
      };
    },
    refetchInterval: 10_000,
    retry: false,
  });
}

export function useUpsertServerMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: Partial<ServerItem> & { uuid?: string }) => {
      if (payload.uuid && payload.ssh_whitelist_enabled !== undefined) {
        await apiRequest<BackendSSHNodeState>(
          `/api/v1/firewall/ssh/nodes/${encodeURIComponent(payload.uuid)}`,
          {
            method: 'PUT',
            body: {
              ssh_port: payload.ssh_port,
              ssh_whitelist_enabled: payload.ssh_whitelist_enabled,
            },
          },
        );
        return apiRequest<ServerItem>(`/api/v1/servers/${encodeURIComponent(payload.uuid)}`);
      }
      if (payload.uuid) {
        return apiRequest<ServerItem>(`/api/v1/servers/${encodeURIComponent(payload.uuid)}`, {
          method: 'PUT',
          body: payload,
        });
      }
      const res = await apiRequest<BackendCreateServerResult | ServerItem>('/api/v1/servers', {
        method: 'POST',
        body: payload,
      });
      if ('server' in res && res.server) {
        return res.server;
      }
      return res as ServerItem;
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['servers'] });
      void qc.invalidateQueries({ queryKey: ['firewall', 'ssh'] });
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['servers'] }),
  });
}

export function useServerInstallCommand(uuid: string | null) {
  return useQuery({
    queryKey: ['servers', uuid, 'install'],
    enabled: Boolean(uuid),
    queryFn: async (): Promise<ServerInstallCommandResponse> => {
      const res = await apiRequest<BackendInstallCommandsResult>(
        `/api/v1/servers/${encodeURIComponent(uuid ?? '')}/install-commands`,
      );
      return {
        server_uuid: res.server_uuid,
        token_masked: '••••••',
        previous_token_expires_at: null,
        linux_cmd: res.commands['linux'] ?? '',
        docker_cmd: res.commands['docker'] ?? '',
      };
    },
    retry: false,
  });
}

export function useRotateAgentTokenMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (uuid: string): Promise<ServerInstallCommandResponse> => {
      const rot = await apiRequest<BackendRotateServerTokenResult>(
        `/api/v1/servers/${encodeURIComponent(uuid)}/rotate-token`,
        { method: 'POST' },
      );
      const cmds = await apiRequest<BackendInstallCommandsResult>(
        `/api/v1/servers/${encodeURIComponent(uuid)}/install-commands`,
      );
      return {
        server_uuid: rot.server_uuid,
        token_masked: rot.agent_token ? `${rot.agent_token.slice(0, 4)}••••` : '••••••',
        previous_token_expires_at: rot.previous_grace_until ?? null,
        linux_cmd: cmds.commands['linux'] ?? '',
        docker_cmd: cmds.commands['docker'] ?? '',
      };
    },
    onSuccess: (_data, uuid) => {
      void qc.invalidateQueries({ queryKey: ['servers', uuid, 'install'] });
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
    retry: false,
  });
}

export function useUpsertInboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: Partial<InboundItem> & { id?: string }) =>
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['inbounds'] }),
  });
}

export function useCheckInboundMutation() {
  return useMutation({
    mutationFn: async (id: string): Promise<{ ok: boolean; rtt_ms: number; detail: string }> => {
      const draft = await apiRequest<Partial<OutboundItem>>('/api/v1/outbounds/from-inbound', {
        method: 'POST',
        body: { inbound_id: id },
      });
      const probe = await apiRequest<{ results: OutboundProbeNodeResult[] }>('/api/v1/outbounds/probe', {
        method: 'POST',
        body: { draft },
      });
      const first = probe.results[0];
      if (!first) {
        return { ok: false, rtt_ms: 0, detail: '无在线节点可执行连通性探测' };
      }
      return {
        ok: first.ok,
        rtt_ms: Math.round(first.http_rtt_ms ?? first.tcp_rtt_ms ?? 0),
        detail: first.ok ? `egress=${first.egress_ip || 'ok'}` : first.error_detail || first.error_category,
      };
    },
  });
}

export function useRealityProbeMutation() {
  return useMutation({
    mutationFn: (payload: { node_uuid: string; target: string; server_name?: string }) =>
      apiRequest<RealityProbeResult>('/api/v1/inbounds/reality-probe', {
        method: 'POST',
        body: payload,
      }),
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['outbounds'] }),
  });
}

export function useDeleteOutboundMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/outbounds/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['outbounds'] }),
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['routes'] }),
  });
}

export function useDeleteRouteMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/routes/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['routes'] }),
  });
}

export function useGeoDataConfig() {
  return useQuery({
    queryKey: ['geodata', 'config'],
    queryFn: async (): Promise<GeoDataSourceConfig> => {
      const raw = await apiRequest<BackendGeoDataConfig>('/api/v1/geodata/config');
      return {
        repo: raw.owner_repo,
        branch: raw.branch,
        path_prefix: raw.path_prefix,
        mirror_base_url: raw.mirror_base_url,
        refresh_interval_hours: raw.refresh_interval_hours,
        strict_parity: true,
      };
    },
    retry: false,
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['geodata', 'config'] }),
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['geodata', 'config'] }),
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
        subscription_url: res.subscription_url ?? `/s/${token}`,
      };
    },
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

export function useClearUserIpsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (userId: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/users/${encodeURIComponent(userId)}/clear-ips`, {
        method: 'POST',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

// ============================================================================
// Decoy Sites & Certificates
// ============================================================================
export function useDecoySites() {
  return useQuery({
    queryKey: ['decoys'],
    queryFn: async () =>
      unwrapList(await apiRequest<DecoySiteItem[] | ListWrap<DecoySiteItem>>('/api/v1/decoys')),
    retry: false,
  });
}

export function useUpsertDecoyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: Partial<DecoySiteItem> & { id?: string }) =>
      payload.id
        ? apiRequest<DecoySiteItem>(`/api/v1/decoys/${encodeURIComponent(payload.id)}`, {
            method: 'PUT',
            body: payload,
          })
        : apiRequest<DecoySiteItem>('/api/v1/decoys', { method: 'POST', body: payload }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['decoys'] }),
  });
}

export function useDeleteDecoyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/decoys/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['decoys'] }),
  });
}

export function useCerts() {
  return useQuery({
    queryKey: ['certs'],
    queryFn: async () =>
      unwrapList(await apiRequest<CertItem[] | ListWrap<CertItem>>('/api/v1/certs')),
    retry: false,
  });
}

export function useCreateCertMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: Partial<CertItem>) =>
      apiRequest<CertItem>('/api/v1/certs', { method: 'POST', body: payload }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['certs'] }),
  });
}

export function useRenewCertMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/certs/${encodeURIComponent(id)}/renew`, {
        method: 'POST',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['certs'] }),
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
}) {
  const nodeQs = new URLSearchParams({ range: params.usageRange });
  if (params.userId) nodeQs.set('user_id', params.userId);

  const domQs = new URLSearchParams({ window: params.domainWindow });
  if (params.userId) domQs.set('user_id', params.userId);
  if (params.nodeUuid) domQs.set('node_uuid', params.nodeUuid);
  if (params.domainSearch) domQs.set('domain', params.domainSearch);

  return useQuery({
    queryKey: ['stats', params],
    queryFn: async (): Promise<StatsOverviewResponse> => {
      const [cfg, nodes, domains] = await Promise.all([
        apiRequest<{ enabled: boolean }>('/api/v1/stats/config'),
        apiRequest<BackendStatsNodeUsage>(`/api/v1/stats/nodes?${nodeQs.toString()}`),
        apiRequest<BackendStatsDomains>(`/api/v1/stats/domains?${domQs.toString()}`),
      ]);
      const series = domains.series ?? [];
      return {
        stats_enabled: cfg.enabled,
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
          label: pt.bucket_start.slice(11, 16) || pt.bucket_start,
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

export function useToggleStatsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (enabled: boolean) =>
      apiRequest<{ enabled: boolean }>('/api/v1/stats/config', {
        method: 'PUT',
        body: { enabled },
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['notify', 'telegram'] }),
  });
}

export function useTestTelegramNotifyMutation() {
  return useMutation({
    mutationFn: () =>
      apiRequest<{ ok: boolean; message?: string }>('/api/v1/notify/telegram/test', {
        method: 'POST',
      }),
  });
}

// ============================================================================
// Billing Cost Center
// ============================================================================
export function useBillingRecords() {
  return useQuery({
    queryKey: ['billing', 'records'],
    queryFn: async () =>
      unwrapList(
        await apiRequest<BillingRecordItem[] | ListWrap<BillingRecordItem>>('/api/v1/billing/records'),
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
    mutationFn: (payload: Partial<FirewallRuleItem> & { node_uuid: string; id?: string }) =>
      payload.id
        ? apiRequest<FirewallRuleItem>(
            `/api/v1/firewall/nodes/${encodeURIComponent(payload.node_uuid)}/rules/${encodeURIComponent(payload.id)}`,
            { method: 'PUT', body: payload },
          )
        : apiRequest<FirewallRuleItem>(
            `/api/v1/firewall/nodes/${encodeURIComponent(payload.node_uuid)}/rules`,
            { method: 'POST', body: payload },
          ),
    onSuccess: (_d, vars) => void qc.invalidateQueries({ queryKey: ['firewall', vars.node_uuid] }),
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

// ============================================================================
// AI Control Layer (Tokens & Audit Logs — Milestone 1 + M7.1 MCP)
// ============================================================================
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
    mutationFn: async (id: string): Promise<{ ok: boolean; status: string }> => {
      const res = await apiRequest<{ valid: boolean; status: string; message?: string }>(
        `/api/v1/cf/credentials/${encodeURIComponent(id)}/verify`,
        { method: 'POST' },
      );
      return { ok: res.valid, status: res.status };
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['auth', 'me'] }),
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['auth', 'me'] }),
  });
}
