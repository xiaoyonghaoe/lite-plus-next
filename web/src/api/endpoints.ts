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
  MonitorTargetItem,
  NotifyTelegramConfig,
  OutboundItem,
  OutboundProbeNodeResult,
  ProxyUserItem,
  RealityProbeResult,
  RouteHitTestResult,
  RouteItem,
  ServerInstallCommandResponse,
  ServerItem,
  SshTempGrant,
  SshWhitelistEntry,
  StatsOverviewResponse,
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

// ============================================================================
// Servers & Dashboard
// ============================================================================
export function useServers() {
  return useQuery({
    queryKey: ['servers'],
    queryFn: async () =>
      unwrapList(await apiRequest<ServerItem[] | ListWrap<ServerItem>>('/api/v1/servers')),
    retry: false,
  });
}

export function useDashboardSummary() {
  return useQuery({
    queryKey: ['dashboard', 'summary'],
    queryFn: () => apiRequest<DashboardSummary>('/api/v1/dashboard/summary'),
    retry: false,
  });
}

export function useUpsertServerMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: Partial<ServerItem> & { uuid?: string }) =>
      payload.uuid
        ? apiRequest<ServerItem>(`/api/v1/servers/${encodeURIComponent(payload.uuid)}`, {
            method: 'PATCH',
            body: payload,
          })
        : apiRequest<ServerItem>('/api/v1/servers', {
            method: 'POST',
            body: payload,
          }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['servers'] }),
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
    queryFn: () =>
      apiRequest<ServerInstallCommandResponse>(
        `/api/v1/servers/${encodeURIComponent(uuid ?? '')}/install-command`,
      ),
    retry: false,
  });
}

export function useRotateAgentTokenMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (uuid: string) =>
      apiRequest<ServerInstallCommandResponse>(
        `/api/v1/servers/${encodeURIComponent(uuid)}/rotate-token`,
        { method: 'POST' },
      ),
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
        method: 'PATCH',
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
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean; rtt_ms: number; detail: string }>(
        `/api/v1/inbounds/${encodeURIComponent(id)}/check`,
        { method: 'POST' },
      ),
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
        body: payload,
      }),
  });
}

// ============================================================================
// Routes & GeoData
// ============================================================================
export function useRoutes() {
  return useQuery({
    queryKey: ['routes'],
    queryFn: async () =>
      unwrapList(await apiRequest<RouteItem[] | ListWrap<RouteItem>>('/api/v1/routes')),
    retry: false,
  });
}

export function useUpsertRouteMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: Partial<RouteItem> & { id?: string }) =>
      payload.id
        ? apiRequest<RouteItem>(`/api/v1/routes/${encodeURIComponent(payload.id)}`, {
            method: 'PUT',
            body: payload,
          })
        : apiRequest<RouteItem>('/api/v1/routes', {
            method: 'POST',
            body: payload,
          }),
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
    queryFn: () => apiRequest<GeoDataSourceConfig>('/api/v1/geodata/config'),
    retry: false,
  });
}

export function useSaveGeoDataConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: GeoDataSourceConfig) =>
      apiRequest<GeoDataSourceConfig>('/api/v1/geodata/config', { method: 'PUT', body: payload }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['geodata', 'config'] }),
  });
}

export function useRefreshGeoDataMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiRequest<{ ok: boolean; tag?: string }>('/api/v1/geodata/refresh', { method: 'POST' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['geodata', 'config'] }),
  });
}

export function useRouteHitTestMutation() {
  return useMutation({
    mutationFn: (payload: {
      node_uuid: string;
      inbound_id: string;
      virtual_inbound_id?: number | null;
      user_id?: string;
      target: string;
      port: number;
      network: 'tcp' | 'udp';
    }) =>
      apiRequest<RouteHitTestResult>('/api/v1/routes/test', { method: 'POST', body: payload }),
  });
}

// ============================================================================
// Users (Direct Quota, Grants, Extra Links, Online IPs, Admin Token Rotate)
// ============================================================================
export function useProxyUsers() {
  return useQuery({
    queryKey: ['users'],
    queryFn: async () =>
      unwrapList(await apiRequest<ProxyUserItem[] | ListWrap<ProxyUserItem>>('/api/v1/users')),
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
    mutationFn: (userId: string) =>
      apiRequest<{ subscription_token: string; subscription_url: string }>(
        `/api/v1/users/${encodeURIComponent(userId)}/subscription/rotate`,
        { method: 'POST' },
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
}

export function useClearUserIpsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (userId: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/users/${encodeURIComponent(userId)}/online-ips/clear`, {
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
  const qs = new URLSearchParams({
    usage_range: params.usageRange,
    domain_window: params.domainWindow,
  });
  if (params.userId) qs.set('user_id', params.userId);
  if (params.nodeUuid) qs.set('node_uuid', params.nodeUuid);
  if (params.domainSearch) qs.set('domain', params.domainSearch);
  return useQuery({
    queryKey: ['stats', params],
    queryFn: () => apiRequest<StatsOverviewResponse>(`/api/v1/stats/overview?${qs.toString()}`),
    retry: false,
  });
}

export function useToggleStatsMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (enabled: boolean) =>
      apiRequest<{ enabled: boolean }>('/api/v1/stats/settings', {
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
    queryFn: async () =>
      unwrapList(
        await apiRequest<MonitorTargetItem[] | ListWrap<MonitorTargetItem>>(
          `/api/v1/monitor/targets?kind=${kind}`,
        ),
      ),
    retry: false,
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
    }) =>
      apiRequest<{ ok: boolean }>(
        `/api/v1/monitor/targets/${encodeURIComponent(payload.target_id)}/bindings`,
        { method: 'PUT', body: payload },
      ),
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
    queryFn: () => apiRequest<FxRateSnapshot>('/api/v1/billing/fx-rates'),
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
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['billing'] }),
  });
}

export function useDeleteBillingRecordMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean }>(`/api/v1/billing/records/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['billing'] }),
  });
}

// ============================================================================
// Firewall & SSH Open Rules
// ============================================================================
export function useFirewallNode(nodeUuid: string | null) {
  return useQuery({
    queryKey: ['firewall', nodeUuid],
    enabled: Boolean(nodeUuid),
    queryFn: () =>
      apiRequest<{ policy: FirewallNodePolicy; rules: FirewallRuleItem[] }>(
        `/api/v1/firewall/nodes/${encodeURIComponent(nodeUuid ?? '')}`,
      ),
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
    queryFn: () =>
      apiRequest<{
        whitelist: SshWhitelistEntry[];
        temp_grants: SshTempGrant[];
      }>('/api/v1/firewall/ssh'),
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
// AI Control Layer (Tokens & Audit Logs — Milestone 1 Implemented!)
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
    queryFn: async () =>
      unwrapList(
        await apiRequest<CfCredentialItem[] | ListWrap<CfCredentialItem>>('/api/v1/cf/credentials'),
      ),
    retry: false,
  });
}

export function useUpsertCfCredentialMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      id?: string;
      name: string;
      root_domain: string;
      zone_id: string;
      account_id?: string;
      api_token?: string;
    }) =>
      payload.id
        ? apiRequest<CfCredentialItem>(`/api/v1/cf/credentials/${encodeURIComponent(payload.id)}`, {
            method: 'PUT',
            body: payload,
          })
        : apiRequest<CfCredentialItem>('/api/v1/cf/credentials', {
            method: 'POST',
            body: payload,
          }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'credentials'] }),
  });
}

export function useVerifyCfCredentialMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ ok: boolean; status: string }>(
        `/api/v1/cf/credentials/${encodeURIComponent(id)}/verify`,
        { method: 'POST' },
      ),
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
    queryFn: () => apiRequest<CfEdgeConfig>('/api/v1/cf/edge-config'),
    retry: false,
  });
}

export function useSaveCfEdgeConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (
      payload: Partial<CfEdgeConfig> & {
        public_kv_token?: string;
        ssh_kv_token?: string;
      },
    ) => apiRequest<CfEdgeConfig>('/api/v1/cf/edge-config', { method: 'PUT', body: payload }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cf', 'edge-config'] }),
  });
}

export function useGenerateSshTotpMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (pushToKv: boolean) =>
      apiRequest<{ secret: string; otpauth_url: string; pushed: boolean }>(
        '/api/v1/cf/ssh-totp/generate',
        { method: 'POST', body: { push_to_kv: pushToKv } },
      ),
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
