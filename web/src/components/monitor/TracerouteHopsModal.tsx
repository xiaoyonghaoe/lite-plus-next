import { AlertTriangle, ArrowRight, Loader2, RotateCw, ShieldAlert } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import type {
  TracerouteHopItem,
  TracerouteNetworkRole,
  TracerouteProbeResult,
} from '../../api/types';
import { Modal } from '../ui/Modal';
import { Pill } from '../ui/Pill';

export type TracerouteEnvHint = 'cap_net_raw' | 'unix_only' | null;

export const CAP_NET_RAW_GUIDANCE =
  'ICMP 与 TCP traceroute 均需 Linux Agent 具备 CAP_NET_RAW 权限。建议优先通过 systemd AmbientCapabilities 配置，或使用完整能力集合 setcap cap_net_bind_service,cap_net_admin,cap_net_raw=ep <agent-bin>（单独执行 setcap cap_net_raw+ep 会覆盖既有能力）；若仅测延迟，可在 Ping 中改用 tcping / httping。';

export const UNIX_ONLY_TCP_TRACE_GUIDANCE =
  '当前节点平台不支持 TCP traceroute（仅支持 Unix/Linux 系统），请切换为 ICMP 或改用 tcping 测延迟。';

export function detectTracerouteEnvHint(error?: string | null): TracerouteEnvHint {
  const raw = (error ?? '').trim().toLowerCase();
  if (!raw) return null;
  if (raw.includes('cap_net_raw') || raw.includes('raw icmp socket')) {
    return 'cap_net_raw';
  }
  if (raw.includes('only supported on unix')) {
    return 'unix_only';
  }
  return null;
}

export function backboneRoleToneClass(role?: TracerouteNetworkRole): string {
  switch (role) {
    case 'tier1':
      return 'border-[color-mix(in_srgb,var(--primary)_32%,transparent)] bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] text-primary';
    case 'cn_backbone':
      return 'border-[color-mix(in_srgb,var(--success)_32%,transparent)] bg-[color-mix(in_srgb,var(--success)_12%,transparent)] text-[var(--success)]';
    case 'transit':
      return 'border-[color-mix(in_srgb,var(--warning)_32%,transparent)] bg-[color-mix(in_srgb,var(--warning)_13%,transparent)] text-[var(--warning)]';
    case 'cn_prov':
    case 'ix':
    case 'cdn':
    case 'unknown':
    default:
      return 'border-border bg-secondary text-muted-foreground';
  }
}

export function resolveTransitHopRole(
  hops: TracerouteHopItem[],
  label: string,
): TracerouteNetworkRole {
  const target = label.trim().toLowerCase();
  if (!target) return 'unknown';
  for (const h of hops) {
    if (h.backbone && h.backbone.trim().toLowerCase() === target) {
      return h.network_role ?? 'unknown';
    }
  }
  return 'unknown';
}

export function formatHopAttribution(hop: TracerouteHopItem): string {
  const asn = hop.asn?.trim();
  const org = hop.org?.trim();
  if (asn && org) return `${asn} · ${org}`;
  if (asn) return asn;
  if (org) {
    const src =
      hop.asn_source === 'builtin_org'
        ? '离线归属'
        : (hop.asn_source?.trim() || 'RDAP').toUpperCase();
    return `${src} · ${org}`;
  }
  return '--';
}

export function formatConfidenceLabel(confidence?: TracerouteProbeResult['confidence']): string {
  if (confidence === 'high') return '高置信';
  if (confidence === 'partial') return '部分线索';
  if (confidence === 'none') return '无有效线索';
  return '';
}

function matchesExpectedRoute(detectedRoute: string, expectedRoute?: string): boolean {
  const expected = expectedRoute?.trim();
  if (!expected) return true;
  return detectedRoute.trim().toLowerCase() === expected.toLowerCase();
}

export interface RouteSummaryDisplay {
  transitPath: string[];
  showDetectedBadge: boolean;
  detectedBadgeText: string;
  badgeVariant: 'primary' | 'success' | 'warning' | 'muted';
  reasonText: string;
  isInternationalBackboneOnly: boolean;
}

const UNKNOWN_REASON_PLACEHOLDER = '无有效跳点或全部跳点未识别到 ASN/归属';
const INTERNATIONAL_BACKBONE_REASON = '已识别国际骨干链路（无国内三大运营商跳点）';

export function resolveRouteSummaryDisplay(
  result: TracerouteProbeResult,
  expectedRoute?: string,
): RouteSummaryDisplay {
  const detectedRoute = result.detected_route?.trim();
  const confidence = result.confidence;
  const reason = result.reason?.trim() ?? '';
  const transitPath = Array.isArray(result.transit_path)
    ? result.transit_path.filter((p) => p.trim().length > 0)
    : [];

  const isUnknownRoute = !detectedRoute || detectedRoute.toUpperCase() === 'UNKNOWN';
  const isInternationalBackboneOnly = transitPath.length > 0 && isUnknownRoute;

  if (isInternationalBackboneOnly) {
    return {
      transitPath,
      showDetectedBadge: true,
      detectedBadgeText: '识别：国际骨干路径',
      badgeVariant: 'primary',
      reasonText: reason.includes(UNKNOWN_REASON_PLACEHOLDER)
        ? INTERNATIONAL_BACKBONE_REASON
        : reason,
      isInternationalBackboneOnly: true,
    };
  }

  const badgeVariant = routeResultPillVariant(result, expectedRoute);
  const showDetectedBadge = Boolean(detectedRoute || confidence === 'none');
  const detectedLabel = detectedRoute || 'UNKNOWN';
  const detectedBadgeText =
    confidence === 'partial' && detectedLabel.toUpperCase() !== 'UNKNOWN'
      ? `识别：${detectedLabel}（仅部分线索）`
      : `识别：${detectedLabel}`;

  return {
    transitPath,
    showDetectedBadge,
    detectedBadgeText,
    badgeVariant,
    reasonText: reason,
    isInternationalBackboneOnly: false,
  };
}

export function routeResultPillVariant(
  result: TracerouteProbeResult,
  expectedRoute?: string,
): 'success' | 'warning' | 'muted' {
  const route = result.detected_route?.trim();
  if (!route || route.toUpperCase() === 'UNKNOWN' || result.confidence === 'none') {
    return 'muted';
  }
  if (result.confidence === 'partial') {
    return 'warning';
  }
  if (result.confidence === 'high') {
    return matchesExpectedRoute(route, expectedRoute) ? 'success' : 'warning';
  }
  return 'muted';
}

export function formatProtocolBadge(protocolUsed?: string): string | null {
  const p = protocolUsed?.trim().toLowerCase();
  if (p === 'icmp+tcp') return 'ICMP+TCP';
  if (p === 'tcp') return 'TCP';
  if (p === 'icmp') return 'ICMP';
  return null;
}

export function formatPacketSizeBadge(result: TracerouteProbeResult): string | null {
  if (result.protocol_used?.trim().toLowerCase() === 'tcp') return null;
  const size = result.packet_size_used;
  if (!size || size <= 0) return null;
  return size >= 1000 ? `大包 ${size}B` : `小包 ${size}B`;
}

function extractTraceStats(result: TracerouteProbeResult): {
  route: string;
  validHops: number;
  lastRttMs: number | null;
  maxRttMs: number | null;
} {
  const hops = Array.isArray(result.hops) ? result.hops : [];
  const valid = hops.filter((h) => Boolean(h.ip));
  let lastRttMs: number | null = null;
  let maxRttMs: number | null = null;
  for (const h of valid) {
    if (h.rtt_ms !== undefined && h.rtt_ms > 0) {
      lastRttMs = h.rtt_ms;
      if (maxRttMs === null || h.rtt_ms > maxRttMs) {
        maxRttMs = h.rtt_ms;
      }
    }
  }
  return {
    route: result.detected_route?.trim() || 'UNKNOWN',
    validHops: valid.length,
    lastRttMs,
    maxRttMs,
  };
}

export function comparePacketSizeResults(
  small: TracerouteProbeResult,
  large: TracerouteProbeResult,
): {
  kind: 'route_changed' | 'large_loss' | 'match' | 'neutral';
  message: string;
  smallStats: ReturnType<typeof extractTraceStats>;
  largeStats: ReturnType<typeof extractTraceStats>;
} {
  const smallStats = extractTraceStats(small);
  const largeStats = extractTraceStats(large);

  const smallFailed =
    Boolean(small.error?.trim()) && (!small.reached || smallStats.validHops === 0);
  const largeFailed =
    Boolean(large.error?.trim()) && (!large.reached || largeStats.validHops === 0);
  if (smallFailed || largeFailed) {
    return {
      kind: 'neutral',
      message: '其中一次探测失败，无法判定大小包差异',
      smallStats,
      largeStats,
    };
  }

  const sRoute = smallStats.route;
  const lRoute = largeStats.route;
  const sExplicit = sRoute !== '' && sRoute.toUpperCase() !== 'UNKNOWN';
  const lExplicit = lRoute !== '' && lRoute.toUpperCase() !== 'UNKNOWN';

  if (sExplicit && lExplicit && sRoute.toLowerCase() !== lRoute.toLowerCase()) {
    return {
      kind: 'route_changed',
      message: `疑似小包优化/大包绕路（小包 ${sRoute} vs 大包 ${lRoute}）`,
      smallStats,
      largeStats,
    };
  }

  const smallProto = small.protocol_used?.trim().toLowerCase() ?? '';
  const largeProto = large.protocol_used?.trim().toLowerCase() ?? '';
  const protocolMismatch = smallProto.includes('tcp') && largeProto === 'icmp';
  const hopDrop = smallStats.validHops - largeStats.validHops;

  if ((small.reached && !large.reached) || hopDrop >= 3) {
    if (protocolMismatch && hopDrop < 3) {
      return {
        kind: 'neutral',
        message: '小包与大包探测协议不同（目标可能禁 ICMP Echo），仅凭可达性无法判定大包丢包',
        smallStats,
        largeStats,
      };
    }
    return {
      kind: 'large_loss',
      message: `疑似大包 QoS/限速丢包（小包 ${smallStats.validHops} 跳${small.reached ? '可达' : '未达'} vs 大包 ${largeStats.validHops} 跳${large.reached ? '可达' : '未达'}）`,
      smallStats,
      largeStats,
    };
  }
  if (
    small.confidence === 'high' &&
    large.confidence === 'high' &&
    sExplicit &&
    lExplicit &&
    sRoute.toLowerCase() === lRoute.toLowerCase()
  ) {
    return {
      kind: 'match',
      message: `大小包线路一致（${sRoute}）`,
      smallStats,
      largeStats,
    };
  }
  return {
    kind: 'neutral',
    message: '大小包结果已采集，请结合下方跳点核对',
    smallStats,
    largeStats,
  };
}

export function TransitPathChips({
  transitPath,
  hops = [],
  compact = false,
}: {
  transitPath?: string[];
  hops?: TracerouteHopItem[];
  compact?: boolean;
}) {
  const path = Array.isArray(transitPath) ? transitPath.filter((p) => p.trim().length > 0) : [];
  if (path.length === 0) {
    return <span className="text-muted-foreground">--</span>;
  }
  return (
    <div className="inline-flex flex-wrap items-center gap-1 max-w-full">
      {path.map((label, idx) => {
        const role = resolveTransitHopRole(hops, label);
        const tone = backboneRoleToneClass(role);
        return (
          <span key={`${label}-${idx}`} className="inline-flex items-center gap-1 min-w-0">
            <span
              className={`inline-flex items-center rounded-md border font-medium whitespace-nowrap ${
                compact ? 'px-1.5 py-0 text-[10px] leading-4' : 'px-2 py-0.5 text-[11px] leading-4'
              } ${tone}`}
            >
              {label}
            </span>
            {idx < path.length - 1 && (
              <ArrowRight
                className={`${compact ? 'h-2.5 w-2.5' : 'h-3 w-3'} text-muted-foreground shrink-0`}
                aria-hidden="true"
              />
            )}
          </span>
        );
      })}
    </div>
  );
}

export interface TracerouteHopsModalProps {
  open: boolean;
  serverName: string;
  targetName: string;
  targetAddr?: string;
  expectedRoute?: string;
  result: TracerouteProbeResult | null;
  smallResult?: TracerouteProbeResult;
  largeResult?: TracerouteProbeResult;
  reprobingMode?: 'small' | 'large' | 'tcp' | null;
  onReprobe?: (mode: 'small' | 'large' | 'tcp') => void;
  onSelectResult?: (result: TracerouteProbeResult) => void;
  onRetryItem?: () => void;
  retryingItem?: boolean;
  retryError?: string | null;
  retryDisabled?: boolean;
  retryDisabledReason?: string;
  retryAriaLabel?: string;
  onClose: () => void;
}

export function TracerouteHopsModal({
  open,
  serverName,
  targetName,
  targetAddr,
  expectedRoute,
  result,
  smallResult,
  largeResult,
  reprobingMode,
  onReprobe,
  onSelectResult,
  onRetryItem,
  retryingItem,
  retryError,
  retryDisabled,
  retryDisabledReason,
  retryAriaLabel,
  onClose,
}: TracerouteHopsModalProps) {
  return (
    <Modal
      open={open && Boolean(result)}
      size="lg"
      title={result ? `路由追踪结果 · ${serverName} → ${targetName}` : ''}
      subtitle={targetAddr || result?.target}
      onClose={onClose}
      footer={
        <div
          className={`w-full flex flex-wrap items-center gap-2 ${
            onReprobe ? 'justify-between' : 'justify-end'
          }`}
        >
          {onReprobe && (
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                variant="outline"
                size="sm"
                disabled={!result || Boolean(reprobingMode)}
                onClick={() => onReprobe('small')}
              >
                {reprobingMode === 'small' && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>小包重测</span>
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={!result || Boolean(reprobingMode)}
                onClick={() => onReprobe('large')}
              >
                {reprobingMode === 'large' && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>大包 1400B 对比</span>
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={!result || Boolean(reprobingMode)}
                onClick={() => onReprobe('tcp')}
              >
                {reprobingMode === 'tcp' && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>纯 TCP 80</span>
              </Button>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            {onRetryItem && (
              <Button
                variant="outline"
                size="sm"
                disabled={!result || (Boolean(retryDisabled) && !retryingItem)}
                aria-disabled={Boolean(retryingItem) || undefined}
                aria-busy={Boolean(retryingItem)}
                aria-label={
                  retryingItem
                    ? retryAriaLabel
                      ? `正在${retryAriaLabel}`
                      : '正在重试该条'
                    : retryAriaLabel
                }
                title={retryDisabledReason}
                className={retryingItem ? 'opacity-65 cursor-wait' : undefined}
                onClick={() => {
                  if (!result || retryingItem || retryDisabled) return;
                  onRetryItem();
                }}
              >
                <RotateCw className={`h-3.5 w-3.5 ${retryingItem ? 'animate-spin' : ''}`} />
                <span>{retryingItem ? '重试中...' : '重试该条'}</span>
              </Button>
            )}
            <Button variant="outline" onClick={onClose}>
              关闭
            </Button>
          </div>
        </div>
      }
    >
      {result &&
        (() => {
          const modalHops = Array.isArray(result.hops) ? result.hops : [];
          const {
            transitPath,
            showDetectedBadge,
            detectedBadgeText,
            badgeVariant,
            reasonText,
          } = resolveRouteSummaryDisplay(result, expectedRoute);
          const protocolBadge = formatProtocolBadge(result.protocol_used);
          const packetSizeBadge = formatPacketSizeBadge(result);
          const envHint = detectTracerouteEnvHint(result.error);
          const comparison =
            smallResult && largeResult ? comparePacketSizeResults(smallResult, largeResult) : null;
          const isViewingSmall = result === smallResult;
          const isViewingLarge = result === largeResult;

          return (
            <div className="space-y-3">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-[11px]">
                  <Pill variant={result.reached ? 'success' : 'warning'}>
                    {result.reached ? '已到达目标' : '未到达目标'}
                  </Pill>
                  {protocolBadge && <Pill variant="primary">{protocolBadge}</Pill>}
                  {packetSizeBadge && (
                    <Pill
                      variant={(result.packet_size_used ?? 0) >= 1000 ? 'warning' : 'muted'}
                      className="tabular-nums"
                    >
                      {packetSizeBadge}
                    </Pill>
                  )}
                  <Pill variant="muted" className="tabular-nums">
                    共 {modalHops.length} 跳
                  </Pill>
                  {showDetectedBadge && <Pill variant={badgeVariant}>{detectedBadgeText}</Pill>}
                  {expectedRoute && <Pill variant="primary">期望线路：{expectedRoute}</Pill>}
                  {result.error && (
                    <span className="text-[var(--error)] break-words">{result.error}</span>
                  )}
                </div>

                {transitPath.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-muted/25 px-3 py-2">
                    <span className="text-[11px] font-medium text-muted-foreground shrink-0">
                      骨干链路
                    </span>
                    <TransitPathChips transitPath={transitPath} hops={modalHops} />
                  </div>
                )}

                {retryError && (
                  <div
                    role="alert"
                    className="rounded-lg border border-[color-mix(in_srgb,var(--error)_35%,transparent)] bg-[color-mix(in_srgb,var(--error)_9%,var(--card))] px-3 py-2 flex items-start gap-2 text-[11px] leading-relaxed text-[var(--error)]"
                  >
                    <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                    <div className="min-w-0 flex-1 break-words">{retryError}</div>
                  </div>
                )}

                {envHint === 'cap_net_raw' && (
                  <div className="soft-warning-box rounded-lg px-3 py-2 flex items-start gap-2 text-[11px] leading-relaxed text-[var(--warning)]">
                    <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold">权限提示：缺少 CAP_NET_RAW</div>
                      <div className="text-foreground/90 mt-0.5">{CAP_NET_RAW_GUIDANCE}</div>
                    </div>
                  </div>
                )}

                {envHint === 'unix_only' && (
                  <div className="soft-warning-box rounded-lg px-3 py-2 flex items-start gap-2 text-[11px] leading-relaxed text-[var(--warning)]">
                    <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold">平台限制：不支持 TCP traceroute</div>
                      <div className="text-foreground/90 mt-0.5">
                        {UNIX_ONLY_TCP_TRACE_GUIDANCE}
                      </div>
                    </div>
                  </div>
                )}

                {reasonText && (
                  <div className="text-[11px] text-muted-foreground leading-relaxed break-words">
                    {reasonText}
                  </div>
                )}
              </div>

              {comparison && smallResult && largeResult && (
                <div className="rounded-xl border border-border bg-muted/25 p-3 space-y-2.5">
                  <div
                    className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-medium ${
                      comparison.kind === 'route_changed'
                        ? 'border-[color-mix(in_srgb,var(--error)_30%,transparent)] bg-[color-mix(in_srgb,var(--error)_10%,transparent)] text-[var(--error)]'
                        : comparison.kind === 'large_loss'
                          ? 'border-[color-mix(in_srgb,var(--warning)_30%,transparent)] bg-[color-mix(in_srgb,var(--warning)_10%,transparent)] text-[var(--warning)]'
                          : comparison.kind === 'match'
                            ? 'border-[color-mix(in_srgb,var(--success)_30%,transparent)] bg-[color-mix(in_srgb,var(--success)_10%,transparent)] text-[var(--success)]'
                            : 'border-border bg-card text-muted-foreground'
                    }`}
                  >
                    {comparison.message}
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <div
                      className={`rounded-lg border p-2.5 space-y-1.5 transition-colors ${
                        isViewingSmall ? 'border-primary/50 bg-card' : 'border-border bg-card/60'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-semibold text-foreground">
                          小包结果
                          {smallResult.packet_size_used ? ` (${smallResult.packet_size_used}B)` : ''}
                        </span>
                        {onSelectResult && (
                          <Button
                            variant={isViewingSmall ? 'default' : 'outline'}
                            size="xs"
                            onClick={() => onSelectResult(smallResult)}
                          >
                            查看小包
                          </Button>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground font-mono tabular-nums">
                        <span>线路：{comparison.smallStats.route}</span>
                        <span>置信度：{formatConfidenceLabel(smallResult.confidence) || '--'}</span>
                        <span>{smallResult.reached ? '可达' : '未达'}</span>
                        <span>有效 {comparison.smallStats.validHops} 跳</span>
                        <span>
                          末跳/最大：
                          {comparison.smallStats.lastRttMs !== null
                            ? `${comparison.smallStats.lastRttMs.toFixed(1)}ms`
                            : '--'}
                          /
                          {comparison.smallStats.maxRttMs !== null
                            ? `${comparison.smallStats.maxRttMs.toFixed(1)}ms`
                            : '--'}
                        </span>
                      </div>
                    </div>
                    <div
                      className={`rounded-lg border p-2.5 space-y-1.5 transition-colors ${
                        isViewingLarge ? 'border-primary/50 bg-card' : 'border-border bg-card/60'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-semibold text-foreground">
                          大包结果
                          {largeResult.packet_size_used && largeResult.packet_size_used > 0
                            ? ` (${largeResult.packet_size_used}B)`
                            : ''}
                        </span>
                        {onSelectResult && (
                          <Button
                            variant={isViewingLarge ? 'default' : 'outline'}
                            size="xs"
                            onClick={() => onSelectResult(largeResult)}
                          >
                            查看大包
                          </Button>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground font-mono tabular-nums">
                        <span>线路：{comparison.largeStats.route}</span>
                        <span>置信度：{formatConfidenceLabel(largeResult.confidence) || '--'}</span>
                        <span>{largeResult.reached ? '可达' : '未达'}</span>
                        <span>有效 {comparison.largeStats.validHops} 跳</span>
                        <span>
                          末跳/最大：
                          {comparison.largeStats.lastRttMs !== null
                            ? `${comparison.largeStats.lastRttMs.toFixed(1)}ms`
                            : '--'}
                          /
                          {comparison.largeStats.maxRttMs !== null
                            ? `${comparison.largeStats.maxRttMs.toFixed(1)}ms`
                            : '--'}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {modalHops.length === 0 ? (
                <div className="rounded-xl border border-dashed border-border bg-muted/25 px-4 py-8 text-center text-xs text-muted-foreground">
                  {result.error
                    ? '本次探测未返回任何有效跳点，请查看上方错误说明与识别结论。'
                    : '本次探测未收到任何有效跳点响应（可能全超时或目标主机禁 ICMP）。'}
                </div>
              ) : (
                <>
                  <div className="hidden md:block overflow-hidden rounded-xl border border-border">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead className="px-2.5 w-14">跳数</TableHead>
                          <TableHead className="px-2.5">IP 地址</TableHead>
                          <TableHead className="px-2.5">PTR / 反向域名</TableHead>
                          <TableHead className="px-2.5 w-24">时延</TableHead>
                          <TableHead className="px-2.5">ASN / 归属</TableHead>
                          <TableHead className="px-2.5 w-28">骨干网</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {modalHops.map((hop) => {
                          const backbone = hop.backbone?.trim();
                          const ptr = hop.ptr?.trim();
                          return (
                            <TableRow key={hop.ttl}>
                              <TableCell className="px-2.5 font-mono tabular-nums text-muted-foreground">
                                #{hop.ttl}
                              </TableCell>
                              <TableCell className="px-2.5 font-mono text-foreground whitespace-nowrap">
                                {hop.ip || '* (超时)'}
                              </TableCell>
                              <TableCell
                                className="px-2.5 font-mono text-[11px] text-muted-foreground max-w-[190px] truncate"
                                title={ptr || undefined}
                              >
                                {ptr || '--'}
                              </TableCell>
                              <TableCell className="px-2.5 font-mono tabular-nums whitespace-nowrap">
                                {hop.rtt_ms !== undefined && hop.rtt_ms > 0
                                  ? `${hop.rtt_ms.toFixed(1)} ms`
                                  : '--'}
                              </TableCell>
                              <TableCell className="px-2.5 text-muted-foreground">
                                {formatHopAttribution(hop)}
                              </TableCell>
                              <TableCell className="px-2.5">
                                {backbone ? (
                                  <span
                                    className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[10px] font-medium whitespace-nowrap ${backboneRoleToneClass(
                                      hop.network_role,
                                    )}`}
                                  >
                                    {backbone}
                                  </span>
                                ) : (
                                  <span className="text-muted-foreground">--</span>
                                )}
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  </div>

                  <div className="md:hidden space-y-2">
                    {modalHops.map((hop) => {
                      const attribution = formatHopAttribution(hop);
                      const ptr = hop.ptr?.trim();
                      const backbone = hop.backbone?.trim();
                      return (
                        <div
                          key={hop.ttl}
                          className="p-2.5 rounded-xl border border-border bg-muted/35 space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <Pill
                                variant="muted"
                                className="font-mono text-[10px] px-1.5 py-0 shrink-0"
                              >
                                #{hop.ttl}
                              </Pill>
                              <span className="font-mono font-medium text-foreground break-all">
                                {hop.ip || '* (超时)'}
                              </span>
                            </div>
                            <span className="font-mono text-[11px] tabular-nums text-muted-foreground shrink-0">
                              {hop.rtt_ms !== undefined && hop.rtt_ms > 0
                                ? `${hop.rtt_ms.toFixed(1)} ms`
                                : '--'}
                            </span>
                          </div>
                          <div className="text-[11px] font-mono text-muted-foreground break-all pl-1">
                            PTR：{ptr || '--'}
                          </div>
                          <div className="flex flex-wrap items-center justify-between gap-1.5 pl-1">
                            <span className="text-[11px] text-muted-foreground break-words">
                              {attribution !== '--' ? attribution : '--'}
                            </span>
                            {backbone ? (
                              <span
                                className={`inline-flex items-center rounded-md border px-1.5 py-0 text-[10px] font-medium whitespace-nowrap ${backboneRoleToneClass(
                                  hop.network_role,
                                )}`}
                              >
                                {backbone}
                              </span>
                            ) : (
                              <span className="text-[10px] text-muted-foreground">骨干：--</span>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </>
              )}
            </div>
          );
        })()}
    </Modal>
  );
}
