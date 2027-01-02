import {
  Activity,
  AlertTriangle,
  ArrowLeftRight,
  ArrowRight,
  CheckCircle2,
  Database,
  Globe,
  Grid3X3,
  Loader2,
  Play,
  RotateCw,
  Route,
  Server,
  ShieldAlert,
  Square,
  X,
  XCircle,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Input, Label } from '@/components/ui/input';
import { AppSelect, type SelectOption } from '@/components/ui/select';
import { SegmentedTabs } from '@/components/ui/tabs';
import { ApiClientError } from '../../api/client';
import {
  cancelConnectivityJob,
  fetchConnectivityJob,
  useConnectivityCapabilities,
  useCreateExternalConnectivityJobMutation,
  useCreateServerConnectivityJobMutation,
} from '../../api/endpoints';
import type {
  ConnectivityCapabilities,
  ConnectivityJobItem,
  ConnectivityJobSnapshot,
  ConnectivityPingMode,
  ConnectivityProbeType,
  ConnectivityServerProbeMode,
  ConnectivityTraceProtocol,
  ServerItem,
  TracerouteProbeResult,
} from '../../api/types';
import { EmptyState } from '../ui/Feedback';
import { Pill, type PillVariant } from '../ui/Pill';
import { Switch } from '../ui/Switch';
import {
  CAP_NET_RAW_GUIDANCE,
  detectTracerouteEnvHint,
  TracerouteHopsModal,
  TransitPathChips,
  UNIX_ONLY_TCP_TRACE_GUIDANCE,
} from './TracerouteHopsModal';

type ProbeCategory = 'server' | 'external';

const DEFAULT_MAX_MATRIX_NODES_PING = 16;
const DEFAULT_MAX_PAIRS_PING = 240;
const DEFAULT_MAX_MATRIX_NODES_TRACE = 12;
const DEFAULT_MAX_PAIRS_TRACE = 132;
const DEFAULT_MAX_DIRECTIONAL_PAIRS = 200;
const DEFAULT_MAX_EXTERNAL_SOURCES = 30;
const DEFAULT_MAX_ACTIVE_JOBS = 2;
export const MATRIX_COMPACT_THRESHOLD = 6;
const POLL_INTERVAL_MS = 800;
export const POLL_MAX_RETRIES = 3;
export const POLL_RETRY_DELAYS_MS = [1000, 2000, 3000] as const;

export function resolveMatrixLimits(
  probeType: ConnectivityProbeType,
  caps?: Partial<ConnectivityCapabilities>,
): { maxNodes: number; maxPairs: number } {
  if (probeType === 'ping') {
    return {
      maxNodes: caps?.max_matrix_nodes_ping ?? DEFAULT_MAX_MATRIX_NODES_PING,
      maxPairs: caps?.max_pairs_ping ?? DEFAULT_MAX_PAIRS_PING,
    };
  }
  return {
    maxNodes:
      caps?.max_matrix_nodes_trace ?? caps?.max_matrix_nodes ?? DEFAULT_MAX_MATRIX_NODES_TRACE,
    maxPairs: caps?.max_pairs_trace ?? caps?.max_pairs ?? DEFAULT_MAX_PAIRS_TRACE,
  };
}

export function isCompactMatrixMode(nodeCount: number): boolean {
  return nodeCount > MATRIX_COMPACT_THRESHOLD;
}

export function compactNodeLabel(name: string): string {
  const trimmed = name.trim();
  const stripped = trimmed.replace(/^[\u{1F1E6}-\u{1F1FF}]{2}\s*/u, '');
  return stripped || trimmed;
}

export function resolveCapabilitiesBannerState(state: {
  isLoading: boolean;
  isError: boolean;
  data?: ConnectivityCapabilities;
}): {
  kind: 'loading' | 'error' | 'loaded' | 'unconfigured';
  label: string;
  variant: PillVariant;
  showRetry: boolean;
} {
  if (state.isLoading) {
    return { kind: 'loading', label: '检测中...', variant: 'muted', showRetry: false };
  }
  if (state.isError) {
    return { kind: 'error', label: '能力检测失败', variant: 'error', showRetry: true };
  }
  if (state.data?.asn_mmdb_loaded) {
    return { kind: 'loaded', label: '已加载', variant: 'success', showRetry: false };
  }
  return {
    kind: 'unconfigured',
    label: '未配置（使用内置词典 + Cymru + PTR + RDAP）',
    variant: 'warning',
    showRetry: false,
  };
}

export function resolveStopFailureAction(err: unknown): {
  clearJob: boolean;
  markExpired: boolean;
  recoverPolling: boolean;
  message: string;
} {
  if (err instanceof ApiClientError && err.status === 404) {
    return {
      clearJob: true,
      markExpired: true,
      recoverPolling: false,
      message: '探测任务已过期或不存在（内存任务默认保留 10 分钟），无法继续取消。',
    };
  }
  return {
    clearJob: false,
    markExpired: false,
    recoverPolling: true,
    message: `${formatConnectivityApiError(err)}（取消请求未确认，任务可能仍在运行；已恢复轮询，也可再次点击「停止探测」）`,
  };
}

export function resolvePollErrorAction(
  err: unknown,
  attempt: number,
  maxRetries = POLL_MAX_RETRIES,
): {
  kind: 'expired' | 'retry' | 'exhausted';
  clearJob: boolean;
  retryAfterMs: number | null;
  message: string;
} {
  if (err instanceof ApiClientError && err.status === 404) {
    return {
      kind: 'expired',
      clearJob: true,
      retryAfterMs: null,
      message: '探测任务已过期或不存在（内存任务默认保留 10 分钟），请重新发起探测。',
    };
  }
  if (attempt < maxRetries) {
    const delay = POLL_RETRY_DELAYS_MS[attempt] ?? 3000;
    return {
      kind: 'retry',
      clearJob: false,
      retryAfterMs: delay,
      message: `轮询暂不可用，正在自动重试（${attempt + 1}/${maxRetries}）：${formatConnectivityApiError(err)}`,
    };
  }
  return {
    kind: 'exhausted',
    clearJob: false,
    retryAfterMs: null,
    message: `轮询连续失败，已暂停自动刷新（任务可能仍在运行）：${formatConnectivityApiError(err)}`,
  };
}

const SERVER_IP_VERSION_OPTIONS: readonly SelectOption[] = [
  { value: '4', label: 'IPv4' },
  { value: '6', label: 'IPv6' },
];

const EXTERNAL_IP_VERSION_OPTIONS: readonly SelectOption[] = [
  { value: '0', label: '自动' },
  { value: '4', label: 'IPv4' },
  { value: '6', label: 'IPv6' },
];

const PROBE_TYPE_OPTIONS: readonly SelectOption[] = [
  { value: 'both', label: 'Ping + Traceroute' },
  { value: 'ping', label: '仅 Ping' },
  { value: 'traceroute', label: '仅 Traceroute' },
];

const PING_MODE_OPTIONS: readonly SelectOption[] = [
  { value: 'tcping', label: 'tcping（推荐）' },
  { value: 'icmp', label: 'icmp (Ping)' },
  { value: 'httping', label: 'httping（仅公网 IP URL）' },
];

const TRACE_PROTOCOL_OPTIONS: readonly SelectOption[] = [
  { value: 'icmp', label: 'ICMP' },
  { value: 'tcp', label: 'TCP（需 CAP_NET_RAW）' },
  { value: 'auto', label: '自动 (ICMP + TCP)' },
];

export function regionFlag(region?: string): string {
  const raw = (region || '').trim();
  if (!raw) return '🌐';
  if (/^[\u{1F1E6}-\u{1F1FF}]{2}/u.test(raw)) {
    return raw.split(/\s+/)[0] ?? '🌐';
  }
  const code = raw.slice(0, 2).toUpperCase();
  if (/^[A-Z]{2}$/.test(code)) {
    return String.fromCodePoint(
      0x1f1e6 + (code.charCodeAt(0) - 65),
      0x1f1e6 + (code.charCodeAt(1) - 65),
    );
  }
  return '🌐';
}

export function formatSymmetryStatus(
  symmetric: boolean | null,
  reason?: string,
): {
  label: string;
  variant: PillVariant;
  detail: string;
} {
  if (symmetric === true) {
    return {
      label: '去回程对称',
      variant: 'success',
      detail: reason?.trim() || '去程与回程骨干链路序列完全相反一致',
    };
  }
  if (symmetric === false) {
    return {
      label: '去回程骨干不对称',
      variant: 'warning',
      detail: reason?.trim() || '去程与回程经过的骨干网络序列不一致，请展开两侧链路核对',
    };
  }
  return {
    label: '不可判定',
    variant: 'muted',
    detail: reason?.trim() || '缺乏足够双向骨干线索（如单边失败或无骨干标签），无法诚实判定对称性',
  };
}

export function hasPartialConnectivityFailure(item: ConnectivityJobItem): boolean {
  return Boolean(
    item.error?.trim() || item.traceroute?.error?.trim() || (item.ping && !item.ping.ok),
  );
}

export function resolveItemStatusBadge(item: ConnectivityJobItem): {
  label: string;
  variant: PillVariant;
  spin?: boolean;
} {
  const status = item.status as ConnectivityJobItem['status'] | 'done';
  switch (status) {
    case 'completed':
    case 'done': {
      if (hasPartialConnectivityFailure(item)) {
        return { label: '部分失败', variant: 'warning' };
      }
      return { label: '完成', variant: 'success' };
    }
    case 'running':
      return { label: '探测中', variant: 'primary', spin: true };
    case 'pending':
      return { label: '排队中', variant: 'muted' };
    case 'error':
      return { label: '失败', variant: 'error' };
    case 'canceled':
      return { label: '已取消', variant: 'warning' };
  }
}

export function connectivityItemKey(
  item: Pick<ConnectivityJobItem, 'source_uuid' | 'target_uuid'>,
): string {
  return `${item.source_uuid}::${item.target_uuid ?? ''}`;
}

export function canRetryConnectivityItem(item: ConnectivityJobItem): boolean {
  const status = item.status as ConnectivityJobItem['status'] | 'done';
  if (status === 'error' || status === 'canceled') return true;
  return (status === 'completed' || status === 'done') && hasPartialConnectivityFailure(item);
}

export function getRetryableMatrixItems(items: ConnectivityJobItem[]): ConnectivityJobItem[] {
  return items.filter((item) => canRetryConnectivityItem(item));
}

function resolveItemFailureReason(item: ConnectivityJobItem, fallback: string): string {
  return (
    item.error?.trim() ||
    item.traceroute?.error?.trim() ||
    item.ping?.error?.trim() ||
    (item.status === 'canceled'
      ? '探测已取消'
      : item.ping && !item.ping.ok
        ? `Ping 失败（丢包 ${item.ping.loss_pct.toFixed(0)}%）`
        : fallback)
  );
}

export function buildModalTracerouteFallback(
  item: ConnectivityJobItem,
  fallbackTarget?: string,
): TracerouteProbeResult {
  const errText = resolveItemFailureReason(item, '探测失败');
  return {
    target: item.target_ip || item.ping?.target || fallbackTarget || '',
    reached: false,
    hops: [],
    error: errText,
  };
}

export interface ConnectivityModalState {
  itemKey: string;
  item: ConnectivityJobItem;
  serverName: string;
  targetName: string;
  targetAddr?: string;
  result: TracerouteProbeResult;
  hasRealTraceroute: boolean;
}

export interface ModalRetryUpdateResult {
  nextModalState: ConnectivityModalState | null;
  retryError: string | null;
  closeModal: boolean;
  recoveryMessage: string | null;
}

export function resolveModalRetryUpdate(
  prev: ConnectivityModalState,
  updatedItem: ConnectivityJobItem,
  nextSrcName: string,
  nextTgtName: string,
  fallbackTarget?: string,
): ModalRetryUpdateResult {
  const baseMeta = {
    itemKey: prev.itemKey,
    item: updatedItem,
    serverName: nextSrcName,
    targetName: nextTgtName,
    targetAddr: updatedItem.target_ip || prev.targetAddr,
  };

  if (updatedItem.traceroute) {
    const topErr = updatedItem.error?.trim();
    const traceErr = updatedItem.traceroute.error?.trim();
    const retryError =
      topErr && !traceErr
        ? `本次重试部分失败（${topErr}）`
        : !topErr && !traceErr && updatedItem.ping && !updatedItem.ping.ok
          ? `本次重试 Ping 失败（${
              updatedItem.ping.error?.trim() || `丢包 ${updatedItem.ping.loss_pct.toFixed(0)}%`
            }），路由追踪结果已更新`
          : null;
    return {
      nextModalState: {
        ...baseMeta,
        result: updatedItem.traceroute,
        hasRealTraceroute: true,
      },
      retryError,
      closeModal: false,
      recoveryMessage: null,
    };
  }

  const hadRealTraceroute = prev.hasRealTraceroute;
  const status = updatedItem.status as ConnectivityJobItem['status'] | 'done';

  if (status === 'error') {
    const reason = resolveItemFailureReason(updatedItem, '未知错误');
    if (!hadRealTraceroute) {
      return {
        nextModalState: {
          ...baseMeta,
          result: buildModalTracerouteFallback(updatedItem, fallbackTarget),
          hasRealTraceroute: false,
        },
        retryError: `本次重试失败（${reason}），当前已更新为最新失败信息`,
        closeModal: false,
        recoveryMessage: null,
      };
    }
    return {
      nextModalState: {
        ...baseMeta,
        result: prev.result,
        hasRealTraceroute: prev.hasRealTraceroute,
      },
      retryError: `本次重试失败（${reason}），当前显示为上次结果`,
      closeModal: false,
      recoveryMessage: null,
    };
  }

  if (status === 'canceled') {
    if (!hadRealTraceroute) {
      return {
        nextModalState: {
          ...baseMeta,
          result: buildModalTracerouteFallback(updatedItem, fallbackTarget),
          hasRealTraceroute: false,
        },
        retryError: '本次重试已取消，当前已更新为最新状态',
        closeModal: false,
        recoveryMessage: null,
      };
    }
    return {
      nextModalState: {
        ...baseMeta,
        result: prev.result,
        hasRealTraceroute: prev.hasRealTraceroute,
      },
      retryError: '本次重试已取消，当前显示为上次结果',
      closeModal: false,
      recoveryMessage: null,
    };
  }

  if (status === 'completed' || status === 'done') {
    if (hasPartialConnectivityFailure(updatedItem)) {
      const reason = resolveItemFailureReason(updatedItem, '部分探测失败');
      if (!hadRealTraceroute) {
        return {
          nextModalState: {
            ...baseMeta,
            result: buildModalTracerouteFallback(updatedItem, fallbackTarget),
            hasRealTraceroute: false,
          },
          retryError: `本次重试部分失败（${reason}），当前已更新为最新失败信息`,
          closeModal: false,
          recoveryMessage: null,
        };
      }
      return {
        nextModalState: {
          ...baseMeta,
          result: prev.result,
          hasRealTraceroute: prev.hasRealTraceroute,
        },
        retryError: `本次重试未返回新的路由追踪结果（${reason}），当前显示为上次结果`,
        closeModal: false,
        recoveryMessage: null,
      };
    }

    if (!hadRealTraceroute) {
      return {
        nextModalState: null,
        retryError: null,
        closeModal: true,
        recoveryMessage: `单条重试成功：${nextSrcName} → ${nextTgtName} 已恢复（${
          updatedItem.ping ? summarizePingText(updatedItem) : '探测完成'
        }）`,
      };
    }

    return {
      nextModalState: {
        ...baseMeta,
        result: prev.result,
        hasRealTraceroute: prev.hasRealTraceroute,
      },
      retryError: '本次重试未返回新的路由追踪结果，当前显示为上次结果',
      closeModal: false,
      recoveryMessage: null,
    };
  }

  return {
    nextModalState: {
      ...baseMeta,
      result: prev.result,
      hasRealTraceroute: prev.hasRealTraceroute,
    },
    retryError: '本次重试未返回新的路由追踪结果，当前显示为上次结果',
    closeModal: false,
    recoveryMessage: null,
  };
}

export function mergeRetriedConnectivityItem(
  snapshot: ConnectivityJobSnapshot,
  updated: ConnectivityJobItem,
): ConnectivityJobSnapshot {
  const targetKey = connectivityItemKey(updated);
  const nextItems = snapshot.items.map((it) =>
    connectivityItemKey(it) === targetKey ? updated : it,
  );
  const completed = nextItems.filter(
    (it) => it.status === 'completed' || it.status === 'error' || it.status === 'canceled',
  ).length;

  const isSingleRoundTrip =
    snapshot.mode === 'directional' &&
    Boolean(snapshot.include_return) &&
    nextItems.length === 2 &&
    nextItems[0]?.source_uuid === nextItems[1]?.target_uuid &&
    nextItems[0]?.target_uuid === nextItems[1]?.source_uuid;

  if (isSingleRoundTrip) {
    const sym = evaluatePairSymmetry(
      nextItems[0],
      nextItems[1],
      snapshot.status !== 'running',
    );
    return {
      ...snapshot,
      items: nextItems,
      completed,
      symmetric: sym.symmetric,
      symmetry_reason: sym.reason,
    };
  }

  return {
    ...snapshot,
    items: nextItems,
    completed,
  };
}

interface LastJobParams {
  kind: ProbeCategory;
  mode: ConnectivityServerProbeMode | 'external';
  ip_version: 0 | 4 | 6;
  probe_type: ConnectivityProbeType;
  ping_mode: ConnectivityPingMode;
  trace_protocol: ConnectivityTraceProtocol;
  port?: number;
  packet_size: number;
  target?: string;
}

export function formatJobStatusBadge(status: ConnectivityJobSnapshot['status']): {
  label: string;
  variant: PillVariant;
} {
  switch (status) {
    case 'running':
      return { label: '运行中', variant: 'primary' };
    case 'completed':
      return { label: '已完成', variant: 'success' };
    case 'canceled':
      return { label: '已取消', variant: 'warning' };
  }
}

export function validateServerSelection(
  mode: ConnectivityServerProbeMode,
  sourceUuids: string[],
  targetUuids: string[],
  options?: {
    includeReturn?: boolean;
    maxMatrixNodes?: number;
    maxPairs?: number;
    maxDirectionalPairs?: number;
  },
): { valid: boolean; error: string | null; pairCount: number; roundTripCount: number } {
  const uniqSources = Array.from(new Set(sourceUuids.filter(Boolean)));
  const uniqTargets = Array.from(new Set(targetUuids.filter(Boolean)));
  const includeReturn = Boolean(options?.includeReturn);
  const maxMatrixNodes = options?.maxMatrixNodes ?? DEFAULT_MAX_MATRIX_NODES_TRACE;
  const maxPairs = options?.maxPairs ?? DEFAULT_MAX_PAIRS_TRACE;
  const maxDirectionalPairs = options?.maxDirectionalPairs ?? DEFAULT_MAX_DIRECTIONAL_PAIRS;

  if (mode === 'matrix') {
    const pairCount = uniqSources.length * Math.max(0, uniqSources.length - 1);
    if (uniqSources.length < 2) {
      return {
        valid: false,
        error: `请选择 2..${maxMatrixNodes} 台服务器以构建全量矩阵（当前已选 ${uniqSources.length} 台）`,
        pairCount: 0,
        roundTripCount: 0,
      };
    }
    if (uniqSources.length > maxMatrixNodes) {
      return {
        valid: false,
        error: `当前探测类型下矩阵最多支持 ${maxMatrixNodes} 台节点（当前已选 ${uniqSources.length} 台，请取消多余勾选或切至「仅 Ping」）`,
        pairCount,
        roundTripCount: pairCount / 2,
      };
    }
    if (pairCount > maxPairs) {
      return {
        valid: false,
        error: `生成的有向边数（${pairCount}）超出上限 ${maxPairs} 条`,
        pairCount,
        roundTripCount: pairCount / 2,
      };
    }
    return { valid: true, error: null, pairCount, roundTripCount: pairCount / 2 };
  }

  // directional mode (1->1, 1->N, N->1, N->N, optional return)
  if (uniqSources.length === 0) {
    return { valid: false, error: '请至少选择 1 台源服务器', pairCount: 0, roundTripCount: 0 };
  }
  if (uniqTargets.length === 0) {
    return { valid: false, error: '请至少选择 1 台目标服务器', pairCount: 0, roundTripCount: 0 };
  }
  const edgeKeys = new Set<string>();
  const unorderedPairs = new Set<string>();
  for (const s of uniqSources) {
    for (const t of uniqTargets) {
      if (s === t) continue;
      edgeKeys.add(`${s}->${t}`);
      if (includeReturn) {
        edgeKeys.add(`${t}->${s}`);
        unorderedPairs.add(s < t ? `${s}<->${t}` : `${t}<->${s}`);
      }
    }
  }
  const pairCount = edgeKeys.size;
  const roundTripCount = includeReturn ? unorderedPairs.size : 0;
  if (pairCount === 0) {
    return {
      valid: false,
      error: '所选源节点与目标节点完全相同（已排除自环），请至少选择 1 组不同节点',
      pairCount: 0,
      roundTripCount: 0,
    };
  }
  if (pairCount > maxDirectionalPairs) {
    return {
      valid: false,
      error: `生成有向边数（${pairCount}）超过上限 ${maxDirectionalPairs} 条，请缩减节点选择${includeReturn ? '或关闭「包含回程」' : ''}`,
      pairCount,
      roundTripCount,
    };
  }
  return { valid: true, error: null, pairCount, roundTripCount };
}

export function validateExternalInput(
  sourceUuids: string[],
  target: string,
  maxSources = DEFAULT_MAX_EXTERNAL_SOURCES,
): { valid: boolean; error: string | null } {
  const uniqSources = Array.from(new Set(sourceUuids.filter(Boolean)));
  if (uniqSources.length === 0) {
    return { valid: false, error: '请至少选择 1 台源服务器' };
  }
  if (uniqSources.length > maxSources) {
    return {
      valid: false,
      error: `单次外部探测最多支持 ${maxSources} 台源服务器（当前已选 ${uniqSources.length} 台）`,
    };
  }
  if (!target.trim()) {
    return { valid: false, error: '请输入目标 IP、域名、IP:Port 或公网 IP URL' };
  }
  return { valid: true, error: null };
}

export function isHttpUrlDomainWarning(pingMode: ConnectivityPingMode, target: string): boolean {
  if (pingMode !== 'httping') return false;
  const raw = target.trim();
  if (!raw) return false;
  let host = raw;
  try {
    if (raw.includes('://')) {
      host = new URL(raw).hostname;
    } else {
      const noPath = raw.split(/[/?#]/)[0] ?? '';
      if (noPath.startsWith('[')) {
        const end = noPath.indexOf(']');
        host = end > 0 ? noPath.slice(1, end) : noPath;
      } else {
        const colonCount = (noPath.match(/:/g) ?? []).length;
        host = colonCount === 1 ? (noPath.split(':')[0] ?? noPath) : noPath;
      }
    }
  } catch {
    return false;
  }
  host = host.trim();
  if (!host) return false;
  // IPv4 literal
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return false;
  // IPv6 literal
  if (host.includes(':')) return false;
  return true;
}

export function formatConnectivityApiError(err: unknown): string {
  if (err instanceof ApiClientError) {
    if (err.status === 429) {
      return err.message || '当前活跃探测任务已达上限（2 个），请等待完成或先点击「停止探测」。';
    }
    if (err.status === 404) {
      return '探测任务已过期或不存在（内存任务默认保留 10 分钟），请重新发起探测。';
    }
    if (err.status === 503) {
      return '面板服务暂不可用或正在关闭，请稍后重试。';
    }
    if (err.status === 400) {
      const base = err.message || '请求参数或目标地址未通过校验';
      return err.suggestion ? `${base}（建议：${err.suggestion}）` : base;
    }
    return err.message || `请求失败（HTTP ${err.status}）`;
  }
  if (err instanceof Error && err.message.trim()) {
    return err.message;
  }
  return '未知错误，请稍后重试';
}

export interface MatrixNodeHeader {
  uuid: string;
  name: string;
}

export interface MatrixModel {
  nodes: MatrixNodeHeader[];
  cellMap: Map<string, ConnectivityJobItem>;
}

export function buildMatrixModel(
  items: ConnectivityJobItem[],
  orderedNodeUuids: string[],
  nodeNameMap: Map<string, string>,
): MatrixModel {
  const seen = new Set<string>();
  const nodes: MatrixNodeHeader[] = [];
  const pushNode = (uuid: string, fallbackName?: string) => {
    if (!uuid || seen.has(uuid)) return;
    seen.add(uuid);
    nodes.push({ uuid, name: nodeNameMap.get(uuid) || fallbackName || uuid.slice(0, 8) });
  };
  for (const id of orderedNodeUuids) {
    pushNode(id);
  }
  const cellMap = new Map<string, ConnectivityJobItem>();
  for (const it of items) {
    pushNode(it.source_uuid, it.source_name);
    if (it.target_uuid) {
      pushNode(it.target_uuid, it.target_name);
      cellMap.set(`${it.source_uuid}->${it.target_uuid}`, it);
    }
  }
  return { nodes, cellMap };
}

export function formatMatrixCellTone(item?: ConnectivityJobItem): string {
  if (!item) return 'border-border bg-muted/20 text-muted-foreground';
  if (item.status === 'pending' || item.status === 'running') {
    return 'border-border bg-muted/35 text-muted-foreground';
  }
  if (item.status === 'canceled') {
    return 'border-border bg-muted/40 text-muted-foreground';
  }
  if (item.status === 'error') {
    return 'border-[color-mix(in_srgb,var(--error)_32%,transparent)] bg-[color-mix(in_srgb,var(--error)_10%,transparent)] text-[var(--error)]';
  }
  const ping = item.ping;
  if (ping) {
    if (!ping.ok || ping.loss_pct >= 100) {
      return 'border-[color-mix(in_srgb,var(--error)_32%,transparent)] bg-[color-mix(in_srgb,var(--error)_10%,transparent)] text-[var(--error)]';
    }
    if (ping.avg_rtt_ms > 0 && ping.avg_rtt_ms < 80) {
      return 'border-[color-mix(in_srgb,var(--success)_30%,transparent)] bg-[color-mix(in_srgb,var(--success)_11%,transparent)] text-[var(--success)]';
    }
    if (ping.avg_rtt_ms > 0 && ping.avg_rtt_ms < 180) {
      return 'border-[color-mix(in_srgb,var(--primary)_28%,transparent)] bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] text-primary';
    }
    if (ping.avg_rtt_ms >= 180) {
      return 'border-[color-mix(in_srgb,var(--warning)_32%,transparent)] bg-[color-mix(in_srgb,var(--warning)_12%,transparent)] text-[var(--warning)]';
    }
  }
  if (item.traceroute?.error) {
    return 'border-[color-mix(in_srgb,var(--warning)_32%,transparent)] bg-[color-mix(in_srgb,var(--warning)_12%,transparent)] text-[var(--warning)]';
  }
  return 'border-border bg-card text-foreground';
}

export interface DirectionalPairRow {
  pairKey: string;
  nodeAUuid: string;
  nodeAName: string;
  nodeBUuid: string;
  nodeBName: string;
  forward?: ConnectivityJobItem;
  backward?: ConnectivityJobItem;
  symmetric: boolean | null;
  symmetryReason: string;
}

export function evaluatePairSymmetry(
  forward?: ConnectivityJobItem,
  backward?: ConnectivityJobItem,
  isJobTerminal = false,
): { symmetric: boolean | null; reason: string } {
  const isFinished = (s?: ConnectivityJobItem['status']) =>
    s === 'completed' || s === 'error' || s === 'canceled';
  if (!forward || !backward) {
    return {
      symmetric: null,
      reason: isJobTerminal ? '缺少往返结果，无法判定对称性' : '等待往返探测完成',
    };
  }
  if (!isFinished(forward.status) || !isFinished(backward.status)) {
    return { symmetric: null, reason: '等待往返探测完成' };
  }
  for (const it of [forward, backward]) {
    if (it.status === 'error' || it.status === 'canceled') {
      return { symmetric: null, reason: '反向节点离线/探测失败，无法判定对称性' };
    }
    if (it.traceroute?.error) {
      return { symmetric: null, reason: '反向节点离线/探测失败，无法判定对称性' };
    }
  }
  const p0 = forward.traceroute?.transit_path ?? [];
  const p1 = backward.traceroute?.transit_path ?? [];
  if (p0.length === 0 || p1.length === 0) {
    return { symmetric: null, reason: '线索不足，无法判定对称性' };
  }
  const revP1 = [...p1].reverse();
  if (p0.length === revP1.length && p0.every((v, i) => v === revP1[i])) {
    return { symmetric: true, reason: '去回程骨干链路一致' };
  }
  return { symmetric: false, reason: '去回程骨干链路不对称' };
}

export function buildDirectionalPairRows(
  items: ConnectivityJobItem[],
  nodeNameMap: Map<string, string>,
  isJobTerminal = false,
): DirectionalPairRow[] {
  const rowMap = new Map<string, DirectionalPairRow>();
  const rows: DirectionalPairRow[] = [];

  for (const item of items) {
    const src = item.source_uuid;
    const tgt = item.target_uuid || '';
    if (!tgt) continue;
    const pairKey = src < tgt ? `${src}<->${tgt}` : `${tgt}<->${src}`;
    let row = rowMap.get(pairKey);
    if (!row) {
      const srcName = item.source_name || nodeNameMap.get(src) || src.slice(0, 8);
      const tgtName = item.target_name || nodeNameMap.get(tgt) || tgt.slice(0, 8);
      row = {
        pairKey,
        nodeAUuid: src,
        nodeAName: srcName,
        nodeBUuid: tgt,
        nodeBName: tgtName,
        forward: item,
        backward: undefined,
        symmetric: null,
        symmetryReason: '',
      };
      rowMap.set(pairKey, row);
      rows.push(row);
    } else if (src === row.nodeAUuid && tgt === row.nodeBUuid) {
      row.forward = item;
    } else {
      row.backward = item;
    }
  }

  for (const row of rows) {
    const sym = evaluatePairSymmetry(row.forward, row.backward, isJobTerminal);
    row.symmetric = sym.symmetric;
    row.symmetryReason = sym.reason;
  }
  return rows;
}

function summarizePingText(item: ConnectivityJobItem): string {
  if (!item.ping) return '--';
  if (!item.ping.ok || item.ping.loss_pct >= 100) {
    return item.ping.loss_pct >= 100 ? '丢包 100%' : `失败 ${item.ping.loss_pct.toFixed(0)}%`;
  }
  const loss = item.ping.loss_pct > 0 ? ` · 丢包 ${item.ping.loss_pct.toFixed(0)}%` : '';
  return `${item.ping.avg_rtt_ms.toFixed(1)} ms${loss}`;
}

function summarizeCompactPing(item?: ConnectivityJobItem): string {
  if (!item) return '—';
  if (item.status === 'pending') return '·';
  if (item.status === 'running') return '…';
  if (item.status === 'canceled') return '取';
  if (item.status === 'error') return '×';
  if (!item.ping) return `${item.traceroute?.hops?.length ?? 0}跳`;
  if (!item.ping.ok || item.ping.loss_pct >= 100) return '×';
  return `${Math.round(item.ping.avg_rtt_ms)}`;
}

export function parseOptionalPort(raw: string): number {
  const trimmed = raw.trim();
  if (!trimmed) return 0;
  if (!/^\d+$/.test(trimmed)) return -1;
  const num = Number(trimmed);
  if (!Number.isInteger(num) || num < 1 || num > 65535) return -1;
  return num;
}

function NodeSelectorCard({
  server,
  selected,
  disabled,
  onToggle,
  ariaLabel,
}: {
  server: ServerItem;
  selected: boolean;
  disabled?: boolean;
  onToggle: () => void;
  ariaLabel: string;
}) {
  const flag = regionFlag(server.region_override || server.region);
  const hasV4 = Boolean(server.ipv4?.trim());
  const hasV6 = Boolean(server.ipv6?.trim());
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onToggle}
      aria-pressed={selected}
      aria-label={ariaLabel}
      className={`group flex items-center gap-2.5 rounded-lg border px-2.5 py-2 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring min-w-0 ${
        selected
          ? 'border-primary/60 bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] text-foreground'
          : 'border-border bg-card hover:border-foreground/30 hover:bg-muted/30 text-foreground'
      } ${disabled ? 'opacity-50 cursor-not-allowed' : ''}`}
    >
      <Checkbox
        checked={selected}
        tabIndex={-1}
        aria-hidden="true"
        className="pointer-events-none shrink-0"
      />
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5 min-w-0">
          <span className="truncate text-xs font-medium">
            {flag} {server.name}
          </span>
          <span
            className={`h-1.5 w-1.5 rounded-full shrink-0 ${
              server.online ? 'bg-[var(--success)]' : 'bg-[var(--error)]'
            }`}
            title={server.online ? '在线' : '离线'}
          />
        </div>
        <div className="mt-0.5 flex items-center gap-1 text-[10px] font-mono text-muted-foreground">
          <span
            className={`rounded border px-1 py-0 leading-3.5 ${
              hasV4
                ? 'border-[color-mix(in_srgb,var(--success)_28%,transparent)] bg-[color-mix(in_srgb,var(--success)_10%,transparent)] text-[var(--success)]'
                : 'border-border bg-muted/50 text-muted-foreground/70'
            }`}
          >
            v4
          </span>
          <span
            className={`rounded border px-1 py-0 leading-3.5 ${
              hasV6
                ? 'border-[color-mix(in_srgb,var(--primary)_28%,transparent)] bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] text-primary'
                : 'border-border bg-muted/50 text-muted-foreground/70'
            }`}
          >
            v6
          </span>
          {!server.online && <span className="text-[var(--error)]">离线</span>}
        </div>
      </div>
    </button>
  );
}

export function ConnectivityProbeTab({ servers }: { servers: ServerItem[] }) {
  const capsQuery = useConnectivityCapabilities();
  const serverProbeMutation = useCreateServerConnectivityJobMutation();
  const externalProbeMutation = useCreateExternalConnectivityJobMutation();
  const retryServerProbeMutation = useCreateServerConnectivityJobMutation();
  const retryExternalProbeMutation = useCreateExternalConnectivityJobMutation();

  const maxMatrixNodesPing = capsQuery.data?.max_matrix_nodes_ping ?? DEFAULT_MAX_MATRIX_NODES_PING;
  const maxMatrixNodesTrace =
    capsQuery.data?.max_matrix_nodes_trace ??
    capsQuery.data?.max_matrix_nodes ??
    DEFAULT_MAX_MATRIX_NODES_TRACE;
  const maxDirectionalPairs =
    capsQuery.data?.max_directional_pairs ?? DEFAULT_MAX_DIRECTIONAL_PAIRS;
  const maxExternalSources =
    capsQuery.data?.max_external_sources ?? DEFAULT_MAX_EXTERNAL_SOURCES;
  const maxActiveJobs = capsQuery.data?.max_active_jobs ?? DEFAULT_MAX_ACTIVE_JOBS;
  const perNodeConcurrency = capsQuery.data?.per_node_concurrency ?? 4;

  const [category, setCategory] = useState<ProbeCategory>('server');
  const [serverMode, setServerMode] = useState<ConnectivityServerProbeMode>('directional');

  // Selection state
  const [dirSources, setDirSources] = useState<string[]>([]);
  const [dirTargets, setDirTargets] = useState<string[]>([]);
  const [includeReturn, setIncludeReturn] = useState(false);
  const [matrixNodes, setMatrixNodes] = useState<string[]>([]);
  const [extSources, setExtSources] = useState<string[]>([]);
  const [extTarget, setExtTarget] = useState('');

  // Shared probe params
  const [serverIpVersion, setServerIpVersion] = useState<'4' | '6'>('4');
  const [extIpVersion, setExtIpVersion] = useState<'0' | '4' | '6'>('0');
  const [probeType, setProbeType] = useState<ConnectivityProbeType>('both');
  const [pingMode, setPingMode] = useState<ConnectivityPingMode>('tcping');
  const [traceProtocol, setTraceProtocol] = useState<ConnectivityTraceProtocol>('icmp');
  const [portInput, setPortInput] = useState('');
  const [largePacket, setLargePacket] = useState(false);

  // Job & polling state
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<ConnectivityJobSnapshot | null>(null);
  const [lastMatrixOrder, setLastMatrixOrder] = useState<string[]>([]);
  const [lastProbeType, setLastProbeType] = useState<ConnectivityProbeType>('both');
  const [lastJobParams, setLastJobParams] = useState<LastJobParams | null>(null);
  const [retryingKey, setRetryingKey] = useState<string | null>(null);
  const [modalRetryError, setModalRetryError] = useState<string | null>(null);
  const [retryNotice, setRetryNotice] = useState<string | null>(null);
  const [isCanceling, setIsCanceling] = useState(false);
  const [pollPaused, setPollPaused] = useState(false);
  const [jobExpired, setJobExpired] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Detail modal state (with focus preservation)
  const [modalState, setModalState] = useState<ConnectivityModalState | null>(null);
  const modalStateRef = useRef<ConnectivityModalState | null>(null);
  const modalItemKeyRef = useRef<string | null>(null);
  const lastTriggerRef = useRef<HTMLElement | null>(null);

  const pollTimerRef = useRef<number | null>(null);
  const pollAbortRef = useRef<AbortController | null>(null);
  const runEpochRef = useRef(0);
  const retryTimerRef = useRef<number | null>(null);
  const retryAbortRef = useRef<AbortController | null>(null);
  const retryEpochRef = useRef(0);
  const activeRetryJobIdRef = useRef<string | null>(null);

  useEffect(() => {
    modalStateRef.current = modalState;
    modalItemKeyRef.current = modalState?.itemKey ?? null;
  }, [modalState]);

  const nodeNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of servers) {
      map.set(s.uuid, s.name);
    }
    return map;
  }, [servers]);

  const stopPolling = () => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (pollAbortRef.current) {
      pollAbortRef.current.abort();
      pollAbortRef.current = null;
    }
  };

  const stopRetry = () => {
    if (retryTimerRef.current !== null) {
      window.clearTimeout(retryTimerRef.current);
      retryTimerRef.current = null;
    }
    if (retryAbortRef.current) {
      retryAbortRef.current.abort();
      retryAbortRef.current = null;
    }
    const pendingRetryJobId = activeRetryJobIdRef.current;
    if (pendingRetryJobId) {
      activeRetryJobIdRef.current = null;
      void cancelConnectivityJob(pendingRetryJobId).catch(() => {});
    }
  };

  useEffect(() => {
    return () => {
      runEpochRef.current += 1;
      retryEpochRef.current += 1;
      stopPolling();
      stopRetry();
    };
  }, []);

  const startPolling = (jobId: string, epoch: number, initialAttempt = 0) => {
    stopPolling();
    setPollPaused(false);
    const tick = async (attempt: number) => {
      if (runEpochRef.current !== epoch) return;
      const controller = new AbortController();
      pollAbortRef.current = controller;
      try {
        const nextSnap = await fetchConnectivityJob(jobId, controller.signal);
        if (runEpochRef.current !== epoch) return;
        setSnapshot(nextSnap);
        setJobExpired(false);
        setPollPaused(false);
        setErrorMsg(null);
        if (nextSnap.status === 'running') {
          pollTimerRef.current = window.setTimeout(() => void tick(0), POLL_INTERVAL_MS);
        } else {
          setActiveJobId(null);
          setIsCanceling(false);
        }
      } catch (err) {
        if (controller.signal.aborted || runEpochRef.current !== epoch) return;
        const action = resolvePollErrorAction(err, attempt);
        setErrorMsg(action.message);
        if (action.kind === 'expired') {
          setJobExpired(true);
          setPollPaused(false);
          setActiveJobId(null);
          setIsCanceling(false);
          setSnapshot((prev) =>
            prev && prev.job_id === jobId && prev.status === 'running'
              ? { ...prev, status: 'canceled' }
              : prev,
          );
          return;
        }
        if (action.kind === 'retry' && action.retryAfterMs !== null) {
          pollTimerRef.current = window.setTimeout(
            () => void tick(attempt + 1),
            action.retryAfterMs,
          );
          return;
        }
        // retries exhausted: keep activeJobId so user can resume polling or stop
        setPollPaused(true);
        setIsCanceling(false);
      }
    };
    void tick(initialAttempt);
  };

  const handleResumePolling = () => {
    if (!activeJobId) return;
    const epoch = runEpochRef.current + 1;
    runEpochRef.current = epoch;
    setErrorMsg(null);
    startPolling(activeJobId, epoch, 0);
  };

  const toggleId = (list: string[], id: string, limit?: number): string[] => {
    if (list.includes(id)) return list.filter((x) => x !== id);
    if (limit !== undefined && list.length >= limit) return list;
    return [...list, id];
  };

  const parsedPort = parseOptionalPort(portInput);
  const portInvalid = parsedPort === -1;

  const matrixLimits = useMemo(
    () => resolveMatrixLimits(probeType, capsQuery.data),
    [probeType, capsQuery.data],
  );

  const serverValidation = useMemo(() => {
    if (serverMode === 'directional') {
      return validateServerSelection('directional', dirSources, dirTargets, {
        includeReturn,
        maxDirectionalPairs,
      });
    }
    return validateServerSelection('matrix', matrixNodes, [], {
      maxMatrixNodes: matrixLimits.maxNodes,
      maxPairs: matrixLimits.maxPairs,
    });
  }, [serverMode, dirSources, dirTargets, includeReturn, matrixNodes, matrixLimits, maxDirectionalPairs]);

  const externalValidation = useMemo(
    () => validateExternalInput(extSources, extTarget, maxExternalSources),
    [extSources, extTarget, maxExternalSources],
  );

  const isRunning = activeJobId !== null && snapshot?.status === 'running';
  const isSubmitting = serverProbeMutation.isPending || externalProbeMutation.isPending;
  const activeValidation = category === 'server' ? serverValidation : externalValidation;
  const canStart = activeValidation.valid && !portInvalid && !isSubmitting && !isRunning;

  const handleStart = async () => {
    setErrorMsg(null);
    if (portInvalid) {
      setErrorMsg('端口必须为 1..65535 的整数，或留空使用默认端口。');
      return;
    }
    if (!activeValidation.valid) {
      setErrorMsg(activeValidation.error);
      return;
    }

    const epoch = runEpochRef.current + 1;
    runEpochRef.current = epoch;
    retryEpochRef.current += 1;
    stopPolling();
    stopRetry();
    setRetryingKey(null);
    setModalRetryError(null);
    setRetryNotice(null);
    setIsCanceling(false);
    setPollPaused(false);
    setJobExpired(false);

    const common = {
      probe_type: probeType,
      ping_mode: pingMode,
      trace_protocol: traceProtocol,
      port: parsedPort > 0 ? parsedPort : undefined,
      packet_size: probeType !== 'ping' && traceProtocol !== 'tcp' && largePacket ? 1400 : 0,
    };
    const submittedParams: LastJobParams = {
      kind: category,
      mode: category === 'server' ? serverMode : 'external',
      ip_version:
        category === 'server'
          ? Number(serverIpVersion) === 6
            ? 6
            : 4
          : (Number(extIpVersion) as 0 | 4 | 6),
      probe_type: common.probe_type,
      ping_mode: common.ping_mode,
      trace_protocol: common.trace_protocol,
      port: common.port,
      packet_size: common.packet_size,
      target: category === 'external' ? extTarget.trim() : undefined,
    };

    try {
      let created;
      if (category === 'server') {
        created = await serverProbeMutation.mutateAsync({
          mode: serverMode,
          source_uuids: serverMode === 'directional' ? dirSources : matrixNodes,
          target_uuids: serverMode === 'directional' ? dirTargets : undefined,
          include_return: serverMode === 'directional' ? includeReturn : undefined,
          ip_version: submittedParams.ip_version,
          ...common,
        });
      } else {
        created = await externalProbeMutation.mutateAsync({
          source_uuids: extSources,
          target: submittedParams.target ?? '',
          ip_version: submittedParams.ip_version,
          ...common,
        });
      }

      if (runEpochRef.current !== epoch) return;
      setLastJobParams(submittedParams);
      setLastProbeType(probeType);
      if (category === 'server' && serverMode === 'matrix') {
        setLastMatrixOrder([...matrixNodes]);
      }
      setActiveJobId(created.job_id);
      setSnapshot({
        job_id: created.job_id,
        kind: category,
        mode: category === 'server' ? serverMode : 'external',
        include_return: category === 'server' && serverMode === 'directional' ? includeReturn : undefined,
        status: created.status,
        total: created.total,
        completed: 0,
        target: created.target,
        resolved_ip: created.resolved_ip,
        ip_version: created.ip_version,
        symmetric: null,
        created_at: created.created_at,
        items: [],
      });
      startPolling(created.job_id, epoch);
    } catch (err) {
      if (runEpochRef.current !== epoch) return;
      setErrorMsg(formatConnectivityApiError(err));
    }
  };

  const handleStop = async () => {
    const jobId = activeJobId;
    if (!jobId || isCanceling) return;
    setIsCanceling(true);
    const stopEpoch = runEpochRef.current + 1;
    runEpochRef.current = stopEpoch;
    stopPolling();
    try {
      const res = await cancelConnectivityJob(jobId);
      if (runEpochRef.current !== stopEpoch) return;
      setSnapshot((prev) =>
        prev && prev.job_id === jobId
          ? {
              ...prev,
              status: res.status === 'completed' ? 'completed' : 'canceled',
            }
          : prev,
      );
      setActiveJobId(null);
      setPollPaused(false);
      setJobExpired(false);
    } catch (err) {
      if (runEpochRef.current !== stopEpoch) return;
      const action = resolveStopFailureAction(err);
      setErrorMsg(action.message);
      if (action.clearJob) {
        setActiveJobId(null);
        setPollPaused(false);
        if (action.markExpired) {
          setJobExpired(true);
          setSnapshot((prev) =>
            prev && prev.job_id === jobId && prev.status === 'running'
              ? { ...prev, status: 'canceled' }
              : prev,
          );
        }
      } else if (action.recoverPolling) {
        // Keep activeJobId so user can retry stop or receive synced state
        startPolling(jobId, stopEpoch, 0);
      }
    } finally {
      setIsCanceling(false);
    }
  };

  const handleRetryItem = async (item: ConnectivityJobItem) => {
    if (isRunning || retryingKey !== null || !lastJobParams || !snapshot) return;
    const params = lastJobParams;
    if (params.kind === 'external' && !params.target) return;
    if (params.kind === 'server' && !item.target_uuid) return;

    const itemKey = connectivityItemKey(item);
    const retryEpoch = retryEpochRef.current + 1;
    retryEpochRef.current = retryEpoch;
    stopRetry();
    setRetryingKey(itemKey);
    setErrorMsg(null);
    setRetryNotice(null);
    if (modalItemKeyRef.current === itemKey) {
      setModalRetryError(null);
    }

    let created;
    try {
      if (params.kind === 'external') {
        created = await retryExternalProbeMutation.mutateAsync({
          source_uuids: [item.source_uuid],
          target: params.target!,
          ip_version: params.ip_version,
          probe_type: params.probe_type,
          ping_mode: params.ping_mode,
          trace_protocol: params.trace_protocol,
          port: params.port,
          packet_size: params.packet_size,
        });
      } else {
        created = await retryServerProbeMutation.mutateAsync({
          mode: 'directional',
          source_uuids: [item.source_uuid],
          target_uuids: [item.target_uuid!],
          include_return: false,
          ip_version: params.ip_version,
          probe_type: params.probe_type,
          ping_mode: params.ping_mode,
          trace_protocol: params.trace_protocol,
          port: params.port,
          packet_size: params.packet_size,
        });
      }
    } catch (err) {
      if (retryEpochRef.current !== retryEpoch) return;
      const errText = formatConnectivityApiError(err);
      setErrorMsg(`单条重试失败：${errText}`);
      if (modalItemKeyRef.current === itemKey) {
        setModalRetryError(`本次重试失败（${errText}），当前显示为上次结果`);
      }
      setRetryingKey(null);
      return;
    }

    if (retryEpochRef.current !== retryEpoch) {
      void cancelConnectivityJob(created.job_id).catch(() => {});
      return;
    }
    activeRetryJobIdRef.current = created.job_id;

    const pollRetryTick = async (attempt: number) => {
      if (retryEpochRef.current !== retryEpoch) return;
      const controller = new AbortController();
      retryAbortRef.current = controller;
      try {
        const nextSnap = await fetchConnectivityJob(created.job_id, controller.signal);
        if (retryEpochRef.current !== retryEpoch) return;
        setErrorMsg(null);
        if (nextSnap.status === 'running') {
          retryTimerRef.current = window.setTimeout(
            () => void pollRetryTick(0),
            POLL_INTERVAL_MS,
          );
          return;
        }
        activeRetryJobIdRef.current = null;
        const updatedItem = nextSnap.items[0];
        if (updatedItem) {
          setSnapshot((prev) => (prev ? mergeRetriedConnectivityItem(prev, updatedItem) : prev));
          const currentModal = modalStateRef.current;
          if (currentModal && currentModal.itemKey === itemKey) {
            const nextSrcName =
              updatedItem.source_name ||
              nodeNameMap.get(updatedItem.source_uuid) ||
              currentModal.serverName;
            const nextTgtName =
              updatedItem.target_name ||
              (updatedItem.target_uuid ? nodeNameMap.get(updatedItem.target_uuid) : undefined) ||
              currentModal.targetName;
            const update = resolveModalRetryUpdate(
              currentModal,
              updatedItem,
              nextSrcName,
              nextTgtName,
              snapshot?.target,
            );
            if (update.closeModal) {
              modalItemKeyRef.current = null;
              modalStateRef.current = null;
              setModalState(null);
              setModalRetryError(null);
              if (update.recoveryMessage) {
                setRetryNotice(update.recoveryMessage);
              }
              const el = lastTriggerRef.current;
              if (el && el.isConnected) {
                window.requestAnimationFrame(() => el.focus({ preventScroll: true }));
              }
            } else {
              modalStateRef.current = update.nextModalState;
              modalItemKeyRef.current = update.nextModalState?.itemKey ?? null;
              setModalState(update.nextModalState);
              setModalRetryError(update.retryError);
            }
          }
        } else {
          setErrorMsg('单条重试未返回探测结果，请稍后重试。');
          if (modalItemKeyRef.current === itemKey) {
            setModalRetryError('本次重试未返回探测结果，当前显示为上次结果');
          }
        }
        retryTimerRef.current = null;
        retryAbortRef.current = null;
        setRetryingKey(null);
      } catch (err) {
        if (controller.signal.aborted || retryEpochRef.current !== retryEpoch) return;
        const action = resolvePollErrorAction(err, attempt);
        if (action.kind === 'retry' && action.retryAfterMs !== null) {
          setErrorMsg(`单条重试${action.message}`);
          retryTimerRef.current = window.setTimeout(
            () => void pollRetryTick(attempt + 1),
            action.retryAfterMs,
          );
          return;
        }
        activeRetryJobIdRef.current = null;
        setErrorMsg(`单条重试失败：${action.message}`);
        if (modalItemKeyRef.current === itemKey) {
          setModalRetryError(`本次重试失败（${action.message}），当前显示为上次结果`);
        }
        retryTimerRef.current = null;
        retryAbortRef.current = null;
        setRetryingKey(null);
      }
    };

    void pollRetryTick(0);
  };

  const openDetailModal = (item: ConnectivityJobItem, triggerEl?: HTMLElement | null) => {
    const canOpen = Boolean(item.traceroute || canRetryConnectivityItem(item));
    if (!canOpen) return;
    lastTriggerRef.current = triggerEl ?? null;
    setModalRetryError(null);
    const srcName = item.source_name || nodeNameMap.get(item.source_uuid) || item.source_uuid.slice(0, 8);
    const tgtName =
      item.target_name ||
      (item.target_uuid ? nodeNameMap.get(item.target_uuid) : undefined) ||
      snapshot?.target ||
      item.target_ip ||
      '目标';
    const result = item.traceroute ?? buildModalTracerouteFallback(item, snapshot?.target);
    const nextModal: ConnectivityModalState = {
      itemKey: connectivityItemKey(item),
      item,
      serverName: srcName,
      targetName: tgtName,
      targetAddr: item.target_ip || snapshot?.resolved_ip || result.target,
      result,
      hasRealTraceroute: Boolean(item.traceroute),
    };
    modalStateRef.current = nextModal;
    modalItemKeyRef.current = nextModal.itemKey;
    setModalState(nextModal);
  };

  const closeDetailModal = () => {
    modalStateRef.current = null;
    modalItemKeyRef.current = null;
    setModalState(null);
    setModalRetryError(null);
    const el = lastTriggerRef.current;
    if (el && el.isConnected) {
      window.requestAnimationFrame(() => el.focus({ preventScroll: true }));
    }
  };

  const hasCapNetRawError = useMemo(() => {
    if (!snapshot) return false;
    return snapshot.items.some(
      (it) =>
        detectTracerouteEnvHint(it.error) === 'cap_net_raw' ||
        detectTracerouteEnvHint(it.traceroute?.error) === 'cap_net_raw',
    );
  }, [snapshot]);

  const hasUnixOnlyError = useMemo(() => {
    if (!snapshot) return false;
    return snapshot.items.some(
      (it) =>
        detectTracerouteEnvHint(it.error) === 'unix_only' ||
        detectTracerouteEnvHint(it.traceroute?.error) === 'unix_only',
    );
  }, [snapshot]);

  const progressPct =
    snapshot && snapshot.total > 0
      ? Math.min(100, Math.round((snapshot.completed / snapshot.total) * 100))
      : 0;

  const errorCount = snapshot ? snapshot.items.filter((i) => i.status === 'error').length : 0;
  const completedOkCount = snapshot
    ? snapshot.items.filter((i) => i.status === 'completed').length
    : 0;

  const matrixModel = useMemo(() => {
    if (!snapshot || snapshot.mode !== 'matrix') return null;
    return buildMatrixModel(snapshot.items, lastMatrixOrder, nodeNameMap);
  }, [snapshot, lastMatrixOrder, nodeNameMap]);

  const isMatrixCompact = matrixModel ? isCompactMatrixMode(matrixModel.nodes.length) : false;

  const isMatrixPingOnly = useMemo(() => {
    if (!snapshot || snapshot.mode !== 'matrix') return false;
    if (snapshot.items.length === 0) return lastProbeType === 'ping';
    const hasFinished = snapshot.items.some((it) => it.status === 'completed');
    if (!hasFinished) return lastProbeType === 'ping';
    return snapshot.items.every((it) => !it.traceroute);
  }, [snapshot, lastProbeType]);

  const isSingleRoundTrip =
    snapshot?.mode === 'directional' &&
    Boolean(snapshot.include_return) &&
    snapshot.items.length === 2 &&
    snapshot.items[0]?.source_uuid === snapshot.items[1]?.target_uuid &&
    snapshot.items[0]?.target_uuid === snapshot.items[1]?.source_uuid;

  const directionalPairRows = useMemo(() => {
    if (!snapshot || snapshot.mode !== 'directional' || !snapshot.include_return || isSingleRoundTrip) {
      return [];
    }
    return buildDirectionalPairRows(snapshot.items, nodeNameMap, snapshot.status !== 'running');
  }, [snapshot, isSingleRoundTrip, nodeNameMap]);

  const retryableMatrixItems = useMemo(() => {
    if (!snapshot || snapshot.mode !== 'matrix' || isRunning) return [];
    return getRetryableMatrixItems(snapshot.items);
  }, [snapshot, isRunning]);

  const renderRetryButton = (
    item: ConnectivityJobItem,
    size: 'xs' | 'sm' = 'xs',
    label = '重试',
    ariaLabel?: string,
  ) => {
    const key = connectivityItemKey(item);
    const isRetryingThis = retryingKey === key;
    if (!canRetryConnectivityItem(item) && !isRetryingThis) return null;
    if (lastJobParams?.kind === 'server' && !item.target_uuid) return null;
    const otherRetrying = retryingKey !== null && !isRetryingThis;
    const disabled = isRunning || otherRetrying || !lastJobParams;
    const title = isRunning
      ? '主探测任务仍在运行，请等待完成或停止后再重试'
      : isRetryingThis
        ? '正在重试该条探测...'
        : otherRetrying
          ? '已有另一条正在重试，请稍候'
          : !lastJobParams
            ? '缺少原始探测参数，请重新发起探测'
            : '使用原探测参数单独重测该条并原地刷新结果';
    return (
      <RetryItemButton
        size={size}
        label={label}
        ariaLabel={ariaLabel}
        retrying={isRetryingThis}
        disabled={disabled}
        title={title}
        onClick={() => void handleRetryItem(item)}
      />
    );
  };

  const modalItem = modalState?.item;
  const isRetryingModalItem = Boolean(modalState && retryingKey === modalState.itemKey);
  const otherModalRetrying = retryingKey !== null && !isRetryingModalItem;
  const modalItemMissingTarget = Boolean(
    lastJobParams?.kind === 'server' && modalItem && !modalItem.target_uuid,
  );
  const canShowModalRetry = Boolean(
    modalItem &&
      !modalItemMissingTarget &&
      (canRetryConnectivityItem(modalItem) || isRetryingModalItem),
  );
  const modalRetryDisabled = isRunning || otherModalRetrying || !lastJobParams;
  const modalRetryDisabledReason = isRunning
    ? '主探测任务仍在运行，请等待完成或停止后再重试'
    : isRetryingModalItem
      ? '正在重试该条探测...'
      : otherModalRetrying
        ? '已有另一条正在重试，请稍候'
        : !lastJobParams
          ? '缺少原始探测参数，请重新发起探测'
          : '使用原探测参数单独重测该条并原地刷新结果';

  const showHttpDomainHint =
    category === 'external' &&
    probeType !== 'traceroute' &&
    isHttpUrlDomainWarning(pingMode, extTarget);

  if (servers.length === 0) {
    return (
      <EmptyState
        title="暂无可用服务器节点"
        description="请先在「服务器」页面接入至少 1 台服务器后再发起互联或外部 IP 探测。"
      />
    );
  }

  return (
    <div className="space-y-4">
      {/* Compact Capabilities Status Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-card px-3.5 py-2.5 text-[11px] shadow-sm">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <Database className="h-3.5 w-3.5 text-primary shrink-0" />
          <span className="text-muted-foreground">离线 ASN MMDB：</span>
          {(() => {
            const capsBanner = resolveCapabilitiesBannerState({
              isLoading: capsQuery.isLoading,
              isError: capsQuery.isError,
              data: capsQuery.data,
            });
            return (
              <>
                <Pill variant={capsBanner.variant} className="whitespace-normal text-left">
                  {capsBanner.label}
                </Pill>
                {capsBanner.showRetry && (
                  <Button
                    variant="outline"
                    size="xs"
                    onClick={() => void capsQuery.refetch()}
                  >
                    重试
                  </Button>
                )}
              </>
            );
          })()}
        </div>
        <div className="flex flex-wrap items-center gap-2 text-muted-foreground tabular-nums">
          <span className="rounded-md border border-border bg-muted/40 px-2 py-0.5 text-foreground/90">
            定向 ≤ {maxDirectionalPairs} 边 · 矩阵 Ping≤{maxMatrixNodesPing} / Trace≤{maxMatrixNodesTrace} · 外部源 ≤ {maxExternalSources} · 活跃 ≤ {maxActiveJobs}
          </span>
        </div>
      </div>

      {/* Category Switch + Config Card */}
      <Card className="p-4 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <SegmentedTabs
            value={category}
            onValueChange={(next) => {
              setCategory(next);
              setErrorMsg(null);
            }}
            listClassName="grid w-full grid-cols-2 sm:inline-flex sm:w-auto"
            tabs={[
              { key: 'server', label: '服务器互联', icon: <Server className="h-3.5 w-3.5" /> },
              { key: 'external', label: '外部 IP 探测', icon: <Globe className="h-3.5 w-3.5" /> },
            ]}
          />

          {category === 'server' && (
            <SegmentedTabs
              value={serverMode}
              onValueChange={(next) => {
                setServerMode(next);
                setErrorMsg(null);
              }}
              listClassName="grid w-full grid-cols-2 sm:inline-flex sm:w-auto"
              tabs={[
                {
                  key: 'directional',
                  label: '定向互联',
                  icon: <ArrowRight className="h-3 w-3 hidden sm:inline" />,
                },
                {
                  key: 'matrix',
                  label: '全量矩阵',
                  icon: <Grid3X3 className="h-3 w-3 hidden sm:inline" />,
                },
              ]}
            />
          )}
        </div>

        {/* Node / Target Selection */}
        {category === 'server' ? (
          serverMode === 'directional' ? (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-[11px] text-muted-foreground">
                  支持 1对1 · 1对多 · 多对1 · 多对多（自动去重并排除自环，上限 {maxDirectionalPairs} 条有向边）
                </p>
                <div className="flex items-center gap-2 rounded-lg border border-border bg-muted/30 px-2.5 py-1.5">
                  <ArrowLeftRight className="h-3.5 w-3.5 text-primary shrink-0" />
                  <span className="text-[11px] font-medium text-foreground whitespace-nowrap">
                    包含回程（往返对比）
                  </span>
                  <Switch
                    checked={includeReturn}
                    onChange={setIncludeReturn}
                    ariaLabel="包含回程（往返对比）"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <Label className="text-muted-foreground">源节点（已选 {dirSources.length}）</Label>
                    <div className="flex items-center gap-1">
                      <Button
                        variant="ghost"
                        size="xs"
                        onClick={() => setDirSources(servers.filter((s) => s.online).map((s) => s.uuid))}
                      >
                        全选在线
                      </Button>
                      <Button variant="ghost" size="xs" onClick={() => setDirSources([])}>
                        清空
                      </Button>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-56 overflow-y-auto scrollbar-thin pr-0.5">
                    {servers.map((srv) => (
                      <NodeSelectorCard
                        key={`src-${srv.uuid}`}
                        server={srv}
                        selected={dirSources.includes(srv.uuid)}
                        onToggle={() => setDirSources((prev) => toggleId(prev, srv.uuid))}
                        ariaLabel={`选择源节点 ${srv.name}`}
                      />
                    ))}
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <Label className="text-muted-foreground">目标节点（已选 {dirTargets.length}）</Label>
                    <div className="flex items-center gap-1">
                      <Button
                        variant="ghost"
                        size="xs"
                        onClick={() => setDirTargets(servers.filter((s) => s.online).map((s) => s.uuid))}
                      >
                        全选在线
                      </Button>
                      <Button variant="ghost" size="xs" onClick={() => setDirTargets([])}>
                        清空
                      </Button>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-56 overflow-y-auto scrollbar-thin pr-0.5">
                    {servers.map((srv) => (
                      <NodeSelectorCard
                        key={`tgt-${srv.uuid}`}
                        server={srv}
                        selected={dirTargets.includes(srv.uuid)}
                        onToggle={() => setDirTargets((prev) => toggleId(prev, srv.uuid))}
                        ariaLabel={`选择目标节点 ${srv.name}`}
                      />
                    ))}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label className="text-muted-foreground">
                  选择矩阵节点（2..{matrixLimits.maxNodes} 台 · 已选 {matrixNodes.length} / {matrixLimits.maxNodes}
                  {probeType === 'ping' ? ' · 仅 Ping' : ' · 含 Trace'}）
                </Label>
                <div className="flex items-center gap-1">
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() =>
                      setMatrixNodes(
                        servers
                          .filter((s) => s.online)
                          .slice(0, matrixLimits.maxNodes)
                          .map((s) => s.uuid),
                      )
                    }
                  >
                    全选在线
                  </Button>
                  <Button variant="ghost" size="xs" onClick={() => setMatrixNodes([])}>
                    清空
                  </Button>
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4 gap-2 max-h-64 overflow-y-auto scrollbar-thin pr-0.5">
                {servers.map((srv) => (
                  <NodeSelectorCard
                    key={`mx-${srv.uuid}`}
                    server={srv}
                    selected={matrixNodes.includes(srv.uuid)}
                    onToggle={() => setMatrixNodes((prev) => toggleId(prev, srv.uuid))}
                    ariaLabel={`选择矩阵节点 ${srv.name}`}
                  />
                ))}
              </div>
            </div>
          )
        ) : (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="ext-probe-target" className="text-muted-foreground">
                目标地址（IP / 域名 / IP:Port / 公网 IP URL）*
              </Label>
              <Input
                id="ext-probe-target"
                type="text"
                value={extTarget}
                onChange={(e) => setExtTarget(e.target.value)}
                placeholder="例如：1.1.1.1、8.8.8.8:443、example.com 或 http://1.1.1.1"
                className="font-mono"
              />
              <p className="text-[11px] text-muted-foreground leading-relaxed">
                提示：<code className="font-mono text-foreground">httping</code> 仅支持公网 IP URL；域名请用{' '}
                <code className="font-mono text-foreground">tcping</code> /{' '}
                <code className="font-mono text-foreground">icmp</code>；私网、回环与云元数据地址将被安全拦截。
              </p>
              {showHttpDomainHint && (
                <div className="soft-warning-box rounded-lg px-2.5 py-1.5 flex items-center gap-2 text-[11px] text-[var(--warning)]">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  <span>当前已选 httping 且目标疑似域名，服务端将拦截该组合；建议改用 tcping / icmp 或填写公网 IP URL。</span>
                </div>
              )}
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label className="text-muted-foreground">
                  选择源节点（1..{maxExternalSources} 台 · 已选 {extSources.length} / {maxExternalSources}）
                </Label>
                <div className="flex items-center gap-1">
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() =>
                      setExtSources(
                        servers
                          .filter((s) => s.online)
                          .slice(0, maxExternalSources)
                          .map((s) => s.uuid),
                      )
                    }
                  >
                    全选在线
                  </Button>
                  <Button variant="ghost" size="xs" onClick={() => setExtSources([])}>
                    清空
                  </Button>
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4 gap-2 max-h-64 overflow-y-auto scrollbar-thin pr-0.5">
                {servers.map((srv) => (
                  <NodeSelectorCard
                    key={`ext-${srv.uuid}`}
                    server={srv}
                    selected={extSources.includes(srv.uuid)}
                    onToggle={() => setExtSources((prev) => toggleId(prev, srv.uuid))}
                    ariaLabel={`选择外部探测源节点 ${srv.name}`}
                  />
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Probe Parameters */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 pt-2 border-t border-border">
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">IP 版本</Label>
            {category === 'server' ? (
              <AppSelect
                value={serverIpVersion}
                onValueChange={(v) => setServerIpVersion(v === '6' ? '6' : '4')}
                options={SERVER_IP_VERSION_OPTIONS}
                ariaLabel="IP 版本"
              />
            ) : (
              <AppSelect
                value={extIpVersion}
                onValueChange={(v) => setExtIpVersion(v === '4' || v === '6' ? v : '0')}
                options={EXTERNAL_IP_VERSION_OPTIONS}
                ariaLabel="IP 版本"
              />
            )}
          </div>

          <div className="space-y-1.5">
            <Label className="text-muted-foreground">探测类型</Label>
            <AppSelect
              value={probeType}
              onValueChange={(v) => setProbeType(v as ConnectivityProbeType)}
              options={PROBE_TYPE_OPTIONS}
              ariaLabel="探测类型"
            />
          </div>

          {probeType !== 'traceroute' && (
            <div className="space-y-1.5">
              <Label className="text-muted-foreground">Ping 模式</Label>
              <AppSelect
                value={pingMode}
                onValueChange={(v) => setPingMode(v as ConnectivityPingMode)}
                options={PING_MODE_OPTIONS}
                ariaLabel="Ping 模式"
              />
            </div>
          )}

          {probeType !== 'ping' && (
            <div className="space-y-1.5">
              <Label className="text-muted-foreground">Trace 协议</Label>
              <AppSelect
                value={traceProtocol}
                onValueChange={(v) => setTraceProtocol(v as ConnectivityTraceProtocol)}
                options={TRACE_PROTOCOL_OPTIONS}
                ariaLabel="Trace 协议"
              />
            </div>
          )}

          <div className="space-y-1.5">
            <Label htmlFor="conn-probe-port" className="text-muted-foreground">
              可选端口
            </Label>
            <Input
              id="conn-probe-port"
              type="text"
              inputMode="numeric"
              value={portInput}
              onChange={(e) => setPortInput(e.target.value)}
              placeholder="默认 (80/443)"
              className="font-mono"
            />
          </div>

          {probeType !== 'ping' && (
            <div className="flex flex-col justify-end pb-1">
              <div
                className={`flex h-8 items-center justify-between gap-2 rounded-md border border-border px-2.5 ${
                  traceProtocol === 'tcp' ? 'bg-muted/50 opacity-75' : 'bg-muted/30'
                }`}
                title={traceProtocol === 'tcp' ? '大包 1400B 仅对 ICMP / auto 生效' : undefined}
              >
                <span className="text-[11px] font-medium text-foreground whitespace-nowrap">
                  大包 1400B
                  {traceProtocol === 'tcp' && (
                    <span className="ml-1 text-[10px] font-normal text-muted-foreground">
                      (仅 ICMP/auto)
                    </span>
                  )}
                </span>
                <Switch
                  checked={traceProtocol !== 'tcp' && largePacket}
                  disabled={traceProtocol === 'tcp'}
                  onChange={setLargePacket}
                  ariaLabel="启用大包 1400B"
                />
              </div>
            </div>
          )}
        </div>

        {/* Inline Validation & Action Row */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
          <div className="min-w-0 text-[11px] text-muted-foreground">
            {portInvalid ? (
              <span className="text-[var(--error)]">端口须为 1..65535 的整数，或留空使用默认。</span>
            ) : !activeValidation.valid ? (
              <span className={serverMode === 'matrix' && matrixNodes.length > matrixLimits.maxNodes && category === 'server' ? 'text-[var(--error)]' : undefined}>
                {activeValidation.error}
              </span>
            ) : category === 'server' ? (
              <span className="tabular-nums">
                就绪：
                {serverMode === 'directional' && includeReturn ? (
                  <>
                    <strong className="text-foreground">{serverValidation.roundTripCount}</strong> 对往返 ·{' '}
                    <strong className="text-foreground">{serverValidation.pairCount}</strong> 条边
                  </>
                ) : (
                  <>
                    <strong className="text-foreground">{serverValidation.pairCount}</strong> 条边
                  </>
                )}
                （单源节点并发上限 {perNodeConcurrency}）
              </span>
            ) : (
              <span className="tabular-nums">
                就绪：将从 <strong className="text-foreground">{extSources.length}</strong> 台节点探测{' '}
                <code className="font-mono text-foreground">{extTarget.trim()}</code>
              </span>
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {isRunning && pollPaused && (
              <Button
                variant="outline"
                onClick={handleResumePolling}
                className="w-full sm:w-auto justify-center"
              >
                <Activity className="h-3.5 w-3.5" />
                <span>恢复轮询</span>
              </Button>
            )}
            <Button
              variant={isRunning ? 'outline' : 'default'}
              disabled={!isRunning && !canStart && !isSubmitting}
              aria-busy={isRunning ? isCanceling : isSubmitting}
              onClick={() => {
                if (isRunning) {
                  void handleStop();
                } else if (!isSubmitting) {
                  void handleStart();
                }
              }}
              className={
                isRunning
                  ? 'w-full sm:w-auto justify-center border-[color-mix(in_srgb,var(--error)_40%,transparent)] text-[var(--error)] hover:bg-[color-mix(in_srgb,var(--error)_10%,transparent)] hover:text-[var(--error)]'
                  : 'w-full sm:w-auto justify-center'
              }
            >
              {isRunning ? (
                <>
                  {isCanceling ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Square className="h-3.5 w-3.5" />
                  )}
                  <span>{isCanceling ? '正在停止...' : '停止探测'}</span>
                </>
              ) : (
                <>
                  {isSubmitting ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  <span>{isSubmitting ? '创建任务中...' : '开始探测'}</span>
                </>
              )}
            </Button>
          </div>
        </div>

        {/* Error State Banner */}
        {errorMsg && (
          <div
            role="alert"
            className="rounded-lg border border-[color-mix(in_srgb,var(--error)_35%,transparent)] bg-[color-mix(in_srgb,var(--error)_9%,var(--card))] px-3 py-2 flex items-start gap-2 text-xs text-[var(--error)]"
          >
            <XCircle className="h-4 w-4 shrink-0 mt-0.5" />
            <div className="min-w-0 flex-1 break-words leading-relaxed">{errorMsg}</div>
          </div>
        )}

        {retryNotice && (
          <div
            role="status"
            className="rounded-lg border border-[color-mix(in_srgb,var(--success)_35%,transparent)] bg-[color-mix(in_srgb,var(--success)_9%,var(--card))] px-3 py-2 flex items-start gap-2 text-xs text-[var(--success)]"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
            <div className="min-w-0 flex-1 break-words leading-relaxed">{retryNotice}</div>
            <button
              type="button"
              onClick={() => setRetryNotice(null)}
              aria-label="关闭提示"
              className="shrink-0 rounded p-0.5 text-[var(--success)]/80 hover:text-[var(--success)] outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
      </Card>

      {/* Results Area */}
      {!snapshot ? (
        <EmptyState
          title="尚未发起互联探测"
          description={
            category === 'server'
              ? '选择服务器节点与探测模式（定向互联 / 全量矩阵），点击「开始探测」查看实时 RTT、丢包与骨干链路（TransitPath）。'
              : '选择源节点并填写公网 IP 或域名，横向对比各节点延迟与经过的骨干网链路。'
          }
        />
      ) : (
        <div className="space-y-3">
          {/* Progress Card */}
          <Card className="p-3.5 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <Activity className="h-4 w-4 text-primary shrink-0" />
                <span className="font-semibold text-xs text-foreground">
                  {snapshot.kind === 'external'
                    ? '外部 IP 横向探测'
                    : snapshot.mode === 'matrix'
                      ? '全量矩阵互联热力图'
                      : snapshot.include_return
                        ? '定向互联（含往返对比）'
                        : '定向互联探测'}
                </span>
                <Pill variant={jobExpired ? 'error' : formatJobStatusBadge(snapshot.status).variant}>
                  {jobExpired ? '已过期' : formatJobStatusBadge(snapshot.status).label}
                </Pill>
                {snapshot.kind === 'external' && (snapshot.target || snapshot.resolved_ip) && (
                  <span className="inline-flex items-center gap-1 rounded-md border border-border bg-muted/40 px-2 py-0.5 font-mono text-[11px] text-foreground break-all">
                    <span>{snapshot.target}</span>
                    {snapshot.resolved_ip && snapshot.resolved_ip !== snapshot.target && (
                      <>
                        <ArrowRight className="h-3 w-3 text-muted-foreground shrink-0" />
                        <span className="text-primary">{snapshot.resolved_ip}</span>
                      </>
                    )}
                    {snapshot.ip_version ? (
                      <span className="text-muted-foreground">· IPv{snapshot.ip_version}</span>
                    ) : null}
                  </span>
                )}
              </div>

              <div className="flex items-center gap-3 text-[11px] text-muted-foreground tabular-nums">
                <span>
                  进度 <strong className="text-foreground">{snapshot.completed}</strong> /{' '}
                  {snapshot.total}
                </span>
                {completedOkCount > 0 && (
                  <span className="text-[var(--success)]">成功 {completedOkCount}</span>
                )}
                {errorCount > 0 && <span className="text-[var(--error)]">失败 {errorCount}</span>}
              </div>
            </div>

            <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{
                  width: `${progressPct}%`,
                  backgroundColor:
                    snapshot.status === 'canceled'
                      ? 'var(--warning)'
                      : snapshot.status === 'completed' && errorCount === 0
                        ? 'var(--success)'
                        : 'var(--primary)',
                }}
              />
            </div>

            {hasCapNetRawError && (
              <div className="soft-warning-box rounded-lg px-3 py-2 flex items-start gap-2 text-[11px] text-[var(--warning)] leading-relaxed">
                <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                <div>
                  <span className="font-semibold">权限提示：</span>
                  <span className="text-foreground/90">{CAP_NET_RAW_GUIDANCE}</span>
                </div>
              </div>
            )}

            {hasUnixOnlyError && (
              <div className="soft-warning-box rounded-lg px-3 py-2 flex items-start gap-2 text-[11px] text-[var(--warning)] leading-relaxed">
                <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                <div>
                  <span className="font-semibold">平台限制：</span>
                  <span className="text-foreground/90">{UNIX_ONLY_TCP_TRACE_GUIDANCE}</span>
                </div>
              </div>
            )}
          </Card>

          {/* Single Round-Trip Pair View */}
          {isSingleRoundTrip && (
            <div className="space-y-3">
              {snapshot.status !== 'running' &&
                (() => {
                  const sym = formatSymmetryStatus(snapshot.symmetric, snapshot.symmetry_reason);
                  return (
                    <div
                      className={`rounded-xl border px-3.5 py-2.5 flex flex-wrap items-center gap-2 text-xs ${
                        sym.variant === 'success'
                          ? 'soft-success-box'
                          : sym.variant === 'warning'
                            ? 'soft-warning-box'
                            : 'border-border bg-card'
                      }`}
                    >
                      {sym.variant === 'success' ? (
                        <CheckCircle2 className="h-4 w-4 text-[var(--success)] shrink-0" />
                      ) : sym.variant === 'warning' ? (
                        <AlertTriangle className="h-4 w-4 text-[var(--warning)] shrink-0" />
                      ) : (
                        <ArrowLeftRight className="h-4 w-4 text-muted-foreground shrink-0" />
                      )}
                      <Pill variant={sym.variant}>{sym.label}</Pill>
                      <span className="text-[11px] text-foreground/85">{sym.detail}</span>
                    </div>
                  );
                })()}

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                {snapshot.items.map((item, idx) => {
                  const src = item.source_name || nodeNameMap.get(item.source_uuid) || item.source_uuid.slice(0, 8);
                  const tgt =
                    item.target_name ||
                    (item.target_uuid ? nodeNameMap.get(item.target_uuid) : '') ||
                    item.target_ip ||
                    '--';
                  const dirLabel = idx === 0 ? '去程' : '回程';
                  const errText = item.error || item.traceroute?.error;
                  return (
                    <Card key={`${item.source_uuid}-${item.target_uuid}-${idx}`} className="p-4 space-y-3 min-w-0">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <Pill variant={idx === 0 ? 'primary' : 'muted'}>{dirLabel}</Pill>
                            <span className="font-semibold text-xs text-foreground break-all">
                              {src} → {tgt}
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-muted-foreground">
                            目标 IP：{item.target_ip || '--'}
                          </div>
                        </div>
                        <ItemStatusPill item={item} />
                      </div>

                      <div className="grid grid-cols-2 gap-2 text-[11px]">
                        <div className="rounded-lg border border-border bg-muted/25 px-2.5 py-2">
                          <div className="text-muted-foreground">延迟 / 丢包</div>
                          <div className="font-mono font-semibold text-foreground mt-0.5 tabular-nums">
                            {summarizePingText(item)}
                          </div>
                        </div>
                        <div className="rounded-lg border border-border bg-muted/25 px-2.5 py-2">
                          <div className="text-muted-foreground">跳数 / 识别</div>
                          <div className="font-mono font-semibold text-foreground mt-0.5 tabular-nums">
                            {item.traceroute
                              ? `${item.traceroute.hops?.length ?? 0} 跳${item.traceroute.detected_route ? ` · ${item.traceroute.detected_route}` : ''}`
                              : '--'}
                          </div>
                        </div>
                      </div>

                      <div className="space-y-1">
                        <div className="text-[11px] text-muted-foreground">骨干链路（TransitPath）</div>
                        <div className="min-h-[24px] flex items-center">
                          <TransitPathChips
                            transitPath={item.traceroute?.transit_path}
                            hops={item.traceroute?.hops}
                          />
                        </div>
                      </div>

                      {errText && (
                        <div className="text-[11px] text-[var(--error)] break-words leading-relaxed">
                          {errText}
                        </div>
                      )}

                      <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                        {renderRetryButton(item, 'sm', '重试', `重试${dirLabel} ${src} 到 ${tgt}`)}
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={!item.traceroute}
                          onClick={(e) => openDetailModal(item, e.currentTarget)}
                        >
                          <Route className="h-3.5 w-3.5" />
                          <span>查看链路详情</span>
                        </Button>
                      </div>
                    </Card>
                  );
                })}
              </div>
            </div>
          )}

          {/* Multi-Pair Directional Round-Trip View */}
          {snapshot.mode === 'directional' && snapshot.include_return && !isSingleRoundTrip && (
            <>
              <Card className="hidden md:block overflow-hidden">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="px-3">节点对</TableHead>
                      <TableHead className="px-3">去程 RTT / 骨干</TableHead>
                      <TableHead className="px-3">回程 RTT / 骨干</TableHead>
                      <TableHead className="px-3">对称性</TableHead>
                      <TableHead className="px-3 text-right w-36">详情</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {directionalPairRows.map((row) => {
                      const sym = formatSymmetryStatus(row.symmetric, row.symmetryReason);
                      const fwdErr = row.forward?.error || row.forward?.traceroute?.error;
                      const bwdErr = row.backward?.error || row.backward?.traceroute?.error;
                      return (
                        <TableRow key={row.pairKey}>
                          <TableCell className="px-3 font-medium text-foreground whitespace-nowrap">
                            {row.nodeAName} ↔ {row.nodeBName}
                          </TableCell>
                          <TableCell className="px-3 max-w-[260px]">
                            <div className="space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-xs tabular-nums">
                                  {row.forward ? summarizePingText(row.forward) : '--'}
                                </span>
                                {row.forward && <ItemStatusPill item={row.forward} />}
                                {row.forward &&
                                  renderRetryButton(
                                    row.forward,
                                    'xs',
                                    '重试',
                                    `重试去程 ${row.nodeAName} 到 ${row.nodeBName}`,
                                  )}
                              </div>
                              <TransitPathChips
                                transitPath={row.forward?.traceroute?.transit_path}
                                hops={row.forward?.traceroute?.hops}
                                compact
                              />
                              {fwdErr && (
                                <div className="text-[10px] text-[var(--error)] line-clamp-1" title={fwdErr}>
                                  {fwdErr}
                                </div>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="px-3 max-w-[260px]">
                            <div className="space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-xs tabular-nums">
                                  {row.backward ? summarizePingText(row.backward) : '--'}
                                </span>
                                {row.backward && <ItemStatusPill item={row.backward} />}
                                {row.backward &&
                                  renderRetryButton(
                                    row.backward,
                                    'xs',
                                    '重试',
                                    `重试回程 ${row.nodeBName} 到 ${row.nodeAName}`,
                                  )}
                              </div>
                              <TransitPathChips
                                transitPath={row.backward?.traceroute?.transit_path}
                                hops={row.backward?.traceroute?.hops}
                                compact
                              />
                              {bwdErr && (
                                <div className="text-[10px] text-[var(--error)] line-clamp-1" title={bwdErr}>
                                  {bwdErr}
                                </div>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="px-3 whitespace-nowrap">
                            <span title={sym.detail} className="inline-flex">
                              <Pill variant={sym.variant}>{sym.label}</Pill>
                            </span>
                          </TableCell>
                          <TableCell className="px-3 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                variant="outline"
                                size="xs"
                                disabled={!row.forward?.traceroute}
                                onClick={(e) => row.forward && openDetailModal(row.forward, e.currentTarget)}
                              >
                                去程
                              </Button>
                              <Button
                                variant="outline"
                                size="xs"
                                disabled={!row.backward?.traceroute}
                                onClick={(e) => row.backward && openDetailModal(row.backward, e.currentTarget)}
                              >
                                回程
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </Card>

              <div className="md:hidden space-y-2.5">
                {directionalPairRows.map((row) => {
                  const sym = formatSymmetryStatus(row.symmetric, row.symmetryReason);
                  const fwdErr = row.forward?.error || row.forward?.traceroute?.error;
                  const bwdErr = row.backward?.error || row.backward?.traceroute?.error;
                  return (
                    <Card key={`m-rt-${row.pairKey}`} className="p-3 space-y-2.5 min-w-0">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="font-semibold text-xs text-foreground break-all min-w-0">
                          {row.nodeAName} ↔ {row.nodeBName}
                        </div>
                        <span title={sym.detail} className="inline-flex shrink-0">
                          <Pill variant={sym.variant}>{sym.label}</Pill>
                        </span>
                      </div>

                      <div className="rounded-lg border border-border bg-muted/20 p-2.5 space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <Pill variant="primary">去程</Pill>
                            <span className="font-mono text-[11px] font-semibold tabular-nums">
                              {row.forward ? summarizePingText(row.forward) : '--'}
                            </span>
                          </div>
                          {row.forward && <ItemStatusPill item={row.forward} />}
                        </div>
                        <TransitPathChips
                          transitPath={row.forward?.traceroute?.transit_path}
                          hops={row.forward?.traceroute?.hops}
                          compact
                        />
                        {fwdErr && (
                          <div className="text-[11px] text-[var(--error)] break-words">{fwdErr}</div>
                        )}
                        <div className="flex flex-wrap items-center justify-end gap-1.5">
                          {row.forward &&
                            renderRetryButton(
                              row.forward,
                              'xs',
                              '重试',
                              `重试去程 ${row.nodeAName} 到 ${row.nodeBName}`,
                            )}
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={!row.forward?.traceroute}
                            onClick={(e) => row.forward && openDetailModal(row.forward, e.currentTarget)}
                          >
                            查看去程详情
                          </Button>
                        </div>
                      </div>

                      <div className="rounded-lg border border-border bg-muted/20 p-2.5 space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <Pill variant="muted">回程</Pill>
                            <span className="font-mono text-[11px] font-semibold tabular-nums">
                              {row.backward ? summarizePingText(row.backward) : '--'}
                            </span>
                          </div>
                          {row.backward && <ItemStatusPill item={row.backward} />}
                        </div>
                        <TransitPathChips
                          transitPath={row.backward?.traceroute?.transit_path}
                          hops={row.backward?.traceroute?.hops}
                          compact
                        />
                        {bwdErr && (
                          <div className="text-[11px] text-[var(--error)] break-words">{bwdErr}</div>
                        )}
                        <div className="flex flex-wrap items-center justify-end gap-1.5">
                          {row.backward &&
                            renderRetryButton(
                              row.backward,
                              'xs',
                              '重试',
                              `重试回程 ${row.nodeBName} 到 ${row.nodeAName}`,
                            )}
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={!row.backward?.traceroute}
                            onClick={(e) => row.backward && openDetailModal(row.backward, e.currentTarget)}
                          >
                            查看回程详情
                          </Button>
                        </div>
                      </div>
                    </Card>
                  );
                })}
              </div>
            </>
          )}

          {/* Matrix View */}
          {snapshot.mode === 'matrix' && matrixModel && (
            <Card className="overflow-hidden">
              <div className="px-4 py-2.5 border-b border-border flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                <span>
                  行 = 源节点，列 = 目标节点
                  {isMatrixCompact ? '（已启用紧凑热力模式，悬停表头查看全名）' : ''}
                  ；点击任意有效或异常单元格查看详情/重试
                </span>
                <div className="flex items-center gap-2">
                  <span className="inline-flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-[var(--success)]" /> &lt;80ms
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-primary" /> 80-179ms
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-[var(--warning)]" /> ≥180ms
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-[var(--error)]" /> 错误/丢包
                  </span>
                </div>
              </div>
              <div className="overflow-x-auto scrollbar-thin">
                <table className={`w-full border-collapse text-xs ${isMatrixCompact ? '' : 'min-w-[540px]'}`}>
                  <thead>
                    <tr className="border-b border-border bg-muted/25">
                      <th
                        className={`sticky left-0 z-10 bg-muted/95 backdrop-blur-sm text-left text-[11px] font-medium text-muted-foreground border-r border-border ${
                          isMatrixCompact ? 'px-2 py-1.5 min-w-[88px] max-w-[116px]' : 'px-3 py-2 min-w-[120px]'
                        }`}
                      >
                        源 \ 目标
                      </th>
                      {matrixModel.nodes.map((col) => {
                        const headerLabel = isMatrixCompact ? compactNodeLabel(col.name) : col.name;
                        return (
                          <th
                            key={`col-${col.uuid}`}
                            title={col.name}
                            className={
                              isMatrixCompact
                                ? `px-1 py-1.5 text-center text-[10px] font-semibold text-foreground ${
                                    isMatrixPingOnly ? 'min-w-[50px] max-w-[68px]' : 'min-w-[66px] max-w-[84px]'
                                  }`
                                : 'px-2.5 py-2 text-center text-[11px] font-semibold text-foreground min-w-[116px] max-w-[160px]'
                            }
                          >
                            <div className="truncate">{headerLabel}</div>
                          </th>
                        );
                      })}
                    </tr>
                  </thead>
                  <tbody>
                    {matrixModel.nodes.map((row) => (
                      <tr key={`row-${row.uuid}`} className="border-b border-border last:border-b-0">
                        <th
                          title={row.name}
                          className={`sticky left-0 z-10 bg-card text-left text-[11px] font-semibold text-foreground border-r border-border ${
                            isMatrixCompact ? 'px-2 py-1 min-w-[88px] max-w-[116px]' : 'px-3 py-2'
                          }`}
                        >
                          <div className={isMatrixCompact ? 'truncate max-w-[104px] text-[10px]' : 'truncate max-w-[130px]'}>
                            {isMatrixCompact ? compactNodeLabel(row.name) : row.name}
                          </div>
                        </th>
                        {matrixModel.nodes.map((col) => {
                          if (row.uuid === col.uuid) {
                            return (
                              <td
                                key={`cell-${row.uuid}-${col.uuid}`}
                                className={
                                  isMatrixCompact
                                    ? 'px-1 py-1 text-center text-[10px] text-muted-foreground bg-muted/20'
                                    : 'px-2 py-2 text-center text-muted-foreground bg-muted/20'
                                }
                              >
                                —
                              </td>
                            );
                          }
                          const item = matrixModel.cellMap.get(`${row.uuid}->${col.uuid}`);
                          const tone = formatMatrixCellTone(item);
                          const clickable = Boolean(
                            item && (item.traceroute || canRetryConnectivityItem(item)),
                          );

                          if (isMatrixCompact) {
                            const compactTitle = `${row.name} → ${col.name}${
                              item
                                ? item.status === 'error'
                                  ? `：${item.error || '离线/错误'}`
                                  : item.ping
                                    ? `：${summarizePingText(item)}${
                                        item.traceroute?.transit_path?.length
                                          ? ` · ${item.traceroute.transit_path.join(' → ')}`
                                          : ''
                                      }`
                                    : item.traceroute?.transit_path?.length
                                      ? `：${item.traceroute.transit_path.join(' → ')}`
                                      : ''
                                : ''
                            }`;

                            if (isMatrixPingOnly) {
                              const val = summarizeCompactPing(item);
                              const cellClass = `flex w-full min-w-[50px] h-8 items-center justify-center rounded border font-mono text-[11px] font-semibold tabular-nums ${tone}`;
                              return (
                                <td key={`cell-${row.uuid}-${col.uuid}`} className="p-0.5 align-middle">
                                  {clickable ? (
                                    <button
                                      type="button"
                                      onClick={(e) => openDetailModal(item!, e.currentTarget)}
                                      title={`${compactTitle}（点击查看详情或重试）`}
                                      className={`${cellClass} transition-opacity hover:opacity-85 outline-none focus-visible:ring-2 focus-visible:ring-ring`}
                                    >
                                      {val}
                                    </button>
                                  ) : (
                                    <div className={cellClass} title={compactTitle}>
                                      {val}
                                    </div>
                                  )}
                                </td>
                              );
                            }

                            const rttLine = !item
                              ? '—'
                              : item.status === 'pending'
                                ? '·'
                                : item.status === 'running'
                                  ? '…'
                                  : item.status === 'canceled'
                                    ? '取'
                                    : item.status === 'error'
                                      ? '×'
                                      : item.ping
                                        ? item.ping.ok && item.ping.loss_pct < 100
                                          ? `${Math.round(item.ping.avg_rtt_ms)}ms`
                                          : '×'
                                        : `${item.traceroute?.hops?.length ?? 0}跳`;
                            const backboneLine =
                              item?.status === 'completed'
                                ? item.traceroute?.transit_path?.slice(0, 2).join('→') ||
                                  item.traceroute?.detected_route ||
                                  ''
                                : '';
                            const cellClass = `flex w-full min-w-[66px] h-[42px] flex-col items-center justify-center rounded border px-1 leading-tight ${tone}`;
                            return (
                              <td key={`cell-${row.uuid}-${col.uuid}`} className="p-0.5 align-middle">
                                {clickable ? (
                                  <button
                                    type="button"
                                    onClick={(e) => openDetailModal(item!, e.currentTarget)}
                                    title={`${compactTitle}（点击查看详情或重试）`}
                                    className={`${cellClass} transition-opacity hover:opacity-85 outline-none focus-visible:ring-2 focus-visible:ring-ring`}
                                  >
                                    <span className="font-mono text-[10px] font-semibold tabular-nums truncate max-w-full">
                                      {rttLine}
                                    </span>
                                    {backboneLine && (
                                      <span className="text-[9px] opacity-85 truncate max-w-full">
                                        {backboneLine}
                                      </span>
                                    )}
                                  </button>
                                ) : (
                                  <div className={cellClass} title={compactTitle}>
                                    <span className="font-mono text-[10px] font-semibold tabular-nums truncate max-w-full">
                                      {rttLine}
                                    </span>
                                    {backboneLine && (
                                      <span className="text-[9px] opacity-85 truncate max-w-full">
                                        {backboneLine}
                                      </span>
                                    )}
                                  </div>
                                )}
                              </td>
                            );
                          }

                          const compactPath = item?.traceroute?.transit_path?.slice(0, 3).join(' → ');
                          const primaryLine = !item
                            ? '--'
                            : item.status === 'pending'
                              ? '排队中'
                              : item.status === 'running'
                                ? '探测中...'
                                : item.status === 'canceled'
                                  ? '已取消'
                                  : item.status === 'error'
                                    ? '离线/错误'
                                    : item.ping
                                      ? summarizePingText(item)
                                      : `${item.traceroute?.hops?.length ?? 0} 跳`;

                          const inner = (
                            <div className="space-y-0.5 text-center">
                              <div className="font-mono text-[11px] font-semibold tabular-nums truncate">
                                {primaryLine}
                              </div>
                              {item?.status === 'completed' && compactPath && (
                                <div className="text-[10px] opacity-85 truncate" title={item.traceroute?.transit_path?.join(' → ')}>
                                  {compactPath}
                                </div>
                              )}
                              {item?.status === 'error' && item.error && (
                                <div className="text-[10px] opacity-80 truncate" title={item.error}>
                                  {item.error}
                                </div>
                              )}
                            </div>
                          );

                          return (
                            <td key={`cell-${row.uuid}-${col.uuid}`} className="p-1.5 align-middle">
                              {clickable ? (
                                <button
                                  type="button"
                                  onClick={(e) => openDetailModal(item!, e.currentTarget)}
                                  title={`${row.name} → ${col.name}：点击查看详情或重试`}
                                  className={`w-full rounded-lg border px-2 py-2 transition-opacity hover:opacity-85 outline-none focus-visible:ring-2 focus-visible:ring-ring ${tone}`}
                                >
                                  {inner}
                                </button>
                              ) : (
                                <div
                                  className={`w-full rounded-lg border px-2 py-2 ${tone}`}
                                  title={item?.error || undefined}
                                >
                                  {inner}
                                </div>
                              )}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}

          {snapshot.mode === 'matrix' && retryableMatrixItems.length > 0 && !isRunning && (
            <Card className="p-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                  <AlertTriangle className="h-3.5 w-3.5 text-[var(--warning)] shrink-0" />
                  <span>异常项列表</span>
                  <Pill variant="warning" className="tabular-nums">
                    {retryableMatrixItems.length} 条可重试
                  </Pill>
                </div>
                <span className="text-[11px] text-muted-foreground">
                  点击「重试」原地刷新矩阵单元格，也可点击矩阵异常单元格打开详情重试
                </span>
              </div>
              <div className="space-y-1.5">
                {retryableMatrixItems.map((item) => {
                  const src =
                    item.source_name ||
                    nodeNameMap.get(item.source_uuid) ||
                    item.source_uuid.slice(0, 8);
                  const tgt =
                    item.target_name ||
                    (item.target_uuid ? nodeNameMap.get(item.target_uuid) : undefined) ||
                    item.target_ip ||
                    '--';
                  const errText =
                    item.error?.trim() ||
                    item.traceroute?.error?.trim() ||
                    item.ping?.error?.trim() ||
                    (item.status === 'canceled'
                      ? '探测已取消'
                      : item.ping && !item.ping.ok
                        ? `Ping 失败（丢包 ${item.ping.loss_pct.toFixed(0)}%）`
                        : '探测异常');
                  return (
                    <div
                      key={`mx-retry-${connectivityItemKey(item)}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/20 px-3 py-2 text-[11px]"
                    >
                      <div className="flex flex-wrap items-center gap-2 min-w-0 flex-1">
                        <span className="font-medium text-foreground whitespace-nowrap">
                          {src} → {tgt}
                        </span>
                        <ItemStatusPill item={item} />
                        <span
                          className="text-[var(--error)] truncate max-w-[420px]"
                          title={errText}
                        >
                          {errText}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={(e) => openDetailModal(item, e.currentTarget)}
                        >
                          详情
                        </Button>
                        {renderRetryButton(item, 'xs', '重试', `重试 ${src} 到 ${tgt}`)}
                      </div>
                    </div>
                  );
                })}
              </div>
            </Card>
          )}

          {/* One-Way Directional & External List View */}
          {((snapshot.mode === 'directional' && !snapshot.include_return) ||
            snapshot.mode === 'external') && (
            <>
              <Card className="hidden md:block overflow-hidden">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="px-3">
                        {snapshot.mode === 'external' ? '源节点' : '源 → 目标'}
                      </TableHead>
                      <TableHead className="px-3">目标 IP</TableHead>
                      <TableHead className="px-3">RTT / 丢包</TableHead>
                      <TableHead className="px-3">骨干链路 (TransitPath)</TableHead>
                      <TableHead className="px-3">状态 / 错误</TableHead>
                      <TableHead className="px-3 text-right w-36">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {snapshot.items.map((item, idx) => {
                      const src =
                        item.source_name ||
                        nodeNameMap.get(item.source_uuid) ||
                        item.source_uuid.slice(0, 8);
                      const tgt =
                        item.target_name ||
                        (item.target_uuid ? nodeNameMap.get(item.target_uuid) : '') ||
                        '';
                      const errText = item.error || item.traceroute?.error;
                      return (
                        <TableRow key={`${item.source_uuid}-${item.target_uuid ?? 'ext'}-${idx}`}>
                          <TableCell className="px-3 font-medium text-foreground whitespace-nowrap">
                            {snapshot.mode === 'external' ? src : `${src} → ${tgt || '--'}`}
                          </TableCell>
                          <TableCell className="px-3 font-mono text-muted-foreground whitespace-nowrap">
                            {item.target_ip || '--'}
                          </TableCell>
                          <TableCell className="px-3 font-mono tabular-nums whitespace-nowrap">
                            {summarizePingText(item)}
                          </TableCell>
                          <TableCell className="px-3 max-w-[280px]">
                            <TransitPathChips
                              transitPath={item.traceroute?.transit_path}
                              hops={item.traceroute?.hops}
                              compact
                            />
                          </TableCell>
                          <TableCell className="px-3 max-w-[240px]">
                            <div className="space-y-1">
                              <ItemStatusPill item={item} />
                              {errText && (
                                <div
                                  className="text-[11px] text-[var(--error)] line-clamp-2 break-words"
                                  title={errText}
                                >
                                  {errText}
                                </div>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="px-3 text-right whitespace-nowrap">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              {renderRetryButton(
                                item,
                                'xs',
                                '重试',
                                snapshot.mode === 'external'
                                  ? `重试 ${src}`
                                  : `重试 ${src} 到 ${tgt || '--'}`,
                              )}
                              <Button
                                variant="outline"
                                size="xs"
                                disabled={!item.traceroute}
                                onClick={(e) => openDetailModal(item, e.currentTarget)}
                              >
                                链路
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </Card>

              <div className="md:hidden space-y-2">
                {snapshot.items.map((item, idx) => {
                  const src =
                    item.source_name ||
                    nodeNameMap.get(item.source_uuid) ||
                    item.source_uuid.slice(0, 8);
                  const tgt =
                    item.target_name ||
                    (item.target_uuid ? nodeNameMap.get(item.target_uuid) : '') ||
                    '';
                  const errText = item.error || item.traceroute?.error;
                  return (
                    <Card
                      key={`m-${item.source_uuid}-${item.target_uuid ?? 'ext'}-${idx}`}
                      className="p-3 space-y-2"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-semibold text-xs text-foreground break-all">
                            {snapshot.mode === 'external' ? src : `${src} → ${tgt || '--'}`}
                          </div>
                          <div className="font-mono text-[10px] text-muted-foreground mt-0.5">
                            {item.target_ip || '--'}
                          </div>
                        </div>
                        <ItemStatusPill item={item} />
                      </div>
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="text-muted-foreground">RTT / 丢包</span>
                        <span className="font-mono font-semibold tabular-nums">
                          {summarizePingText(item)}
                        </span>
                      </div>
                      <div className="space-y-1">
                        <div className="text-[10px] text-muted-foreground">骨干链路</div>
                        <TransitPathChips
                          transitPath={item.traceroute?.transit_path}
                          hops={item.traceroute?.hops}
                          compact
                        />
                      </div>
                      {errText && (
                        <div className="text-[11px] text-[var(--error)] break-words leading-relaxed">
                          {errText}
                        </div>
                      )}
                      <div className="flex flex-wrap items-center justify-end gap-1.5">
                        {renderRetryButton(
                          item,
                          'xs',
                          '重试',
                          snapshot.mode === 'external'
                            ? `重试 ${src}`
                            : `重试 ${src} 到 ${tgt || '--'}`,
                        )}
                        <Button
                          variant="outline"
                          size="xs"
                          disabled={!item.traceroute}
                          onClick={(e) => openDetailModal(item, e.currentTarget)}
                        >
                          查看链路详情
                        </Button>
                      </div>
                    </Card>
                  );
                })}
              </div>
            </>
          )}
        </div>
      )}

      <TracerouteHopsModal
        open={Boolean(modalState)}
        serverName={modalState?.serverName ?? ''}
        targetName={modalState?.targetName ?? ''}
        targetAddr={modalState?.targetAddr}
        result={modalState?.result ?? null}
        onRetryItem={
          canShowModalRetry && modalItem ? () => void handleRetryItem(modalItem) : undefined
        }
        retryingItem={isRetryingModalItem}
        retryError={modalRetryError}
        retryDisabled={modalRetryDisabled}
        retryDisabledReason={modalRetryDisabledReason}
        retryAriaLabel={
          modalState ? `重试 ${modalState.serverName} 到 ${modalState.targetName}` : undefined
        }
        onClose={closeDetailModal}
      />
    </div>
  );
}

function RetryItemButton({
  size = 'xs',
  label = '重试',
  ariaLabel,
  retrying,
  disabled,
  title,
  onClick,
}: {
  size?: 'xs' | 'sm';
  label?: string;
  ariaLabel?: string;
  retrying: boolean;
  disabled: boolean;
  title?: string;
  onClick: () => void;
}) {
  return (
    <Button
      variant="outline"
      size={size}
      disabled={disabled && !retrying}
      aria-disabled={retrying || undefined}
      aria-busy={retrying}
      aria-label={
        retrying
          ? ariaLabel
            ? `正在${ariaLabel}`
            : '正在重试'
          : ariaLabel
      }
      title={title}
      className={retrying ? 'opacity-65 cursor-wait' : undefined}
      onClick={() => {
        if (retrying || disabled) return;
        onClick();
      }}
    >
      <RotateCw className={`${size === 'sm' ? 'h-3.5 w-3.5' : 'h-3 w-3'} ${retrying ? 'animate-spin' : ''}`} />
      <span>{retrying ? '重试中...' : label}</span>
    </Button>
  );
}

function ItemStatusPill({ item }: { item: ConnectivityJobItem }) {
  const badge = resolveItemStatusBadge(item);
  return (
    <Pill variant={badge.variant} className={badge.spin ? 'gap-1' : undefined}>
      {badge.spin && <Loader2 className="h-2.5 w-2.5 animate-spin" />}
      {badge.label}
    </Pill>
  );
}
