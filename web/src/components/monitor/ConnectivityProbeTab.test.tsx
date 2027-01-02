import { describe, expect, it } from 'vitest';
import { ApiClientError } from '../../api/client';
import type { ConnectivityJobItem } from '../../api/types';
import {
  buildMatrixModel,
  formatConnectivityApiError,
  formatMatrixCellTone,
  formatSymmetryStatus,
  isHttpUrlDomainWarning,
  parseOptionalPort,
  POLL_RETRY_DELAYS_MS,
  resolveCapabilitiesBannerState,
  resolvePollErrorAction,
  resolveStopFailureAction,
  validateExternalInput,
  validateServerSelection,
} from './ConnectivityProbeTab';
import {
  backboneRoleToneClass,
  CAP_NET_RAW_GUIDANCE,
  detectTracerouteEnvHint,
  resolveTransitHopRole,
} from './TracerouteHopsModal';

describe('TracerouteHopsModal helpers', () => {
  it('maps backbone network roles to restrained CSS variable token classes', () => {
    expect(backboneRoleToneClass('tier1')).toContain('--primary');
    expect(backboneRoleToneClass('cn_backbone')).toContain('--success');
    expect(backboneRoleToneClass('transit')).toContain('--warning');
    expect(backboneRoleToneClass('ix')).toContain('bg-secondary');
    expect(backboneRoleToneClass('cdn')).toContain('bg-secondary');
    expect(backboneRoleToneClass('unknown')).toContain('bg-secondary');
  });

  it('detects CAP_NET_RAW / raw icmp socket hints accurately and unix-only hints', () => {
    expect(detectTracerouteEnvHint('open raw icmp socket: permission denied')).toBe('cap_net_raw');
    expect(detectTracerouteEnvHint('missing CAP_NET_RAW capability')).toBe('cap_net_raw');
    expect(detectTracerouteEnvHint('tcp traceroute is only supported on unix')).toBe('unix_only');
    expect(detectTracerouteEnvHint('connection timed out')).toBeNull();
    expect(CAP_NET_RAW_GUIDANCE).toContain('ICMP 与 TCP traceroute 均需');
    expect(CAP_NET_RAW_GUIDANCE).toContain('AmbientCapabilities');
    expect(CAP_NET_RAW_GUIDANCE).toContain('cap_net_bind_service,cap_net_admin,cap_net_raw=ep');
    expect(CAP_NET_RAW_GUIDANCE).toContain('会覆盖既有能力');
    expect(CAP_NET_RAW_GUIDANCE).toContain('tcping');
  });

  it('resolves transit path chip roles from hop metadata', () => {
    const hops = [
      { ttl: 1, backbone: 'GSL', network_role: 'tier1' as const },
      { ttl: 2, backbone: '163', network_role: 'cn_backbone' as const },
    ];
    expect(resolveTransitHopRole(hops, 'GSL')).toBe('tier1');
    expect(resolveTransitHopRole(hops, '163')).toBe('cn_backbone');
    expect(resolveTransitHopRole(hops, 'NTT')).toBe('unknown');
  });
});

describe('ConnectivityProbeTab helpers', () => {
  it('formats symmetry status honestly for true, false, and null', () => {
    const sym = formatSymmetryStatus(true, '去回程骨干链路一致');
    expect(sym.label).toBe('去回程对称');
    expect(sym.variant).toBe('success');

    const asym = formatSymmetryStatus(false);
    expect(asym.label).toBe('去回程骨干不对称');
    expect(asym.variant).toBe('warning');

    const unknown = formatSymmetryStatus(null, '反向节点离线/探测失败，无法判定对称性');
    expect(unknown.label).toBe('不可判定');
    expect(unknown.variant).toBe('muted');
    expect(unknown.detail).toContain('反向节点离线');
  });

  it('validates server pair selection including self-loop exclusion and edge limits', () => {
    expect(validateServerSelection('pair', [], ['b']).valid).toBe(false);
    expect(validateServerSelection('pair', ['a'], []).valid).toBe(false);
    const selfOnly = validateServerSelection('pair', ['a'], ['a']);
    expect(selfOnly.valid).toBe(false);
    expect(selfOnly.error).toContain('自环');

    const valid = validateServerSelection('pair', ['a', 'b'], ['b', 'c']);
    expect(valid.valid).toBe(true);
    expect(valid.pairCount).toBe(3);

    const overLimit = validateServerSelection(
      'pair',
      ['1', '2', '3', '4', '5', '6'],
      ['1', '2', '3', '4', '5', '6', '7'],
      6,
      30,
    );
    expect(overLimit.valid).toBe(false);
    expect(overLimit.error).toContain('30');
  });

  it('validates bidirectional and matrix node bounds', () => {
    expect(validateServerSelection('bidirectional', ['a'], []).valid).toBe(false);
    expect(validateServerSelection('bidirectional', ['a', 'b'], []).valid).toBe(true);
    expect(validateServerSelection('bidirectional', ['a', 'b', 'c'], []).valid).toBe(false);

    expect(validateServerSelection('matrix', ['a'], []).valid).toBe(false);
    expect(validateServerSelection('matrix', ['a', 'b'], []).pairCount).toBe(2);
    expect(validateServerSelection('matrix', ['1', '2', '3', '4', '5', '6'], []).pairCount).toBe(30);
    const tooMany = validateServerSelection('matrix', ['1', '2', '3', '4', '5', '6', '7'], []);
    expect(tooMany.valid).toBe(false);
    expect(tooMany.error).toContain('6');
  });

  it('validates external probe input and flags httping with domain names', () => {
    expect(validateExternalInput([], '1.1.1.1').valid).toBe(false);
    expect(validateExternalInput(['a'], '   ').valid).toBe(false);
    expect(validateExternalInput(['1', '2', '3', '4', '5', '6', '7'], '1.1.1.1').valid).toBe(false);
    expect(validateExternalInput(['a', 'b'], '1.1.1.1').valid).toBe(true);

    expect(isHttpUrlDomainWarning('httping', 'example.com')).toBe(true);
    expect(isHttpUrlDomainWarning('httping', 'https://example.com/health')).toBe(true);
    expect(isHttpUrlDomainWarning('httping', 'http://1.1.1.1')).toBe(false);
    expect(isHttpUrlDomainWarning('httping', 'http://[2606:4700:4700::1111]')).toBe(false);
    expect(isHttpUrlDomainWarning('tcping', 'example.com')).toBe(false);
  });

  it('builds matrix model with directed edge lookup and formats cell tones', () => {
    const items: ConnectivityJobItem[] = [
      {
        source_uuid: 'a',
        target_uuid: 'b',
        status: 'completed',
        ping: { target: '1.1.1.1', ok: true, avg_rtt_ms: 35, min_rtt_ms: 30, max_rtt_ms: 40, loss_pct: 0 },
      },
      {
        source_uuid: 'b',
        target_uuid: 'a',
        status: 'error',
        error: 'agent offline',
      },
    ];
    const model = buildMatrixModel(
      items,
      ['a', 'b'],
      new Map([
        ['a', 'Tokyo'],
        ['b', 'LA'],
      ]),
    );
    expect(model.nodes.map((n) => n.name)).toEqual(['Tokyo', 'LA']);
    expect(formatMatrixCellTone(model.cellMap.get('a->b'))).toContain('--success');
    expect(formatMatrixCellTone(model.cellMap.get('b->a'))).toContain('--error');
  });

  it('formats API error codes with actionable Chinese hints', () => {
    expect(
      formatConnectivityApiError(
        new ApiClientError(429, { code: 'CONFLICT', message: '活跃任务已达上限' }),
      ),
    ).toContain('活跃任务已达上限');
    expect(
      formatConnectivityApiError(
        new ApiClientError(404, { code: 'NOT_FOUND', message: 'not found' }),
      ),
    ).toContain('过期');
    expect(
      formatConnectivityApiError(
        new ApiClientError(503, { code: 'AGENT_OFFLINE', message: 'shutting down' }),
      ),
    ).toContain('不可用');
    expect(
      formatConnectivityApiError(
        new ApiClientError(400, {
          code: 'SSRF_BLOCKED',
          message: 'non-public address',
          suggestion: '请输入公网地址',
        }),
      ),
    ).toContain('请输入公网地址');
  });

  it('resolves capabilities banner state honestly including error with retry', () => {
    expect(
      resolveCapabilitiesBannerState({ isLoading: true, isError: false }),
    ).toEqual({ kind: 'loading', label: '检测中...', variant: 'muted', showRetry: false });

    expect(
      resolveCapabilitiesBannerState({ isLoading: false, isError: true }),
    ).toEqual({ kind: 'error', label: '能力检测失败', variant: 'error', showRetry: true });

    expect(
      resolveCapabilitiesBannerState({
        isLoading: false,
        isError: false,
        data: {
          asn_mmdb_loaded: true,
          max_matrix_nodes: 6,
          max_pairs: 30,
          max_active_jobs: 2,
          per_node_concurrency: 4,
        },
      }).kind,
    ).toBe('loaded');

    const uncfg = resolveCapabilitiesBannerState({
      isLoading: false,
      isError: false,
      data: {
        asn_mmdb_loaded: false,
        max_matrix_nodes: 6,
        max_pairs: 30,
        max_active_jobs: 2,
        per_node_concurrency: 4,
      },
    });
    expect(uncfg.kind).toBe('unconfigured');
    expect(uncfg.showRetry).toBe(false);
  });

  it('resolves stop failure actions distinguishing 404 expired vs transient errors', () => {
    const expired = resolveStopFailureAction(
      new ApiClientError(404, { code: 'NOT_FOUND', message: 'gone' }),
    );
    expect(expired.clearJob).toBe(true);
    expect(expired.markExpired).toBe(true);
    expect(expired.recoverPolling).toBe(false);

    const serverErr = resolveStopFailureAction(
      new ApiClientError(500, { code: 'INTERNAL_ERROR', message: 'boom' }),
    );
    expect(serverErr.clearJob).toBe(false);
    expect(serverErr.markExpired).toBe(false);
    expect(serverErr.recoverPolling).toBe(true);

    const netErr = resolveStopFailureAction(new Error('network error'));
    expect(netErr.clearJob).toBe(false);
    expect(netErr.recoverPolling).toBe(true);
  });

  it('resolves poll error actions with 404 expiry, bounded backoff retries, and exhaustion', () => {
    const expired = resolvePollErrorAction(
      new ApiClientError(404, { code: 'NOT_FOUND', message: 'gone' }),
      0,
    );
    expect(expired.kind).toBe('expired');
    expect(expired.clearJob).toBe(true);

    const err = new Error('transient');
    const r0 = resolvePollErrorAction(err, 0);
    const r1 = resolvePollErrorAction(err, 1);
    const r2 = resolvePollErrorAction(err, 2);
    expect(r0.kind).toBe('retry');
    expect(r0.retryAfterMs).toBe(POLL_RETRY_DELAYS_MS[0]);
    expect(r1.retryAfterMs).toBe(POLL_RETRY_DELAYS_MS[1]);
    expect(r2.retryAfterMs).toBe(POLL_RETRY_DELAYS_MS[2]);
    expect(r0.clearJob).toBe(false);

    const exhausted = resolvePollErrorAction(err, 3);
    expect(exhausted.kind).toBe('exhausted');
    expect(exhausted.clearJob).toBe(false);
    expect(exhausted.retryAfterMs).toBeNull();
  });

  it('validates optional port strictly as digits only', () => {
    expect(parseOptionalPort('')).toBe(0);
    expect(parseOptionalPort('   ')).toBe(0);
    expect(parseOptionalPort('80')).toBe(80);
    expect(parseOptionalPort('65535')).toBe(65535);
    expect(parseOptionalPort('0')).toBe(-1);
    expect(parseOptionalPort('65536')).toBe(-1);
    expect(parseOptionalPort('1e2')).toBe(-1);
    expect(parseOptionalPort('80.0')).toBe(-1);
    expect(parseOptionalPort('+80')).toBe(-1);
    expect(parseOptionalPort('-80')).toBe(-1);
    expect(parseOptionalPort('80abc')).toBe(-1);
  });
});
