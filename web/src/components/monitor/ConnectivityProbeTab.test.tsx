import { describe, expect, it } from 'vitest';
import { ApiClientError } from '../../api/client';
import type { ConnectivityJobItem, ConnectivityJobSnapshot } from '../../api/types';
import {
  buildDirectionalPairRows,
  buildMatrixModel,
  buildModalTracerouteFallback,
  canRetryConnectivityItem,
  compactNodeLabel,
  type ConnectivityModalState,
  connectivityItemKey,
  evaluatePairSymmetry,
  formatConnectivityApiError,
  formatMatrixCellTone,
  formatSymmetryStatus,
  getRetryableMatrixItems,
  hasPartialConnectivityFailure,
  isCompactMatrixMode,
  isHttpUrlDomainWarning,
  mergeRetriedConnectivityItem,
  parseOptionalPort,
  POLL_RETRY_DELAYS_MS,
  resolveCapabilitiesBannerState,
  resolveItemStatusBadge,
  resolveMatrixLimits,
  resolveModalRetryUpdate,
  resolvePollErrorAction,
  resolveStopFailureAction,
  validateExternalInput,
  validateServerSelection,
} from './ConnectivityProbeTab';
import {
  backboneRoleToneClass,
  CAP_NET_RAW_GUIDANCE,
  detectTracerouteEnvHint,
  resolveRouteSummaryDisplay,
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

  it('resolves international backbone summary without contradictory UNKNOWN copy', () => {
    const intl = resolveRouteSummaryDisplay({
      target: '1.1.1.1',
      reached: true,
      hops: [
        { ttl: 1, ip: '1.1.1.2', backbone: 'GSL', network_role: 'tier1' },
        { ttl: 2, ip: '1.1.1.1', backbone: 'NTT', network_role: 'tier1' },
      ],
      detected_route: 'UNKNOWN',
      confidence: 'none',
      reason: '无有效跳点或全部跳点未识别到 ASN/归属',
      transit_path: ['GSL', 'NTT'],
    });
    expect(intl.isInternationalBackboneOnly).toBe(true);
    expect(intl.showDetectedBadge).toBe(true);
    expect(intl.detectedBadgeText).toBe('识别：国际骨干路径');
    expect(intl.badgeVariant).toBe('primary');
    expect(intl.reasonText).toBe('已识别国际骨干链路（无国内三大运营商跳点）');

    // Keeps non-contradictory custom reason untouched
    const intlCustomReason = resolveRouteSummaryDisplay({
      target: '1.1.1.1',
      reached: true,
      hops: [],
      detected_route: '',
      transit_path: ['Arelion', 'NTT'],
      reason: '纯海外节点互联',
    });
    expect(intlCustomReason.detectedBadgeText).toBe('识别：国际骨干路径');
    expect(intlCustomReason.reasonText).toBe('纯海外节点互联');

    // Truly unknown (no transit_path) keeps original UNKNOWN and reason
    const unknown = resolveRouteSummaryDisplay({
      target: '1.1.1.1',
      reached: false,
      hops: [],
      detected_route: 'UNKNOWN',
      confidence: 'none',
      reason: '无有效跳点或全部跳点未识别到 ASN/归属',
      transit_path: [],
    });
    expect(unknown.isInternationalBackboneOnly).toBe(false);
    expect(unknown.showDetectedBadge).toBe(true);
    expect(unknown.detectedBadgeText).toBe('识别：UNKNOWN');
    expect(unknown.badgeVariant).toBe('muted');
    expect(unknown.reasonText).toBe('无有效跳点或全部跳点未识别到 ASN/归属');

    // Domestic CN2 GIA route remains unchanged
    const cn2 = resolveRouteSummaryDisplay(
      {
        target: '58.32.1.1',
        reached: true,
        hops: [{ ttl: 3, ip: '59.43.1.1', backbone: 'CN2 GIA', network_role: 'cn_backbone' }],
        detected_route: 'CN2 GIA',
        confidence: 'high',
        reason: '命中 59.43 精品网特征',
        transit_path: ['GSL', 'CN2 GIA'],
      },
      'CN2 GIA',
    );
    expect(cn2.isInternationalBackboneOnly).toBe(false);
    expect(cn2.detectedBadgeText).toBe('识别：CN2 GIA');
    expect(cn2.badgeVariant).toBe('success');
    expect(cn2.reasonText).toBe('命中 59.43 精品网特征');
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

  it('validates directional selection including self-loop exclusion, return dedup, and 200-edge limit', () => {
    expect(validateServerSelection('directional', [], ['b']).valid).toBe(false);
    expect(validateServerSelection('directional', ['a'], []).valid).toBe(false);
    const selfOnly = validateServerSelection('directional', ['a'], ['a']);
    expect(selfOnly.valid).toBe(false);
    expect(selfOnly.error).toContain('自环');

    const oneWay = validateServerSelection('directional', ['a', 'b'], ['b', 'c']);
    expect(oneWay.valid).toBe(true);
    expect(oneWay.pairCount).toBe(3);
    expect(oneWay.roundTripCount).toBe(0);

    // Round-trip deduplicates overlapping (a,b) / (b,a)
    const roundTrip = validateServerSelection('directional', ['a', 'b'], ['b', 'c'], {
      includeReturn: true,
    });
    expect(roundTrip.valid).toBe(true);
    expect(roundTrip.pairCount).toBe(6);
    expect(roundTrip.roundTripCount).toBe(3);

    const overlapRT = validateServerSelection('directional', ['a', 'b'], ['b', 'a'], {
      includeReturn: true,
    });
    expect(overlapRT.valid).toBe(true);
    expect(overlapRT.pairCount).toBe(2);
    expect(overlapRT.roundTripCount).toBe(1);

    // Exact 200 edges allowed; 201 rejected
    const ids20 = Array.from({ length: 20 }, (_, i) => `n${i}`);
    const exact200 = validateServerSelection('directional', ids20.slice(0, 15), ids20.slice(5, 19));
    expect(exact200.valid).toBe(true);
    expect(exact200.pairCount).toBe(200);

    const over200 = validateServerSelection('directional', ids20.slice(0, 15), ids20.slice(6, 20));
    expect(over200.valid).toBe(false);
    expect(over200.pairCount).toBe(201);
    expect(over200.error).toContain('200');
  });

  it('validates dynamic matrix limits (Ping 16/240, Trace 12/132) and compact threshold (>6)', () => {
    const pingLimits = resolveMatrixLimits('ping');
    expect(pingLimits).toEqual({ maxNodes: 16, maxPairs: 240 });
    const traceLimits = resolveMatrixLimits('both');
    expect(traceLimits).toEqual({ maxNodes: 12, maxPairs: 132 });
    expect(resolveMatrixLimits('traceroute')).toEqual({ maxNodes: 12, maxPairs: 132 });

    const ids17 = Array.from({ length: 17 }, (_, i) => `n${i}`);
    expect(validateServerSelection('matrix', ['a'], [], { maxMatrixNodes: pingLimits.maxNodes, maxPairs: pingLimits.maxPairs }).valid).toBe(false);
    expect(validateServerSelection('matrix', ids17.slice(0, 16), [], { maxMatrixNodes: pingLimits.maxNodes, maxPairs: pingLimits.maxPairs }).pairCount).toBe(240);
    expect(validateServerSelection('matrix', ids17.slice(0, 16), [], { maxMatrixNodes: pingLimits.maxNodes, maxPairs: pingLimits.maxPairs }).valid).toBe(true);
    const pingTooMany = validateServerSelection('matrix', ids17, [], { maxMatrixNodes: pingLimits.maxNodes, maxPairs: pingLimits.maxPairs });
    expect(pingTooMany.valid).toBe(false);
    expect(pingTooMany.error).toContain('16');

    expect(validateServerSelection('matrix', ids17.slice(0, 12), [], { maxMatrixNodes: traceLimits.maxNodes, maxPairs: traceLimits.maxPairs }).pairCount).toBe(132);
    expect(validateServerSelection('matrix', ids17.slice(0, 12), [], { maxMatrixNodes: traceLimits.maxNodes, maxPairs: traceLimits.maxPairs }).valid).toBe(true);
    const traceTooMany = validateServerSelection('matrix', ids17.slice(0, 13), [], { maxMatrixNodes: traceLimits.maxNodes, maxPairs: traceLimits.maxPairs });
    expect(traceTooMany.valid).toBe(false);
    expect(traceTooMany.error).toContain('12');

    expect(isCompactMatrixMode(6)).toBe(false);
    expect(isCompactMatrixMode(7)).toBe(true);
    expect(compactNodeLabel('🇯🇵 Tokyo-01')).toBe('Tokyo-01');
    expect(compactNodeLabel('HK-BGP')).toBe('HK-BGP');
  });

  it('groups multi-pair directional items into round-trip rows with honest reverse symmetry', () => {
    const items: ConnectivityJobItem[] = [
      {
        source_uuid: 'a',
        target_uuid: 'b',
        status: 'completed',
        traceroute: { target: '1.1.1.2', reached: true, hops: [], transit_path: ['CN2', 'NTT'] },
      },
      {
        source_uuid: 'b',
        target_uuid: 'a',
        status: 'completed',
        traceroute: { target: '1.1.1.1', reached: true, hops: [], transit_path: ['NTT', 'CN2'] },
      },
      {
        source_uuid: 'a',
        target_uuid: 'c',
        status: 'completed',
        traceroute: { target: '1.1.1.3', reached: true, hops: [], transit_path: ['CN2'] },
      },
      {
        source_uuid: 'c',
        target_uuid: 'a',
        status: 'completed',
        traceroute: { target: '1.1.1.1', reached: true, hops: [], transit_path: ['163'] },
      },
      {
        source_uuid: 'b',
        target_uuid: 'c',
        status: 'completed',
        traceroute: { target: '1.1.1.3', reached: true, hops: [], transit_path: ['NTT'] },
      },
      {
        source_uuid: 'c',
        target_uuid: 'b',
        status: 'error',
        error: 'agent offline',
      },
    ];
    const rows = buildDirectionalPairRows(
      items,
      new Map([
        ['a', 'Tokyo'],
        ['b', 'LA'],
        ['c', 'SG'],
      ]),
    );
    expect(rows).toHaveLength(3);
    expect(rows[0]!.symmetric).toBe(true);
    expect(rows[0]!.nodeAName).toBe('Tokyo');
    expect(rows[0]!.nodeBName).toBe('LA');
    expect(rows[1]!.symmetric).toBe(false);
    expect(rows[2]!.symmetric).toBeNull();
    expect(rows[2]!.symmetryReason).toContain('离线');
    expect(evaluatePairSymmetry(items[0], undefined, false)).toEqual({
      symmetric: null,
      reason: '等待往返探测完成',
    });
    expect(evaluatePairSymmetry(items[0], undefined, true)).toEqual({
      symmetric: null,
      reason: '缺少往返结果，无法判定对称性',
    });
  });

  it('validates external probe input (max 30 sources) and flags httping with domain names', () => {
    const ids31 = Array.from({ length: 31 }, (_, i) => `s${i}`);
    expect(validateExternalInput([], '1.1.1.1').valid).toBe(false);
    expect(validateExternalInput(['a'], '   ').valid).toBe(false);
    expect(validateExternalInput(ids31.slice(0, 30), '1.1.1.1').valid).toBe(true);
    expect(validateExternalInput(ids31, '1.1.1.1').valid).toBe(false);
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
          max_matrix_nodes: 12,
          max_matrix_nodes_ping: 16,
          max_matrix_nodes_trace: 12,
          max_pairs: 132,
          max_pairs_ping: 240,
          max_pairs_trace: 132,
          max_directional_pairs: 200,
          max_external_sources: 30,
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
        max_matrix_nodes: 12,
        max_matrix_nodes_ping: 16,
        max_matrix_nodes_trace: 12,
        max_pairs: 132,
        max_pairs_ping: 240,
        max_pairs_trace: 132,
        max_directional_pairs: 200,
        max_external_sources: 30,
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

  it('resolves item status badges honestly including partial failure when trace errors', () => {
    const okItem: ConnectivityJobItem = {
      source_uuid: 's1',
      target_ip: '1.1.1.1',
      status: 'completed',
      ping: { target: '1.1.1.1', ok: true, avg_rtt_ms: 42.3, min_rtt_ms: 40, max_rtt_ms: 45, loss_pct: 0 },
      traceroute: { target: '1.1.1.1', reached: true, hops: [] },
    };
    expect(resolveItemStatusBadge(okItem)).toEqual({ label: '完成', variant: 'success' });

    const partialTraceErr: ConnectivityJobItem = {
      source_uuid: 'us-arelion',
      target_ip: '1.1.1.1',
      status: 'completed',
      ping: { target: '1.1.1.1', ok: true, avg_rtt_ms: 148.2, min_rtt_ms: 147, max_rtt_ms: 150, loss_pct: 0 },
      traceroute: {
        target: '1.1.1.1',
        reached: false,
        hops: [],
        error: 'open raw icmp socket: permission denied (CAP_NET_RAW)',
      },
    };
    expect(resolveItemStatusBadge(partialTraceErr)).toEqual({
      label: '部分失败',
      variant: 'warning',
    });

    const partialDoneAlias = {
      ...partialTraceErr,
      status: 'done',
    } as unknown as ConnectivityJobItem;
    expect(resolveItemStatusBadge(partialDoneAlias)).toEqual({
      label: '部分失败',
      variant: 'warning',
    });

    const partialPingFailed: ConnectivityJobItem = {
      source_uuid: 's2',
      target_ip: '1.1.1.1',
      status: 'completed',
      ping: { target: '1.1.1.1', ok: false, avg_rtt_ms: 0, min_rtt_ms: 0, max_rtt_ms: 0, loss_pct: 100 },
    };
    expect(resolveItemStatusBadge(partialPingFailed)).toEqual({
      label: '部分失败',
      variant: 'warning',
    });

    const pureError: ConnectivityJobItem = {
      source_uuid: 's3',
      status: 'error',
      error: 'agent offline',
    };
    expect(resolveItemStatusBadge(pureError)).toEqual({ label: '失败', variant: 'error' });

    const running: ConnectivityJobItem = { source_uuid: 's4', status: 'running' };
    expect(resolveItemStatusBadge(running)).toEqual({
      label: '探测中',
      variant: 'primary',
      spin: true,
    });

    const canceled: ConnectivityJobItem = { source_uuid: 's5', status: 'canceled' };
    expect(resolveItemStatusBadge(canceled)).toEqual({ label: '已取消', variant: 'warning' });
  });

  it('builds stable connectivity item keys with and without target_uuid', () => {
    expect(connectivityItemKey({ source_uuid: 'src-a', target_uuid: 'tgt-b' })).toBe(
      'src-a::tgt-b',
    );
    expect(connectivityItemKey({ source_uuid: 'src-a' })).toBe('src-a::');
    expect(connectivityItemKey({ source_uuid: 'src-a', target_uuid: '' })).toBe('src-a::');
  });

  it('determines retry eligibility for error, canceled, and partial failure items', () => {
    expect(
      canRetryConnectivityItem({
        source_uuid: 'a',
        target_uuid: 'b',
        status: 'error',
        error: 'AGENT_RPC_TIMEOUT',
      }),
    ).toBe(true);

    expect(
      canRetryConnectivityItem({
        source_uuid: 'a',
        target_uuid: 'b',
        status: 'canceled',
      }),
    ).toBe(true);

    // Partial failure: Ping ok:true + traceroute.error
    expect(
      canRetryConnectivityItem({
        source_uuid: 'a',
        target_ip: '1.1.1.1',
        status: 'completed',
        ping: {
          target: '1.1.1.1',
          ok: true,
          avg_rtt_ms: 120,
          min_rtt_ms: 118,
          max_rtt_ms: 122,
          loss_pct: 0,
        },
        traceroute: {
          target: '1.1.1.1',
          reached: false,
          hops: [],
          error: 'traceroute timed out',
        },
      }),
    ).toBe(true);

    // Partial failure: Ping ok:false + traceroute returned GSL / Zayo / Lumen
    expect(
      canRetryConnectivityItem({
        source_uuid: 'a',
        target_ip: '1.1.1.1',
        status: 'completed',
        ping: {
          target: '1.1.1.1',
          ok: false,
          avg_rtt_ms: 0,
          min_rtt_ms: 0,
          max_rtt_ms: 0,
          loss_pct: 100,
        },
        traceroute: {
          target: '1.1.1.1',
          reached: true,
          hops: [
            { ttl: 1, ip: '1.1.1.2', backbone: 'GSL', network_role: 'tier1' },
            { ttl: 2, ip: '1.1.1.3', backbone: 'Zayo', network_role: 'tier1' },
            { ttl: 3, ip: '1.1.1.4', backbone: 'Lumen', network_role: 'tier1' },
          ],
          transit_path: ['GSL', 'Zayo', 'Lumen'],
        },
      }),
    ).toBe(true);

    // Full success, running, and pending are not retryable
    expect(
      canRetryConnectivityItem({
        source_uuid: 'a',
        target_uuid: 'b',
        status: 'completed',
        ping: {
          target: '1.1.1.1',
          ok: true,
          avg_rtt_ms: 35,
          min_rtt_ms: 30,
          max_rtt_ms: 40,
          loss_pct: 0,
        },
        traceroute: { target: '1.1.1.1', reached: true, hops: [] },
      }),
    ).toBe(false);

    expect(canRetryConnectivityItem({ source_uuid: 'a', status: 'running' })).toBe(false);
    expect(canRetryConnectivityItem({ source_uuid: 'a', status: 'pending' })).toBe(false);
  });

  it('merges retried item in place, recalculates completed, and updates single-pair symmetry only', () => {
    const fwd: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'b',
      status: 'completed',
      traceroute: { target: '2.2.2.2', reached: true, hops: [], transit_path: ['GSL', 'Zayo'] },
    };
    const bwdErr: ConnectivityJobItem = {
      source_uuid: 'b',
      target_uuid: 'a',
      status: 'error',
      error: 'AGENT_RPC_TIMEOUT',
    };
    const singleRT: ConnectivityJobSnapshot = {
      job_id: 'job-1',
      kind: 'server',
      mode: 'directional',
      include_return: true,
      status: 'completed',
      total: 2,
      completed: 1,
      symmetric: null,
      symmetry_reason: '反向节点离线/探测失败，无法判定对称性',
      created_at: '2027-01-01T00:00:00Z',
      items: [fwd, bwdErr],
    };

    const bwdSymOk: ConnectivityJobItem = {
      source_uuid: 'b',
      target_uuid: 'a',
      status: 'completed',
      traceroute: { target: '1.1.1.1', reached: true, hops: [], transit_path: ['Zayo', 'GSL'] },
    };
    const mergedSym = mergeRetriedConnectivityItem(singleRT, bwdSymOk);
    expect(mergedSym.items[0]).toBe(fwd);
    expect(mergedSym.items[1]).toEqual(bwdSymOk);
    expect(mergedSym.completed).toBe(2);
    expect(mergedSym.symmetric).toBe(true);
    expect(mergedSym.symmetry_reason).toBe('去回程骨干链路一致');
    // Original snapshot untouched
    expect(singleRT.items[1]).toBe(bwdErr);
    expect(singleRT.symmetric).toBeNull();

    const bwdAsymOk: ConnectivityJobItem = {
      source_uuid: 'b',
      target_uuid: 'a',
      status: 'completed',
      traceroute: { target: '1.1.1.1', reached: true, hops: [], transit_path: ['Lumen', 'GSL'] },
    };
    const mergedAsym = mergeRetriedConnectivityItem(singleRT, bwdAsymOk);
    expect(mergedAsym.symmetric).toBe(false);
    expect(mergedAsym.symmetry_reason).toBe('去回程骨干链路不对称');

    // Multi-pair directional snapshot keeps top-level symmetric/symmetry_reason untouched
    const multiSnap: ConnectivityJobSnapshot = {
      job_id: 'job-2',
      kind: 'server',
      mode: 'directional',
      include_return: true,
      status: 'completed',
      total: 4,
      completed: 4,
      symmetric: null,
      symmetry_reason: 'multi-pair-untouched',
      created_at: '2027-01-01T00:00:00Z',
      items: [
        fwd,
        bwdErr,
        {
          source_uuid: 'a',
          target_uuid: 'c',
          status: 'completed',
          traceroute: { target: '3.3.3.3', reached: true, hops: [], transit_path: ['GSL'] },
        },
        {
          source_uuid: 'c',
          target_uuid: 'a',
          status: 'completed',
          traceroute: { target: '1.1.1.1', reached: true, hops: [], transit_path: ['GSL'] },
        },
      ],
    };
    const mergedMulti = mergeRetriedConnectivityItem(multiSnap, bwdSymOk);
    expect(mergedMulti.items[1]).toEqual(bwdSymOk);
    expect(mergedMulti.items[2]).toBe(multiSnap.items[2]);
    expect(mergedMulti.completed).toBe(4);
    expect(mergedMulti.symmetric).toBeNull();
    expect(mergedMulti.symmetry_reason).toBe('multi-pair-untouched');

    // External snapshot replaces matching source_uuid without touching other items or symmetry
    const extSnap: ConnectivityJobSnapshot = {
      job_id: 'job-3',
      kind: 'external',
      mode: 'external',
      status: 'completed',
      total: 2,
      completed: 2,
      target: '1.1.1.1',
      symmetric: null,
      symmetry_reason: 'ext-untouched',
      created_at: '2027-01-01T00:00:00Z',
      items: [
        { source_uuid: 's1', status: 'error', error: 'timeout' },
        { source_uuid: 's2', status: 'completed', ping: { target: '1.1.1.1', ok: true, avg_rtt_ms: 20, min_rtt_ms: 19, max_rtt_ms: 21, loss_pct: 0 } },
      ],
    };
    const extUpdated: ConnectivityJobItem = {
      source_uuid: 's1',
      status: 'completed',
      ping: { target: '1.1.1.1', ok: true, avg_rtt_ms: 35, min_rtt_ms: 30, max_rtt_ms: 40, loss_pct: 0 },
    };
    const mergedExt = mergeRetriedConnectivityItem(extSnap, extUpdated);
    expect(mergedExt.items[0]).toEqual(extUpdated);
    expect(mergedExt.items[1]).toBe(extSnap.items[1]);
    expect(mergedExt.completed).toBe(2);
    expect(mergedExt.symmetric).toBeNull();
    expect(mergedExt.symmetry_reason).toBe('ext-untouched');
  });

  it('detects partial connectivity failure independently of display labels', () => {
    expect(
      hasPartialConnectivityFailure({
        source_uuid: 'a',
        status: 'completed',
        error: 'partial warning',
      }),
    ).toBe(true);
    expect(
      hasPartialConnectivityFailure({
        source_uuid: 'a',
        status: 'completed',
        traceroute: { target: '1.1.1.1', reached: false, hops: [], error: 'CAP_NET_RAW' },
      }),
    ).toBe(true);
    expect(
      hasPartialConnectivityFailure({
        source_uuid: 'a',
        status: 'completed',
        ping: {
          target: '1.1.1.1',
          ok: false,
          avg_rtt_ms: 0,
          min_rtt_ms: 0,
          max_rtt_ms: 0,
          loss_pct: 100,
        },
      }),
    ).toBe(true);
    expect(
      hasPartialConnectivityFailure({
        source_uuid: 'a',
        status: 'completed',
        ping: {
          target: '1.1.1.1',
          ok: true,
          avg_rtt_ms: 25,
          min_rtt_ms: 24,
          max_rtt_ms: 26,
          loss_pct: 0,
        },
        traceroute: { target: '1.1.1.1', reached: true, hops: [] },
      }),
    ).toBe(false);
    expect(hasPartialConnectivityFailure({ source_uuid: 'a', status: 'completed' })).toBe(false);
  });

  it('filters retryable matrix items and builds modal fallback traceroute results', () => {
    const okItem: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'b',
      status: 'completed',
      ping: {
        target: '2.2.2.2',
        ok: true,
        avg_rtt_ms: 30,
        min_rtt_ms: 28,
        max_rtt_ms: 32,
        loss_pct: 0,
      },
    };
    const errItem: ConnectivityJobItem = {
      source_uuid: 'b',
      target_uuid: 'a',
      target_ip: '1.1.1.1',
      status: 'error',
      error: 'AGENT_RPC_TIMEOUT',
    };
    const pingErrItem: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'c',
      status: 'completed',
      ping: {
        target: '3.3.3.3',
        ok: false,
        avg_rtt_ms: 0,
        min_rtt_ms: 0,
        max_rtt_ms: 0,
        loss_pct: 100,
        error: 'tcp dial timeout',
      },
    };
    const canceledItem: ConnectivityJobItem = {
      source_uuid: 'c',
      target_uuid: 'a',
      status: 'canceled',
    };
    const runningItem: ConnectivityJobItem = {
      source_uuid: 'c',
      target_uuid: 'b',
      status: 'running',
    };

    expect(
      getRetryableMatrixItems([okItem, errItem, pingErrItem, canceledItem, runningItem]),
    ).toEqual([errItem, pingErrItem, canceledItem]);

    expect(buildModalTracerouteFallback(errItem)).toEqual({
      target: '1.1.1.1',
      reached: false,
      hops: [],
      error: 'AGENT_RPC_TIMEOUT',
    });
    expect(buildModalTracerouteFallback(pingErrItem)).toEqual({
      target: '3.3.3.3',
      reached: false,
      hops: [],
      error: 'tcp dial timeout',
    });
    expect(buildModalTracerouteFallback(canceledItem, '4.4.4.4')).toEqual({
      target: '4.4.4.4',
      reached: false,
      hops: [],
      error: '探测已取消',
    });
  });

  it('resolves modal retry updates accurately across all traceroute-present and traceroute-absent branches', () => {
    const fallbackPrev: ConnectivityModalState = {
      itemKey: 'a::b',
      item: {
        source_uuid: 'a',
        target_uuid: 'b',
        target_ip: '2.2.2.2',
        status: 'completed',
        ping: {
          target: '2.2.2.2',
          ok: false,
          avg_rtt_ms: 0,
          min_rtt_ms: 0,
          max_rtt_ms: 0,
          loss_pct: 100,
          error: 'initial ping timeout',
        },
      },
      serverName: 'Tokyo',
      targetName: 'LA',
      targetAddr: '2.2.2.2',
      result: {
        target: '2.2.2.2',
        reached: false,
        hops: [],
        error: 'initial ping timeout',
      },
      hasRealTraceroute: false,
    };

    const realTraceResult = {
      target: '2.2.2.2',
      reached: true,
      hops: [{ ttl: 1, ip: '2.2.2.1', backbone: 'GSL', network_role: 'tier1' as const }],
      transit_path: ['GSL'],
    };
    const realTracePrev: ConnectivityModalState = {
      ...fallbackPrev,
      item: {
        ...fallbackPrev.item,
        traceroute: realTraceResult,
      },
      result: realTraceResult,
      hasRealTraceroute: true,
    };

    // (a) completed + !traceroute + still partial failure (ping.ok === false) on fallback modal
    const stillPartial: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'b',
      target_ip: '2.2.2.2',
      status: 'completed',
      ping: {
        target: '2.2.2.2',
        ok: false,
        avg_rtt_ms: 0,
        min_rtt_ms: 0,
        max_rtt_ms: 0,
        loss_pct: 100,
        error: 'retry ping timeout',
      },
    };
    const partialOnFallback = resolveModalRetryUpdate(fallbackPrev, stillPartial, 'Tokyo', 'LA');
    expect(partialOnFallback.closeModal).toBe(false);
    expect(partialOnFallback.nextModalState?.result.error).toBe('retry ping timeout');
    expect(partialOnFallback.retryError).toContain('retry ping timeout');
    expect(partialOnFallback.retryError).toContain('最新失败信息');
    expect(partialOnFallback.recoveryMessage).toBeNull();

    // (b) completed + !traceroute + recovered (ping.ok === true) on fallback modal -> close & notify
    const recoveredPingOnly: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'b',
      target_ip: '2.2.2.2',
      status: 'completed',
      ping: {
        target: '2.2.2.2',
        ok: true,
        avg_rtt_ms: 42.3,
        min_rtt_ms: 40,
        max_rtt_ms: 45,
        loss_pct: 0,
      },
    };
    const recoveredOnFallback = resolveModalRetryUpdate(
      fallbackPrev,
      recoveredPingOnly,
      'Tokyo',
      'LA',
    );
    expect(recoveredOnFallback.closeModal).toBe(true);
    expect(recoveredOnFallback.nextModalState).toBeNull();
    expect(recoveredOnFallback.retryError).toBeNull();
    expect(recoveredOnFallback.recoveryMessage).toContain('Tokyo → LA');
    expect(recoveredOnFallback.recoveryMessage).toContain('42.3 ms');

    // (c) completed + !traceroute on real traceroute modal (both partial & recovered) -> keep prev.result & warn
    const partialOnReal = resolveModalRetryUpdate(realTracePrev, stillPartial, 'Tokyo', 'LA');
    expect(partialOnReal.closeModal).toBe(false);
    expect(partialOnReal.nextModalState?.result).toBe(realTraceResult);
    expect(partialOnReal.retryError).toContain('未返回新的路由追踪结果');
    expect(partialOnReal.retryError).toContain('显示为上次结果');

    const recoveredOnReal = resolveModalRetryUpdate(
      realTracePrev,
      recoveredPingOnly,
      'Tokyo',
      'LA',
    );
    expect(recoveredOnReal.closeModal).toBe(false);
    expect(recoveredOnReal.nextModalState?.result).toBe(realTraceResult);
    expect(recoveredOnReal.retryError).toBe('本次重试未返回新的路由追踪结果，当前显示为上次结果');
    expect(recoveredOnReal.recoveryMessage).toBeNull();

    // (d) error / canceled + !traceroute on both fallback and real traceroute modals
    const errItem: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'b',
      target_ip: '2.2.2.2',
      status: 'error',
      error: 'AGENT_OFFLINE',
    };
    const errOnFallback = resolveModalRetryUpdate(fallbackPrev, errItem, 'Tokyo', 'LA');
    expect(errOnFallback.nextModalState?.result.error).toBe('AGENT_OFFLINE');
    expect(errOnFallback.retryError).toContain('AGENT_OFFLINE');
    expect(errOnFallback.retryError).toContain('最新失败信息');

    const errOnReal = resolveModalRetryUpdate(realTracePrev, errItem, 'Tokyo', 'LA');
    expect(errOnReal.nextModalState?.result).toBe(realTraceResult);
    expect(errOnReal.retryError).toContain('AGENT_OFFLINE');
    expect(errOnReal.retryError).toContain('显示为上次结果');

    const canceledItem: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'b',
      target_ip: '2.2.2.2',
      status: 'canceled',
    };
    const cancelOnFallback = resolveModalRetryUpdate(fallbackPrev, canceledItem, 'Tokyo', 'LA');
    expect(cancelOnFallback.nextModalState?.result.error).toBe('探测已取消');
    expect(cancelOnFallback.retryError).toContain('已取消');
    expect(cancelOnFallback.retryError).toContain('最新状态');

    const cancelOnReal = resolveModalRetryUpdate(realTracePrev, canceledItem, 'Tokyo', 'LA');
    expect(cancelOnReal.nextModalState?.result).toBe(realTraceResult);
    expect(cancelOnReal.retryError).toContain('已取消');
    expect(cancelOnReal.retryError).toContain('显示为上次结果');

    // (e) completed + new traceroute (clean clears retryError; top-level error preserves hint)
    const freshTrace = {
      target: '2.2.2.2',
      reached: true,
      hops: [{ ttl: 1, ip: '2.2.2.9', backbone: 'Zayo', network_role: 'tier1' as const }],
      transit_path: ['Zayo'],
    };
    const cleanWithTrace: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'b',
      target_ip: '2.2.2.2',
      status: 'completed',
      traceroute: freshTrace,
    };
    const cleanRes = resolveModalRetryUpdate(fallbackPrev, cleanWithTrace, 'Tokyo', 'LA');
    expect(cleanRes.closeModal).toBe(false);
    expect(cleanRes.nextModalState?.result).toBe(freshTrace);
    expect(cleanRes.retryError).toBeNull();

    const partialTopErrWithTrace: ConnectivityJobItem = {
      ...cleanWithTrace,
      error: 'ping rpc warning',
    };
    const partialRes = resolveModalRetryUpdate(
      fallbackPrev,
      partialTopErrWithTrace,
      'Tokyo',
      'LA',
    );
    expect(partialRes.closeModal).toBe(false);
    expect(partialRes.nextModalState?.result).toBe(freshTrace);
    expect(partialRes.nextModalState?.hasRealTraceroute).toBe(true);
    expect(partialRes.retryError).toBe('本次重试部分失败（ping rpc warning）');

    // (f) consecutive retries: real traceroute -> error (!traceroute) -> second retry (!traceroute)
    const firstRetry = resolveModalRetryUpdate(realTracePrev, errItem, 'Tokyo', 'LA');
    expect(firstRetry.nextModalState?.hasRealTraceroute).toBe(true);
    expect(firstRetry.nextModalState?.result).toBe(realTraceResult);
    const afterFirst = firstRetry.nextModalState!;

    const secondErr = resolveModalRetryUpdate(afterFirst, errItem, 'Tokyo', 'LA');
    expect(secondErr.nextModalState?.hasRealTraceroute).toBe(true);
    expect(secondErr.nextModalState?.result).toBe(realTraceResult);

    const secondCancel = resolveModalRetryUpdate(afterFirst, canceledItem, 'Tokyo', 'LA');
    expect(secondCancel.nextModalState?.hasRealTraceroute).toBe(true);
    expect(secondCancel.nextModalState?.result).toBe(realTraceResult);

    const secondPartial = resolveModalRetryUpdate(afterFirst, stillPartial, 'Tokyo', 'LA');
    expect(secondPartial.nextModalState?.hasRealTraceroute).toBe(true);
    expect(secondPartial.nextModalState?.result).toBe(realTraceResult);

    const secondRecovered = resolveModalRetryUpdate(afterFirst, recoveredPingOnly, 'Tokyo', 'LA');
    expect(secondRecovered.closeModal).toBe(false);
    expect(secondRecovered.nextModalState?.hasRealTraceroute).toBe(true);
    expect(secondRecovered.nextModalState?.result).toBe(realTraceResult);
    expect(secondRecovered.retryError).toContain('未返回新的路由追踪结果');

    // (g) traceroute present + ping.ok === false (no top-level error / traceroute.error)
    const traceWithPingFail: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'b',
      target_ip: '2.2.2.2',
      status: 'completed',
      ping: {
        target: '2.2.2.2',
        ok: false,
        avg_rtt_ms: 0,
        min_rtt_ms: 0,
        max_rtt_ms: 0,
        loss_pct: 100,
      },
      traceroute: freshTrace,
    };
    const pingFailRes = resolveModalRetryUpdate(fallbackPrev, traceWithPingFail, 'Tokyo', 'LA');
    expect(pingFailRes.nextModalState?.hasRealTraceroute).toBe(true);
    expect(pingFailRes.nextModalState?.result).toBe(freshTrace);
    expect(pingFailRes.retryError).toBe('本次重试 Ping 失败（丢包 100%），路由追踪结果已更新');

    // (h) status === 'error' without error/ping.error but ping.ok === false matches fallback wording
    const errWithPingFail: ConnectivityJobItem = {
      source_uuid: 'a',
      target_uuid: 'b',
      target_ip: '2.2.2.2',
      status: 'error',
      ping: {
        target: '2.2.2.2',
        ok: false,
        avg_rtt_ms: 0,
        min_rtt_ms: 0,
        max_rtt_ms: 0,
        loss_pct: 100,
      },
    };
    const errPingFallback = resolveModalRetryUpdate(
      fallbackPrev,
      errWithPingFail,
      'Tokyo',
      'LA',
    );
    expect(errPingFallback.retryError).toContain('Ping 失败（丢包');
    expect(errPingFallback.nextModalState?.result.error).toContain('Ping 失败（丢包');
  });
});
