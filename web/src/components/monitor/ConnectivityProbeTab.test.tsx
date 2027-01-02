import { describe, expect, it } from 'vitest';
import { ApiClientError } from '../../api/client';
import type { ConnectivityJobItem } from '../../api/types';
import {
  buildMatrixModel,
  formatConnectivityApiError,
  formatMatrixCellTone,
  formatSymmetryStatus,
  isHttpUrlDomainWarning,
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
    expect(CAP_NET_RAW_GUIDANCE).toContain('CAP_NET_RAW');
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
});
