import { describe, expect, it } from 'vitest';
import type { TracerouteProbeResult } from '../api/types';
import { comparePacketSizeResults } from '../pages/MonitorPage';

function makeHops(count: number) {
  return Array.from({ length: count }, (_, idx) => ({
    ttl: idx + 1,
    ip: `198.51.100.${idx + 1}`,
    rtt_ms: 10 + idx,
  }));
}

function makeResult(overrides: Partial<TracerouteProbeResult>): TracerouteProbeResult {
  return {
    target: 'sh-cm-v4.ip.zstaticcdn.com',
    reached: true,
    hops: makeHops(6),
    detected_route: 'CMIN2',
    confidence: 'high',
    protocol_used: 'icmp',
    packet_size_used: 64,
    ...overrides,
  };
}

describe('comparePacketSizeResults', () => {
  it('flags route_changed on explicit different routes including CMIN2 vs CMI', () => {
    const small = makeResult({ detected_route: 'CMIN2', confidence: 'high' });
    const large = makeResult({
      detected_route: 'CMI',
      confidence: 'high',
      packet_size_used: 1400,
    });
    const res = comparePacketSizeResults(small, large);
    expect(res.kind).toBe('route_changed');
    expect(res.message).toBe('疑似小包优化/大包绕路（小包 CMIN2 vs 大包 CMI）');
  });

  it('flags large_loss when same protocol reaches on small but not large', () => {
    const small = makeResult({ reached: true, hops: makeHops(6), protocol_used: 'icmp' });
    const large = makeResult({
      reached: false,
      hops: makeHops(5),
      protocol_used: 'icmp',
      packet_size_used: 1400,
    });
    const res = comparePacketSizeResults(small, large);
    expect(res.kind).toBe('large_loss');
    expect(res.message).toBe('疑似大包 QoS/限速丢包（小包 6 跳可达 vs 大包 5 跳未达）');
  });

  it('flags large_loss when valid hop count drops by >= 3 and labels unreachable small honestly', () => {
    const small = makeResult({ reached: false, hops: makeHops(8), protocol_used: 'icmp' });
    const large = makeResult({
      reached: false,
      hops: makeHops(5),
      protocol_used: 'icmp',
      packet_size_used: 1400,
    });
    const res = comparePacketSizeResults(small, large);
    expect(res.kind).toBe('large_loss');
    expect(res.message).toBe('疑似大包 QoS/限速丢包（小包 8 跳未达 vs 大包 5 跳未达）');
  });

  it('returns match only when both are high confidence and have identical explicit routes', () => {
    const small = makeResult({ detected_route: '9929', confidence: 'high' });
    const large = makeResult({
      detected_route: '9929',
      confidence: 'high',
      packet_size_used: 1400,
    });
    const res = comparePacketSizeResults(small, large);
    expect(res.kind).toBe('match');
    expect(res.message).toBe('大小包线路一致（9929）');
  });

  it('returns neutral instead of false large_loss when either probe failed with error (scene A)', () => {
    const small = makeResult({ reached: true, hops: makeHops(6) });
    const large = makeResult({
      reached: false,
      hops: [],
      error: 'permission denied',
      detected_route: 'UNKNOWN',
      confidence: 'none',
      packet_size_used: 1400,
    });
    const res = comparePacketSizeResults(small, large);
    expect(res.kind).toBe('neutral');
    expect(res.message).toBe('其中一次探测失败，无法判定大小包差异');

    const smallErr = makeResult({
      reached: true,
      hops: [],
      error: 'timeout',
    });
    const largeOk = makeResult({ reached: true, hops: makeHops(6), packet_size_used: 1400 });
    expect(comparePacketSizeResults(smallErr, largeOk).kind).toBe('neutral');
    expect(comparePacketSizeResults(smallErr, largeOk).message).toBe(
      '其中一次探测失败，无法判定大小包差异',
    );
  });

  it('returns neutral when small used tcp (icmp+tcp) and large used pure icmp with hop drop < 3 (scene B)', () => {
    const small = makeResult({
      reached: true,
      hops: makeHops(6),
      protocol_used: 'icmp+tcp',
      detected_route: 'CN2 GIA',
      confidence: 'high',
    });
    const large = makeResult({
      reached: false,
      hops: makeHops(5),
      protocol_used: 'icmp',
      detected_route: 'CN2 GIA',
      confidence: 'high',
      packet_size_used: 1400,
    });
    const res = comparePacketSizeResults(small, large);
    expect(res.kind).toBe('neutral');
    expect(res.message).toBe(
      '小包与大包探测协议不同（目标可能禁 ICMP Echo），仅凭可达性无法判定大包丢包',
    );
  });

  it('still flags large_loss when protocol differs but valid hops drop by >= 3', () => {
    const small = makeResult({
      reached: true,
      hops: makeHops(8),
      protocol_used: 'icmp+tcp',
    });
    const large = makeResult({
      reached: false,
      hops: makeHops(5),
      protocol_used: 'icmp',
      packet_size_used: 1400,
    });
    const res = comparePacketSizeResults(small, large);
    expect(res.kind).toBe('large_loss');
  });
});
