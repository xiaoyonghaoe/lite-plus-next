import { describe, expect, it } from 'vitest';
import {
  applyParsedOutboundToDraft,
  buildOutboundSecrets,
  buildOutboundSettings,
  EMPTY_OUTBOUND_DRAFT,
  formatProbeHttpRtt,
  formatProbeTcpRtt,
} from './outboundForm';

describe('outboundForm Domain 3 fixes', () => {
  it('preserves ss_method, reality_public_key, and dual credentials on parse-uri / from-inbound', () => {
    const ssDraft = applyParsedOutboundToDraft(EMPTY_OUTBOUND_DRAFT, {
      tag: 'us-ss',
      protocol: 'shadowsocks',
      address: '198.51.100.1',
      port: 8388,
      settings: { ss_method: '2022-blake3-aes-256-gcm' },
      secrets: { password: 'k1:k2' },
    });
    expect(ssDraft.ss_method).toBe('2022-blake3-aes-256-gcm');
    expect(ssDraft.password).toBe('k1:k2');

    const vlessDraft = applyParsedOutboundToDraft(EMPTY_OUTBOUND_DRAFT, {
      tag: 'jp-reality',
      protocol: 'vless',
      address: '198.51.100.2',
      port: 443,
      settings: {
        transport: 'ws',
        ws_path: '/ws',
        ws_host: 'cdn.example.com',
        security: 'reality',
        sni: 'www.apple.com',
        fingerprint: 'chrome',
        flow: 'xtls-rprx-vision',
        reality_public_key: 'PUBKEY123',
        reality_short_id: 'a1b2',
      },
      secrets: { uuid: '11111111-1111-4111-8111-111111111111' },
    });
    const settings = buildOutboundSettings(vlessDraft);
    expect(settings['reality_public_key']).toBe('PUBKEY123');
    expect(settings['reality_short_id']).toBe('a1b2');
    expect(settings['fingerprint']).toBe('chrome');
    expect(settings['ws_path']).toBe('/ws');
    expect(settings['reality_meta']).toBeUndefined();
    expect(buildOutboundSecrets(vlessDraft)).toEqual({
      uuid: '11111111-1111-4111-8111-111111111111',
    });
  });

  it('builds dual credentials for HTTP/SOCKS and TUIC, and keeps domain_strategy for freedom', () => {
    expect(
      buildOutboundSecrets({
        protocol: 'http',
        username: 'alice',
        uuid: '',
        password: 'pw',
      }),
    ).toEqual({ username: 'alice', password: 'pw' });

    expect(
      buildOutboundSecrets({
        protocol: 'tuic',
        username: '',
        uuid: 'u-1',
        password: 'p-1',
      }),
    ).toEqual({ uuid: 'u-1', password: 'p-1' });

    const freedomSettings = buildOutboundSettings({
      ...EMPTY_OUTBOUND_DRAFT,
      protocol: 'freedom',
      domain_strategy: 'UseIPv4',
    });
    expect(freedomSettings['domain_strategy']).toBe('UseIPv4');
  });

  it('never displays 0.0 ms when probe RTTs are null (offline, timeout, or QUIC)', () => {
    const offline = {
      node_uuid: 'n1',
      node_name: 'node-1',
      ok: false,
      tcp_rtt_ms: null,
      http_rtt_ms: null,
      egress_ip: '',
      error_category: 'agent_offline',
      error_detail: 'offline',
    };
    expect(formatProbeTcpRtt(offline)).toEqual({ text: '--', isError: false });
    expect(formatProbeHttpRtt(offline)).toBe('--');

    const timeout = { ...offline, error_category: 'tcp_timeout' };
    expect(formatProbeTcpRtt(timeout)).toEqual({ text: '超时', isError: true });
    expect(formatProbeHttpRtt(timeout)).toBe('--');

    const quicOk = {
      ...offline,
      ok: true,
      http_rtt_ms: 42.3,
      error_category: '',
      error_detail: '',
    };
    expect(formatProbeTcpRtt(quicOk)).toEqual({ text: '--', isError: false });
    expect(formatProbeHttpRtt(quicOk)).toBe('42.3 ms');
  });
});
