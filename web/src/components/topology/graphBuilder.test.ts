import { describe, expect, it } from 'vitest';
import type { InboundItem, TopologyGraphSnapshot, TopologyInboundItem } from '@/api/types';
import {
  applyDraftOverlay,
  autoLayoutWithDagre,
  buildTopologyFlowGraph,
  buildTraceHighlight,
} from './graphBuilder';

function makeInbound(overrides: Partial<InboundItem> & Pick<InboundItem, 'id' | 'name'>): InboundItem {
  return {
    node_uuid: '',
    source_type: 'managed',
    enabled: true,
    sort_index: 0,
    protocol: 'vless',
    core: 'xray',
    listen: '0.0.0.0',
    stack: 'dual',
    port: 443,
    transport: 'tcp',
    security: 'none',
    cert_id: null,
    flow: '',
    share_strategy: 'node',
    public_host: 'example.com',
    public_port: 443,
    firewall_allow: false,
    firewall_public: false,
    firewall_allow_nodes: [],
    firewall_allow_external_inbounds: [],
    firewall_geo_rules: [],
    firewall_linked_outbounds: [],
    max_conns_per_ip: 0,
    settings: {},
    virtual_inbounds: [],
    created_at: '',
    updated_at: '',
    ...overrides,
  };
}

function makeTopologyInbound(
  overrides: Partial<TopologyInboundItem> & Pick<TopologyInboundItem, 'id' | 'name'>,
): TopologyInboundItem {
  return {
    ...makeInbound(overrides),
    physical_user_count: 0,
    virtual_user_counts: {},
    ...overrides,
  };
}

function makeBaseSnapshot(): TopologyGraphSnapshot {
  return {
    servers: [
      {
        uuid: 'srv-relay',
        name: 'HK-Relay',
        region: 'HK',
        ipv4: '203.0.113.10',
        online: true,
        ssh_port: 22,
        ssh_whitelist_enabled: true,
        default_deny: true,
        block_ping: false,
        protection_enabled: false,
        firewall_supported: true,
        firewall_geoip_supported: true,
      },
      {
        uuid: 'srv-landing',
        name: 'JP-Landing',
        region: 'JP',
        ipv4: '198.51.100.20',
        online: true,
        ssh_port: 22,
        ssh_whitelist_enabled: true,
        default_deny: true,
        block_ping: true,
        protection_enabled: false,
        firewall_supported: true,
        firewall_geoip_supported: true,
      },
    ],
    inbounds: [
      makeTopologyInbound({
        id: 'inb-relay',
        node_uuid: 'srv-relay',
        core: 'xray',
        protocol: 'vless',
        name: 'HK-VLESS',
        port: 443,
        public_host: 'hk.example.com',
        firewall_allow: true,
        firewall_geo_rules: [{ mode: 'exclude', code: 'cn' }],
        virtual_inbounds: [{ id: 101, inbound_id: 'inb-relay', name: 'VIP-Group', created_at: '' }],
        physical_user_count: 2,
        virtual_user_counts: { '101': 1 },
        bound_group_id: 'rg-1',
        virtual_group_ids: {},
      }),
      makeTopologyInbound({
        id: 'inb-landing',
        node_uuid: 'srv-landing',
        core: 'sing-box',
        protocol: 'shadowsocks',
        name: 'JP-SS',
        port: 8443,
        public_host: 'jp.example.com',
        firewall_allow_external_inbounds: ['ext-iplc'],
      }),
    ],
    external_inbounds: [
      makeInbound({
        id: 'ext-iplc',
        source_type: 'external',
        core: 'external',
        protocol: 'vless',
        name: 'SZ-IPLC',
        port: 20001,
        public_host: 'iplc.example.com',
        settings: { egress_ips: ['192.0.2.55'] },
      }),
    ],
    manual_firewall_rules: [],
    outbounds: [
      {
        id: 'ob-ext-1',
        tag: 'warp-us',
        protocol: 'socks',
        address: '127.0.0.1',
        port: 40000,
        source_inbound_id: null,
        node_uuids: ['srv-landing'],
        settings: {},
        enabled: true,
        created_at: '',
        updated_at: '',
      },
      {
        id: 'ob-ext-2',
        tag: 'res-us',
        protocol: 'http',
        address: '198.51.100.99',
        port: 8080,
        source_inbound_id: null,
        via_outbound_id: 'ob-ext-1',
        via_outbound_tag: 'warp-us',
        node_uuids: ['srv-landing'],
        settings: {},
        enabled: true,
        created_at: '',
        updated_at: '',
      },
    ],
    route_groups: [
      {
        id: 'rg-1',
        name: 'AI 分流开关板',
        inherit_global_base: true,
        final_outbound_tag: 'direct',
        is_global_base: false,
        bindings: [{ inbound_id: 'inb-relay', virtual_inbound_id: null }],
        rules: [
          {
            id: 'rule-ai',
            name: 'OpenAI',
            priority: 10,
            enabled: true,
            domains: ['geosite:openai'],
            ips: [],
            protocols: [],
            target_outbound_tag: 'res-us',
            failover_policy: 'none',
          },
        ],
        created_at: '',
        updated_at: '',
      },
      {
        id: 'rg-2',
        name: '流媒体开关板',
        inherit_global_base: false,
        final_outbound_tag: 'direct',
        is_global_base: false,
        bindings: [],
        rules: [],
        created_at: '',
        updated_at: '',
      },
    ],
    legacy_routes: [],
    geo_catalog: {
      geosites: [],
      geoips: [
        { type: 'geoip', code: 'cn', category: 'region', description: '中国大陆' },
        { type: 'geoip', code: 'us', category: 'region', description: '美国' },
      ],
      manifest: { version: '2026.12.25' },
    },
    users: [],
    layout: {
      view_key: 'default',
      viewport: {},
      positions: {},
      ui_prefs: {},
    },
  };
}

const NOOP_CBS = {
  onDeleteEdge: () => undefined,
  onRemoveGeoIngress: () => undefined,
  onMoveRule: () => undefined,
  onDeleteRule: () => undefined,
  onDeleteGroup: () => undefined,
  onEditGroup: () => undefined,
};

describe('topology graphBuilder', () => {
  it('applies draft overlay for GeoIP firewall, relay->landing linkage, and 1:1 route replacement', () => {
    const base = makeBaseSnapshot();
    const overlaid = applyDraftOverlay(base, [
      {
        kind: 'set_inbound_firewall',
        inbound_id: 'inb-relay',
        firewall_geo_rules: [{ mode: 'include', code: 'us' }],
      },
      {
        kind: 'link_relay_to_landing',
        relay_node_uuid: 'srv-relay',
        landing_inbound_id: 'inb-landing',
        outbound_tag: 'jp-landing-out',
        firewall_auto_allow: true,
      },
      {
        kind: 'bind_route_group',
        source: { inbound_id: 'inb-relay', virtual_inbound_id: null },
        group_id: 'rg-2',
      },
    ]);

    const relayInb = overlaid.inbounds.find((i) => i.id === 'inb-relay')!;
    expect(relayInb.firewall_geo_rules).toEqual([{ mode: 'include', code: 'us' }]);
    expect(relayInb.bound_group_id).toBe('rg-2');

    // 1:1 constraint: removed from rg-1, added to rg-2
    expect(overlaid.route_groups.find((g) => g.id === 'rg-1')!.bindings).toHaveLength(0);
    expect(overlaid.route_groups.find((g) => g.id === 'rg-2')!.bindings).toHaveLength(1);

    // Landing inbound gained auto-allow linked outbound from relay server
    const landingInb = overlaid.inbounds.find((i) => i.id === 'inb-landing')!;
    expect(landingInb.firewall_allow).toBe(true);
    expect(landingInb.firewall_linked_outbounds?.[0]?.nodes[0]?.uuid).toBe('srv-relay');

    // Unlink revokes relay node from landing whitelist
    const unlinked = applyDraftOverlay(overlaid, [
      {
        kind: 'unlink_outbound_firewall',
        outbound_id: landingInb.firewall_linked_outbounds![0]!.outbound_id,
        relay_node_uuid: 'srv-relay',
      },
    ]);
    expect(unlinked.inbounds.find((i) => i.id === 'inb-landing')!.firewall_linked_outbounds).toHaveLength(0);
  });

  it('builds dynamic GeoData, external inbound, router, and via_outbound chain nodes & edges', () => {
    const base = makeBaseSnapshot();
    const { nodes, edges } = buildTopologyFlowGraph({
      snapshot: base,
      spawnedGeoIngresses: [],
      viewMode: 'all',
      trace: null,
      savedPositions: {},
      callbacks: NOOP_CBS,
    });

    const nodeIds = nodes.map((n) => n.id);
    expect(nodeIds).toContain('ingress:all');
    expect(nodeIds).toContain('ingress:geo:exclude:cn');
    expect(nodeIds).toContain('ingress:ext:ext-iplc');
    expect(nodeIds).toContain('srv:srv-relay');
    expect(nodeIds).toContain('srv:srv-landing');
    expect(nodeIds).toContain('rg:rg-1');
    expect(nodeIds).toContain('extob:ob-ext-1');
    expect(nodeIds).toContain('extob:ob-ext-2');

    const edgeIds = edges.map((e) => e.id);
    expect(edgeIds).toContain('fw:geo:exclude:cn:inb-relay');
    expect(edgeIds).toContain('fw:ext:ext-iplc:inb-landing');
    expect(edgeIds).toContain('rt:bind:inb-relay:p:rg-1');
    expect(edgeIds).toContain('rt:rule:rg-1:rule-ai');
    expect(edgeIds).toContain('chain:ob-ext-1:ob-ext-2');

    const layout = autoLayoutWithDagre(nodes, edges);
    const realNodes = nodes.filter((n) => n.type !== 'lane');
    expect(Object.keys(layout).length).toBe(realNodes.length);
    for (const pos of Object.values(layout)) {
      expect(Number.isFinite(pos.x)).toBe(true);
      expect(Number.isFinite(pos.y)).toBe(true);
    }

    const hl = buildTraceHighlight(
      'alice -> chatgpt.com',
      [
        {
          hop_index: 1,
          kind: 'inbound',
          label: 'HK-VLESS',
          status: 'ok',
          node_uuid: 'srv-relay',
          inbound_id: 'inb-relay',
        },
        {
          hop_index: 2,
          kind: 'router',
          label: 'AI 分流',
          status: 'hit',
          group_id: 'rg-1',
          route_id: 'rule-ai',
        },
        {
          hop_index: 3,
          kind: 'external',
          label: 'res-us',
          status: 'ok',
          outbound_id: 'ob-ext-2',
        },
      ],
      edges,
    );
    expect(hl.nodeIds.has('srv:srv-relay')).toBe(true);
    expect(hl.nodeIds.has('rg:rg-1')).toBe(true);
    expect(hl.nodeIds.has('extob:ob-ext-2')).toBe(true);
    expect(hl.edgeIds.has('fw:geo:exclude:cn:inb-relay')).toBe(true);
    expect(hl.edgeIds.has('rt:bind:inb-relay:p:rg-1')).toBe(true);
    expect(hl.edgeIds.has('rt:rule:rg-1:rule-ai')).toBe(true);

    // Ensure sibling inbound on the same server is NEVER highlighted during single-inbound trace
    const multiInbSnap = makeBaseSnapshot();
    multiInbSnap.inbounds[0]!.firewall_public = true;
    multiInbSnap.inbounds.push(
      makeTopologyInbound({
        id: 'inb-relay-sibling',
        node_uuid: 'srv-relay',
        name: 'TG-MTProto',
        port: 44055,
        firewall_public: true,
        firewall_allow: true,
      }),
    );
    const { edges: multiEdges } = buildTopologyFlowGraph({
      snapshot: multiInbSnap,
      spawnedGeoIngresses: [],
      viewMode: 'all',
      trace: null,
      savedPositions: {},
      callbacks: NOOP_CBS,
    });
    const singleHl = buildTraceHighlight(
      'specific virtual inbound trace',
      [
        {
          hop_index: 1,
          kind: 'inbound',
          label: 'HK-VLESS / [VIP-Group]',
          status: 'ok',
          node_uuid: 'srv-relay',
          inbound_id: 'inb-relay',
          virtual_inbound_id: 101,
        },
      ],
      multiEdges,
    );
    expect(singleHl.edgeIds.has('fw:all:inb-relay')).toBe(true);
    expect(singleHl.edgeIds.has('fw:all:inb-relay-sibling')).toBe(false);
    expect(singleHl.slotKeys.has('inb-relay::101')).toBe(true);
    expect(singleHl.slotKeys.has('inb-relay-sibling')).toBe(false);
  });
});
