import dagre from '@dagrejs/dagre';
import type { Edge, Node } from '@xyflow/react';
import type {
  InboundItem,
  OutboundItem,
  RouteGroup,
  RouteTraceHop,
  TopologyGraphSnapshot,
  TopologyInboundItem,
  TopologyManualFirewallRule,
  TopologyOperation,
  TopologyServerSummary,
} from '@/api/types';

export type TopologyViewMode = 'all' | 'firewall' | 'routing';

export interface ActiveTraceHighlight {
  summary: string;
  hops: RouteTraceHop[];
  nodeIds: Set<string>;
  edgeIds: Set<string>;
  slotKeys: Set<string>;
  ruleIds: Set<string>;
}

export interface SpawnedGeoIngress {
  id: string;
  mode: 'include' | 'exclude';
  code: string;
  label: string;
}

export interface SpawnedCidrIngress {
  id: string;
  cidr: string;
  label: string;
}

export interface LaneNodeData extends Record<string, unknown> {
  index: number;
  title: string;
  width: number;
  height: number;
}

export interface IngressNodeData extends Record<string, unknown> {
  kind: 'all' | 'geo' | 'cidr' | 'external';
  title: string;
  subtitle: string;
  badge: string;
  geoCode?: string;
  geoMode?: 'include' | 'exclude';
  cidr?: string;
  externalInbound?: InboundItem;
  dimmed?: boolean;
  traceHit?: boolean;
  onRemoveCustom?: (id: string) => void;
}

export interface ServerNodeData extends Record<string, unknown> {
  server: TopologyServerSummary;
  inbounds: TopologyInboundItem[];
  manualRules: TopologyManualFirewallRule[];
  dimmed?: boolean;
  traceHit?: boolean;
  traceSlots?: string[];
  onSelectSlot?: (serverUuid: string, inboundId: string, virtualId?: number) => void;
  onHideServer?: (serverUuid: string) => void;
}

export interface RouterNodeData extends Record<string, unknown> {
  group: RouteGroup;
  hasGlobalBase: boolean;
  dimmed?: boolean;
  traceHit?: boolean;
  traceRuleIds?: string[];
  onMoveRule?: (groupId: string, index: number, dir: -1 | 1) => void;
  onDeleteRule?: (groupId: string, ruleId: string) => void;
  onDeleteGroup?: (groupId: string) => void;
  onEditGroup?: (group: RouteGroup) => void;
}

export interface ExternalOutboundNodeData extends Record<string, unknown> {
  outbound: OutboundItem;
  dimmed?: boolean;
  traceHit?: boolean;
}

export interface TopologyEdgeData extends Record<string, unknown> {
  category: 'firewall' | 'linkage' | 'routing' | 'chain' | 'failover';
  tone: 'green' | 'cyan' | 'amber' | 'blue' | 'violet' | 'pink';
  label: string;
  animated?: boolean;
  dashed?: boolean;
  dimmed?: boolean;
  traceHit?: boolean;
  bendOffset?: { dx: number; dy: number };
  meta?: Record<string, unknown>;
  onDelete?: (edgeId: string) => void;
  onChangeBend?: (edgeId: string, next: { dx: number; dy: number } | null) => void;
}

/**
 * Applies staged draft operations immutably over the server snapshot so the user sees
 * an instant live preview on the canvas before clicking Dry-Run & Apply.
 */
export function applyDraftOverlay(
  base: TopologyGraphSnapshot,
  ops: TopologyOperation[],
): TopologyGraphSnapshot {
  if (ops.length === 0) return base;

  const servers = base.servers.map((s) => ({ ...s }));
  const inbounds = base.inbounds.map((i) => ({
    ...i,
    firewall_allow_nodes: [...(i.firewall_allow_nodes ?? [])],
    firewall_allow_external_inbounds: [...(i.firewall_allow_external_inbounds ?? [])],
    firewall_geo_rules: [...(i.firewall_geo_rules ?? [])],
    firewall_linked_outbounds: [...(i.firewall_linked_outbounds ?? [])],
    virtual_group_ids: { ...(i.virtual_group_ids ?? {}) },
  }));
  let outbounds = base.outbounds.map((o) => ({ ...o, node_uuids: [...(o.node_uuids ?? [])] }));
  let routeGroups = base.route_groups.map((g) => ({
    ...g,
    bindings: [...(g.bindings ?? [])],
    rules: g.rules.map((r) => ({ ...r })),
  }));
  let manualRules = base.manual_firewall_rules.map((r) => ({ ...r }));

  const recomputeInboundAllowFlag = (inb: TopologyInboundItem) => {
    const hasLinked = (inb.firewall_linked_outbounds ?? []).some(
      (ob) => ob.enabled && ob.nodes.length > 0,
    );
    inb.firewall_allow = Boolean(
      inb.firewall_public ||
        (inb.firewall_geo_rules?.length ?? 0) > 0 ||
        (inb.firewall_allow_external_inbounds?.length ?? 0) > 0 ||
        inb.firewall_allow_nodes.length > 0 ||
        hasLinked,
    );
  };

  for (const op of ops) {
    switch (op.kind) {
      case 'set_inbound_firewall': {
        const inb = inbounds.find((x) => x.id === op.inbound_id);
        if (!inb) break;
        if (op.firewall_public !== undefined) inb.firewall_public = op.firewall_public;
        if (op.firewall_geo_rules !== undefined) inb.firewall_geo_rules = [...op.firewall_geo_rules];
        if (op.firewall_allow_external_inbounds !== undefined) {
          inb.firewall_allow_external_inbounds = [...op.firewall_allow_external_inbounds];
        }
        if (op.firewall_allow_nodes !== undefined) {
          inb.firewall_allow_nodes = [...op.firewall_allow_nodes];
        }
        recomputeInboundAllowFlag(inb);
        break;
      }
      case 'set_host_policy': {
        const srv = servers.find((s) => s.uuid === op.node_uuid);
        if (!srv) break;
        if (op.default_deny !== undefined) srv.default_deny = op.default_deny;
        if (op.block_ping !== undefined) srv.block_ping = op.block_ping;
        break;
      }
      case 'link_relay_to_landing': {
        const landing = inbounds.find((x) => x.id === op.landing_inbound_id);
        const relay = servers.find((s) => s.uuid === op.relay_node_uuid);
        if (!landing || !relay) break;
        const autoAllow = op.firewall_auto_allow !== false;
        let ob = outbounds.find((o) => o.source_inbound_id === landing.id);
        const tag = ob?.tag || op.outbound_tag || `${landing.name}-out`;
        if (!ob) {
          ob = {
            id: `draft-ob-${landing.id}`,
            tag,
            protocol: landing.protocol,
            address: servers.find((s) => s.uuid === landing.node_uuid)?.ipv4 || '',
            port: landing.port,
            source_inbound_id: landing.id,
            node_uuids: [relay.uuid],
            settings: {},
            enabled: true,
            firewall_auto_allow: autoAllow,
            created_at: '',
            updated_at: '',
          };
          outbounds = [...outbounds, ob];
        } else {
          if (!ob.node_uuids.includes(relay.uuid)) ob.node_uuids.push(relay.uuid);
          ob.firewall_auto_allow = autoAllow;
        }
        if (autoAllow) {
          const cur = landing.firewall_linked_outbounds ?? [];
          const existing = cur.find((x) => x.outbound_id === ob!.id);
          if (existing) {
            if (!existing.nodes.some((n) => n.uuid === relay.uuid)) {
              existing.nodes.push({ uuid: relay.uuid, name: relay.name, ipv4: relay.ipv4 });
            }
          } else {
            cur.push({
              outbound_id: ob.id,
              tag: ob.tag,
              enabled: true,
              nodes: [{ uuid: relay.uuid, name: relay.name, ipv4: relay.ipv4 }],
            });
          }
          landing.firewall_linked_outbounds = cur;
          recomputeInboundAllowFlag(landing);
        }
        if (op.source?.inbound_id) {
          const directGrpId = `draft-direct-${tag}`;
          let directGrp = routeGroups.find((g) => g.id === directGrpId || g.name === `直通 · ${tag}`);
          if (!directGrp) {
            directGrp = {
              id: directGrpId,
              name: `直通 · ${tag}`,
              inherit_global_base: false,
              final_outbound_tag: tag,
              is_global_base: false,
              bindings: [],
              rules: [],
              created_at: '',
              updated_at: '',
            };
            routeGroups.push(directGrp);
          }
          bindSourceOverlay(inbounds, routeGroups, op.source.inbound_id, op.source.virtual_inbound_id ?? null, directGrp.id);
        }
        break;
      }
      case 'unlink_outbound_firewall': {
        const ob = outbounds.find((o) => o.id === op.outbound_id);
        if (!ob) break;
        if (op.relay_node_uuid) {
          ob.node_uuids = ob.node_uuids.filter((u) => u !== op.relay_node_uuid);
        } else {
          ob.firewall_auto_allow = false;
        }
        const landing = inbounds.find((i) => i.id === ob.source_inbound_id);
        if (landing && landing.firewall_linked_outbounds) {
          landing.firewall_linked_outbounds = landing.firewall_linked_outbounds
            .map((lo) =>
              lo.outbound_id !== ob.id
                ? lo
                : op.relay_node_uuid
                  ? { ...lo, nodes: lo.nodes.filter((n) => n.uuid !== op.relay_node_uuid) }
                  : { ...lo, nodes: [] },
            )
            .filter((lo) => lo.nodes.length > 0);
          recomputeInboundAllowFlag(landing);
        }
        break;
      }
      case 'set_outbound_chain': {
        const ob = outbounds.find((o) => o.id === op.outbound_id);
        if (ob) {
          ob.via_outbound_id = op.via_outbound_id || undefined;
          ob.via_outbound_tag = outbounds.find((x) => x.id === op.via_outbound_id)?.tag;
        }
        break;
      }
      case 'bind_route_group': {
        if (op.source?.inbound_id) {
          bindSourceOverlay(
            inbounds,
            routeGroups,
            op.source.inbound_id,
            op.source.virtual_inbound_id ?? null,
            op.group_id || '',
          );
        }
        break;
      }
      case 'set_direct_outbound': {
        if (op.source?.inbound_id && op.target_outbound_tag) {
          const tag = op.target_outbound_tag;
          const directGrpId = `draft-direct-${tag}`;
          let directGrp = routeGroups.find((g) => g.id === directGrpId || g.name === `直通 · ${tag}`);
          if (!directGrp) {
            directGrp = {
              id: directGrpId,
              name: `直通 · ${tag}`,
              inherit_global_base: false,
              final_outbound_tag: tag,
              is_global_base: false,
              bindings: [],
              rules: [],
              created_at: '',
              updated_at: '',
            };
            routeGroups.push(directGrp);
          }
          bindSourceOverlay(inbounds, routeGroups, op.source.inbound_id, op.source.virtual_inbound_id ?? null, directGrp.id);
        }
        break;
      }
      case 'upsert_route_group': {
        if (!op.route_group) break;
        const gid = op.group_id || `draft-rg-${routeGroups.length + 1}`;
        const existing = routeGroups.find((g) => g.id === gid);
        const mappedRules = (op.route_group.rules ?? []).map((r, i) => ({
          id: r.id || `draft-rule-${gid}-${i}`,
          name: r.name,
          priority: r.priority || (i + 1) * 10,
          enabled: r.enabled !== false,
          domains: r.domains ?? [],
          ips: r.ips ?? [],
          ports: r.ports ?? '',
          network: r.network ?? '',
          protocols: r.protocols ?? [],
          sources: r.sources ?? [],
          target_outbound_tag: r.target_outbound_tag,
          failover_policy: r.failover_policy ?? 'none',
          backup_outbound_tag: r.backup_outbound_tag,
        }));
        if (existing) {
          existing.name = op.route_group.name || existing.name;
          if (op.route_group.inherit_global_base !== undefined) {
            existing.inherit_global_base = op.route_group.inherit_global_base;
          }
          if (op.route_group.final_outbound_tag) {
            existing.final_outbound_tag = op.route_group.final_outbound_tag;
          }
          if (op.route_group.rules) existing.rules = mappedRules;
        } else {
          routeGroups.push({
            id: gid,
            name: op.route_group.name,
            description: op.route_group.description,
            inherit_global_base: op.route_group.inherit_global_base !== false,
            final_outbound_tag: op.route_group.final_outbound_tag || 'direct',
            is_global_base: Boolean(op.route_group.is_global_base),
            bindings: op.route_group.bindings ?? [],
            rules: mappedRules,
            created_at: '',
            updated_at: '',
          });
        }
        break;
      }
      case 'delete_route_group': {
        routeGroups = routeGroups.filter((g) => g.id !== op.group_id);
        for (const inb of inbounds) {
          if (inb.bound_group_id === op.group_id) inb.bound_group_id = undefined;
          if (inb.virtual_group_ids) {
            for (const k of Object.keys(inb.virtual_group_ids)) {
              if (inb.virtual_group_ids[k] === op.group_id) delete inb.virtual_group_ids[k];
            }
          }
        }
        break;
      }
      case 'delete_manual_fw_rule': {
        manualRules = manualRules.filter((r) => r.id !== op.rule_id);
        break;
      }
      case 'create_manual_fw_rule': {
        if (op.node_uuid && op.port) {
          manualRules.push({
            id: `draft-fw-${manualRules.length + 1}`,
            node_uuid: op.node_uuid,
            origin: 'web',
            action: op.action ?? 'allow',
            protocol: op.protocol ?? 'tcp',
            port: op.port,
            source: op.source_cidr ?? '',
            source_kind: op.source_kind ?? (op.source_cidr ? 'cidr' : 'any'),
            source_ref: op.source_ref ?? '',
            stack: op.stack ?? 'v4',
            priority: 100,
            enabled: true,
            comment: op.comment ?? '',
          });
        }
        break;
      }
    }
  }

  return {
    ...base,
    servers,
    inbounds,
    outbounds,
    route_groups: routeGroups,
    manual_firewall_rules: manualRules,
  };
}

function bindSourceOverlay(
  inbounds: TopologyInboundItem[],
  routeGroups: RouteGroup[],
  inboundId: string,
  virtualId: number | null,
  groupId: string,
) {
  for (const g of routeGroups) {
    g.bindings = g.bindings.filter(
      (b) => !(b.inbound_id === inboundId && (b.virtual_inbound_id ?? null) === virtualId),
    );
  }
  const inb = inbounds.find((i) => i.id === inboundId);
  if (inb) {
    if (virtualId === null) {
      inb.bound_group_id = groupId || undefined;
    } else {
      if (!inb.virtual_group_ids) inb.virtual_group_ids = {};
      if (groupId) inb.virtual_group_ids[String(virtualId)] = groupId;
      else delete inb.virtual_group_ids[String(virtualId)];
    }
  }
  if (groupId) {
    const target = routeGroups.find((g) => g.id === groupId);
    if (target) {
      target.bindings.push({
        inbound_id: inboundId,
        virtual_inbound_id: virtualId,
      });
    }
  }
}

export interface BuildGraphOptions {
  snapshot: TopologyGraphSnapshot;
  spawnedGeoIngresses: SpawnedGeoIngress[];
  spawnedCidrIngresses?: SpawnedCidrIngress[];
  viewMode: TopologyViewMode;
  trace: ActiveTraceHighlight | null;
  savedPositions: Record<string, { x: number; y: number }>;
  edgeOffsets?: Record<string, { dx: number; dy: number }>;
  hiddenServerUuids?: Set<string>;
  callbacks: {
    onDeleteEdge: (edgeId: string) => void;
    onChangeEdgeBend?: (edgeId: string, next: { dx: number; dy: number } | null) => void;
    onRemoveGeoIngress: (id: string) => void;
    onHideServer?: (serverUuid: string) => void;
    onMoveRule: (groupId: string, idx: number, dir: -1 | 1) => void;
    onDeleteRule: (groupId: string, ruleId: string) => void;
    onDeleteGroup: (groupId: string) => void;
    onEditGroup: (group: RouteGroup) => void;
  };
}

export function buildTopologyFlowGraph(opts: BuildGraphOptions): {
  nodes: Node[];
  edges: Edge[];
} {
  const {
    snapshot,
    spawnedGeoIngresses,
    spawnedCidrIngresses = [],
    viewMode,
    trace,
    savedPositions,
    edgeOffsets,
    hiddenServerUuids,
    callbacks,
  } = opts;
  const nodes: Node[] = [];
  const edges: Edge[] = [];

  const geoLabelMap = new Map<string, string>();
  for (const g of snapshot.geo_catalog?.geoips ?? []) {
    geoLabelMap.set(g.code.toLowerCase(), g.description || g.code);
  }

  // Track which dynamic GeoData ingress cards are needed (either referenced by rules or spawned by user)
  const geoCards = new Map<string, SpawnedGeoIngress>();
  const ensureGeoCard = (mode: 'include' | 'exclude', code: string) => {
    const normCode = code.toLowerCase();
    const id = `ingress:geo:${mode}:${normCode}`;
    if (!geoCards.has(id)) {
      const desc = geoLabelMap.get(normCode) || normCode.toUpperCase();
      geoCards.set(id, {
        id,
        mode,
        code: normCode,
        label: mode === 'exclude' ? `排除 ${desc}` : `仅放行 ${desc}`,
      });
    }
    return id;
  };

  for (const sg of spawnedGeoIngresses) {
    geoCards.set(sg.id, sg);
  }
  for (const inb of snapshot.inbounds) {
    for (const gr of inb.firewall_geo_rules ?? []) {
      ensureGeoCard(gr.mode, gr.code);
    }
  }
  for (const mr of snapshot.manual_firewall_rules) {
    if (mr.source_kind === 'geoip' && mr.source_ref) ensureGeoCard('include', mr.source_ref);
    if (mr.source_kind === 'geoip_not' && mr.source_ref) ensureGeoCard('exclude', mr.source_ref);
  }

  // Track custom CIDR IP rule ingress cards (both spawned & persisted manual CIDR rules)
  const cidrCards = new Map<string, SpawnedCidrIngress>();
  const ensureCidrCard = (cidr: string, label?: string) => {
    const clean = cidr.trim();
    const id = `ingress:cidr:${clean}`;
    if (!cidrCards.has(id)) {
      cidrCards.set(id, {
        id,
        cidr: clean,
        label: (label || '').trim() || `IP 规则 · ${clean}`,
      });
    }
    return id;
  };
  for (const sc of spawnedCidrIngresses) {
    cidrCards.set(sc.id, sc);
  }
  for (const mr of snapshot.manual_firewall_rules) {
    if (mr.source && (mr.source_kind === 'cidr' || (!mr.source_kind && mr.source !== ''))) {
      ensureCidrCard(mr.source, mr.comment);
    }
  }

  // 1. Fixed "All Internet" Ingress Node
  const dimIngress = viewMode === 'routing';
  const allId = 'ingress:all';
  nodes.push({
    id: allId,
    type: 'ingress',
    position: savedPositions[allId] ?? { x: 40, y: 40 },
    data: {
      kind: 'all',
      title: '所有互联网',
      subtitle: '公网任意 IPv4 / IPv6 放行',
      badge: '0.0.0.0/0 · ::/0',
      dimmed: trace ? !trace.nodeIds.has(allId) : dimIngress,
      traceHit: trace?.nodeIds.has(allId) ?? false,
    } satisfies IngressNodeData,
  });

  // 2a. Custom IP / CIDR Rule Ingress Nodes
  let ingressY = 165;
  for (const cc of cidrCards.values()) {
    nodes.push({
      id: cc.id,
      type: 'ingress',
      position: savedPositions[cc.id] ?? { x: 40, y: ingressY },
      data: {
        kind: 'cidr',
        title: cc.label,
        subtitle: '按 IP / CIDR 白名单放行',
        badge: cc.cidr,
        cidr: cc.cidr,
        dimmed: trace ? !trace.nodeIds.has(cc.id) : dimIngress,
        traceHit: trace?.nodeIds.has(cc.id) ?? false,
        onRemoveCustom: callbacks.onRemoveGeoIngress,
      } satisfies IngressNodeData,
    });
    ingressY += 120;
  }

  // 2b. Legacy GeoData Ingress Nodes (only rendered if existing rules reference them)
  for (const gc of geoCards.values()) {
    nodes.push({
      id: gc.id,
      type: 'ingress',
      position: savedPositions[gc.id] ?? { x: 40, y: ingressY },
      data: {
        kind: 'geo',
        title: gc.label,
        subtitle: `按 IP 规则放行 · nftables 过滤`,
        badge: gc.mode === 'exclude' ? `!geoip:${gc.code}` : `geoip:${gc.code}`,
        geoCode: gc.code,
        geoMode: gc.mode,
        dimmed: trace ? !trace.nodeIds.has(gc.id) : dimIngress,
        traceHit: trace?.nodeIds.has(gc.id) ?? false,
        onRemoveCustom: callbacks.onRemoveGeoIngress,
      } satisfies IngressNodeData,
    });
    ingressY += 120;
  }

  // 3. External Inbounds (source_type === 'external') as Left Ingress Cards
  let extInbY = Math.max(ingressY + 20, 290);
  for (const ext of snapshot.external_inbounds) {
    const id = `ingress:ext:${ext.id}`;
    const ipCount = ext.settings?.egress_ips?.length ?? 0;
    nodes.push({
      id,
      type: 'ingress',
      position: savedPositions[id] ?? { x: 40, y: extInbY },
      data: {
        kind: 'external',
        title: ext.name,
        subtitle: `${ext.public_host}:${ext.port} · ${ext.protocol.toUpperCase()}`,
        badge: ipCount > 0 ? `external · ${ipCount} 出口IP` : 'external · 未填出口IP',
        externalInbound: ext,
        dimmed: trace ? !trace.nodeIds.has(id) : dimIngress,
        traceHit: trace?.nodeIds.has(id) ?? false,
      } satisfies IngressNodeData,
    });
    extInbY += 120;
  }

  // 4. Managed Server Nodes
  const inboundsByNode = new Map<string, TopologyInboundItem[]>();
  const inboundById = new Map<string, TopologyInboundItem>();
  for (const inb of snapshot.inbounds) {
    inboundById.set(inb.id, inb);
    const list = inboundsByNode.get(inb.node_uuid) ?? [];
    list.push(inb);
    inboundsByNode.set(inb.node_uuid, list);
  }
  const manualByNode = new Map<string, TopologyManualFirewallRule[]>();
  const cidrRuleInboundMap = new Map<string, TopologyInboundItem>();
  for (const mr of snapshot.manual_firewall_rules) {
    // If a manual CIDR allow rule targets an existing managed inbound's port, attach its wire to that inbound slot
    if (mr.source && (mr.source_kind === 'cidr' || !mr.source_kind)) {
      const matchedInb = (inboundsByNode.get(mr.node_uuid) ?? []).find(
        (i) => String(i.port) === mr.port.trim(),
      );
      if (matchedInb) {
        cidrRuleInboundMap.set(mr.id, matchedInb);
        continue;
      }
    }
    const list = manualByNode.get(mr.node_uuid) ?? [];
    list.push(mr);
    manualByNode.set(mr.node_uuid, list);
  }

  let visibleSrvIdx = 0;
  for (const srv of snapshot.servers) {
    if (hiddenServerUuids?.has(srv.uuid)) continue;
    const id = `srv:${srv.uuid}`;
    const srvInbounds = inboundsByNode.get(srv.uuid) ?? [];
    const srvManual = manualByNode.get(srv.uuid) ?? [];
    nodes.push({
      id,
      type: 'server',
      position: savedPositions[id] ?? { x: 380, y: 40 + visibleSrvIdx * 280 },
      data: {
        server: srv,
        inbounds: srvInbounds,
        manualRules: srvManual,
        dimmed: trace ? !trace.nodeIds.has(id) : false,
        traceHit: trace?.nodeIds.has(id) ?? false,
        traceSlots: trace ? Array.from(trace.slotKeys) : [],
        onHideServer: callbacks.onHideServer,
      } satisfies ServerNodeData,
    });
    visibleSrvIdx += 1;
  }

  // 5. Virtual Route Group Nodes (excluding is_global_base which is shown as inherited badge, and pure direct-pass groups)
  const hasGlobalBase = snapshot.route_groups.some((g) => g.is_global_base && g.rules.length > 0);
  const visibleGroups = snapshot.route_groups.filter((g) => !g.is_global_base);
  const pureDirectGroupIds = new Set<string>();
  for (const g of visibleGroups) {
    if (
      g.rules.length === 0 &&
      !g.inherit_global_base &&
      g.final_outbound_tag &&
      g.final_outbound_tag !== 'direct' &&
      g.final_outbound_tag !== 'block' &&
      g.name.startsWith('直通 · ')
    ) {
      pureDirectGroupIds.add(g.id);
    }
  }

  let rtrIdx = 0;
  for (const g of visibleGroups) {
    if (pureDirectGroupIds.has(g.id)) continue;
    const id = `rg:${g.id}`;
    nodes.push({
      id,
      type: 'router',
      position: savedPositions[id] ?? { x: 790, y: 60 + rtrIdx * 260 },
      data: {
        group: g,
        hasGlobalBase,
        dimmed: trace ? !trace.nodeIds.has(id) : viewMode === 'firewall',
        traceHit: trace?.nodeIds.has(id) ?? false,
        traceRuleIds: trace ? Array.from(trace.ruleIds) : [],
        onMoveRule: callbacks.onMoveRule,
        onDeleteRule: callbacks.onDeleteRule,
        onDeleteGroup: callbacks.onDeleteGroup,
        onEditGroup: callbacks.onEditGroup,
      } satisfies RouterNodeData,
    });
    rtrIdx += 1;
  }

  // 6. External Unmanaged Outbound Nodes (outbounds NOT referencing a managed source_inbound_id and not freedom)
  const outboundByTag = new Map<string, OutboundItem>();
  const outboundById = new Map<string, OutboundItem>();
  for (const ob of snapshot.outbounds) {
    outboundById.set(ob.id, ob);
    outboundByTag.set(ob.tag.toLowerCase(), ob);
  }

  const externalOutbounds = snapshot.outbounds.filter(
    (ob) => ob.protocol !== 'freedom' && (!ob.source_inbound_id || !inboundById.has(ob.source_inbound_id)),
  );
  externalOutbounds.forEach((ob, idx) => {
    const id = `extob:${ob.id}`;
    nodes.push({
      id,
      type: 'externalOutbound',
      position: savedPositions[id] ?? { x: 1180, y: 60 + idx * 150 },
      data: {
        outbound: ob,
        dimmed: trace ? !trace.nodeIds.has(id) : viewMode === 'firewall',
        traceHit: trace?.nodeIds.has(id) ?? false,
      } satisfies ExternalOutboundNodeData,
    });
  });

  // =========================================================================
  // Edges Construction (only connect nodes currently visible on canvas)
  // =========================================================================
  const visibleNodeIds = new Set(nodes.map((n) => n.id));
  const pushEdge = (
    id: string,
    source: string,
    sourceHandle: string,
    target: string,
    targetHandle: string,
    data: TopologyEdgeData,
  ) => {
    if (!visibleNodeIds.has(source) || !visibleNodeIds.has(target)) return;
    const dimmedByView =
      (viewMode === 'firewall' && (data.category === 'routing' || data.category === 'chain' || data.category === 'failover')) ||
      (viewMode === 'routing' && data.category === 'firewall');
    const isTraceHit = trace?.edgeIds.has(id) ?? false;
    edges.push({
      id,
      type: 'topology',
      source,
      sourceHandle,
      target,
      targetHandle,
      data: {
        ...data,
        dimmed: trace ? !isTraceHit : dimmedByView,
        traceHit: isTraceHit,
        bendOffset: edgeOffsets?.[id],
        onDelete: callbacks.onDeleteEdge,
        onChangeBend: callbacks.onChangeEdgeBend,
      },
    });
  };

  // A. Firewall Ingress -> Managed Inbounds
  for (const inb of snapshot.inbounds) {
    const targetNode = `srv:${inb.node_uuid}`;
    const targetHandle = `in:${inb.id}`;
    if (inb.firewall_public) {
      pushEdge(`fw:all:${inb.id}`, allId, 'out', targetNode, targetHandle, {
        category: 'firewall',
        tone: 'green',
        label: `:${inb.port} 全网放行`,
        meta: { kind: 'public', inboundId: inb.id },
      });
    }
    for (const gr of inb.firewall_geo_rules ?? []) {
      const geoNodeId = ensureGeoCard(gr.mode, gr.code);
      pushEdge(`fw:geo:${gr.mode}:${gr.code}:${inb.id}`, geoNodeId, 'out', targetNode, targetHandle, {
        category: 'firewall',
        tone: 'cyan',
        label: `:${inb.port} ${gr.mode === 'exclude' ? '!' : ''}${gr.code}`,
        meta: { kind: 'geo', inboundId: inb.id, mode: gr.mode, code: gr.code },
      });
    }
    for (const extId of inb.firewall_allow_external_inbounds ?? []) {
      const extNodeId = `ingress:ext:${extId}`;
      pushEdge(`fw:ext:${extId}:${inb.id}`, extNodeId, 'out', targetNode, targetHandle, {
        category: 'firewall',
        tone: 'amber',
        label: `:${inb.port} 外部白名单`,
        meta: { kind: 'external_inbound', inboundId: inb.id, externalInboundId: extId },
      });
    }
  }

  // B. Firewall Ingress -> Manual Host Ports & Custom CIDR Rules
  for (const mr of snapshot.manual_firewall_rules) {
    const targetNode = `srv:${mr.node_uuid}`;
    const matchedInbound = cidrRuleInboundMap.get(mr.id);
    const targetHandle = matchedInbound ? `in:${matchedInbound.id}` : `in:manual:${mr.id}`;
    if (mr.source && (mr.source_kind === 'cidr' || !mr.source_kind)) {
      const cid = ensureCidrCard(mr.source, mr.comment);
      pushEdge(`fw:cidr:${mr.id}`, cid, 'out', targetNode, targetHandle, {
        category: 'firewall',
        tone: 'cyan',
        label: `:${mr.port}/${mr.protocol} ${mr.source}`,
        meta: { kind: 'manual', ruleId: mr.id, cidr: mr.source, port: mr.port, protocol: mr.protocol },
      });
    } else if (mr.source_kind === 'geoip' && mr.source_ref) {
      const gid = ensureGeoCard('include', mr.source_ref);
      pushEdge(`fw:manual:${mr.id}`, gid, 'out', targetNode, targetHandle, {
        category: 'firewall',
        tone: 'cyan',
        label: `:${mr.port}/${mr.protocol} 仅${mr.source_ref}`,
        meta: { kind: 'manual', ruleId: mr.id },
      });
    } else if (mr.source_kind === 'geoip_not' && mr.source_ref) {
      const gid = ensureGeoCard('exclude', mr.source_ref);
      pushEdge(`fw:manual:${mr.id}`, gid, 'out', targetNode, targetHandle, {
        category: 'firewall',
        tone: 'cyan',
        label: `:${mr.port}/${mr.protocol} !${mr.source_ref}`,
        meta: { kind: 'manual', ruleId: mr.id },
      });
    } else if (!mr.source || mr.source_kind === 'any') {
      pushEdge(`fw:manual:${mr.id}`, allId, 'out', targetNode, targetHandle, {
        category: 'firewall',
        tone: 'green',
        label: `:${mr.port}/${mr.protocol} 全网`,
        meta: { kind: 'manual', ruleId: mr.id },
      });
    }
  }

  // Helper to resolve outbound target node & handle (managed landing inbound vs external outbound)
  const resolveOutboundTarget = (
    tag: string,
  ): { targetNode: string; targetHandle: string; ob?: OutboundItem; isManagedLanding: boolean } | null => {
    const ob = outboundByTag.get(tag.toLowerCase());
    if (!ob || ob.protocol === 'freedom') return null;
    if (ob.source_inbound_id) {
      const landing = inboundById.get(ob.source_inbound_id);
      if (landing) {
        return {
          targetNode: `srv:${landing.node_uuid}`,
          targetHandle: `in:${landing.id}`,
          ob,
          isManagedLanding: true,
        };
      }
    }
    return {
      targetNode: `extob:${ob.id}`,
      targetHandle: 'in',
      ob,
      isManagedLanding: false,
    };
  };

  // C. Inbound / Virtual Inbound -> RouteGroup (or Direct-Pass Target)
  for (const g of visibleGroups) {
    const isDirectPass = pureDirectGroupIds.has(g.id);
    for (const b of g.bindings) {
      const inb = inboundById.get(b.inbound_id);
      if (!inb) continue;
      const srcNode = `srv:${inb.node_uuid}`;
      const srcHandle =
        b.virtual_inbound_id != null ? `out:${inb.id}::${b.virtual_inbound_id}` : `out:${inb.id}`;

      if (isDirectPass) {
        const resolved = resolveOutboundTarget(g.final_outbound_tag);
        if (resolved) {
          pushEdge(
            `rt:direct:${inb.id}:${b.virtual_inbound_id ?? 'p'}:${resolved.ob?.id ?? g.final_outbound_tag}`,
            srcNode,
            srcHandle,
            resolved.targetNode,
            resolved.targetHandle,
            {
              category: resolved.isManagedLanding ? 'linkage' : 'routing',
              tone: 'blue',
              animated: true,
              label: resolved.isManagedLanding
                ? `专线 · ${resolved.ob?.protocol.toUpperCase()} · ${resolved.ob?.firewall_auto_allow ? '🔒自动加白' : '转发'}`
                : `专线 · ${resolved.ob?.tag}`,
              meta: {
                kind: 'direct_binding',
                source: b,
                groupId: g.id,
                outboundId: resolved.ob?.id,
                relayNodeUuid: inb.node_uuid,
              },
            },
          );
        }
        continue;
      }

      pushEdge(`rt:bind:${inb.id}:${b.virtual_inbound_id ?? 'p'}:${g.id}`, srcNode, srcHandle, `rg:${g.id}`, 'in', {
        category: 'routing',
        tone: 'violet',
        animated: true,
        label: b.virtual_inbound_name ? `[${b.virtual_inbound_name}]` : `:${inb.port}`,
        meta: { kind: 'route_group_binding', source: b, groupId: g.id },
      });
    }

    if (isDirectPass) continue;

    // D. RouteGroup Rules -> Target Outbounds (Landing Server or External Outbound) + Failover Backup
    for (const rule of g.rules) {
      if (!rule.enabled) continue;
      const resolved = resolveOutboundTarget(rule.target_outbound_tag);
      if (resolved) {
        pushEdge(
          `rt:rule:${g.id}:${rule.id}`,
          `rg:${g.id}`,
          `out:${rule.id}`,
          resolved.targetNode,
          resolved.targetHandle,
          {
            category: resolved.isManagedLanding ? 'linkage' : 'routing',
            tone: 'blue',
            animated: true,
            label: resolved.isManagedLanding
              ? `${resolved.ob?.protocol.toUpperCase()} · ${resolved.ob?.firewall_auto_allow ? '🔒自动加白' : resolved.ob?.tag}`
              : `${resolved.ob?.tag}`,
            meta: { kind: 'group_rule', groupId: g.id, ruleId: rule.id, outboundId: resolved.ob?.id },
          },
        );
      }
      if (rule.failover_policy === 'failover' && rule.backup_outbound_tag) {
        const bk = resolveOutboundTarget(rule.backup_outbound_tag);
        if (bk) {
          pushEdge(
            `rt:fo:${g.id}:${rule.id}`,
            `rg:${g.id}`,
            `out:${rule.id}`,
            bk.targetNode,
            bk.targetHandle,
            {
              category: 'failover',
              tone: 'amber',
              dashed: true,
              label: `备线 · ${rule.backup_outbound_tag}`,
              meta: { kind: 'failover', groupId: g.id, ruleId: rule.id },
            },
          );
        }
      }
    }

    // E. RouteGroup Final Fallback -> Custom Outbound
    if (g.final_outbound_tag && g.final_outbound_tag !== 'direct' && g.final_outbound_tag !== 'block') {
      const resolved = resolveOutboundTarget(g.final_outbound_tag);
      if (resolved) {
        pushEdge(`rt:final:${g.id}`, `rg:${g.id}`, 'out:final', resolved.targetNode, resolved.targetHandle, {
          category: resolved.isManagedLanding ? 'linkage' : 'routing',
          tone: 'blue',
          animated: true,
          label: `兜底 · ${g.final_outbound_tag}`,
          meta: { kind: 'group_final', groupId: g.id, outboundId: resolved.ob?.id },
        });
      }
    }
  }

  // F. Outbound Auto-Firewall Links not already represented via a RouteGroup rule edge
  const representedOutboundEdges = new Set(
    edges
      .filter((e) => e.data?.meta && typeof (e.data.meta as Record<string, unknown>).outboundId === 'string')
      .map((e) => String((e.data!.meta as Record<string, unknown>).outboundId)),
  );
  for (const ob of snapshot.outbounds) {
    if (!ob.enabled || !ob.source_inbound_id) continue;
    const landing = inboundById.get(ob.source_inbound_id);
    if (!landing) continue;
    if (representedOutboundEdges.has(ob.id)) continue;
    for (const relayUuid of ob.node_uuids) {
      if (relayUuid === landing.node_uuid) continue;
      const relayInbs = inboundsByNode.get(relayUuid) ?? [];
      const srcHandle = relayInbs[0] ? `out:${relayInbs[0].id}` : 'out:server';
      if (!relayInbs[0]) continue;
      pushEdge(
        `ob:link:${ob.id}:${relayUuid}`,
        `srv:${relayUuid}`,
        srcHandle,
        `srv:${landing.node_uuid}`,
        `in:${landing.id}`,
        {
          category: ob.firewall_auto_allow ? 'linkage' : 'routing',
          tone: 'blue',
          animated: true,
          label: `${ob.tag} · ${ob.firewall_auto_allow ? '🔒自动加白' : ob.protocol.toUpperCase()}`,
          meta: {
            kind: 'outbound_link',
            outboundId: ob.id,
            relayNodeUuid: relayUuid,
            landingInboundId: landing.id,
          },
        },
      );
    }
  }

  // G. Chained Outbound via_outbound_id Edges (External Pre-Hop -> Downstream Outbound / Managed Landing)
  for (const ob of snapshot.outbounds) {
    if (!ob.via_outbound_id) continue;
    const viaOb = outboundById.get(ob.via_outbound_id);
    if (!viaOb) continue;
    const srcNode =
      viaOb.source_inbound_id && inboundById.has(viaOb.source_inbound_id)
        ? `srv:${inboundById.get(viaOb.source_inbound_id)!.node_uuid}`
        : `extob:${viaOb.id}`;
    const srcHandle =
      viaOb.source_inbound_id && inboundById.has(viaOb.source_inbound_id)
        ? `out:${viaOb.source_inbound_id}`
        : 'out';
    const dst = resolveOutboundTarget(ob.tag);
    if (!dst || srcNode === dst.targetNode) continue;
    pushEdge(`chain:${viaOb.id}:${ob.id}`, srcNode, srcHandle, dst.targetNode, dst.targetHandle, {
      category: 'chain',
      tone: 'pink',
      animated: true,
      label: `⛓️ via_outbound (${viaOb.tag})`,
      meta: { kind: 'outbound_chain', outboundId: ob.id, viaOutboundId: viaOb.id },
    });
  }

  // Pre-compute non-interactive numbered dashed swimlane guide backdrops behind real nodes
  const laneDefs: Array<{
    id: string;
    index: number;
    title: string;
    members: Node[];
    minWidth: number;
  }> = [];

  const ingressMembers = nodes.filter((n) => n.type === 'ingress');
  const routerMembers = nodes.filter((n) => n.type === 'router');
  const extObMembers = nodes.filter((n) => n.type === 'externalOutbound');
  const serverMembers = nodes.filter((n) => n.type === 'server');

  // Identify downstream landing servers (servers receiving linkage/routing from another server or router)
  const landingServerIds = new Set<string>();
  for (const e of edges) {
    if (
      e.target.startsWith('srv:') &&
      (e.source.startsWith('srv:') || e.source.startsWith('rg:') || e.source.startsWith('extob:'))
    ) {
      landingServerIds.add(e.target);
    }
  }
  const layer1Servers = serverMembers.filter((n) => !landingServerIds.has(n.id));
  const layer2Servers = serverMembers.filter((n) => landingServerIds.has(n.id));

  if (ingressMembers.length > 0) {
    laneDefs.push({
      id: 'lane:1',
      index: 1,
      title: '流量入口 · 开通防火墙',
      members: ingressMembers,
      minWidth: 274,
    });
  }
  if (layer1Servers.length > 0) {
    laneDefs.push({
      id: 'lane:2',
      index: 2,
      title: '第1层 · 入口/中转服务器',
      members: layer1Servers,
      minWidth: 364,
    });
  }
  if (routerMembers.length > 0) {
    laneDefs.push({
      id: 'lane:3',
      index: 3,
      title: '虚拟路由分流开关板',
      members: routerMembers,
      minWidth: 368,
    });
  }
  const layer2Combined = [...layer2Servers, ...extObMembers];
  if (layer2Combined.length > 0) {
    laneDefs.push({
      id: 'lane:4',
      index: laneDefs.length + 1,
      title: '第2层 · 落地机 (自动加白) & 外部出站',
      members: layer2Combined,
      minWidth: 364,
    });
  }

  const estimateNodeBox = (n: Node): { w: number; h: number } => {
    if (n.type === 'ingress') return { w: 230, h: 86 };
    if (n.type === 'externalOutbound') return { w: 254, h: 98 };
    if (n.type === 'router') {
      const rd = n.data as RouterNodeData;
      return { w: 320, h: 112 + rd.group.rules.length * 46 };
    }
    if (n.type === 'server') {
      const sd = n.data as ServerNodeData;
      const vCount = sd.inbounds.reduce((acc, i) => acc + (i.virtual_inbounds?.length ?? 0), 0);
      return {
        w: 316,
        h:
          104 +
          sd.inbounds.length * 42 +
          vCount * 34 +
          (sd.manualRules.length > 0 ? 34 + sd.manualRules.length * 38 : 0),
      };
    }
    return { w: 280, h: 120 };
  };

  let globalMinY = Infinity;
  let globalMaxY = -Infinity;
  for (const n of nodes) {
    const box = estimateNodeBox(n);
    if (n.position.y < globalMinY) globalMinY = n.position.y;
    if (n.position.y + box.h > globalMaxY) globalMaxY = n.position.y + box.h;
  }
  const laneTop = Number.isFinite(globalMinY) ? globalMinY - 48 : 0;
  const laneHeight = Number.isFinite(globalMaxY) ? Math.max(globalMaxY - laneTop + 36, 460) : 520;

  const laneNodes: Node[] = laneDefs.map((ld, i) => {
    let minX = Infinity;
    let maxX = -Infinity;
    for (const m of ld.members) {
      const box = estimateNodeBox(m);
      if (m.position.x < minX) minX = m.position.x;
      if (m.position.x + box.w > maxX) maxX = m.position.x + box.w;
    }
    const padX = 22;
    const width = Math.max(maxX - minX + padX * 2, ld.minWidth);
    return {
      id: ld.id,
      type: 'lane',
      position: { x: Math.round(minX - padX), y: Math.round(laneTop) },
      draggable: false,
      selectable: false,
      connectable: false,
      focusable: false,
      zIndex: -10,
      style: { pointerEvents: 'none' },
      data: {
        index: i + 1,
        title: ld.title,
        width: Math.round(width),
        height: Math.round(laneHeight),
      } satisfies LaneNodeData,
    };
  });

  return { nodes: [...laneNodes, ...nodes], edges };
}

/**
 * Computes clean left-to-right hierarchical topology coordinates via Dagre for arbitrary 1/2/3/N layers.
 */
export function autoLayoutWithDagre(nodes: Node[], edges: Edge[]): Record<string, { x: number; y: number }> {
  const realNodes = nodes.filter((n) => n.type !== 'lane');
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: 'LR', nodesep: 42, ranksep: 140, marginx: 40, marginy: 56 });

  for (const n of realNodes) {
    let width = 280;
    let height = 110;
    if (n.type === 'ingress') {
      width = 234;
      height = 88;
    } else if (n.type === 'server') {
      const data = n.data as ServerNodeData;
      const vCount = data.inbounds.reduce((acc, i) => acc + (i.virtual_inbounds?.length ?? 0), 0);
      width = 320;
      height =
        106 +
        data.inbounds.length * 44 +
        vCount * 36 +
        (data.manualRules.length > 0 ? 34 + data.manualRules.length * 38 : 0);
    } else if (n.type === 'router') {
      const data = n.data as RouterNodeData;
      width = 324;
      height = 114 + data.group.rules.length * 46;
    } else if (n.type === 'externalOutbound') {
      width = 258;
      height = 100;
    }
    g.setNode(n.id, { width, height });
  }

  for (const e of edges) {
    if (g.hasNode(e.source) && g.hasNode(e.target)) {
      g.setEdge(e.source, e.target);
    }
  }

  dagre.layout(g);

  const positions: Record<string, { x: number; y: number }> = {};
  for (const n of realNodes) {
    const pos = g.node(n.id);
    if (pos) {
      positions[n.id] = {
        x: Math.round(pos.x - pos.width / 2),
        y: Math.round(pos.y - pos.height / 2),
      };
    }
  }
  return positions;
}

/**
 * Translates backend multi-hop RouteTraceHops into canvas node/edge/slot/rule highlight sets.
 * Matches edges strictly at handle level (specific inbound / virtual inbound slot) so sibling
 * inbounds on the same server are never falsely highlighted.
 */
export function buildTraceHighlight(
  summary: string,
  hops: RouteTraceHop[],
  edges: Edge[],
): ActiveTraceHighlight {
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();
  const slotKeys = new Set<string>();
  const ruleIds = new Set<string>();
  const allowedSourceHandles = new Set<string>();
  const allowedTargetHandles = new Set<string>();
  const hitOutboundIds = new Set<string>();

  for (const h of hops) {
    if (h.node_uuid) nodeIds.add(`srv:${h.node_uuid}`);
    if (h.group_id) nodeIds.add(`rg:${h.group_id}`);
    if (h.outbound_id) {
      hitOutboundIds.add(h.outbound_id);
      if (h.kind === 'external') nodeIds.add(`extob:${h.outbound_id}`);
    }
    if (h.inbound_id) {
      allowedTargetHandles.add(`in:${h.inbound_id}`);
      if (h.virtual_inbound_id != null) {
        const vKey = `${h.inbound_id}::${h.virtual_inbound_id}`;
        slotKeys.add(vKey);
        allowedSourceHandles.add(`out:${vKey}`);
      } else {
        slotKeys.add(h.inbound_id);
        allowedSourceHandles.add(`out:${h.inbound_id}`);
      }
    }
    if (h.route_id) ruleIds.add(h.route_id);
  }

  // Pass 1: Highlight ONLY the exact firewall ingress edge(s) feeding the first traced inbound
  const ingressNodesToAdd = new Set<string>();
  const firstInbound = hops.find((h) => h.kind === 'inbound')?.inbound_id;
  for (const e of edges) {
    if (e.data?.category !== 'firewall') continue;
    if (firstInbound && e.targetHandle === `in:${firstInbound}`) {
      edgeIds.add(e.id);
      ingressNodesToAdd.add(e.source);
    }
  }

  // Pass 2: Highlight ONLY routing / linkage / chain edges matching exact traced handles & rules
  for (const e of edges) {
    if (e.data?.category === 'firewall' || e.data?.category === 'failover') continue;
    if (!nodeIds.has(e.source) || !nodeIds.has(e.target)) continue;

    const meta = (e.data?.meta ?? {}) as Record<string, unknown>;
    if (e.source.startsWith('srv:') && e.sourceHandle && allowedSourceHandles.size > 0) {
      if (!allowedSourceHandles.has(e.sourceHandle)) continue;
    }
    if (e.target.startsWith('srv:') && e.targetHandle && allowedTargetHandles.size > 0) {
      if (!allowedTargetHandles.has(e.targetHandle)) continue;
    }
    if (e.source.startsWith('rg:')) {
      if (meta.ruleId && ruleIds.size > 0 && !ruleIds.has(String(meta.ruleId))) {
        continue;
      }
      if (meta.kind === 'group_final' && ruleIds.size > 0) {
        continue;
      }
    }
    if (e.data?.category === 'chain' && meta.outboundId && hitOutboundIds.size > 0) {
      if (!hitOutboundIds.has(String(meta.outboundId))) continue;
    }

    edgeIds.add(e.id);
  }

  // Merge matched firewall ingress nodes AFTER Pass 2 so sibling firewall edges never cross-match
  for (const nid of ingressNodesToAdd) {
    nodeIds.add(nid);
  }

  return { summary, hops, nodeIds, edgeIds, slotKeys, ruleIds };
}
