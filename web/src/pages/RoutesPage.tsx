import { useMemo, useState } from 'react';
import {
  useDeleteRouteMutation,
  useExportShadowrocketMutation,
  useGeoDataConfig,
  useInbounds,
  useOutbounds,
  useProxyUsers,
  useRefreshGeoDataMutation,
  useRouteHitTestMutation,
  useRoutes,
  useSaveGeoDataConfigMutation,
  useServers,
  useUpsertRouteMutation,
} from '../api/endpoints';
import type { GeoDataSourceConfig, RouteHitTestResult, RouteItem, RouteSourceRef } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { NumberInput } from '../components/ui/NumberInput';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { copyText } from '../lib/format';
import { BUILTIN_GEO_RULES, checkCrossCoreRouteConflict } from '../lib/routeRules';

type RouteTab = 'rules' | 'geodata' | 'tester';

interface RouteDraft {
  id?: string;
  name: string;
  priority: number;
  enabled: boolean;
  node_uuids: string[];
  sources: RouteSourceRef[];
  domainsText: string;
  ipsText: string;
  ports: string;
  network: string;
  protocols: string[];
  target_outbound_tag: string;
  failover_policy: 'none' | 'failover';
  backup_outbound_tag: string;
}

const EMPTY_ROUTE: RouteDraft = {
  name: '',
  priority: 100,
  enabled: true,
  node_uuids: [],
  sources: [],
  domainsText: '',
  ipsText: '',
  ports: '',
  network: '',
  protocols: [],
  target_outbound_tag: 'direct',
  failover_policy: 'none',
  backup_outbound_tag: '',
};

const DEFAULT_GEO: GeoDataSourceConfig = {
  repo: 'xiaoyong/geo-rules',
  branch: 'release',
  path_prefix: '',
  mirror_base_url: 'https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}',
  refresh_interval_hours: 24,
  strict_parity: true,
};

export function RoutesPage() {
  const routesQuery = useRoutes();
  const serversQuery = useServers();
  const inboundsQuery = useInbounds();
  const outboundsQuery = useOutbounds();
  const usersQuery = useProxyUsers();
  const geoQuery = useGeoDataConfig();

  const upsertRouteMutation = useUpsertRouteMutation();
  const deleteRouteMutation = useDeleteRouteMutation();
  const saveGeoMutation = useSaveGeoDataConfigMutation();
  const refreshGeoMutation = useRefreshGeoDataMutation();
  const exportShadowrocketMutation = useExportShadowrocketMutation();
  const hitTestMutation = useRouteHitTestMutation();

  const [tab, setTab] = useState<RouteTab>('rules');
  const [search, setSearch] = useState('');
  const [nodeFilter, setNodeFilter] = useState('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [draft, setDraft] = useState<RouteDraft>(EMPTY_ROUTE);

  const [geoDraft, setGeoDraft] = useState<GeoDataSourceConfig | null>(null);
  const [catalogSearch, setCatalogSearch] = useState('');

  // Hit tester state
  const [testNode, setTestNode] = useState('');
  const [testInbound, setTestInbound] = useState('');
  const [testUser, setTestUser] = useState('');
  const [testTarget, setTestTarget] = useState('ppemby.com');
  const [testPort, setTestPort] = useState(443);
  const [testNet, setTestNet] = useState<'tcp' | 'udp'>('tcp');
  const [testResult, setTestResult] = useState<RouteHitTestResult | null>(null);

  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const routes = useMemo(() => routesQuery.data ?? [], [routesQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);
  const outbounds = useMemo(() => outboundsQuery.data ?? [], [outboundsQuery.data]);
  const users = useMemo(() => usersQuery.data ?? [], [usersQuery.data]);

  const effectiveGeo = geoDraft ?? geoQuery.data ?? DEFAULT_GEO;
  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);
  const inboundLookup = useMemo(() => new Map(inbounds.map((i) => [i.id, i])), [inbounds]);

  const resolveSourceLabels = (src: RouteSourceRef): { inboundName: string; virtualName: string } => {
    const inb = inboundLookup.get(src.inbound_id);
    const inboundName = src.inbound_name || inb?.name || src.inbound_id;
    let virtualName = src.virtual_inbound_name || '';
    if (!virtualName && src.virtual_inbound_id !== null && src.virtual_inbound_id !== undefined && inb) {
      virtualName = inb.virtual_inbounds.find((v) => v.id === src.virtual_inbound_id)?.name || '';
    }
    return { inboundName, virtualName };
  };

  const filteredRoutes = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...routes]
      .sort((a, b) => a.priority - b.priority)
      .filter((r) => {
        if (nodeFilter !== 'all' && !r.node_uuids.includes(nodeFilter)) return false;
        if (!q) return true;
        return (
          r.name.toLowerCase().includes(q) ||
          r.target_outbound_tag.toLowerCase().includes(q) ||
          r.domains.some((d) => d.toLowerCase().includes(q)) ||
          r.ips.some((ip) => ip.toLowerCase().includes(q))
        );
      });
  }, [routes, search, nodeFilter]);

  const outboundLookup = useMemo(() => {
    const map = new Map<string, { tag: string; protocol: OutboundItemProto }>();
    map.set('direct', { tag: 'direct', protocol: 'direct' });
    map.set('block', { tag: 'block', protocol: 'block' });
    for (const o of outbounds) {
      map.set(o.tag, { tag: o.tag, protocol: o.protocol });
    }
    return map;
  }, [outbounds]);

  type OutboundItemProto = 'direct' | 'block' | 'freedom' | InboundProto;
  type InboundProto = NonNullable<(typeof inbounds)[number]>['protocol'];

  const crossCoreCheck = useMemo(() => {
    const sourceItems = draft.sources
      .map((src) => {
        const inb = inbounds.find((i) => i.id === src.inbound_id);
        if (!inb) return null;
        return {
          inbound_id: inb.id,
          inbound_name: src.virtual_inbound_name
            ? `${inb.name} [${src.virtual_inbound_name}]`
            : inb.name,
          core: inb.core,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    const targetOut = outboundLookup.get(draft.target_outbound_tag) ?? null;
    const backupOut =
      draft.failover_policy === 'failover' && draft.backup_outbound_tag
        ? (outboundLookup.get(draft.backup_outbound_tag) ?? null)
        : null;

    return checkCrossCoreRouteConflict(sourceItems, targetOut, backupOut);
  }, [
    draft.sources,
    draft.target_outbound_tag,
    draft.failover_policy,
    draft.backup_outbound_tag,
    inbounds,
    outboundLookup,
  ]);

  const outboundDetailMap = useMemo(
    () => new Map(outbounds.map((o) => [o.tag, o])),
    [outbounds],
  );

  const selectedTargetOutbound = outboundDetailMap.get(draft.target_outbound_tag) ?? null;

  // Nodes eligible for the chosen outbound: custom outbound's bound nodes, or all servers for direct/block.
  const eligibleServers = useMemo(() => {
    if (!selectedTargetOutbound) return servers;
    const allowed = new Set(selectedTargetOutbound.node_uuids);
    return servers.filter((s) => allowed.has(s.uuid));
  }, [servers, selectedTargetOutbound]);

  // Only show inbounds belonging to the currently selected nodes.
  const eligibleInbounds = useMemo(() => {
    if (draft.node_uuids.length === 0) return [];
    const selectedSet = new Set(draft.node_uuids);
    return inbounds.filter((i) => selectedSet.has(i.node_uuid));
  }, [inbounds, draft.node_uuids]);

  const openNewModal = (prefill?: { domain?: string; ip?: string; name?: string }) => {
    setDraft({
      ...EMPTY_ROUTE,
      name: prefill?.name ?? '',
      domainsText: prefill?.domain ?? '',
      ipsText: prefill?.ip ?? '',
      node_uuids: servers.map((s) => s.uuid),
    });
    setModalOpen(true);
  };

  const openEditModal = (r: RouteItem) => {
    const out = outboundDetailMap.get(r.target_outbound_tag ?? 'direct') ?? null;
    const allowedSet = out ? new Set(out.node_uuids) : null;
    const initialNodes =
      r.node_uuids && r.node_uuids.length > 0
        ? allowedSet
          ? r.node_uuids.filter((u) => allowedSet.has(u))
          : [...r.node_uuids]
        : out
          ? [...out.node_uuids]
          : servers.map((s) => s.uuid);
    const effectiveNodes =
      initialNodes.length > 0
        ? initialNodes
        : out
          ? [...out.node_uuids]
          : servers.map((s) => s.uuid);
    const effectiveNodeSet = new Set(effectiveNodes);
    setDraft({
      id: r.id,
      name: r.name ?? '',
      priority: r.priority,
      enabled: r.enabled,
      node_uuids: effectiveNodes,
      sources: (r.sources ?? []).filter((src) => {
        const inb = inboundLookup.get(src.inbound_id);
        return inb ? effectiveNodeSet.has(inb.node_uuid) : true;
      }),
      domainsText: (r.domains ?? []).join('\n'),
      ipsText: (r.ips ?? []).join('\n'),
      ports: r.ports ?? '',
      network: r.network ?? '',
      protocols: [...(r.protocols ?? [])],
      target_outbound_tag: r.target_outbound_tag ?? 'direct',
      failover_policy: r.failover_policy ?? 'none',
      backup_outbound_tag: r.backup_outbound_tag ?? '',
    });
    setModalOpen(true);
  };

  const toggleNode = (uuid: string) => {
    setDraft((prev) => {
      const nextNodes = prev.node_uuids.includes(uuid)
        ? prev.node_uuids.filter((u) => u !== uuid)
        : [...prev.node_uuids, uuid];
      const nextSet = new Set(nextNodes);
      return {
        ...prev,
        node_uuids: nextNodes,
        sources: prev.sources.filter((src) => {
          const inb = inboundLookup.get(src.inbound_id);
          return inb ? nextSet.has(inb.node_uuid) : true;
        }),
      };
    });
  };

  const toggleSource = (ref: RouteSourceRef) => {
    setDraft((prev) => {
      const exists = prev.sources.some(
        (s) => s.inbound_id === ref.inbound_id && s.virtual_inbound_id === ref.virtual_inbound_id,
      );
      return {
        ...prev,
        sources: exists
          ? prev.sources.filter(
              (s) =>
                !(
                  s.inbound_id === ref.inbound_id &&
                  s.virtual_inbound_id === ref.virtual_inbound_id
                ),
            )
          : [...prev.sources, ref],
      };
    });
  };

  const handleSaveRoute = async () => {
    if (crossCoreCheck.hasConflict) {
      setErrorState(new Error(crossCoreCheck.message));
      return;
    }
    if (draft.node_uuids.length === 0) {
      setErrorState(new Error('请至少选择一个生效节点'));
      return;
    }
    setErrorState(null);
    setNotice(null);
    try {
      await upsertRouteMutation.mutateAsync({
        id: draft.id,
        name: (draft.name ?? '').trim() || `规则 #${draft.priority}`,
        priority: draft.priority,
        enabled: draft.enabled,
        node_uuids: draft.node_uuids,
        sources: draft.sources,
        domains: draft.domainsText
          .split(/[\n,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        ips: draft.ipsText
          .split(/[\n,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        ports: (draft.ports ?? '').trim(),
        network: draft.network,
        protocols: draft.protocols,
        target_outbound_tag: draft.target_outbound_tag,
        failover_policy: draft.failover_policy,
        backup_outbound_tag: draft.failover_policy === 'failover' ? draft.backup_outbound_tag : '',
      });
      setModalOpen(false);
      setNotice('路由规则已保存并触发关联节点配置下发');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveGeo = async () => {
    setErrorState(null);
    try {
      await saveGeoMutation.mutateAsync({ ...effectiveGeo, strict_parity: true });
      setGeoDraft(null);
      setNotice('GeoData 规则源配置已保存 (strict_parity: true)');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRefreshGeo = async () => {
    setErrorState(null);
    try {
      const res = await refreshGeoMutation.mutateAsync();
      setGeoDraft(null);
      setNotice(`GeoData manifest 检查完成${res.tag ? `：当前版本 ${res.tag}` : ''}`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleExportShadowrocketList = async () => {
    setErrorState(null);
    try {
      const text = await exportShadowrocketMutation.mutateAsync('ruleset');
      const lineCount = text
        .split('\n')
        .filter((l) => l.trim().length > 0 && !l.trim().startsWith('#')).length;
      const ok = await copyText(text);
      if (ok) {
        setNotice(`已从后端导出并复制 ✓ Shadowrocket 规则清单（共 ${lineCount} 条 RULE-SET）`);
      } else {
        setNotice(`已导出 Shadowrocket 规则清单（共 ${lineCount} 条，剪贴板受限）`);
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRunHitTest = async (overrideTarget?: string) => {
    const tgt = (overrideTarget ?? testTarget).trim();
    if (!tgt) return;
    if (overrideTarget) setTestTarget(overrideTarget);
    setErrorState(null);
    try {
      const nodeId = testNode || servers[0]?.uuid || '';
      let inbId = inbounds[0]?.id || '';
      let virtualInboundId: number | null | undefined = undefined;
      if (testInbound) {
        const [parsedInb, parsedVid] = testInbound.split('::');
        inbId = parsedInb || '';
        if (parsedVid) {
          const vidNum = Number(parsedVid);
          if (Number.isFinite(vidNum)) {
            virtualInboundId = vidNum;
          }
        }
      }
      const res = await hitTestMutation.mutateAsync({
        node_uuid: nodeId,
        inbound_id: inbId,
        ...(virtualInboundId !== undefined ? { virtual_inbound_id: virtualInboundId } : {}),
        user_id: testUser || undefined,
        target: tgt,
        port: testPort,
        network: testNet,
      });
      setTestResult(res);
    } catch (err) {
      setErrorState(err);
    }
  };

  const filteredGeoCatalog = useMemo(() => {
    const sourceCatalog =
      effectiveGeo.catalog && effectiveGeo.catalog.length > 0
        ? effectiveGeo.catalog
        : BUILTIN_GEO_RULES;
    const q = catalogSearch.trim().toLowerCase();
    if (!q) return sourceCatalog;
    return sourceCatalog.filter(
      (g) =>
        g.code.toLowerCase().includes(q) ||
        g.label.toLowerCase().includes(q) ||
        g.category.toLowerCase().includes(q),
    );
  }, [catalogSearch, effectiveGeo.catalog]);

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'rules', label: '路由规则', badge: String(routes.length) },
          { key: 'geodata', label: 'GeoData 规则源' },
          { key: 'tester', label: '路由命中测试' },
        ]}
        active={tab}
        onChange={setTab}
      />

      <FeedbackBanner
        error={errorState || routesQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Route Rules */}
      {tab === 'rules' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">
                路由规则列表（按 Priority 升序匹配 · 支持虚拟入站指定落地）
              </h2>
              <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
                同一条规则内非空条件为 AND 关系；保存时自动校验多节点出站覆盖与双内核跨内核拨号兼容性
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索备注 / 域名 / 出站..."
                className="w-44 px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
              />
              <select
                value={nodeFilter}
                onChange={(e) => setNodeFilter(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="all">全部节点</option>
                {servers.map((s) => (
                  <option key={s.uuid} value={s.uuid}>
                    {s.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => openNewModal()}
                className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition"
              >
                + 新建路由规则
              </button>
            </div>
          </div>

          {routesQuery.isLoading ? (
            <LoadingBar text="正在加载路由规则..." />
          ) : filteredRoutes.length === 0 ? (
            <EmptyState
              title="暂无匹配的路由规则"
              description="未命中规则的流量默认走 direct；点击「+ 新建路由规则」或前往「GeoData 规则源」点击内置规则快速创建"
            />
          ) : (
            <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[820px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-3 px-4 font-medium w-16">优先级</th>
                      <th className="py-3 px-4 font-medium w-16">状态</th>
                      <th className="py-3 px-4 font-medium">规则备注 &amp; 适用节点 / 虚拟入站</th>
                      <th className="py-3 px-4 font-medium">匹配条件（AND 组合）</th>
                      <th className="py-3 px-4 font-medium">目标出站 / 故障备用</th>
                      <th className="py-3 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {filteredRoutes.map((r) => (
                      <tr
                        key={r.id}
                        className={`hover:bg-[var(--content)] transition ${r.enabled ? '' : 'opacity-55'}`}
                      >
                        <td className="py-3 px-4 font-mono tabular-nums text-[var(--muted-foreground)]">
                          #{r.priority}
                        </td>
                        <td className="py-3 px-4">
                          <Switch
                            checked={r.enabled}
                            onChange={(next) =>
                              upsertRouteMutation.mutate(
                                { ...r, enabled: next },
                                { onError: (err) => setErrorState(err) },
                              )
                            }
                            ariaLabel={`切换路由 ${r.name}`}
                          />
                        </td>
                        <td className="py-3 px-4">
                          <div className="font-medium">{r.name}</div>
                          {r.sources.length > 0 ? (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {r.sources.map((src, i) => {
                                const resolved = resolveSourceLabels(src);
                                return (
                                  <span
                                    key={`${src.inbound_id}-${src.virtual_inbound_id ?? 'p'}-${i}`}
                                    className="px-1.5 py-0.5 rounded pill-primary text-[11px]"
                                  >
                                    {resolved.inboundName}
                                    {resolved.virtualName ? ` [${resolved.virtualName}]` : ''}
                                  </span>
                                );
                              })}
                            </div>
                          ) : (
                            <div className="mt-0.5 text-[11px] text-[var(--muted-foreground)]">
                              全部入站 · 节点：
                              {r.node_uuids.map((uid) => serverNameMap.get(uid) || uid).join(', ') ||
                                '全部'}
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex flex-wrap gap-1">
                            {r.domains.length > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-[var(--content)] border border-[var(--border)] font-mono">
                                domain: {r.domains.join(', ')}
                              </span>
                            )}
                            {r.ips.length > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-[var(--content)] border border-[var(--border)] font-mono">
                                ip: {r.ips.join(', ')}
                              </span>
                            )}
                            {r.ports && (
                              <span className="px-1.5 py-0.5 rounded bg-[var(--content)] border border-[var(--border)] font-mono">
                                port: {r.ports}
                              </span>
                            )}
                            {r.network && (
                              <span className="px-1.5 py-0.5 rounded bg-[var(--content)] border border-[var(--border)] font-mono">
                                net: {r.network}
                              </span>
                            )}
                            {r.protocols.length > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-[var(--content)] border border-[var(--border)] font-mono">
                                proto: {r.protocols.join(', ')}
                              </span>
                            )}
                            {r.domains.length === 0 &&
                              r.ips.length === 0 &&
                              !r.ports &&
                              !r.network &&
                              r.protocols.length === 0 && (
                                <span className="text-[var(--muted-foreground)]">
                                  匹配所选入站全部流量
                                </span>
                              )}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <Pill
                            variant={
                              r.target_outbound_tag === 'block'
                                ? 'error'
                                : r.target_outbound_tag === 'direct'
                                  ? 'success'
                                  : 'primary'
                            }
                          >
                            {r.target_outbound_tag}
                          </Pill>
                          {r.failover_policy === 'failover' && r.backup_outbound_tag && (
                            <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                              备用：{r.backup_outbound_tag}
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                          <button
                            type="button"
                            onClick={() => openEditModal(r)}
                            className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                          >
                            编辑
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              if (window.confirm(`确认删除路由规则「${r.name}」？`)) {
                                deleteRouteMutation.mutate(r.id, {
                                  onSuccess: () => setNotice(`路由规则「${r.name}」已删除`),
                                  onError: (err) => setErrorState(err),
                                });
                              }
                            }}
                            className="px-2 py-1 rounded-md border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
                          >
                            删除
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Bottom 3-Item Guardrail Strip (1:1 Prototype L740-744) */}
          <div className="px-4 py-2.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted-foreground)]">
            <span>
              🔀 <strong>默认兜底</strong>：未命中上方任何规则的流量自动走{' '}
              <code className="font-mono">direct</code>（直连）
            </span>
            <span>
              🛡️ <strong>跨内核强校验</strong>：<code className="font-mono">Xray</code> 源入站禁止路由至{' '}
              <code className="font-mono">AnyTLS / HY2 / TUIC</code> 出站
            </span>
            <span>
              📦 <strong>规则集来源</strong>：直接引用「GeoData 规则源」中的{' '}
              <code className="font-mono">geosite:*</code> / <code className="font-mono">geoip:*</code>
            </span>
          </div>
        </div>
      )}

      {/* TAB 2: GeoData Source Config & Built-in Catalog */}
      {tab === 'geodata' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-7 p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold">GeoData 单一规则源配置（geo-rules）</h3>
                  <p className="text-[var(--muted-foreground)] mt-0.5">
                    面板每 30 分钟检测 <code className="font-mono">manifest.json</code> 变更并扇出推送至各节点（带 SHA256 严格校验）
                  </p>
                </div>
                <span className="px-2.5 py-0.5 rounded-full pill-success">strict_parity: true</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">GitHub 仓库（owner/repo）</span>
                  <input
                    type="text"
                    value={effectiveGeo.repo}
                    onChange={(e) => setGeoDraft({ ...effectiveGeo, repo: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">发布分支（branch）</span>
                  <input
                    type="text"
                    value={effectiveGeo.branch}
                    onChange={(e) => setGeoDraft({ ...effectiveGeo, branch: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">路径前缀（path_prefix，可选）</span>
                  <input
                    type="text"
                    value={effectiveGeo.path_prefix}
                    onChange={(e) => setGeoDraft({ ...effectiveGeo, path_prefix: e.target.value })}
                    placeholder="留空表示仓库根目录"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">定时检查周期（小时，0=仅手动）</span>
                  <NumberInput
                    min={0}
                    max={720}
                    value={effectiveGeo.refresh_interval_hours}
                    onChange={(v) =>
                      setGeoDraft({
                        ...effectiveGeo,
                        refresh_interval_hours: v,
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] tabular-nums text-[var(--foreground)]"
                  />
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <span className="text-[var(--muted-foreground)] flex flex-wrap items-center justify-between gap-2">
                    <span>下载镜像模板（mirror_base_url）</span>
                    <span className="flex items-center gap-1.5 text-[11px]">
                      <button
                        type="button"
                        onClick={() =>
                          setGeoDraft({
                            ...effectiveGeo,
                            mirror_base_url: 'https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}',
                          })
                        }
                        className="text-[var(--primary)] hover:underline"
                      >
                        jsDelivr CDN
                      </button>
                      <span className="text-[var(--border)]">|</span>
                      <button
                        type="button"
                        onClick={() =>
                          setGeoDraft({
                            ...effectiveGeo,
                            mirror_base_url: 'https://raw.githubusercontent.com/{repo}/{branch}/{path}',
                          })
                        }
                        className="text-[var(--primary)] hover:underline"
                      >
                        GitHub Raw
                      </button>
                      <span className="text-[var(--border)]">|</span>
                      <button
                        type="button"
                        onClick={() =>
                          setGeoDraft({
                            ...effectiveGeo,
                            mirror_base_url:
                              'https://ghproxy.net/https://raw.githubusercontent.com/{repo}/{branch}/{path}',
                          })
                        }
                        className="text-[var(--primary)] hover:underline"
                      >
                        自定义反代
                      </button>
                    </span>
                  </span>
                  <input
                    type="text"
                    value={effectiveGeo.mirror_base_url}
                    onChange={(e) =>
                      setGeoDraft({ ...effectiveGeo, mirror_base_url: e.target.value })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    支持占位符 <code className="font-mono">{'{repo}'}</code> /{' '}
                    <code className="font-mono">{'{branch}'}</code> /{' '}
                    <code className="font-mono">{'{path}'}</code>
                    ，自动同时供主控、Agent 与客户端订阅使用
                  </div>
                </label>
              </div>
              <div className="pt-3 border-t border-[var(--card-border)] flex flex-wrap items-center justify-between gap-2">
                <span className="text-[var(--muted-foreground)]">
                  {effectiveGeo.last_checked_at
                    ? `上次检查：${effectiveGeo.last_checked_at}`
                    : '保存后将按周期检查 manifest.json 变更'}
                </span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={refreshGeoMutation.isPending}
                    onClick={() => void handleRefreshGeo()}
                    className="px-3 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium hover:opacity-85 disabled:opacity-50"
                  >
                    🔄 立即检查更新
                  </button>
                  <button
                    type="button"
                    disabled={saveGeoMutation.isPending}
                    onClick={() => void handleSaveGeo()}
                    className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
                  >
                    保存规则源
                  </button>
                </div>
              </div>
            </div>

            <div className="lg:col-span-5 p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold">当前规则快照 &amp; 四端产物</h3>
                <div className="flex items-center gap-1.5">
                  {effectiveGeo.last_sha256 && (
                    <span className="text-[10px] font-mono text-[var(--muted-foreground)]">
                      sha256:{effectiveGeo.last_sha256.slice(0, 8)}
                    </span>
                  )}
                  <span className="px-2 py-0.5 rounded-md pill-primary font-mono">
                    {effectiveGeo.last_tag || '待同步'}
                  </span>
                </div>
              </div>
              <div className="space-y-2">
                <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">sing-box 二进制规则集</div>
                    <div className="font-mono text-[11px] text-[var(--muted-foreground)]">
                      srs/{'{geosite,geoip}'}/*.srs
                    </div>
                  </div>
                  <Pill variant="success">SHA256 严格校验</Pill>
                </div>
                <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">Xray GeoData 数据文件</div>
                    <div className="font-mono text-[11px] text-[var(--muted-foreground)]">
                      dat/geosite.dat · geoip.dat
                    </div>
                  </div>
                  <Pill variant="success">SHA256 一致</Pill>
                </div>
                <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">MaxMind Country.mmdb</div>
                    <div className="font-mono text-[11px] text-[var(--muted-foreground)]">
                      含 PRIVATE + ISO 国家码
                    </div>
                  </div>
                  <Pill variant="success">Mihomo / 订阅共用</Pill>
                </div>
                <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">Shadowrocket 规则清单</div>
                    <div className="font-mono text-[11px] text-[var(--muted-foreground)]">
                      shadowrocket/*.list · domainset
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={exportShadowrocketMutation.isPending}
                    onClick={() => void handleExportShadowrocketList()}
                    className="px-2 py-1 rounded border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)] text-[var(--primary)] disabled:opacity-50"
                  >
                    {exportShadowrocketMutation.isPending ? '导出中...' : '导出并复制清单'}
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold">可用规则集浏览器（点击标签快速新建路由规则）</h3>
                <p className="text-[var(--muted-foreground)] mt-0.5">
                  来自当前 <code className="font-mono">manifest.json</code> · 23 个 Geosite + 4 个 GeoIP 权威规则集
                </p>
              </div>
              <input
                type="text"
                value={catalogSearch}
                onChange={(e) => setCatalogSearch(e.target.value)}
                placeholder="筛选规则名（如 openai / cn / private）..."
                className="w-52 px-3 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              {filteredGeoCatalog.map((item) => {
                const token = `${item.kind}:${item.code}`;
                return (
                  <button
                    key={token}
                    type="button"
                    onClick={() => {
                      setTab('rules');
                      openNewModal({
                        name: `${item.label} 分流`,
                        domain: item.kind === 'geosite' ? token : '',
                        ip: item.kind === 'geoip' ? token : '',
                      });
                    }}
                    className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)] transition text-left flex items-center gap-2"
                  >
                    <Pill variant={item.kind === 'geosite' ? 'primary' : 'warning'}>{token}</Pill>
                    <span className="text-[var(--muted-foreground)]">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: .srs Route Hit Tester (Clean sm:grid-cols-3 with bg-[var(--background)] inputs) */}
      {tab === 'tester' && (
        <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-4">
          <div>
            <h2 className="text-sm font-semibold">
              路由命中测试器（内置 .srs 二进制求值器 + 目标节点模拟）
            </h2>
            <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
              支持按源入站与用户授权联合校验，展示逐条规则命中轨迹
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">目标节点</span>
              <select
                value={testNode}
                onChange={(e) => setTestNode(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="">自动首节点</option>
                {servers.map((s) => (
                  <option key={s.uuid} value={s.uuid}>
                    {s.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">源入站 / 虚拟入站</span>
              <select
                value={testInbound}
                onChange={(e) => setTestInbound(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="">自动首入站</option>
                {inbounds.flatMap((i) => [
                  <option key={i.id} value={i.id}>
                    {i.name} ({i.core})
                  </option>,
                  ...i.virtual_inbounds.map((v) => (
                    <option key={`${i.id}::${v.id}`} value={`${i.id}::${v.id}`}>
                      {i.name} [{v.name}] ({i.core})
                    </option>
                  )),
                ])}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">检查用户（可选）</span>
              <select
                value={testUser}
                onChange={(e) => setTestUser(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="">不限用户</option>
                {users.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.username}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">测试目标域名 / IP</span>
              <input
                type="text"
                value={testTarget}
                onChange={(e) => setTestTarget(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)] font-mono"
              />
            </label>
            <div className="grid grid-cols-2 gap-2">
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">目标端口</span>
                <NumberInput
                  min={1}
                  max={65535}
                  value={testPort}
                  onChange={(v) => setTestPort(v)}
                  className="w-full px-2.5 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)] font-mono tabular-nums"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted-foreground)]">协议</span>
                <select
                  value={testNet}
                  onChange={(e) => setTestNet(e.target.value as 'tcp' | 'udp')}
                  className="w-full px-2.5 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                >
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </label>
            </div>
            <div className="flex items-end">
              <button
                type="button"
                disabled={hitTestMutation.isPending}
                onClick={() => void handleRunHitTest()}
                className="w-full py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
              >
                {hitTestMutation.isPending ? '测试中...' : '执行路由测试'}
              </button>
            </div>
          </div>

          <div className="flex flex-wrap gap-1.5 text-xs">
            <span className="text-[var(--muted-foreground)] py-1">快捷目标：</span>
            {['ppemby.com', 'api.openai.com', 'baidu.com', 'bybit.com', '192.168.1.1'].map(
              (chip) => (
                <button
                  key={chip}
                  type="button"
                  onClick={() => void handleRunHitTest(chip)}
                  className="px-2 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)] font-mono"
                >
                  {chip}
                </button>
              ),
            )}
          </div>

          {testResult && (
            <div className="p-3.5 rounded-lg bg-[var(--content)] border border-[var(--border)] space-y-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-[var(--muted-foreground)]">最终出站：</span>
                  <Pill variant="success">{testResult.final_outbound}</Pill>
                  {testResult.matched_rule_name && (
                    <span className="text-[var(--muted-foreground)]">
                      命中规则：<strong>{testResult.matched_rule_name}</strong>
                    </span>
                  )}
                </div>
                {testResult.user_authorized !== null && (
                  <Pill variant={testResult.user_authorized ? 'success' : 'error'}>
                    {testResult.user_authorized ? '用户已授权' : '用户未授权该入站'}
                  </Pill>
                )}
              </div>
              {testResult.dns_ips.length > 0 && (
                <div className="text-[11px] font-mono text-[var(--muted-foreground)]">
                  DNS 解析：{testResult.dns_ips.join(', ')}
                </div>
              )}
              {testResult.warnings.map((w, idx) => (
                <div key={idx} className="p-2 rounded-lg soft-warning-box text-[11px]">
                  ⚠️ {w}
                </div>
              ))}
              <div className="divide-y divide-[var(--card-border)] rounded-lg border border-[var(--border)] bg-[var(--card)]">
                {testResult.trace.map((step) => (
                  <div key={step.rule_id} className="px-3 py-2 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[var(--muted-foreground)]">
                        P{step.priority}
                      </span>
                      <span className="font-medium">{step.rule_name}</span>
                      <span className="text-[var(--muted-foreground)]">{step.reason}</span>
                    </div>
                    <Pill variant={step.matched ? 'success' : 'muted'}>
                      {step.matched ? 'HIT' : 'SKIP'}
                    </Pill>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Route Rule Modal (.modal-lg) */}
      <Modal
        open={modalOpen}
        size="lg"
        title={draft.id ? `编辑路由规则 · ${draft.name}` : '新建路由规则'}
        subtitle="实时校验双内核跨内核拨号冲突（Xray 源入站禁止路由到 AnyTLS / Hysteria2 / TUIC 出站）"
        onClose={() => setModalOpen(false)}
        footer={
          <div className="w-full flex items-center justify-end gap-2 text-xs">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={upsertRouteMutation.isPending || crossCoreCheck.hasConflict}
              onClick={() => void handleSaveRoute()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              {upsertRouteMutation.isPending ? '保存中...' : '保存路由规则'}
            </button>
          </div>
        }
      >
        {crossCoreCheck.hasConflict && (
          <div className="p-3 rounded-xl border border-[var(--error)] bg-[color-mix(in_srgb,var(--error)_8%,var(--card))] text-[var(--error)] space-y-1">
            <div className="font-semibold">⛔ {crossCoreCheck.message}</div>
            <div className="text-[11px]">{crossCoreCheck.suggestion}</div>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <label className="space-y-1 sm:col-span-2">
            <span className="text-[var(--muted-foreground)]">规则备注 *</span>
            <input
              type="text"
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              placeholder="例如 芝加哥家宽分流 AI"
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">优先级（越小越先）</span>
            <NumberInput
              min={0}
              value={draft.priority}
              onChange={(v) => setDraft({ ...draft, priority: v })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">目标出站 *</span>
            <select
              value={draft.target_outbound_tag}
              onChange={(e) => {
                const nextTag = e.target.value;
                const nextOut = outboundDetailMap.get(nextTag) ?? null;
                setDraft((prev) => {
                  const nextNodes = nextOut
                    ? [...nextOut.node_uuids]
                    : prev.node_uuids.length > 0
                      ? prev.node_uuids
                      : servers.map((s) => s.uuid);
                  const allowed = new Set(nextNodes);
                  return {
                    ...prev,
                    target_outbound_tag: nextTag,
                    node_uuids: nextNodes,
                    sources: prev.sources.filter((src) => {
                      const inb = inboundLookup.get(src.inbound_id);
                      return inb ? allowed.has(inb.node_uuid) : true;
                    }),
                  };
                });
              }}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="direct">direct (内置直连)</option>
              <option value="block">block (内置拦截)</option>
              {outbounds.map((o) => (
                <option key={o.id} value={o.tag}>
                  {o.tag} ({o.protocol})
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">故障备用策略</span>
            <select
              value={draft.failover_policy}
              onChange={(e) => {
                const next = e.target.value as 'none' | 'failover';
                setDraft((prev) => ({
                  ...prev,
                  failover_policy: next,
                  backup_outbound_tag:
                    next === 'failover' ? prev.backup_outbound_tag || 'direct' : '',
                }));
              }}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="none">无备用</option>
              <option value="failover">failover (主出站异常切备用)</option>
            </select>
          </label>
          {draft.failover_policy === 'failover' && (
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">备用出站</span>
              <select
                value={draft.backup_outbound_tag}
                onChange={(e) => setDraft({ ...draft, backup_outbound_tag: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="direct">direct</option>
                {outbounds.map((o) => (
                  <option key={o.id} value={o.tag}>
                    {o.tag} ({o.protocol})
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>

        {/* Step 2: Select Nodes (filtered to nodes bound to the selected outbound) */}
        <div className="p-3 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold">
              选择生效节点 *
              {selectedTargetOutbound && (
                <span className="ml-1.5 font-normal text-[11px] text-[var(--muted-foreground)]">
                  （仅显示已绑定出站「{selectedTargetOutbound.tag}」的节点）
                </span>
              )}
            </span>
            <span className="text-[11px] text-[var(--muted-foreground)] tabular-nums">
              已选 {draft.node_uuids.length} / {eligibleServers.length} 台
            </span>
          </div>
          {eligibleServers.length === 0 ? (
            <div className="text-[11px] text-[var(--warning)]">
              当前出站尚未绑定任何服务器，请先前往「出站管理」绑定节点。
            </div>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {eligibleServers.map((s) => {
                const checked = draft.node_uuids.includes(s.uuid);
                return (
                  <button
                    key={s.uuid}
                    type="button"
                    onClick={() => toggleNode(s.uuid)}
                    className={`px-2.5 py-1 rounded-lg border text-[11px] transition ${
                      checked
                        ? 'pill-primary font-medium'
                        : 'border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]'
                    }`}
                  >
                    {checked ? '✓ ' : '+ '}
                    {s.name}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Step 3: Source Inbounds / Virtual Inbounds (filtered to selected nodes) */}
        <div className="p-3 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold">
              匹配源入站 / 虚拟入站（留空匹配已选节点的全部入站）
            </span>
            <span className="text-[11px] text-[var(--muted-foreground)] tabular-nums">
              可选 {eligibleInbounds.length} 个入站
            </span>
          </div>
          {draft.node_uuids.length === 0 ? (
            <div className="text-[11px] text-[var(--muted-foreground)]">
              请先在上方选择至少一台节点，下方将自动展示对应节点的入站。
            </div>
          ) : eligibleInbounds.length === 0 ? (
            <div className="text-[11px] text-[var(--muted-foreground)]">
              已选节点暂无入站配置（留空仍可匹配该节点后续新增入站）。
            </div>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {eligibleInbounds.map((inb) => {
              const physChecked = draft.sources.some(
                (s) => s.inbound_id === inb.id && s.virtual_inbound_id === null,
              );
              return (
                <div key={inb.id} className="contents">
                  <button
                    type="button"
                    onClick={() =>
                      toggleSource({
                        inbound_id: inb.id,
                        inbound_name: inb.name,
                        virtual_inbound_id: null,
                        core: inb.core,
                      })
                    }
                    className={`px-2.5 py-1 rounded-lg border text-[11px] ${
                      physChecked
                        ? 'pill-primary font-medium'
                        : 'border-[var(--border)] bg-[var(--card)]'
                    }`}
                  >
                    {draft.node_uuids.length > 1 && (
                      <span className="opacity-70 mr-1">
                        {serverNameMap.get(inb.node_uuid) || ''} ·
                      </span>
                    )}
                    {inb.name} ({inb.core})
                  </button>
                  {inb.virtual_inbounds.map((v) => {
                    const vChecked = draft.sources.some(
                      (s) => s.inbound_id === inb.id && s.virtual_inbound_id === v.id,
                    );
                    return (
                      <button
                        key={`${inb.id}-v${v.id}`}
                        type="button"
                        onClick={() =>
                          toggleSource({
                            inbound_id: inb.id,
                            inbound_name: inb.name,
                            virtual_inbound_id: v.id,
                            virtual_inbound_name: v.name,
                            core: inb.core,
                          })
                        }
                        className={`px-2.5 py-1 rounded-lg border text-[11px] ${
                          vChecked
                            ? 'pill-primary font-medium'
                            : 'border-[var(--border)] bg-[var(--card)]'
                        }`}
                      >
                        {draft.node_uuids.length > 1 && (
                          <span className="opacity-70 mr-1">
                            {serverNameMap.get(inb.node_uuid) || ''} ·
                          </span>
                        )}
                        {inb.name} [{v.name}] ({inb.core})
                      </button>
                    );
                  })}
                </div>
              );
            })}
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">
              域名条件（每行或逗号分隔，支持 geosite:/full:/keyword:）
            </span>
            <textarea
              rows={4}
              value={draft.domainsText}
              onChange={(e) => setDraft({ ...draft, domainsText: e.target.value })}
              placeholder={'geosite:openai\nfull:api.example.com'}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">
              IP 条件（支持 geoip:private / geoip:cn / CIDR）
            </span>
            <textarea
              rows={4}
              value={draft.ipsText}
              onChange={(e) => setDraft({ ...draft, ipsText: e.target.value })}
              placeholder={'geoip:private\n10.0.0.0/8'}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">端口区间 (CSV)</span>
            <input
              type="text"
              value={draft.ports}
              onChange={(e) => setDraft({ ...draft, ports: e.target.value })}
              placeholder="80,443,8000-8080"
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">传输网络</span>
            <select
              value={draft.network}
              onChange={(e) => setDraft({ ...draft, network: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="">不限 (TCP + UDP)</option>
              <option value="tcp">仅 TCP</option>
              <option value="udp">仅 UDP</option>
            </select>
          </label>
        </div>
      </Modal>
    </section>
  );
}
