import { useMemo, useState } from 'react';
import {
  useDeleteRouteMutation,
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
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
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
  const [testTarget, setTestTarget] = useState('api.openai.com');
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

  // Real-time cross-core conflict check for route editor modal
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
  }, [draft.sources, draft.target_outbound_tag, draft.failover_policy, draft.backup_outbound_tag, inbounds, outboundLookup]);

  const openNewModal = (prefill?: { domain?: string; ip?: string; name?: string }) => {
    setDraft({
      ...EMPTY_ROUTE,
      name: prefill?.name ?? '',
      domainsText: prefill?.domain ?? '',
      ipsText: prefill?.ip ?? '',
      node_uuids: servers[0] ? [servers[0].uuid] : [],
    });
    setModalOpen(true);
  };

  const openEditModal = (r: RouteItem) => {
    setDraft({
      id: r.id,
      name: r.name,
      priority: r.priority,
      enabled: r.enabled,
      node_uuids: [...r.node_uuids],
      sources: [...r.sources],
      domainsText: r.domains.join('\n'),
      ipsText: r.ips.join('\n'),
      ports: r.ports,
      network: r.network,
      protocols: [...r.protocols],
      target_outbound_tag: r.target_outbound_tag,
      failover_policy: r.failover_policy,
      backup_outbound_tag: r.backup_outbound_tag,
    });
    setModalOpen(true);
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
              (s) => !(s.inbound_id === ref.inbound_id && s.virtual_inbound_id === ref.virtual_inbound_id),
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
    setErrorState(null);
    setNotice(null);
    try {
      await upsertRouteMutation.mutateAsync({
        id: draft.id,
        name: draft.name.trim() || `规则 #${draft.priority}`,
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
        ports: draft.ports.trim(),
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
      setNotice('GeoData 规则源配置已保存 (strict_parity: true)');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRefreshGeo = async () => {
    setErrorState(null);
    try {
      const res = await refreshGeoMutation.mutateAsync();
      setNotice(`GeoData manifest 检查完成${res.tag ? `：当前版本 ${res.tag}` : ''}`);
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
      const inbId = testInbound || inbounds[0]?.id || '';
      const res = await hitTestMutation.mutateAsync({
        node_uuid: nodeId,
        inbound_id: inbId,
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
    const q = catalogSearch.trim().toLowerCase();
    if (!q) return BUILTIN_GEO_RULES;
    return BUILTIN_GEO_RULES.filter(
      (g) =>
        g.code.toLowerCase().includes(q) ||
        g.label.toLowerCase().includes(q) ||
        g.category.toLowerCase().includes(q),
    );
  }, [catalogSearch]);

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'rules', label: '路由规则', badge: String(routes.length) },
          { key: 'geodata', label: 'GeoData 规则源', badge: 'strict_parity' },
          { key: 'tester', label: '路由命中测试 (.srs)' },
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
              <h2 className="text-sm font-semibold">路由规则列表（按 Priority 升序匹配）</h2>
              <p className="text-[var(--muted-foreground)] mt-0.5">
                非空条件为 AND 关系 · 保存前实时校验 Xray / sing-box 跨内核拨号冲突
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索备注 / 域名 / 出站..."
                className="w-44 px-3 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
              />
              <select
                value={nodeFilter}
                onChange={(e) => setNodeFilter(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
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
                className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
              >
                + 新建路由规则
              </button>
            </div>
          </div>

          {routesQuery.isLoading ? (
            <LoadingBar text="正在加载路由规则..." />
          ) : filteredRoutes.length === 0 ? (
            <EmptyState
              title="暂无路由规则"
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
                      <th className="py-3 px-4 font-medium">规则备注 &amp; 节点 / 源入站</th>
                      <th className="py-3 px-4 font-medium">匹配条件 (AND)</th>
                      <th className="py-3 px-4 font-medium">目标出站 / 备用</th>
                      <th className="py-3 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {filteredRoutes.map((r) => (
                      <tr key={r.id} className="hover:bg-[var(--content)] transition">
                        <td className="py-3 px-4 font-mono tabular-nums">{r.priority}</td>
                        <td className="py-3 px-4">
                          <Switch
                            checked={r.enabled}
                            onChange={(next) =>
                              upsertRouteMutation.mutate({ ...r, enabled: next })
                            }
                            ariaLabel={`切换路由 ${r.name}`}
                          />
                        </td>
                        <td className="py-3 px-4 space-y-1">
                          <div className="font-semibold">{r.name}</div>
                          <div className="flex flex-wrap gap-1">
                            {r.node_uuids.map((uid) => (
                              <Pill key={uid} variant="muted">
                                {serverNameMap.get(uid) || uid}
                              </Pill>
                            ))}
                            {r.sources.map((src, i) => (
                              <Pill key={`${src.inbound_id}-${src.virtual_inbound_id ?? 'p'}-${i}`} variant="primary">
                                {src.inbound_name || src.inbound_id}
                                {src.virtual_inbound_name ? ` [${src.virtual_inbound_name}]` : ''}
                              </Pill>
                            ))}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex flex-wrap gap-1">
                            {r.domains.map((d) => (
                              <Pill key={d} variant="muted" className="font-mono">
                                {d}
                              </Pill>
                            ))}
                            {r.ips.map((ip) => (
                              <Pill key={ip} variant="warning" className="font-mono">
                                {ip}
                              </Pill>
                            ))}
                            {r.ports && <Pill variant="muted">port:{r.ports}</Pill>}
                            {r.network && <Pill variant="muted">net:{r.network}</Pill>}
                            {r.domains.length === 0 && r.ips.length === 0 && !r.ports && !r.network && (
                              <span className="text-[var(--muted-foreground)]">匹配全部流量</span>
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <Pill variant={r.target_outbound_tag === 'block' ? 'error' : 'success'}>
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
                            className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                          >
                            编辑
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              if (window.confirm(`确认删除路由规则「${r.name}」？`)) {
                                deleteRouteMutation.mutate(r.id);
                              }
                            }}
                            className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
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
        </div>
      )}

      {/* TAB 2: GeoData Source Config & Built-in Catalog */}
      {tab === 'geodata' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-7 p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-4">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold">GeoData 单一规则源配置 (geo-rules)</h3>
                  <p className="text-[var(--muted-foreground)] mt-0.5">
                    四格式严格一致编译（Xray .dat / sing-box .srs / Country.mmdb / Shadowrocket .list）
                  </p>
                </div>
                <Pill variant="success">strict_parity: true</Pill>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">GitHub 仓库 (owner/repo)</span>
                  <input
                    type="text"
                    value={effectiveGeo.repo}
                    onChange={(e) => setGeoDraft({ ...effectiveGeo, repo: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">发布分支</span>
                  <input
                    type="text"
                    value={effectiveGeo.branch}
                    onChange={(e) => setGeoDraft({ ...effectiveGeo, branch: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">路径前缀 (可选)</span>
                  <input
                    type="text"
                    value={effectiveGeo.path_prefix}
                    onChange={(e) => setGeoDraft({ ...effectiveGeo, path_prefix: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">定时检查周期 (小时, 0-720)</span>
                  <input
                    type="number"
                    min={0}
                    max={720}
                    value={effectiveGeo.refresh_interval_hours}
                    onChange={(e) =>
                      setGeoDraft({ ...effectiveGeo, refresh_interval_hours: Number(e.target.value) })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  />
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <div className="flex items-center justify-between text-[var(--muted-foreground)]">
                    <span>下载镜像模板</span>
                    <span className="flex gap-2 text-[11px]">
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
                    </span>
                  </div>
                  <input
                    type="text"
                    value={effectiveGeo.mirror_base_url}
                    onChange={(e) =>
                      setGeoDraft({ ...effectiveGeo, mirror_base_url: e.target.value })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  />
                </label>
              </div>
              <div className="pt-3 border-t border-[var(--card-border)] flex items-center justify-between gap-2">
                <span className="text-[var(--muted-foreground)]">
                  当前 Tag: <code className="font-mono">{effectiveGeo.last_tag || '待同步'}</code>
                </span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={refreshGeoMutation.isPending}
                    onClick={() => void handleRefreshGeo()}
                    className="px-3 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium"
                  >
                    🔄 立即检查更新
                  </button>
                  <button
                    type="button"
                    disabled={saveGeoMutation.isPending}
                    onClick={() => void handleSaveGeo()}
                    className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
                  >
                    保存规则源
                  </button>
                </div>
              </div>
            </div>

            <div className="lg:col-span-5 p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-2.5">
              <h3 className="text-sm font-semibold">四端一致产物校验</h3>
              {[
                ['sing-box .srs 二进制集', 'srs/{geosite,geoip}/*.srs', 'SHA256 严格校验'],
                ['Xray GeoData 数据文件', 'dat/geosite.dat · geoip.dat', 'IR 一致编译'],
                ['MaxMind Country.mmdb', '含 PRIVATE + ISO 国家码', 'Mihomo 共用'],
                ['Shadowrocket 规则清单', 'shadowrocket/*.list · domainset', '零模板订阅'],
              ].map(([title, path, badge]) => (
                <div
                  key={title}
                  className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between gap-2"
                >
                  <div>
                    <div className="font-medium">{title}</div>
                    <div className="font-mono text-[11px] text-[var(--muted-foreground)]">{path}</div>
                  </div>
                  <Pill variant="success">{badge}</Pill>
                </div>
              ))}
            </div>
          </div>

          <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold">内置规则集浏览器（点击直达新建路由弹框）</h3>
                <p className="text-[var(--muted-foreground)] mt-0.5">
                  23 个 Geosite + 4 个 GeoIP 权威规则集
                </p>
              </div>
              <input
                type="text"
                value={catalogSearch}
                onChange={(e) => setCatalogSearch(e.target.value)}
                placeholder="筛选规则（如 openai / cn / private）..."
                className="w-56 px-3 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--border)]"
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

      {/* TAB 3: .srs Route Hit Tester */}
      {tab === 'tester' && (
        <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-4">
          <div>
            <h2 className="text-sm font-semibold">路由命中测试器（内置 .srs 求值器 + 逐条优先级追踪）</h2>
            <p className="text-[var(--muted-foreground)] mt-0.5">
              校验目标域名/IP 命中的路由规则、用户授权状态与最终出站
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">目标节点</span>
              <select
                value={testNode}
                onChange={(e) => setTestNode(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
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
              <span className="text-[var(--muted-foreground)]">源入站</span>
              <select
                value={testInbound}
                onChange={(e) => setTestInbound(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="">自动首入站</option>
                {inbounds.map((i) => (
                  <option key={i.id} value={i.id}>
                    {i.name} ({i.core})
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">检查用户 (可选)</span>
              <select
                value={testUser}
                onChange={(e) => setTestUser(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="">不限用户</option>
                {users.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.username}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1 sm:col-span-2">
              <span className="text-[var(--muted-foreground)]">目标域名 / IP</span>
              <input
                type="text"
                value={testTarget}
                onChange={(e) => setTestTarget(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <div className="flex items-end gap-1.5">
              <input
                type="number"
                value={testPort}
                onChange={(e) => setTestPort(Number(e.target.value))}
                className="w-16 px-2 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                title="端口"
              />
              <select
                value={testNet}
                onChange={(e) => setTestNet(e.target.value as 'tcp' | 'udp')}
                className="w-16 px-1.5 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
              <button
                type="button"
                disabled={hitTestMutation.isPending}
                onClick={() => void handleRunHitTest()}
                className="flex-1 py-2 px-3 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium whitespace-nowrap"
              >
                {hitTestMutation.isPending ? '测试中...' : '执行测试'}
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[var(--muted-foreground)]">快捷测试：</span>
            {['api.openai.com', 'ppemby.com', 'baidu.com', 'bybit.com', '192.168.1.1'].map((chip) => (
              <button
                key={chip}
                type="button"
                onClick={() => void handleRunHitTest(chip)}
                className="px-2.5 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)] font-mono"
              >
                {chip}
              </button>
            ))}
          </div>

          {testResult && (
            <div className="p-4 rounded-xl bg-[var(--content)] border border-[var(--border)] space-y-3">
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
                      <span className="font-mono text-[var(--muted-foreground)]">P{step.priority}</span>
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

      {/* Route Rule Modal (.modal-lg) with Real-Time Cross-Core Conflict Validation */}
      <Modal
        open={modalOpen}
        size="lg"
        title={draft.id ? `编辑路由规则 · ${draft.name}` : '新建路由规则'}
        subtitle="实时校验双内核跨内核拨号冲突（Xray 源入站禁止路由到 AnyTLS / Hysteria2 / TUIC 出站）"
        onClose={() => setModalOpen(false)}
        footer={
          <>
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
          </>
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
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">优先级（越小越先）</span>
            <input
              type="number"
              value={draft.priority}
              onChange={(e) => setDraft({ ...draft, priority: Number(e.target.value) })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">目标出站 *</span>
            <select
              value={draft.target_outbound_tag}
              onChange={(e) => setDraft({ ...draft, target_outbound_tag: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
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
              onChange={(e) =>
                setDraft({ ...draft, failover_policy: e.target.value as 'none' | 'failover' })
              }
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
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
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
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

        {/* Source Inbounds / Virtual Inbounds selector */}
        <div className="p-3 rounded-xl bg-[var(--content)] border border-[var(--card-border)] space-y-2">
          <div className="font-semibold">匹配源入站 / 虚拟入站（含内核标签，留空匹配全入站）</div>
          <div className="flex flex-wrap gap-1.5">
            {inbounds.map((inb) => {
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
                        ? 'border-[var(--primary)] bg-[var(--primary-soft)] text-[var(--primary)] font-medium'
                        : 'border-[var(--border)] bg-[var(--card)]'
                    }`}
                  >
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
                            ? 'border-[var(--primary)] bg-[var(--primary-soft)] text-[var(--primary)] font-medium'
                            : 'border-[var(--border)] bg-[var(--card)]'
                        }`}
                      >
                        {inb.name} [{v.name}] ({inb.core})
                      </button>
                    );
                  })}
                </div>
              );
            })}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">域名条件（每行或逗号分隔，支持 geosite:/full:/keyword:）</span>
            <textarea
              rows={4}
              value={draft.domainsText}
              onChange={(e) => setDraft({ ...draft, domainsText: e.target.value })}
              placeholder={'geosite:openai\nfull:api.example.com'}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">IP 条件（支持 geoip:private / geoip:cn / CIDR）</span>
            <textarea
              rows={4}
              value={draft.ipsText}
              onChange={(e) => setDraft({ ...draft, ipsText: e.target.value })}
              placeholder={'geoip:private\n10.0.0.0/8'}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">端口区间 (CSV)</span>
            <input
              type="text"
              value={draft.ports}
              onChange={(e) => setDraft({ ...draft, ports: e.target.value })}
              placeholder="80,443,8000-8080"
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted-foreground)]">传输网络</span>
            <select
              value={draft.network}
              onChange={(e) => setDraft({ ...draft, network: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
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
