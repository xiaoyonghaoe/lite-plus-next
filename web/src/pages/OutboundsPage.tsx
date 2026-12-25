import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Loader2, Pencil, Plus, RefreshCw, Search, Trash2, Zap } from 'lucide-react';
import {
  useDeleteOutboundMutation,
  useInbounds,
  useOutboundFromInboundMutation,
  useOutbounds,
  useParseOutboundUriMutation,
  useProbeOutboundMutation,
  useServers,
  useUpsertOutboundMutation,
} from '../api/endpoints';
import type { OutboundItem, OutboundProbeNodeResult } from '../api/types';
import { Button } from '@/components/ui/button';
import { confirmAction } from '@/components/ui/confirm-dialog';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { EmptyState, FeedbackBanner, LoadingBar } from '@/components/ui/Feedback';
import { Input, SecretInput } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { NumberInput } from '@/components/ui/NumberInput';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';
import { UnderlineTabs } from '@/components/ui/tabs';
import { ALL_PROTOCOLS } from '../lib/inboundRules';
import {
  applyParsedOutboundToDraft,
  buildOutboundSecrets,
  buildOutboundSettings,
  draftFromSavedOutbound,
  EMPTY_OUTBOUND_DRAFT,
  formatProbeHttpRtt,
  formatProbeTcpRtt,
  type OutboundDraft,
} from '../lib/outboundForm';

const NUMBER_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70 tabular-nums';

type OutboundModalTab = 'basic' | 'stream';

function formatProtocolCore(o: OutboundItem): { proto: string; core: string } {
  const protoMap: Record<OutboundItem['protocol'], string> = {
    shadowsocks: 'Shadowsocks 2022',
    vless: 'VLESS',
    vmess: 'VMess',
    trojan: 'Trojan',
    anytls: 'AnyTLS',
    hysteria2: 'Hysteria2',
    tuic: 'TUIC',
    socks: 'SOCKS5',
    http: 'HTTP',
    freedom: 'Freedom',
    mtproto: 'MTProto',
  };
  const tr = String(o.settings['transport'] ?? '').toLowerCase();
  let core = '双核原生';
  if (o.protocol === 'anytls' || o.protocol === 'tuic') {
    core = 'sing-box';
  } else if (tr === 'xhttp' || tr === 'splithttp') {
    core = 'xray';
  } else if (o.protocol === 'freedom') {
    core = '双核直连';
  }
  return { proto: protoMap[o.protocol] ?? o.protocol.toUpperCase(), core };
}

export function OutboundsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const outboundsQuery = useOutbounds();
  const serversQuery = useServers();
  const inboundsQuery = useInbounds();
  const upsertMutation = useUpsertOutboundMutation();
  const deleteMutation = useDeleteOutboundMutation();
  const probeMutation = useProbeOutboundMutation();
  const parseUriMutation = useParseOutboundUriMutation();
  const fromInboundMutation = useOutboundFromInboundMutation();

  const [search, setSearch] = useState('');
  const [nodeFilter, setNodeFilter] = useState('all');
  const [editOpen, setEditOpen] = useState(false);
  const [modalTab, setModalTab] = useState<OutboundModalTab>('basic');
  const [draft, setDraft] = useState<OutboundDraft>(EMPTY_OUTBOUND_DRAFT);
  const [importServerUuid, setImportServerUuid] = useState('');
  const [shareUri, setShareUri] = useState('');
  const [importHint, setImportHint] = useState<string | null>(null);
  const [probeOpen, setProbeOpen] = useState(false);
  const [probeTitle, setProbeTitle] = useState('');
  const [probeUrl, setProbeUrl] = useState('https://www.gstatic.com/generate_204');
  const [probeResults, setProbeResults] = useState<OutboundProbeNodeResult[]>([]);
  const [probeAt, setProbeAt] = useState<string | null>(null);
  const [latestProbeMap, setLatestProbeMap] = useState<
    Record<string, { okCount: number; totalCount: number; avgMs: number | null; egressIp: string }>
  >({});
  const [lastProbePayload, setLastProbePayload] = useState<{
    outbound_id?: string;
    spec?: Partial<OutboundItem>;
    node_uuids?: string[];
  } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const outbounds = useMemo(() => outboundsQuery.data ?? [], [outboundsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const inbounds = useMemo(() => inboundsQuery.data ?? [], [inboundsQuery.data]);
  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);

  const filteredOutbounds = useMemo(() => {
    const q = search.trim().toLowerCase();
    return outbounds.filter((o) => {
      if (nodeFilter !== 'all' && !o.node_uuids.includes(nodeFilter)) return false;
      if (!q) return true;
      return (
        o.tag.toLowerCase().includes(q) ||
        o.protocol.toLowerCase().includes(q) ||
        o.address.toLowerCase().includes(q) ||
        String(o.port).includes(q)
      );
    });
  }, [outbounds, search, nodeFilter]);

  const importServerInbounds = useMemo(
    () => (importServerUuid ? inbounds.filter((i) => i.node_uuid === importServerUuid) : []),
    [inbounds, importServerUuid],
  );

  const isReservedTag = useMemo(() => {
    const lower = draft.tag.trim().toLowerCase();
    return lower === 'direct' || lower === 'block';
  }, [draft.tag]);

  const disabledSourceNodeUuid = useMemo(() => {
    if (draft.protocol === 'freedom') return '';
    if (importServerUuid) return importServerUuid;
    if (draft.source_inbound_id) {
      return inbounds.find((i) => i.id === draft.source_inbound_id)?.node_uuid ?? '';
    }
    return '';
  }, [draft.protocol, importServerUuid, draft.source_inbound_id, inbounds]);

  // Eligible upstream via_outbound candidates: enabled, non-freedom, non-self, and cycle-free.
  const eligibleViaOutbounds = useMemo(() => {
    const byId = new Map(outbounds.map((o) => [o.id, o]));
    const wouldCycle = (candidateId: string): boolean => {
      if (!draft.id) return false;
      let cur: string | null | undefined = candidateId;
      const seen = new Set<string>();
      for (let i = 0; i < 8 && cur; i += 1) {
        if (cur === draft.id) return true;
        if (seen.has(cur)) return true;
        seen.add(cur);
        cur = byId.get(cur)?.via_outbound_id;
      }
      return false;
    };
    return outbounds.filter(
      (o) =>
        o.enabled &&
        o.protocol !== 'freedom' &&
        o.id !== draft.id &&
        !wouldCycle(o.id),
    );
  }, [outbounds, draft.id]);

  const openNew = () => {
    setDraft({
      ...EMPTY_OUTBOUND_DRAFT,
      node_uuids: servers[0] ? [servers[0].uuid] : [],
    });
    setImportServerUuid('');
    setModalTab('basic');
    setShareUri('');
    setImportHint(null);
    setEditOpen(true);
  };

  const openEdit = (o: OutboundItem) => {
    const srcNode = o.source_inbound_id
      ? (inbounds.find((i) => i.id === o.source_inbound_id)?.node_uuid ?? '')
      : '';
    setImportServerUuid(srcNode);
    setDraft(draftFromSavedOutbound(o));
    setModalTab('basic');
    setShareUri('');
    setImportHint(null);
    setEditOpen(true);
  };

  // Support deep-link ?edit=<outbound_id> (e.g. from FirewallPage or InboundsPage)
  useEffect(() => {
    const editId = searchParams.get('edit');
    if (!editId || !outboundsQuery.data) return;
    const target = outbounds.find((o) => o.id === editId);
    if (target) {
      openEdit(target);
    }
    const nextParams = new URLSearchParams(searchParams);
    nextParams.delete('edit');
    setSearchParams(nextParams, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, outboundsQuery.data]);

  const handleSelectImportServer = (serverUuid: string) => {
    setImportServerUuid(serverUuid);
    setImportHint(null);
    setDraft((prev) => {
      const filteredNodes = serverUuid
        ? prev.node_uuids.filter((u) => u !== serverUuid)
        : prev.node_uuids;
      return {
        ...prev,
        source_inbound_id: '',
        firewall_auto_allow: false,
        node_uuids: filteredNodes,
      };
    });
  };

  const handleImportInbound = async (inboundId: string) => {
    if (!inboundId) {
      setDraft((prev) => ({ ...prev, source_inbound_id: '', firewall_auto_allow: false }));
      return;
    }
    setErrorState(null);
    const srcNode = inbounds.find((i) => i.id === inboundId)?.node_uuid ?? importServerUuid;
    try {
      const parsed = await fromInboundMutation.mutateAsync(inboundId);
      const srcServer = servers.find((s) => s.uuid === srcNode) ?? null;
      const fwUnsupported = Boolean(
        srcServer &&
          srcServer.online &&
          srcServer.capabilities?.firewall !== undefined &&
          !srcServer.capabilities.firewall,
      );
      setDraft((prev) => {
        const next = applyParsedOutboundToDraft(prev, parsed, {
          sourceInboundId: inboundId,
          keepExistingTag: true,
        });
        next.firewall_auto_allow = !fwUnsupported;
        if (srcNode) {
          next.node_uuids = next.node_uuids.filter((u) => u !== srcNode);
        }
        return next;
      });
      setImportHint(
        `✓ 已从入站「${parsed.tag || inboundId}」填充参数${
          fwUnsupported ? '' : '并默认开启防火墙白名单联动'
        }（保存后将自动使用系统内部中转凭证，免用户双计）`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleParseUri = async () => {
    const trimmed = shareUri.trim();
    if (!trimmed) return;
    setErrorState(null);
    try {
      const parsed = await parseUriMutation.mutateAsync(trimmed);
      setImportServerUuid('');
      setDraft((prev) => ({
        ...applyParsedOutboundToDraft(prev, parsed),
        source_inbound_id: '',
        firewall_auto_allow: false,
      }));
      setImportHint(
        `✓ 服务端已解析分享链接 ${String(parsed.protocol ?? '').toUpperCase()} (${parsed.address}:${parsed.port})`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const toggleNode = (uuid: string) => {
    if (disabledSourceNodeUuid && uuid === disabledSourceNodeUuid) return;
    setDraft((prev) => ({
      ...prev,
      node_uuids: prev.node_uuids.includes(uuid)
        ? prev.node_uuids.filter((x) => x !== uuid)
        : [...prev.node_uuids, uuid],
    }));
  };

  const runProbe = async (
    title: string,
    payload: { outbound_id?: string; spec?: Partial<OutboundItem>; node_uuids?: string[] },
  ) => {
    setProbeTitle(title);
    setLastProbePayload(payload);
    setProbeResults([]);
    setProbeAt(null);
    setProbeOpen(true);
    setErrorState(null);
    try {
      const res = await probeMutation.mutateAsync({ ...payload, probe_url: probeUrl });
      const rows = res.results ?? [];
      setProbeResults(rows);
      setProbeAt(new Date().toLocaleTimeString('zh-CN', { hour12: false }));
      if (payload.outbound_id && rows.length > 0) {
        const okRows = rows.filter((r) => r.ok);
        const validRtts = okRows
          .map((r) => r.http_rtt_ms)
          .filter((v): v is number => typeof v === 'number' && v >= 0);
        const avgMs =
          validRtts.length > 0
            ? validRtts.reduce((sum, v) => sum + v, 0) / validRtts.length
            : null;
        const firstEgress = okRows.find((r) => r.egress_ip)?.egress_ip ?? '';
        const outId = payload.outbound_id;
        setLatestProbeMap((prev) => ({
          ...prev,
          [outId]: {
            okCount: okRows.length,
            totalCount: rows.length,
            avgMs,
            egressIp: firstEgress,
          },
        }));
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleProbeBeforeSave = () => {
    const secrets = buildOutboundSecrets(draft);
    const settings = buildOutboundSettings(draft);
    void runProbe(`保存前预检 · ${draft.tag || draft.address}`, {
      ...(draft.id ? { outbound_id: draft.id } : {}),
      node_uuids: draft.node_uuids,
      spec: {
        tag: draft.tag.trim() || 'probe-preview',
        protocol: draft.protocol,
        address: draft.address.trim(),
        port: draft.port,
        via_outbound_id: draft.protocol === 'freedom' ? '' : draft.via_outbound_id,
        ...(secrets ? { secrets } : {}),
        settings,
      },
    });
  };

  const handleSave = async () => {
    const cleanTag = draft.tag.trim();
    const lowerTag = cleanTag.toLowerCase();
    if (!cleanTag || lowerTag === 'direct' || lowerTag === 'block') {
      setErrorState(new Error('出站标识不能为空，且不能使用系统内置保留词 direct 或 block'));
      return;
    }
    setErrorState(null);
    setNotice(null);
    const secrets = buildOutboundSecrets(draft);
    const settings = buildOutboundSettings(draft);
    try {
      await upsertMutation.mutateAsync({
        id: draft.id,
        tag: cleanTag,
        protocol: draft.protocol,
        address: draft.protocol === 'freedom' ? '' : draft.address.trim(),
        port: draft.protocol === 'freedom' ? 0 : draft.port,
        source_inbound_id: draft.protocol === 'freedom' ? null : draft.source_inbound_id || null,
        via_outbound_id: draft.protocol === 'freedom' ? '' : draft.via_outbound_id,
        firewall_auto_allow:
          draft.protocol === 'freedom' || !draft.source_inbound_id
            ? false
            : draft.firewall_auto_allow,
        node_uuids: draft.node_uuids,
        enabled: draft.enabled,
        ...(secrets ? { secrets } : {}),
        settings,
      });
      setEditOpen(false);
      setNotice(`出站「${cleanTag}」已保存并推送至 ${draft.node_uuids.length} 个节点`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const probeSummary = useMemo(() => {
    const okRows = probeResults.filter((r) => r.ok);
    const validRtts = okRows
      .map((r) => r.http_rtt_ms)
      .filter((v): v is number => typeof v === 'number' && v >= 0);
    const avgMs =
      validRtts.length > 0
        ? validRtts.reduce((sum, v) => sum + v, 0) / validRtts.length
        : null;
    return {
      okCount: okRows.length,
      totalCount: probeResults.length,
      avgMs,
    };
  }, [probeResults]);

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold tracking-tight">出站管理</h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            简洁出站配置（支持多节点部署、从入站/分享链接一键导入），配合「虚拟入站 + 路由规则」灵活指定不同落地；所有测速统一弹框展示
          </p>
        </div>
        <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-2 text-xs w-full lg:w-auto">
          <div className="relative w-full sm:w-48">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索 Tag / 地址 / 协议..."
              className="bg-card pl-8"
            />
          </div>
          <div className="grid grid-cols-2 sm:flex sm:items-center gap-2">
            <AppSelect
              value={nodeFilter}
              onValueChange={setNodeFilter}
              ariaLabel="按节点筛选出站"
              className="w-full sm:w-36"
              options={[
                { value: 'all', label: '全部节点' },
                ...servers.map((s) => ({ value: s.uuid, label: s.name })),
              ]}
            />
            <Button onClick={openNew} className="w-full sm:w-auto">
              <Plus className="h-3.5 w-3.5" />
              新建出站
            </Button>
          </div>
        </div>
      </div>

      <FeedbackBanner
        error={errorState || outboundsQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {outboundsQuery.isLoading ? (
        <LoadingBar text="正在加载出站列表..." />
      ) : filteredOutbounds.length === 0 ? (
        <EmptyState
          title={outbounds.length === 0 ? '暂无自定义出站' : '没有匹配的出站配置'}
          description="系统默认内置 direct 与 block；可点击「新建出站」添加单跳落地出站并多节点统一下发"
          action={
            <Button onClick={openNew}>
              <Plus className="h-3.5 w-3.5" />
              新建出站
            </Button>
          }
        />
      ) : (
        <>
        <Card className="hidden md:block overflow-hidden">
          <div className="px-4 py-3 border-b border-border flex items-center justify-between gap-2">
            <div className="text-sm font-semibold tracking-tight">出站列表（支持多节点统一部署）</div>
            <span className="text-xs text-muted-foreground">
              共 {filteredOutbounds.length} 条自定义出站 · 内置保留 direct / block
            </span>
          </div>
          <Table className="min-w-[740px]">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="px-4">出站名称 (Tag)</TableHead>
                <TableHead className="px-4">部署目标节点（多节点）</TableHead>
                <TableHead className="px-4">协议 / 内核</TableHead>
                <TableHead className="px-4">目标地址:端口</TableHead>
                <TableHead className="px-4">下发状态</TableHead>
                <TableHead className="px-4 text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredOutbounds.map((o) => {
                const meta = formatProtocolCore(o);
                return (
                  <TableRow key={o.id}>
                    <TableCell className="py-3 px-4 font-medium whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span>{o.tag}</span>
                        {o.via_outbound_tag && (
                          <Pill variant="primary" className="text-[10px]">
                            经由 {o.via_outbound_tag}
                          </Pill>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="py-3 px-4">
                      <div className="flex flex-wrap gap-1">
                        {o.node_uuids.map((uid) => (
                          <Pill key={uid} variant="muted">
                            {serverNameMap.get(uid) || uid}
                          </Pill>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="py-3 px-4 whitespace-nowrap">
                      {meta.proto} · {meta.core}
                    </TableCell>
                    <TableCell className="py-3 px-4 font-mono tabular-nums whitespace-nowrap">
                      {o.protocol === 'freedom' ? (
                        <span className="font-sans text-muted-foreground">直连出口</span>
                      ) : (
                        `${o.address}:${o.port}`
                      )}
                    </TableCell>
                    <TableCell className="py-3 px-4 whitespace-nowrap">
                      <div className="flex flex-wrap items-center gap-1">
                        <Pill variant={o.enabled ? 'success' : 'muted'}>
                          {o.enabled
                            ? `${o.node_uuids.length}/${o.node_uuids.length} 已生效`
                            : '已禁用'}
                        </Pill>
                        {o.firewall_auto_allow && (
                          <span title="已自动为落地入站开放白名单防火墙">
                            <Pill variant="primary">防火墙联动</Pill>
                          </span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-1">
                        {o.protocol !== 'freedom' && (
                          <Button
                            variant="ghost"
                            size="icon"
                            onClick={() =>
                              void runProbe(`${o.tag} (${o.address}:${o.port} · ${meta.proto})`, {
                                outbound_id: o.id,
                                node_uuids: o.node_uuids,
                              })
                            }
                            title="链路测速"
                            aria-label={`测速 ${o.tag}`}
                          >
                            <Zap className="h-3.5 w-3.5" />
                          </Button>
                        )}
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={() => openEdit(o)}
                          title="编辑出站"
                          aria-label={`编辑出站 ${o.tag}`}
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={() => {
                            void confirmAction({
                              title: '删除出站',
                              description: `确认删除出站「${o.tag}」？`,
                              confirmText: '删除',
                            }).then((ok) => {
                              if (!ok) return;
                              deleteMutation.mutate(o.id, {
                                onSuccess: () => setNotice(`出站「${o.tag}」已删除`),
                                onError: (err) => setErrorState(err),
                              });
                            });
                          }}
                          title="删除出站"
                          aria-label={`删除出站 ${o.tag}`}
                          className="text-muted-foreground hover:text-destructive hover:bg-destructive/10"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </Card>

        {/* Mobile Outbound Card List */}
        <div className="md:hidden space-y-2.5">
          {filteredOutbounds.map((o) => {
            const meta = formatProtocolCore(o);
            const probeInfo = latestProbeMap[o.id];
            const domainStrategy = String(o.settings['domain_strategy'] ?? '');
            const egressIp = probeInfo?.egressIp || '';
            const probeVariant: 'success' | 'error' | 'muted' = probeInfo
              ? probeInfo.okCount > 0
                ? 'success'
                : 'error'
              : 'muted';
            const probeLabel = probeInfo
              ? probeInfo.avgMs !== null
                ? `${probeInfo.avgMs.toFixed(0)} ms`
                : probeInfo.okCount > 0
                  ? `${probeInfo.okCount}/${probeInfo.totalCount} 通过`
                  : '测速失败'
              : '未测速';

            return (
              <Card key={o.id} className={`p-3.5 space-y-3 ${o.enabled ? '' : 'opacity-65'}`}>
                {/* Header */}
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="font-mono font-semibold text-sm text-foreground truncate">
                      {o.tag}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Pill variant="primary">
                        {meta.proto} · {meta.core}
                      </Pill>
                      {o.via_outbound_tag && (
                        <Pill variant="warning">经由 {o.via_outbound_tag}</Pill>
                      )}
                      {o.firewall_auto_allow && (
                        <Pill variant="primary">防火墙联动</Pill>
                      )}
                      <Pill variant={o.enabled ? 'success' : 'muted'}>
                        {o.enabled
                          ? `${o.node_uuids.length}/${o.node_uuids.length} 已生效`
                          : '已禁用'}
                      </Pill>
                    </div>
                  </div>
                  <Pill variant={probeVariant} className="shrink-0 font-mono tabular-nums">
                    {probeLabel}
                  </Pill>
                </div>

                {/* Body */}
                <div className="space-y-2 pt-2.5 border-t border-border text-[11px]">
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-muted-foreground shrink-0">目标地址</span>
                    <span className="font-mono tabular-nums text-foreground break-all text-right">
                      {o.protocol === 'freedom' ? '直连出口' : `${o.address}:${o.port}`}
                    </span>
                  </div>
                  {(domainStrategy || egressIp) && (
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      {domainStrategy && (
                        <span className="text-muted-foreground">
                          策略：<code className="font-mono text-foreground">{domainStrategy}</code>
                        </span>
                      )}
                      {egressIp && (
                        <span className="text-muted-foreground">
                          出口 IP：<code className="font-mono text-foreground">{egressIp}</code>
                        </span>
                      )}
                    </div>
                  )}
                  <div className="space-y-1">
                    <div className="text-muted-foreground">部署节点</div>
                    <div className="flex flex-wrap gap-1">
                      {o.node_uuids.length > 0 ? (
                        o.node_uuids.map((uid) => (
                          <Pill key={uid} variant="muted">
                            {serverNameMap.get(uid) || uid}
                          </Pill>
                        ))
                      ) : (
                        <span className="text-muted-foreground">未绑定节点</span>
                      )}
                    </div>
                  </div>
                </div>

                {/* Footer Action Bar */}
                <div
                  className={`pt-2.5 border-t border-border grid gap-2 ${
                    o.protocol !== 'freedom' ? 'grid-cols-3' : 'grid-cols-2'
                  }`}
                >
                  {o.protocol !== 'freedom' && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="w-full"
                      onClick={() =>
                        void runProbe(`${o.tag} (${o.address}:${o.port} · ${meta.proto})`, {
                          outbound_id: o.id,
                          node_uuids: o.node_uuids,
                        })
                      }
                    >
                      <Zap className="h-3.5 w-3.5" />
                      测速
                    </Button>
                  )}
                  <Button
                    variant="outline"
                    size="sm"
                    className="w-full"
                    onClick={() => openEdit(o)}
                  >
                    <Pencil className="h-3.5 w-3.5" />
                    编辑
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    className="w-full text-destructive border-destructive/30 hover:text-destructive hover:bg-destructive/10"
                    onClick={() => {
                      void confirmAction({
                        title: '删除出站',
                        description: `确认删除出站「${o.tag}」？`,
                        confirmText: '删除',
                      }).then((ok) => {
                        if (!ok) return;
                        deleteMutation.mutate(o.id, {
                          onSuccess: () => setNotice(`出站「${o.tag}」已删除`),
                          onError: (err) => setErrorState(err),
                        });
                      });
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    删除
                  </Button>
                </div>
              </Card>
            );
          })}
        </div>
        </>
      )}

      {/* Outbound Edit Modal (.modal-lg, 2 Tabs) */}
      <Modal
        open={editOpen}
        size="lg"
        title={
          draft.id
            ? `编辑出站 · ${draft.tag}`
            : '新建出站（支持多节点部署 & 保存前先测延迟）'
        }
        subtitle="支持粘贴分享链接或从已有入站一键导入 · 禁用保留名 direct / block"
        onClose={() => setEditOpen(false)}
        tabs={
          <UnderlineTabs
            value={modalTab}
            onValueChange={setModalTab}
            tabs={[
              { key: 'basic', label: '1. 基础与多节点部署' },
              { key: 'stream', label: '2. 传输 · 安全' },
            ]}
          />
        }
        footerLeft={
          <Button
            variant="outline"
            disabled={probeMutation.isPending || draft.node_uuids.length === 0 || draft.protocol === 'freedom'}
            onClick={handleProbeBeforeSave}
          >
            <Zap className="h-3.5 w-3.5" />
            弹框先测延迟（不保存）
          </Button>
        }
        footer={
          <div className="flex items-center gap-2">
            <Button variant="outline" onClick={() => setEditOpen(false)}>
              取消
            </Button>
            <Button
              disabled={upsertMutation.isPending || !draft.tag.trim() || isReservedTag}
              onClick={() => void handleSave()}
            >
              {upsertMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {upsertMutation.isPending ? '保存中...' : '保存并下发'}
            </Button>
          </div>
        }
      >
        {/* Quick Import Bar (soft-primary-box) */}
        <div className="p-3.5 rounded-xl soft-primary-box space-y-2.5">
          <div className="font-semibold">极速导入（二选一）</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <AppSelect
              value={importServerUuid}
              disabled={fromInboundMutation.isPending}
              onValueChange={handleSelectImportServer}
              ariaLabel="选择来源服务器"
              options={[
                { value: '', label: '1. 选择来源服务器...' },
                ...servers.map((s) => ({
                  value: s.uuid,
                  label: s.name,
                })),
              ]}
            />
            <AppSelect
              value={draft.source_inbound_id}
              disabled={!importServerUuid || fromInboundMutation.isPending}
              onValueChange={(val) => void handleImportInbound(val)}
              ariaLabel="选择该服务器的入站"
              options={[
                {
                  value: '',
                  label: !importServerUuid
                    ? '2. 请先选择来源服务器'
                    : importServerInbounds.length > 0
                      ? '2. 选择要导入的入站...'
                      : '该服务器暂无入站',
                },
                ...importServerInbounds.map((i) => ({
                  value: i.id,
                  label: `${i.name} (${i.protocol} :${i.port})`,
                })),
              ]}
            />
          </div>
          <div className="flex flex-col sm:flex-row gap-1.5">
            <Input
              value={shareUri}
              onChange={(e) => setShareUri(e.target.value)}
              placeholder="或粘贴外部分享链接：ss:// / vless:// / anytls:// ..."
              className="flex-1 bg-card font-mono"
            />
            <Button
              className="w-full sm:w-auto shrink-0"
              disabled={parseUriMutation.isPending || !shareUri.trim()}
              onClick={() => void handleParseUri()}
            >
              {parseUriMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {parseUriMutation.isPending ? '解析中...' : '解析'}
            </Button>
          </div>
          {importHint && <div className="text-[var(--success)]">{importHint}</div>}
        </div>

        {/* OUT TAB 1: BASIC */}
        {modalTab === 'basic' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="block text-muted-foreground">出站标识 (Tag) *</span>
                <Input
                  value={draft.tag}
                  onChange={(e) => setDraft({ ...draft, tag: e.target.value })}
                  placeholder="例如：direct-v6 / us-landing（不可为 direct / block）"
                  className={
                    isReservedTag
                      ? 'border-destructive focus-visible:ring-destructive'
                      : undefined
                  }
                />
                {isReservedTag && (
                  <span className="block text-[11px] text-destructive">
                    「{draft.tag.trim()}」为系统内置保留标识，请改用其他名称（如 direct-v6、us-landing）
                  </span>
                )}
              </label>
              <div className="space-y-1">
                <span className="block text-muted-foreground">出站协议</span>
                <AppSelect
                  value={draft.protocol}
                  onValueChange={(val) => {
                    const nextProto = val as OutboundDraft['protocol'];
                    if (nextProto === 'freedom') {
                      setImportServerUuid('');
                      setImportHint(null);
                      setDraft((prev) => ({
                        ...prev,
                        protocol: nextProto,
                        source_inbound_id: '',
                        firewall_auto_allow: false,
                      }));
                    } else {
                      setDraft((prev) => ({ ...prev, protocol: nextProto }));
                    }
                  }}
                  ariaLabel="选择出站协议"
                  className="bg-card"
                  options={[
                    { value: 'freedom', label: 'Freedom (直连出口)' },
                    ...ALL_PROTOCOLS.filter((p) => p !== 'mtproto').map((p) => ({
                      value: p,
                      label: p.toUpperCase(),
                    })),
                  ]}
                />
              </div>

              {draft.protocol !== 'freedom' && (
                <>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">目标服务器地址 (Address)</span>
                    <Input
                      value={draft.address}
                      onChange={(e) => setDraft({ ...draft, address: e.target.value })}
                      placeholder="IP 或域名"
                      className="font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">目标端口 (Port)</span>
                    <NumberInput
                      min={1}
                      max={65535}
                      value={draft.port}
                      onChange={(v) => setDraft({ ...draft, port: v })}
                      className={NUMBER_INPUT_CLASS}
                    />
                  </label>

                  {(draft.protocol === 'http' || draft.protocol === 'socks') && (
                    <label className="space-y-1">
                      <span className="block text-muted-foreground">认证用户名 (Username)</span>
                      <Input
                        value={draft.username}
                        onChange={(e) => setDraft({ ...draft, username: e.target.value })}
                        placeholder={draft.id ? '留空保持当前用户名不变' : '可选，写入加密 secrets'}
                        className="font-mono"
                      />
                    </label>
                  )}

                  {(draft.protocol === 'vless' ||
                    draft.protocol === 'vmess' ||
                    draft.protocol === 'tuic') && (
                    <label className="space-y-1">
                      <span className="block text-muted-foreground">UUID</span>
                      <SecretInput
                        value={draft.uuid}
                        onChange={(e) => setDraft({ ...draft, uuid: e.target.value })}
                        placeholder={draft.id ? '留空保持当前 UUID 不变' : '写入加密 secrets'}
                        className="font-mono"
                      />
                    </label>
                  )}

                  {draft.protocol !== 'vless' && draft.protocol !== 'vmess' && (
                    <label className="space-y-1">
                      <span className="block text-muted-foreground">
                        {draft.protocol === 'shadowsocks'
                          ? 'SS 密钥 (Password)'
                          : '认证密码 (Password)'}
                      </span>
                      <SecretInput
                        value={draft.password}
                        onChange={(e) => setDraft({ ...draft, password: e.target.value })}
                        placeholder={draft.id ? '留空保持当前密码不变' : '写入加密 secrets'}
                        className="font-mono"
                      />
                    </label>
                  )}

                  {draft.protocol === 'shadowsocks' && (
                    <label className="space-y-1">
                      <span className="block text-muted-foreground">SS 加密算法 (method)</span>
                      <Input
                        value={draft.ss_method}
                        onChange={(e) => setDraft({ ...draft, ss_method: e.target.value })}
                        className="font-mono"
                      />
                    </label>
                  )}

                  <div className="space-y-1 sm:col-span-2">
                    <span className="block text-muted-foreground">
                      前置跳出站（多跳链式拨号，可选）
                    </span>
                    <AppSelect
                      value={draft.via_outbound_id}
                      onValueChange={(val) => setDraft({ ...draft, via_outbound_id: val })}
                      ariaLabel="选择前置跳出站"
                      className="bg-card"
                      options={[
                        { value: '', label: '无（单跳直连目标服务器）' },
                        ...eligibleViaOutbounds.map((o) => ({
                          value: o.id,
                          label: `${o.tag} (${o.protocol.toUpperCase()} · ${o.address}:${o.port})${
                            o.via_outbound_tag ? ` [经由 ${o.via_outbound_tag}]` : ''
                          }`,
                        })),
                      ]}
                    />
                    <span className="block text-[11px] text-muted-foreground leading-relaxed">
                      配置后将经由所选前置跳出站拨号连接当前落地（支持 2~5 跳无环链路，自动打包前置跳下发至目标节点，支持 sing-box detour / Xray dialerProxy 及跨内核透明桥接）。
                    </span>
                  </div>
                </>
              )}

              {draft.protocol === 'freedom' && (
                <div className="space-y-1 sm:col-span-2">
                  <span className="block text-muted-foreground">
                    域名解析与出口栈策略 (domain_strategy)
                  </span>
                  <AppSelect
                    value={
                      draft.domain_strategy === 'xray-AsIs' ? 'AsIs' : draft.domain_strategy || 'AsIs'
                    }
                    onValueChange={(val) => setDraft({ ...draft, domain_strategy: val })}
                    ariaLabel="选择域名解析与出口栈策略"
                    className="bg-card"
                    options={[
                      { value: 'AsIs', label: 'AsIs · 跟随服务器默认栈 / 系统解析' },
                      { value: 'UseIPv4', label: '仅 IPv4 (UseIPv4 · 只解析 A 记录)' },
                      { value: 'UseIPv6', label: '仅 IPv6 (UseIPv6 · 只解析 AAAA 记录)' },
                      { value: 'UseIPv4v6', label: 'IPv4 优先 (UseIPv4v6 · 失败回退 IPv6)' },
                      { value: 'UseIPv6v4', label: 'IPv6 优先 (UseIPv6v4 · 失败回退 IPv4)' },
                    ]}
                  />
                  <span className="block text-[11px] text-muted-foreground leading-relaxed">
                    仅对 Freedom 直连出口生效：决定该出站访问目标域名时优先使用 IPv4 还是 IPv6（例如服务器默认走 IPv4 时，可新建 direct-v6 并在路由中让指定网站走 IPv6 出口）。
                  </span>
                </div>
              )}

              {draft.protocol !== 'freedom' && draft.source_inbound_id && (
                <div className="sm:col-span-2 flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg bg-primary/5 border border-primary/25">
                  <div className="space-y-0.5">
                    <div className="font-medium text-foreground">
                      自动为落地入站开防火墙白名单
                    </div>
                    <div className="text-[11px] text-muted-foreground leading-relaxed">
                      开启后将自动在目标落地入站放行当前绑定的中转节点 IP（即使落地入站当前已公开，也会持久记录此关联，关闭公开后无缝保留白名单不断流）；删除本出站或关闭此开关时自动撤回。
                    </div>
                  </div>
                  <Switch
                    checked={draft.firewall_auto_allow}
                    onChange={(next) => setDraft({ ...draft, firewall_auto_allow: next })}
                    ariaLabel="自动为落地入站开防火墙白名单"
                  />
                </div>
              )}

              <div className="sm:col-span-2 flex items-center justify-between px-3 py-2 rounded-lg bg-muted/40 border border-border">
                <div>
                  <div className="font-medium">启用该出站</div>
                  <div className="text-[11px] text-muted-foreground">
                    停用后将从节点快照移除，不参与路由转发
                  </div>
                </div>
                <Switch
                  checked={draft.enabled}
                  onChange={(next) => setDraft({ ...draft, enabled: next })}
                  ariaLabel="启用出站"
                />
              </div>
            </div>

            <div className="p-3.5 rounded-xl border border-border bg-muted/40 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-1">
                <span className="font-semibold">部署到哪些线路节点（支持多节点单跳出站）</span>
                <span className="text-muted-foreground">
                  已选 {draft.node_uuids.length} 台 · 通过虚拟入站 + 路由指定落地
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {servers.map((s) => {
                  const isSourceNode = Boolean(
                    disabledSourceNodeUuid && s.uuid === disabledSourceNodeUuid,
                  );
                  const checked = !isSourceNode && draft.node_uuids.includes(s.uuid);
                  return (
                    <button
                      key={s.uuid}
                      type="button"
                      disabled={isSourceNode}
                      title={
                        isSourceNode
                          ? '已选为导入来源服务器，不能将出站部署到来源机自身'
                          : undefined
                      }
                      onClick={() => toggleNode(s.uuid)}
                      className={`px-3 py-1.5 rounded-md border transition ${
                        isSourceNode
                          ? 'border-border bg-muted text-muted-foreground opacity-45 cursor-not-allowed'
                          : checked
                            ? 'pill-primary font-medium'
                            : 'border-border bg-card text-foreground hover:bg-accent'
                      }`}
                    >
                      {isSourceNode ? '⊘ ' : checked ? '✓ ' : '+ '}
                      {s.name}
                      {isSourceNode ? ' (来源机)' : ''}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {/* OUT TAB 2: STREAM & SECURITY */}
        {modalTab === 'stream' && (
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <span className="block text-muted-foreground">传输协议 (transport)</span>
                <AppSelect
                  value={draft.transport}
                  onValueChange={(val) => setDraft({ ...draft, transport: val })}
                  ariaLabel="选择传输协议"
                  className="bg-card"
                  options={[
                    { value: 'tcp', label: 'tcp (raw)' },
                    { value: 'ws', label: 'ws (WebSocket)' },
                    { value: 'grpc', label: 'grpc' },
                    { value: 'httpupgrade', label: 'httpupgrade' },
                    { value: 'xhttp', label: 'xhttp (Xray)' },
                  ]}
                />
              </div>
              <div className="space-y-1">
                <span className="block text-muted-foreground">安全模式 (security)</span>
                <AppSelect
                  value={draft.security}
                  onValueChange={(val) => setDraft({ ...draft, security: val })}
                  ariaLabel="选择安全模式"
                  className="bg-card"
                  options={[
                    { value: 'none', label: 'none' },
                    { value: 'tls', label: 'tls' },
                    { value: 'reality', label: 'reality' },
                  ]}
                />
              </div>

              {draft.transport === 'ws' && (
                <>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">WebSocket 路径 (ws_path)</span>
                    <Input
                      value={draft.ws_path}
                      onChange={(e) => setDraft({ ...draft, ws_path: e.target.value })}
                      placeholder="/"
                      className="font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">WebSocket Host (ws_host)</span>
                    <Input
                      value={draft.ws_host}
                      onChange={(e) => setDraft({ ...draft, ws_host: e.target.value })}
                      placeholder="可选"
                      className="font-mono"
                    />
                  </label>
                </>
              )}

              {draft.transport === 'grpc' && (
                <label className="space-y-1 sm:col-span-2">
                  <span className="block text-muted-foreground">gRPC ServiceName (grpc_service)</span>
                  <Input
                    value={draft.grpc_service}
                    onChange={(e) => setDraft({ ...draft, grpc_service: e.target.value })}
                    placeholder="gun"
                    className="font-mono"
                  />
                </label>
              )}

              {(draft.transport === 'httpupgrade' || draft.transport === 'xhttp') && (
                <>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">HTTP 路径 (http_path)</span>
                    <Input
                      value={draft.http_path}
                      onChange={(e) => setDraft({ ...draft, http_path: e.target.value })}
                      placeholder="/"
                      className="font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">HTTP Host (http_host)</span>
                    <Input
                      value={draft.http_host}
                      onChange={(e) => setDraft({ ...draft, http_host: e.target.value })}
                      placeholder="可选"
                      className="font-mono"
                    />
                  </label>
                  {draft.transport === 'xhttp' && (
                    <div className="space-y-1">
                      <span className="block text-muted-foreground">XHTTP 模式 (http_mode)</span>
                      <AppSelect
                        value={draft.http_mode}
                        onValueChange={(val) => setDraft({ ...draft, http_mode: val })}
                        ariaLabel="选择 XHTTP 模式"
                        className="bg-card"
                        options={[
                          { value: 'auto', label: 'auto' },
                          { value: 'packet-up', label: 'packet-up' },
                          { value: 'stream-up', label: 'stream-up' },
                          { value: 'stream-one', label: 'stream-one' },
                        ]}
                      />
                    </div>
                  )}
                </>
              )}

              <label className="space-y-1">
                <span className="block text-muted-foreground">SNI (server_name)</span>
                <Input
                  value={draft.sni}
                  onChange={(e) => setDraft({ ...draft, sni: e.target.value })}
                  placeholder="例如 example.com"
                  className="font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="block text-muted-foreground">uTLS 指纹 (fingerprint)</span>
                <Input
                  value={draft.fingerprint}
                  onChange={(e) => setDraft({ ...draft, fingerprint: e.target.value })}
                  placeholder="例如 chrome / firefox / safari"
                  className="font-mono"
                />
              </label>

              {draft.protocol === 'vless' && (
                <label className="space-y-1">
                  <span className="block text-muted-foreground">VLESS Flow</span>
                  <Input
                    value={draft.flow}
                    onChange={(e) => setDraft({ ...draft, flow: e.target.value })}
                    placeholder="xtls-rprx-vision"
                    className="font-mono"
                  />
                </label>
              )}

              <label className="space-y-1">
                <span className="block text-muted-foreground">ALPN（逗号分隔，可选）</span>
                <Input
                  value={draft.alpn}
                  onChange={(e) => setDraft({ ...draft, alpn: e.target.value })}
                  placeholder="h2,http/1.1"
                  className="font-mono"
                />
              </label>

              {draft.security === 'reality' && (
                <>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">
                      REALITY Public Key (reality_public_key)
                    </span>
                    <Input
                      value={draft.reality_public_key}
                      onChange={(e) => setDraft({ ...draft, reality_public_key: e.target.value })}
                      placeholder="Base64Url 公钥"
                      className="font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">
                      REALITY Short ID (reality_short_id)
                    </span>
                    <Input
                      value={draft.reality_short_id}
                      onChange={(e) => setDraft({ ...draft, reality_short_id: e.target.value })}
                      placeholder="16 进制短 ID，可选"
                      className="font-mono"
                    />
                  </label>
                </>
              )}

              {draft.protocol === 'hysteria2' && (
                <>
                  <label className="space-y-1">
                    <span className="block text-muted-foreground">Salamander 混淆密码</span>
                    <Input
                      value={draft.obfs_password}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          obfs_type: e.target.value ? 'salamander' : '',
                          obfs_password: e.target.value,
                        })
                      }
                      placeholder="留空不启用混淆"
                      className="font-mono"
                    />
                  </label>
                  <div className="grid grid-cols-2 gap-2">
                    <label className="space-y-1">
                      <span className="block text-muted-foreground">上行 Mbps</span>
                      <NumberInput
                        min={0}
                        value={draft.up_mbps}
                        onChange={(v) => setDraft({ ...draft, up_mbps: v })}
                        className={NUMBER_INPUT_CLASS}
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="block text-muted-foreground">下行 Mbps</span>
                      <NumberInput
                        min={0}
                        value={draft.down_mbps}
                        onChange={(v) => setDraft({ ...draft, down_mbps: v })}
                        className={NUMBER_INPUT_CLASS}
                      />
                    </label>
                  </div>
                </>
              )}

              {draft.protocol === 'tuic' && (
                <div className="space-y-1">
                  <span className="block text-muted-foreground">拥塞控制 (congestion_control)</span>
                  <AppSelect
                    value={draft.congestion_control}
                    onValueChange={(val) => setDraft({ ...draft, congestion_control: val })}
                    ariaLabel="选择拥塞控制算法"
                    className="bg-card"
                    options={[
                      { value: 'bbr', label: 'bbr' },
                      { value: 'cubic', label: 'cubic' },
                      { value: 'new_reno', label: 'new_reno' },
                    ]}
                  />
                </div>
              )}

              {draft.security === 'tls' && (
                <div className="sm:col-span-2 flex items-center justify-between px-3 py-2 rounded-lg bg-muted/40 border border-border">
                  <div>
                    <div className="font-medium">跳过证书校验 (insecure)</div>
                    <div className="text-[11px] text-muted-foreground">
                      仅在对端使用自签证书时开启，生产环境建议关闭
                    </div>
                  </div>
                  <Switch
                    checked={draft.insecure}
                    onChange={(next) => setDraft({ ...draft, insecure: next })}
                    ariaLabel="跳过 TLS 证书校验"
                  />
                </div>
              )}
            </div>
          </div>
        )}
      </Modal>

      {/* Centered Multi-Node Probe Result Modal (.modal-md) with 3-Card Summary Strip */}
      <Modal
        open={probeOpen}
        size="md"
        title="节点链路测速与协议握手结果"
        subtitle={`目标：${probeTitle} · 并行执行协议端到端 204 + TCP 握手双指标`}
        onClose={() => setProbeOpen(false)}
        footerLeft={
          <span className="text-muted-foreground tabular-nums">
            {probeAt ? `测速时间：${probeAt}` : ''}
          </span>
        }
        footer={
          <div className="flex gap-2">
            {lastProbePayload && (
              <Button
                variant="outline"
                disabled={probeMutation.isPending}
                onClick={() => void runProbe(probeTitle, lastProbePayload)}
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${probeMutation.isPending ? 'animate-spin' : ''}`}
                />
                {probeMutation.isPending ? '测速中...' : '重新测速'}
              </Button>
            )}
            <Button onClick={() => setProbeOpen(false)}>关闭</Button>
          </div>
        }
      >
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center gap-2">
            <span className="text-muted-foreground shrink-0">测速目标 URL</span>
            <Input
              value={probeUrl}
              onChange={(e) => setProbeUrl(e.target.value)}
              className="flex-1 font-mono"
            />
            {lastProbePayload && (
              <Button
                className="w-full sm:w-auto shrink-0"
                disabled={probeMutation.isPending}
                onClick={() => void runProbe(probeTitle, lastProbePayload)}
              >
                {probeMutation.isPending ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Zap className="h-3.5 w-3.5" />
                )}
                {probeMutation.isPending ? '测速中...' : '重新测速'}
              </Button>
            )}
          </div>

          {/* 3-Card Summary Strip (probeModalSummary) */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-center">
            {probeMutation.isPending ? (
              <div className="sm:col-span-3 p-3 rounded-xl bg-muted/40 border border-border text-muted-foreground">
                正在并行下发探测任务至各节点 Agent...
              </div>
            ) : (
              <>
                <div className="p-3 rounded-xl bg-muted/40 border border-border">
                  <div className="text-muted-foreground">通过项 / 总项</div>
                  <div className="text-base font-bold tabular-nums mt-0.5 text-[var(--success)]">
                    {probeSummary.okCount} / {probeSummary.totalCount}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-muted/40 border border-border">
                  <div className="text-muted-foreground">平均端到端延迟</div>
                  <div className="text-base font-bold tabular-nums mt-0.5">
                    {probeSummary.avgMs !== null ? `${probeSummary.avgMs.toFixed(1)} ms` : '--'}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-muted/40 border border-border">
                  <div className="text-muted-foreground">模式</div>
                  <div className="text-sm font-semibold mt-1 text-foreground">
                    代理协议 204 + TCP
                  </div>
                </div>
              </>
            )}
          </div>

          {probeMutation.isPending ? (
            <LoadingBar text="等待 Agent 返回 TCP 握手与协议端到端 204 探测结果..." />
          ) : probeResults.length === 0 ? (
            <EmptyState
              title="暂无测速结果"
              description="请确认已绑定至少一台在线节点，或检查上方错误提示"
            />
          ) : (
            <Card className="overflow-hidden">
              <div className="hidden sm:block">
                <Table className="min-w-[520px]">
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="px-3.5">探测源 / 检查项</TableHead>
                      <TableHead className="px-3.5">TCP 握手 RTT</TableHead>
                      <TableHead className="px-3.5">协议 204 / TLS 延迟</TableHead>
                      <TableHead className="px-3.5">出口 IP / 证书</TableHead>
                      <TableHead className="px-3.5">诊断结论</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {probeResults.map((r) => {
                      const tcpDisplay = formatProbeTcpRtt(r);
                      const httpDisplay = formatProbeHttpRtt(r);
                      return (
                        <TableRow key={r.node_uuid}>
                          <TableCell className="py-2.5 px-3.5 font-medium">{r.node_name}</TableCell>
                          <TableCell className="py-2.5 px-3.5 font-mono tabular-nums">
                            {tcpDisplay.isError ? (
                              <span className="text-[var(--error)]">{tcpDisplay.text}</span>
                            ) : (
                              tcpDisplay.text
                            )}
                          </TableCell>
                          <TableCell
                            className={`py-2.5 px-3.5 font-mono tabular-nums font-semibold ${
                              r.ok ? 'text-[var(--success)]' : 'text-[var(--error)]'
                            }`}
                          >
                            {httpDisplay}
                          </TableCell>
                          <TableCell className="py-2.5 px-3.5 font-mono text-muted-foreground">
                            {r.egress_ip || '--'}
                          </TableCell>
                          <TableCell className="py-2.5 px-3.5">
                            {r.ok ? (
                              <Pill variant="success">204 OK · 协议握手通过</Pill>
                            ) : (
                              <div className="space-y-0.5">
                                <Pill variant="error">{r.error_category || 'failed'}</Pill>
                                {r.error_detail && (
                                  <div className="text-[10px] text-muted-foreground">
                                    {r.error_detail}
                                  </div>
                                )}
                              </div>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>

              {/* Mobile Probe Result List */}
              <div className="sm:hidden divide-y divide-border">
                {probeResults.map((r) => {
                  const tcpDisplay = formatProbeTcpRtt(r);
                  const httpDisplay = formatProbeHttpRtt(r);
                  return (
                    <div key={r.node_uuid} className="p-3 space-y-2 text-[11px]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-xs text-foreground truncate">
                          {r.node_name}
                        </span>
                        {r.ok ? (
                          <Pill variant="success">204 OK</Pill>
                        ) : (
                          <Pill variant="error">{r.error_category || 'failed'}</Pill>
                        )}
                      </div>
                      <div className="grid grid-cols-2 gap-2">
                        <div>
                          <div className="text-muted-foreground">TCP 握手 RTT</div>
                          <div
                            className={`font-mono tabular-nums mt-0.5 ${
                              tcpDisplay.isError ? 'text-[var(--error)]' : 'text-foreground'
                            }`}
                          >
                            {tcpDisplay.text}
                          </div>
                        </div>
                        <div>
                          <div className="text-muted-foreground">协议 204 延迟</div>
                          <div
                            className={`font-mono tabular-nums font-semibold mt-0.5 ${
                              r.ok ? 'text-[var(--success)]' : 'text-[var(--error)]'
                            }`}
                          >
                            {httpDisplay}
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center justify-between gap-2 text-muted-foreground">
                        <span>出口 IP</span>
                        <span className="font-mono text-foreground break-all">
                          {r.egress_ip || '--'}
                        </span>
                      </div>
                      {!r.ok && r.error_detail && (
                        <div className="text-[11px] text-[var(--error)] break-words rounded bg-[color-mix(in_srgb,var(--error)_8%,var(--card))] px-2 py-1">
                          {r.error_detail}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </Card>
          )}
        </div>
      </Modal>
    </section>
  );
}
