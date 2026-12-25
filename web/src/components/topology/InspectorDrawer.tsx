import type { Edge, Node } from '@xyflow/react';
import {
  Activity,
  ExternalLink,
  GitBranch,
  Globe,
  Link2Off,
  Loader2,
  Lock,
  Pencil,
  Plus,
  Server,
  Shield,
  Trash2,
  X,
} from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { toast } from 'sonner';
import { useProbeOutboundMutation } from '@/api/endpoints';
import type { RouteGroup, TopologyOperation } from '@/api/types';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { AppSelect, type SelectOption } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';
import { formatApiError } from '@/lib/format';
import type {
  ExternalOutboundNodeData,
  IngressNodeData,
  RouterNodeData,
  ServerNodeData,
  TopologyEdgeData,
} from './graphBuilder';

export function InspectorDrawer({
  selectedNode,
  selectedEdge,
  onClose,
  onStageOp,
  onDeleteEdge,
  onEditGroup,
}: {
  selectedNode: Node | null;
  selectedEdge: Edge | null;
  onClose: () => void;
  onStageOp: (op: TopologyOperation, toastMsg?: string) => void;
  onDeleteEdge: (edgeId: string) => void;
  onEditGroup: (group: RouteGroup) => void;
}) {
  const [manualPort, setManualPort] = useState('');
  const [manualProto, setManualProto] = useState<'tcp' | 'udp'>('tcp');
  const [manualComment, setManualComment] = useState('');
  const [probeSummary, setProbeSummary] = useState<string | null>(null);
  const probeMut = useProbeOutboundMutation();

  if (!selectedNode && !selectedEdge) return null;

  return (
    <aside className="absolute right-3.5 top-16 bottom-3.5 w-[340px] max-w-[calc(100vw-28px)] rounded-xl border border-[var(--topo-border)] bg-[var(--topo-glass)] text-[var(--topo-fg)] backdrop-blur-xl flex flex-col z-30 shadow-[var(--topo-shadow-float)] overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b border-[var(--topo-border)] bg-[var(--topo-surface-2)] px-3.5 py-2.5 shrink-0">
        <div className="text-xs font-semibold truncate">
          {selectedEdge ? '连线详情与编译预览' : '节点详情与高级策略'}
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded-md p-1 text-[var(--topo-fg-muted)] hover:bg-[var(--topo-surface-hover)] hover:text-[var(--topo-fg)]"
          aria-label="关闭检查器"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-3.5 space-y-3.5 text-xs scrollbar-thin">
        {/* ================= EDGE INSPECTOR ================= */}
        {selectedEdge && (() => {
          const d = selectedEdge.data as TopologyEdgeData | undefined;
          const meta = (d?.meta ?? {}) as Record<string, unknown>;
          return (
            <>
              <div className="rounded-lg border border-border bg-muted/30 p-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] text-muted-foreground">语义分类</span>
                  <span className="pill-primary rounded-full px-2 py-0.5 text-[10px] font-medium">
                    {d?.category === 'firewall'
                      ? '防火墙入站放行'
                      : d?.category === 'linkage'
                        ? '中转 → 落地联动'
                        : d?.category === 'chain'
                          ? '链式代理 (via_outbound)'
                          : d?.category === 'failover'
                            ? '故障切换备线'
                            : '1:1 路由转发'}
                  </span>
                </div>
                <div className="font-medium text-foreground">{d?.label || selectedEdge.id}</div>
              </div>

              <div className="rounded-lg border border-border bg-background p-2.5 space-y-1">
                <div className="text-[10px] font-medium text-muted-foreground uppercase">
                  底层编译预览
                </div>
                <pre className="whitespace-pre-wrap break-all font-mono text-[10.5px] text-foreground/90">
                  {d?.category === 'firewall'
                    ? meta.kind === 'manual' && meta.cidr
                      ? `nftables:\n  ip saddr ${String(meta.cidr)} ${String(meta.protocol ?? 'tcp')} dport ${String(meta.port ?? '')} accept`
                      : meta.kind === 'geo'
                        ? `nftables:\n  set geoip_${String(meta.code ?? '')}_4 { flags interval; }\n  ${meta.mode === 'exclude' ? `ip saddr @geoip_${String(meta.code ?? '')}_4 drop\n  meta nfproto ipv4 accept` : `ip saddr @geoip_${String(meta.code ?? '')}_4 accept`}`
                        : meta.kind === 'external_inbound'
                          ? `nftables:\n  # 自动同步外部入站 egress_ips 白名单\n  ip saddr <external_egress_ips> accept`
                          : `nftables:\n  # 公开端口放行\n  meta nfproto { ipv4, ipv6 } accept`
                    : d?.category === 'chain'
                      ? `outbound.via_outbound_id = "${String(meta.viaOutboundId ?? '')}"\n# 流量先经前置出站封装，再拨号目标落地`
                      : `outbound / route:\n  source: ${selectedEdge.source} -> ${selectedEdge.target}\n  edge_id: ${selectedEdge.id}`}
                </pre>
              </div>

              <Button
                variant="destructive"
                size="sm"
                className="w-full"
                onClick={() => onDeleteEdge(selectedEdge.id)}
              >
                <Trash2 className="h-3.5 w-3.5" />
                删除此连线（暂存草稿）
              </Button>
            </>
          );
        })()}

        {/* ================= SERVER NODE INSPECTOR ================= */}
        {selectedNode?.type === 'server' && (() => {
          const d = selectedNode.data as ServerNodeData;
          const srv = d.server;
          return (
            <>
              <div className="rounded-lg border border-border bg-muted/30 p-3 space-y-1.5">
                <div className="flex items-center gap-2">
                  <Server className="h-4 w-4 text-primary" />
                  <div className="font-semibold truncate">{srv.name}</div>
                </div>
                <div className="font-mono text-[11px] text-muted-foreground">
                  IPv4: {srv.ipv4 || '—'} {srv.ipv6 ? `· IPv6: ${srv.ipv6}` : ''}
                </div>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  <span className={srv.online ? 'pill-success rounded px-1.5 py-0.5 text-[10px]' : 'pill-muted rounded px-1.5 py-0.5 text-[10px]'}>
                    {srv.online ? '在线' : '离线'}
                  </span>
                  <span
                    className={
                      srv.firewall_geoip_supported
                        ? 'pill-primary rounded px-1.5 py-0.5 text-[10px]'
                        : 'pill-warning rounded px-1.5 py-0.5 text-[10px]'
                    }
                  >
                    {srv.firewall_geoip_supported ? 'nftables GeoIP 就绪' : '未就绪 GeoIP (需 nftables)'}
                  </span>
                </div>
              </div>

              {/* Host-level hardening tucked cleanly inside drawer (never clutters card face) */}
              <div className="rounded-lg border border-border bg-card p-3 space-y-2.5">
                <div className="text-[11px] font-semibold flex items-center gap-1.5">
                  <Shield className="h-3.5 w-3.5 text-primary" />
                  主机级底层策略（仅兜底画布外未声明端口）
                </div>
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium">未声明端口默认拒绝</div>
                    <div className="text-[10px] text-muted-foreground">
                      画布内端口已由左侧连线决定；此开关控制宿主机其余端口默认策略。
                    </div>
                  </div>
                  <Switch
                    checked={srv.default_deny}
                    onChange={(next) =>
                      onStageOp(
                        {
                          kind: 'set_host_policy',
                          node_uuid: srv.uuid,
                          default_deny: next,
                        },
                        `已暂存 ${srv.name} 主机默认拒绝 = ${next ? '开启' : '关闭'}`,
                      )
                    }
                  />
                </div>
                <div className="flex items-center justify-between gap-2 border-t border-border/60 pt-2">
                  <div>
                    <div className="font-medium">禁 Ping (ICMP)</div>
                    <div className="text-[10px] text-muted-foreground">
                      丢弃公网 ICMP Echo 请求（IPv4/IPv6）
                    </div>
                  </div>
                  <Switch
                    checked={srv.block_ping}
                    onChange={(next) =>
                      onStageOp(
                        {
                          kind: 'set_host_policy',
                          node_uuid: srv.uuid,
                          block_ping: next,
                        },
                        `已暂存 ${srv.name} 禁 Ping = ${next ? '开启' : '关闭'}`,
                      )
                    }
                  />
                </div>
              </div>

              {/* SSH Isolation Read-Only Box */}
              <div className="rounded-lg border border-border bg-muted/25 p-3 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-medium flex items-center gap-1.5">
                    <Lock className="h-3.5 w-3.5 text-emerald-500" />
                    SSH 独立隔离保护
                  </span>
                  <span className="font-mono text-[11px]">:{srv.ssh_port}</span>
                </div>
                <div className="text-[10.5px] text-muted-foreground">
                  SSH 白名单与临时放行在防火墙独立页签管理，拓扑画布不会误改 SSH 规则。
                </div>
              </div>

              {/* Quick Add Unmanaged Host Port */}
              <div className="rounded-lg border border-border bg-card p-3 space-y-2">
                <div className="text-[11px] font-semibold">添加非托管宿主机端口（如 Nginx / 80）</div>
                <div className="grid grid-cols-12 gap-1.5">
                  <Input
                    value={manualPort}
                    onChange={(e) => setManualPort(e.target.value)}
                    placeholder="端口如 80 或 8000-8010"
                    className="col-span-8 h-7.5 font-mono text-[11px]"
                  />
                  <div className="col-span-4">
                    <AppSelect
                      value={manualProto}
                      onValueChange={(v) => setManualProto(v as 'tcp' | 'udp')}
                      options={
                        [
                          { value: 'tcp', label: 'TCP' },
                          { value: 'udp', label: 'UDP' },
                        ] satisfies readonly SelectOption[]
                      }
                      className="h-7.5 text-[11px]"
                      ariaLabel="端口协议"
                    />
                  </div>
                </div>
                <Input
                  value={manualComment}
                  onChange={(e) => setManualComment(e.target.value)}
                  placeholder="备注（如 Caddy HTTPS）"
                  className="h-7.5 text-[11px]"
                />
                <Button
                  size="xs"
                  variant="outline"
                  className="w-full"
                  onClick={() => {
                    if (!manualPort.trim()) {
                      toast.error('请填写端口号');
                      return;
                    }
                    onStageOp(
                      {
                        kind: 'create_manual_fw_rule',
                        node_uuid: srv.uuid,
                        action: 'allow',
                        protocol: manualProto,
                        port: manualPort.trim(),
                        source_kind: 'any',
                        stack: 'v4',
                        comment: manualComment.trim() || `端口 ${manualPort.trim()}`,
                      },
                      `已暂存宿主机端口 ${manualPort.trim()}/${manualProto}`,
                    );
                    setManualPort('');
                    setManualComment('');
                  }}
                >
                  <Plus className="h-3 w-3" /> 添加并放行（暂存）
                </Button>
              </div>

              <div className="flex flex-wrap gap-1.5">
                <Link
                  to={`/inbounds`}
                  className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-2 py-1 text-[11px] hover:bg-muted"
                >
                  管理入站 <ExternalLink className="h-3 w-3" />
                </Link>
                <Link
                  to={`/firewall`}
                  className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-2 py-1 text-[11px] hover:bg-muted"
                >
                  防火墙明细 <ExternalLink className="h-3 w-3" />
                </Link>
                <Link
                  to={`/servers/${encodeURIComponent(srv.uuid)}`}
                  className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-2 py-1 text-[11px] hover:bg-muted"
                >
                  节点详情 <ExternalLink className="h-3 w-3" />
                </Link>
              </div>
            </>
          );
        })()}

        {/* ================= INGRESS NODE INSPECTOR ================= */}
        {selectedNode?.type === 'ingress' && (() => {
          const d = selectedNode.data as IngressNodeData;
          return (
            <div className="space-y-3">
              <div className="rounded-lg border border-border bg-muted/30 p-3 space-y-1.5">
                <div className="flex items-center gap-2 font-semibold">
                  <Globe className="h-4 w-4 text-emerald-500" />
                  <span>{d.title}</span>
                </div>
                <div className="text-[11px] text-muted-foreground">{d.subtitle}</div>
                <div className="font-mono text-[11px] text-primary">{d.badge}</div>
              </div>

              {d.kind === 'cidr' && (
                <div className="rounded-lg border border-border bg-card p-3 space-y-1.5 text-[11px] text-muted-foreground">
                  <div>
                    按自定义 IP / CIDR 白名单放行（<code className="font-mono">{d.cidr}</code>），直接编译为宿主机防火墙放行规则，无需依赖 GeoData 规则库。
                  </div>
                </div>
              )}

              {d.kind === 'geo' && (
                <div className="rounded-lg border border-border bg-card p-3 space-y-1.5 text-[11px] text-muted-foreground">
                  <div>
                    此入口由面板动态读取当前 GeoData 规则库（<code className="font-mono">geoip/{d.geoCode}.srs</code>）编译为 Linux <code className="font-mono">nftables</code> 内存前缀集合（interval set）。
                  </div>
                  <div>
                    当 GeoData 规则库定时或手动更新时，所有引用该集合的节点将自动热更新防火墙规则。
                  </div>
                </div>
              )}

              {d.kind === 'external' && d.externalInbound && (
                <div className="rounded-lg border border-border bg-card p-3 space-y-2">
                  <div className="text-[11px] font-medium">已登记出口 IP 白名单</div>
                  {(d.externalInbound.settings?.egress_ips?.length ?? 0) > 0 ? (
                    <div className="flex flex-wrap gap-1">
                      {d.externalInbound.settings!.egress_ips!.map((ip) => (
                        <span
                          key={ip}
                          className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-500"
                        >
                          {ip}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <div className="text-[11px] text-amber-500">
                      尚未填写出口 IP，请前往「入站管理」编辑此外部入站的 egress_ips。
                    </div>
                  )}
                  <Link
                    to="/inbounds"
                    className="inline-flex items-center gap-1 text-[11px] text-primary hover:underline"
                  >
                    前往入站管理编辑 <ExternalLink className="h-3 w-3" />
                  </Link>
                </div>
              )}
            </div>
          );
        })()}

        {/* ================= ROUTER GROUP INSPECTOR ================= */}
        {selectedNode?.type === 'router' && (() => {
          const d = selectedNode.data as RouterNodeData;
          const g = d.group;
          return (
            <div className="space-y-3">
              <div className="rounded-lg border border-border bg-muted/30 p-3 space-y-1.5">
                <div className="flex items-center gap-2 font-semibold">
                  <GitBranch className="h-4 w-4 text-violet-500" />
                  <span>{g.name}</span>
                </div>
                <div className="text-[11px] text-muted-foreground">
                  规则数：{g.rules.length} · 兜底：{g.final_outbound_tag || 'direct'} · 已绑定入口：
                  {g.bindings.length}
                </div>
              </div>

              <div className="rounded-lg border border-border bg-card p-3 flex items-center justify-between gap-2">
                <div>
                  <div className="font-medium">继承全局公共前置规则</div>
                  <div className="text-[10px] text-muted-foreground">
                    开启后自动前置应用「全局公共前置规则」
                  </div>
                </div>
                <Switch
                  checked={g.inherit_global_base}
                  onChange={(next) =>
                    onStageOp(
                      {
                        kind: 'upsert_route_group',
                        group_id: g.id,
                        route_group: {
                          name: g.name,
                          description: g.description,
                          inherit_global_base: next,
                          final_outbound_tag: g.final_outbound_tag,
                          is_global_base: g.is_global_base,
                          rules: g.rules,
                        },
                      },
                      `已暂存 ${g.name} 继承全局前置 = ${next ? '开启' : '关闭'}`,
                    )
                  }
                />
              </div>

              <div className="flex gap-2">
                <Button size="sm" variant="outline" className="flex-1" onClick={() => onEditGroup(g)}>
                  <Pencil className="h-3.5 w-3.5" /> 编辑规则
                </Button>
                <Button
                  size="sm"
                  variant="destructive"
                  onClick={() => {
                    onStageOp(
                      { kind: 'delete_route_group', group_id: g.id },
                      `已暂存删除分流开关板「${g.name}」`,
                    );
                    onClose();
                  }}
                >
                  <Trash2 className="h-3.5 w-3.5" /> 删除
                </Button>
              </div>
            </div>
          );
        })()}

        {/* ================= EXTERNAL OUTBOUND INSPECTOR ================= */}
        {selectedNode?.type === 'externalOutbound' && (() => {
          const d = selectedNode.data as ExternalOutboundNodeData;
          const ob = d.outbound;
          return (
            <div className="space-y-3">
              <div className="rounded-lg border border-border bg-muted/30 p-3 space-y-1.5">
                <div className="font-semibold">{ob.tag}</div>
                <div className="font-mono text-[11px] text-muted-foreground">
                  {ob.protocol.toUpperCase()} · {ob.address}:{ob.port}
                </div>
                {ob.via_outbound_tag && (
                  <div className="text-[11px] text-pink-500">
                    当前经由前置出站：{ob.via_outbound_tag}
                  </div>
                )}
              </div>

              <div className="flex flex-col gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={probeMut.isPending}
                  onClick={async () => {
                    try {
                      const res = await probeMut.mutateAsync({ outbound_id: ob.id });
                      const okCount = res.results.filter((r) => r.ok).length;
                      setProbeSummary(
                        res.results.length === 0
                          ? '暂无在线节点可执行探测'
                          : `探测完成：${okCount}/${res.results.length} 个节点连通`,
                      );
                    } catch (err) {
                      toast.error(formatApiError(err));
                    }
                  }}
                >
                  {probeMut.isPending ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Activity className="h-3.5 w-3.5" />
                  )}
                  执行 204 连通性探测
                </Button>
                {probeSummary && (
                  <div className="rounded border border-border bg-muted/30 px-2.5 py-1.5 text-[11px]">
                    {probeSummary}
                  </div>
                )}
                {ob.via_outbound_id && (
                  <Button
                    size="sm"
                    variant="destructive"
                    onClick={() =>
                      onStageOp(
                        { kind: 'set_outbound_chain', outbound_id: ob.id, via_outbound_id: '' },
                        `已暂存解除 ${ob.tag} 的链式前置出站`,
                      )
                    }
                  >
                    <Link2Off className="h-3.5 w-3.5" /> 解除链式前置 (via_outbound)
                  </Button>
                )}
              </div>
            </div>
          );
        })()}
      </div>
    </aside>
  );
}
