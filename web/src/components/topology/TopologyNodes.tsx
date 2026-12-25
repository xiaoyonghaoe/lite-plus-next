import { Handle, Position, type NodeProps } from '@xyflow/react';
import {
  ArrowDown,
  ArrowUp,
  Cloud,
  GitBranch,
  Globe,
  Lock,
  LockOpen,
  Pencil,
  Puzzle,
  Server,
  Shield,
  ShieldBan,
  Trash2,
  X,
} from 'lucide-react';
import { memo } from 'react';
import type { TopologyInboundItem } from '@/api/types';
import { cn } from '@/lib/utils';
import type {
  ExternalOutboundNodeData,
  IngressNodeData,
  RouterNodeData,
  ServerNodeData,
} from './graphBuilder';

function InboundFirewallPill({ inb }: { inb: TopologyInboundItem }) {
  const geoRules = inb.firewall_geo_rules ?? [];
  const extCount = inb.firewall_allow_external_inbounds?.length ?? 0;
  const linkedCount = (inb.firewall_linked_outbounds ?? []).reduce(
    (sum, ob) => sum + (ob.enabled ? ob.nodes.length : 0),
    0,
  );
  const wlCount = linkedCount + extCount + (inb.firewall_allow_nodes?.length ?? 0);

  if (inb.firewall_public) {
    return (
      <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium bg-emerald-500/15 text-emerald-500 border border-emerald-500/30">
        <LockOpen className="h-2.5 w-2.5" /> 公开
      </span>
    );
  }
  if (geoRules.length > 0) {
    const first = geoRules[0]!;
    return (
      <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium bg-cyan-500/15 text-cyan-500 border border-cyan-500/30">
        <Shield className="h-2.5 w-2.5" />
        {first.mode === 'exclude' ? `!${first.code}` : first.code}
        {geoRules.length > 1 ? `+${geoRules.length - 1}` : ''}
      </span>
    );
  }
  if (wlCount > 0) {
    return (
      <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium bg-blue-500/15 text-blue-500 border border-blue-500/30">
        <Lock className="h-2.5 w-2.5" /> 白名单({wlCount})
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium bg-rose-500/12 text-rose-500 border border-rose-500/30"
      title="左侧未连入任何流量入口，端口自动封禁"
    >
      <ShieldBan className="h-2.5 w-2.5" /> 已封禁
    </span>
  );
}

export const IngressNode = memo(function IngressNode({ id, data, selected }: NodeProps) {
  const d = data as IngressNodeData;
  const accentBorder =
    d.kind === 'all'
      ? 'border-l-emerald-500'
      : d.kind === 'geo'
        ? 'border-l-cyan-500'
        : 'border-l-amber-500';
  const badgeStyle =
    d.kind === 'all'
      ? 'bg-emerald-500/12 text-emerald-500 border-emerald-500/30'
      : d.kind === 'geo'
        ? 'bg-cyan-500/12 text-cyan-500 border-cyan-500/30'
        : 'bg-amber-500/12 text-amber-500 border-amber-500/30';

  return (
    <div
      className={cn(
        'group relative w-[232px] rounded-xl border border-border border-l-4 bg-card text-card-foreground shadow-sm transition-all',
        accentBorder,
        selected && 'ring-2 ring-primary/40 border-primary shadow-md',
        d.traceHit && 'ring-2 ring-primary border-primary shadow-lg shadow-primary/20',
        d.dimmed && 'opacity-25',
      )}
    >
      {d.kind === 'geo' && d.onRemoveCustom && (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            d.onRemoveCustom?.(id);
          }}
          title="从画布移除此 GeoIP 入口"
          className="nodrag absolute -top-2 -right-2 z-20 h-5 w-5 rounded-full border border-rose-500/40 bg-card text-rose-500 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center hover:bg-rose-500 hover:text-white shadow"
        >
          <X className="h-3 w-3" />
        </button>
      )}
      <div className="flex items-center gap-2.5 px-3 py-2.5">
        <div
          className={cn(
            'flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border',
            badgeStyle,
          )}
        >
          {d.kind === 'all' ? (
            <Globe className="h-4 w-4" />
          ) : d.kind === 'geo' ? (
            <Shield className="h-4 w-4" />
          ) : (
            <Puzzle className="h-4 w-4" />
          )}
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-xs font-semibold">{d.title}</div>
          <div className="mt-1 flex items-center gap-1">
            <span
              className={cn(
                'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium truncate max-w-[162px]',
                badgeStyle,
              )}
            >
              {d.badge}
            </span>
          </div>
        </div>
      </div>
      <Handle
        id="out"
        type="source"
        position={Position.Right}
        className="!h-3 !w-3 !border-2 !border-emerald-500 !bg-card hover:!scale-125 transition-transform"
      />
    </div>
  );
});

export const ServerNode = memo(function ServerNode({ data, selected }: NodeProps) {
  const d = data as ServerNodeData;
  const { server, inbounds, manualRules, traceSlots = [] } = d;
  const traceSet = new Set(traceSlots);

  return (
    <div
      className={cn(
        'w-[314px] rounded-xl border border-border bg-card text-card-foreground shadow-sm transition-all',
        selected && 'ring-2 ring-primary/40 border-primary shadow-md',
        d.traceHit && 'ring-2 ring-primary border-primary shadow-lg shadow-primary/20',
        d.dimmed && 'opacity-25',
      )}
    >
      {/* Clean Header: Online Dot + Server Name/IP + SSH Read-Only Badge (No default_deny clutter!) */}
      <div className="flex items-center justify-between gap-2 rounded-t-xl border-b border-border bg-muted/40 px-3 py-2">
        <div className="flex items-center gap-2 min-w-0">
          <span
            className={cn(
              'h-2 w-2 shrink-0 rounded-full',
              server.online ? 'bg-emerald-500 shadow-[0_0_0_3px_rgba(16,185,129,0.2)]' : 'bg-muted-foreground/50',
            )}
          />
          <Server className="h-3.5 w-3.5 shrink-0 text-primary" />
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold">
              {server.region ? `[${server.region}] ` : ''}
              {server.name}
            </div>
            <div className="truncate font-mono text-[10px] text-muted-foreground">
              {server.ipv4 || server.ipv6 || '待上报 IP'}
            </div>
          </div>
        </div>
        <span
          className={cn(
            'inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px]',
            server.ssh_whitelist_enabled
              ? 'bg-emerald-500/12 text-emerald-500 border-emerald-500/30'
              : 'bg-amber-500/12 text-amber-500 border-amber-500/30',
          )}
          title="SSH 规则独立隔离管理（主机级加固选项请点击节点在右侧抽屉查看）"
        >
          {server.ssh_whitelist_enabled ? <Lock className="h-2.5 w-2.5" /> : <LockOpen className="h-2.5 w-2.5" />}
          :{server.ssh_port}
        </span>
      </div>

      {/* Inbound Slots */}
      <div className="flex items-center justify-between px-3 py-1 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
        <span>入站插槽（左连入口即放行）</span>
        <span>右: 唯一路由</span>
      </div>

      {inbounds.length === 0 ? (
        <div className="border-t border-border/60 px-3 py-3 text-center text-[11px] text-muted-foreground">
          暂无托管入站
        </div>
      ) : (
        <div className="divide-y divide-border/60">
          {inbounds.map((inb) => {
            const inbHit = traceSet.has(inb.id);
            return (
              <div key={inb.id}>
                <div
                  className={cn(
                    'relative flex items-center justify-between gap-2 px-3.5 py-2 hover:bg-muted/40 transition-colors',
                    !inb.enabled && 'opacity-50',
                    inbHit && 'bg-primary/12 shadow-[inset_3px_0_0_var(--primary)]',
                  )}
                >
                  <Handle
                    id={`in:${inb.id}`}
                    type="target"
                    position={Position.Left}
                    className="!h-2.5 !w-2.5 !border-2 !border-emerald-500 !bg-card hover:!scale-125"
                  />
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="rounded bg-primary/12 border border-primary/25 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-primary">
                      :{inb.port}
                    </span>
                    <span className="truncate text-[11.5px] font-medium">{inb.name}</span>
                    <span className="text-[10px] font-mono text-muted-foreground uppercase">
                      {inb.core === 'xray' ? 'X' : inb.core === 'sing-box' ? 'S' : 'MT'}
                    </span>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <InboundFirewallPill inb={inb} />
                  </div>
                  <Handle
                    id={`out:${inb.id}`}
                    type="source"
                    position={Position.Right}
                    className="!h-2.5 !w-2.5 !border-2 !border-blue-500 !bg-card hover:!scale-125"
                  />
                </div>

                {/* Virtual Inbound Sub-Rows */}
                {(inb.virtual_inbounds ?? []).map((v) => {
                  const vKey = `${inb.id}::${v.id}`;
                  const vUsers = inb.virtual_user_counts?.[String(v.id)] ?? 0;
                  const vHit = traceSet.has(vKey);
                  return (
                    <div
                      key={v.id}
                      className={cn(
                        'relative flex items-center justify-between gap-2 bg-muted/25 pl-6 pr-3.5 py-1.5 hover:bg-muted/45 transition-colors border-t border-border/40',
                        vHit && 'bg-primary/15 shadow-[inset_3px_0_0_var(--primary)]',
                      )}
                    >
                      <span className="pointer-events-none absolute left-3.5 top-0 h-1/2 w-2 border-l border-b border-border rounded-bl" />
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="truncate text-[11px] font-medium">[{v.name}]</span>
                        <span className="text-[10px] text-muted-foreground">虚拟</span>
                      </div>
                      <span
                        className={cn(
                          'rounded px-1.5 py-0.5 text-[10px] border',
                          vUsers > 0
                            ? 'bg-violet-500/12 text-violet-500 border-violet-500/30'
                            : 'bg-muted text-muted-foreground border-border',
                        )}
                        title={vUsers === 0 ? '暂无活跃授权用户，路由将在授权后自动生效' : undefined}
                      >
                        {vUsers > 0 ? `${vUsers} 人` : '0人·待激活'}
                      </span>
                      <Handle
                        id={`out:${vKey}`}
                        type="source"
                        position={Position.Right}
                        className="!h-2.5 !w-2.5 !border-2 !border-violet-500 !bg-card hover:!scale-125"
                      />
                    </div>
                  );
                })}
              </div>
            );
          })}
        </div>
      )}

      {/* Optional Manual Unmanaged Host Ports */}
      {manualRules.length > 0 && (
        <div className="border-t border-border">
          <div className="flex items-center justify-between px-3 py-1 text-[10px] font-medium uppercase tracking-wide text-muted-foreground bg-muted/20">
            <span>非托管宿主机端口</span>
            <span>仅防火墙</span>
          </div>
          <div className="divide-y divide-border/50">
            {manualRules.map((mr) => (
              <div
                key={mr.id}
                className="relative flex items-center justify-between gap-2 px-3.5 py-1.5 text-[11px]"
              >
                <Handle
                  id={`in:manual:${mr.id}`}
                  type="target"
                  position={Position.Left}
                  className="!h-2.5 !w-2.5 !border-2 !border-amber-500 !bg-card"
                />
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className="rounded bg-amber-500/12 border border-amber-500/30 px-1.5 py-0.5 font-mono text-[10px] text-amber-500">
                    :{mr.port}
                  </span>
                  <span className="truncate text-muted-foreground">
                    {mr.comment || `${mr.protocol.toUpperCase()} 手动规则`}
                  </span>
                </div>
                <span className="font-mono text-[10px] text-muted-foreground shrink-0">
                  {mr.source_kind === 'geoip_not'
                    ? `!${mr.source_ref}`
                    : mr.source_kind === 'geoip'
                      ? mr.source_ref
                      : mr.source || '全网'}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
});

export const RouterNode = memo(function RouterNode({ data, selected }: NodeProps) {
  const d = data as RouterNodeData;
  const { group, hasGlobalBase, traceRuleIds = [] } = d;
  const hitSet = new Set(traceRuleIds);
  const hasCustomFinal =
    group.final_outbound_tag &&
    group.final_outbound_tag !== 'direct' &&
    group.final_outbound_tag !== 'block';

  return (
    <div
      className={cn(
        'group relative w-[324px] rounded-xl border border-border bg-card text-card-foreground shadow-sm transition-all',
        selected && 'ring-2 ring-violet-500/40 border-violet-500 shadow-md',
        d.traceHit && 'ring-2 ring-primary border-primary shadow-lg shadow-primary/20',
        d.dimmed && 'opacity-25',
      )}
    >
      {d.onDeleteGroup && (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            d.onDeleteGroup?.(group.id);
          }}
          title="删除分流开关板"
          className="nodrag absolute -top-2 -right-2 z-20 h-5 w-5 rounded-full border border-rose-500/40 bg-card text-rose-500 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center hover:bg-rose-500 hover:text-white shadow"
        >
          <Trash2 className="h-2.5 w-2.5" />
        </button>
      )}

      <div className="relative flex items-center justify-between gap-2 rounded-t-xl border-b border-border bg-violet-500/10 px-3 py-2">
        <Handle
          id="in"
          type="target"
          position={Position.Left}
          className="!h-3 !w-3 !border-2 !border-violet-500 !bg-card hover:!scale-125"
        />
        <div className="flex items-center gap-2 min-w-0">
          <GitBranch className="h-3.5 w-3.5 shrink-0 text-violet-500" />
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold">{group.name}</div>
            <div className="text-[10px] text-muted-foreground">
              1:1 绑定 · {group.inherit_global_base && hasGlobalBase ? '继承全局前置' : '独立分流'}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            d.onEditGroup?.(group);
          }}
          className="nodrag inline-flex h-6 w-6 items-center justify-center rounded-md border border-border bg-card text-muted-foreground hover:text-foreground hover:border-primary/40"
          title="编辑分流开关板与规则"
        >
          <Pencil className="h-3 w-3" />
        </button>
      </div>

      <div className="divide-y divide-border/60">
        {group.rules.length === 0 ? (
          <div className="px-3 py-2.5 text-center text-[11px] text-muted-foreground">
            暂无条件规则（点击右上角铅笔新增）
          </div>
        ) : (
          group.rules.map((r, idx) => {
            const condSummary =
              [...(r.domains ?? []), ...(r.ips ?? []), r.ports ? `port:${r.ports}` : '']
                .filter(Boolean)
                .slice(0, 2)
                .join(' · ') || '全流量匹配';
            const isDirect = r.target_outbound_tag === 'direct';
            const isBlock = r.target_outbound_tag === 'block';
            const rHit = hitSet.has(r.id);

            return (
              <div
                key={r.id}
                className={cn(
                  'group/row relative flex items-center justify-between gap-1.5 px-3 py-1.5 hover:bg-muted/40 transition-colors',
                  !r.enabled && 'opacity-45',
                  rHit && 'bg-primary/12 shadow-[inset_3px_0_0_var(--primary)]',
                )}
              >
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className="rounded border border-border bg-muted px-1 py-0.5 font-mono text-[10px] font-semibold text-muted-foreground">
                    #{r.priority}
                  </span>
                  <div className="min-w-0">
                    <div className="truncate font-mono text-[11px] font-medium max-w-[162px]">
                      {condSummary}
                    </div>
                    <div className="truncate text-[10px] text-muted-foreground">
                      {r.name || r.target_outbound_tag}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <div className="nodrag hidden group-hover/row:flex items-center gap-0.5">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        d.onMoveRule?.(group.id, idx, -1);
                      }}
                      className="h-4 w-4 rounded hover:bg-muted inline-flex items-center justify-center text-muted-foreground hover:text-foreground"
                      title="上移优先级"
                    >
                      <ArrowUp className="h-2.5 w-2.5" />
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        d.onMoveRule?.(group.id, idx, 1);
                      }}
                      className="h-4 w-4 rounded hover:bg-muted inline-flex items-center justify-center text-muted-foreground hover:text-foreground"
                      title="下移优先级"
                    >
                      <ArrowDown className="h-2.5 w-2.5" />
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        d.onDeleteRule?.(group.id, r.id);
                      }}
                      className="h-4 w-4 rounded hover:bg-rose-500/15 inline-flex items-center justify-center text-muted-foreground hover:text-rose-500"
                      title="删除此规则"
                    >
                      <X className="h-2.5 w-2.5" />
                    </button>
                  </div>
                  {isDirect ? (
                    <span className="rounded border border-emerald-500/30 bg-emerald-500/12 px-1.5 py-0.5 text-[10px] font-medium text-emerald-500">
                      Direct
                    </span>
                  ) : isBlock ? (
                    <span className="rounded border border-rose-500/30 bg-rose-500/12 px-1.5 py-0.5 text-[10px] font-medium text-rose-500">
                      Block
                    </span>
                  ) : (
                    <span className="rounded border border-blue-500/30 bg-blue-500/12 px-1.5 py-0.5 text-[10px] font-medium text-blue-500">
                      {r.failover_policy === 'failover' ? '主+备' : '转发'}
                    </span>
                  )}
                </div>
                {!isDirect && !isBlock && (
                  <Handle
                    id={`out:${r.id}`}
                    type="source"
                    position={Position.Right}
                    className="!h-2.5 !w-2.5 !border-2 !border-blue-500 !bg-card hover:!scale-125"
                  />
                )}
              </div>
            );
          })
        )}

        {/* Final fallback row */}
        <div className="relative flex items-center justify-between gap-2 rounded-b-xl bg-muted/30 px-3 py-1.5">
          <div className="flex items-center gap-1.5">
            <span className="rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
              Final
            </span>
            <span className="text-[11px] text-muted-foreground">未命中兜底</span>
          </div>
          <span
            className={cn(
              'rounded border px-1.5 py-0.5 text-[10px] font-medium',
              group.final_outbound_tag === 'block'
                ? 'border-rose-500/30 bg-rose-500/12 text-rose-500'
                : hasCustomFinal
                  ? 'border-blue-500/30 bg-blue-500/12 text-blue-500'
                  : 'border-emerald-500/30 bg-emerald-500/12 text-emerald-500',
            )}
          >
            {group.final_outbound_tag || 'direct'}
          </span>
          {hasCustomFinal && (
            <Handle
              id="out:final"
              type="source"
              position={Position.Right}
              className="!h-2.5 !w-2.5 !border-2 !border-blue-500 !bg-card"
            />
          )}
        </div>
      </div>
    </div>
  );
});

export const ExternalOutboundNode = memo(function ExternalOutboundNode({
  data,
  selected,
}: NodeProps) {
  const d = data as ExternalOutboundNodeData;
  const { outbound } = d;

  return (
    <div
      className={cn(
        'relative w-[252px] rounded-xl border border-border border-r-4 border-r-pink-500 bg-card text-card-foreground shadow-sm transition-all',
        selected && 'ring-2 ring-pink-500/40 border-pink-500 shadow-md',
        d.traceHit && 'ring-2 ring-primary border-primary shadow-lg shadow-primary/20',
        d.dimmed && 'opacity-25',
      )}
    >
      <Handle
        id="in"
        type="target"
        position={Position.Left}
        className="!h-3 !w-3 !border-2 !border-blue-500 !bg-card hover:!scale-125"
      />
      <div className="flex items-center gap-2.5 px-3 py-2.5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-pink-500/30 bg-pink-500/12 text-pink-500">
          <Cloud className="h-4 w-4" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-xs font-semibold">{outbound.tag}</div>
          <div className="truncate font-mono text-[10px] text-muted-foreground">
            {outbound.protocol.toUpperCase()} · {outbound.address}:{outbound.port}
          </div>
          <div className="mt-1 flex items-center gap-1">
            <span className="rounded border border-pink-500/30 bg-pink-500/12 px-1.5 py-0.5 text-[10px] text-pink-500">
              外部出站 · 右●可链式套娃
            </span>
          </div>
        </div>
      </div>
      <Handle
        id="out"
        type="source"
        position={Position.Right}
        className="!h-3 !w-3 !border-2 !border-pink-500 !bg-card hover:!scale-125"
      />
    </div>
  );
});

export const TOPOLOGY_NODE_TYPES = {
  ingress: IngressNode,
  server: ServerNode,
  router: RouterNode,
  externalOutbound: ExternalOutboundNode,
};
