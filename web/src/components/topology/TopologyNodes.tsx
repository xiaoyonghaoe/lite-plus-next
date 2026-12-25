import { Handle, Position, type NodeProps } from '@xyflow/react';
import {
  ArrowDown,
  ArrowUp,
  Cloud,
  GitBranch,
  Globe,
  Layers,
  Lock,
  LockOpen,
  Pencil,
  Puzzle,
  Server,
  Shield,
  ShieldBan,
  Trash2,
  Users,
  Wifi,
  WifiOff,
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

const REGION_ALIAS_TO_ISO: Record<string, string> = {
  UK: 'GB',
  美国: 'US',
  香港: 'HK',
  中国香港: 'HK',
  日本: 'JP',
  新加坡: 'SG',
  英国: 'GB',
  德国: 'DE',
  台湾: 'TW',
  中国台湾: 'TW',
  中国: 'CN',
  中国大陆: 'CN',
  韩国: 'KR',
  荷兰: 'NL',
  法国: 'FR',
  加拿大: 'CA',
  澳大利亚: 'AU',
  俄罗斯: 'RU',
  印度: 'IN',
  马来西亚: 'MY',
  越南: 'VN',
  泰国: 'TH',
};

function isoToFlagEmoji(raw?: string): string {
  const trimmed = (raw || '').trim();
  if (!trimmed) return '';
  if (/^[\u{1F1E6}-\u{1F1FF}]{2}/u.test(trimmed)) {
    return trimmed.slice(0, 4);
  }
  const alias = REGION_ALIAS_TO_ISO[trimmed] ?? REGION_ALIAS_TO_ISO[trimmed.toUpperCase()];
  const code = (alias || trimmed.slice(0, 2)).toUpperCase();
  if (/^[A-Z]{2}$/.test(code)) {
    return String.fromCodePoint(
      0x1f1e6 + (code.charCodeAt(0) - 65),
      0x1f1e6 + (code.charCodeAt(1) - 65),
    );
  }
  return '';
}

function geoCodeIcon(code?: string): string {
  if (!code) return '🌐';
  const low = code.toLowerCase();
  if (low === 'cloudflare' || low === 'cloudfront' || low === 'fastly') return '☁️';
  if (low === 'private') return '🏠';
  if (low === 'telegram') return '✈️';
  if (low === 'google' || low === 'netflix' || low === 'facebook' || low === 'twitter') return '🌐';
  const flag = isoToFlagEmoji(low);
  return flag || '🛡️';
}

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
      <span className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-semibold bg-emerald-500/14 text-emerald-600 dark:text-emerald-400 border border-emerald-500/35 whitespace-nowrap">
        <LockOpen className="h-2.5 w-2.5" /> 公开
      </span>
    );
  }
  if (geoRules.length > 0) {
    const first = geoRules[0]!;
    return (
      <span className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-semibold bg-cyan-500/14 text-cyan-600 dark:text-cyan-400 border border-cyan-500/35 whitespace-nowrap">
        <Shield className="h-2.5 w-2.5" />
        {first.mode === 'exclude' ? `!${first.code}` : first.code}
        {geoRules.length > 1 ? `+${geoRules.length - 1}` : ''}
      </span>
    );
  }
  if (wlCount > 0) {
    return (
      <span className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-semibold bg-blue-500/14 text-blue-600 dark:text-blue-400 border border-blue-500/35 whitespace-nowrap">
        <Lock className="h-2.5 w-2.5" /> 白名单({wlCount})
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-semibold bg-rose-500/14 text-rose-600 dark:text-rose-400 border border-rose-500/35 whitespace-nowrap"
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
      : d.kind === 'geo' || d.kind === 'cidr'
        ? 'border-l-cyan-500'
        : 'border-l-amber-500';
  const iconBoxStyle =
    d.kind === 'all'
      ? 'bg-emerald-500/14 text-emerald-600 dark:text-emerald-400 border-emerald-500/35'
      : d.kind === 'geo' || d.kind === 'cidr'
        ? 'bg-cyan-500/14 text-cyan-600 dark:text-cyan-400 border-cyan-500/35'
        : 'bg-amber-500/14 text-amber-600 dark:text-amber-400 border-amber-500/35';
  const handleBorder =
    d.kind === 'all'
      ? '!border-emerald-500'
      : d.kind === 'geo' || d.kind === 'cidr'
        ? '!border-cyan-500'
        : '!border-amber-500';

  return (
    <div
      className={cn(
        'group relative w-[238px] rounded-[11px] border border-[var(--topo-border)] border-l-[4px] bg-[var(--topo-surface)] text-[var(--topo-fg)] shadow-[var(--topo-shadow-card)] transition-all hover:border-[var(--topo-border-strong)]',
        accentBorder,
        selected && 'border-blue-500 ring-2 ring-blue-500/30 shadow-[var(--topo-shadow-float)]',
        d.traceHit && 'border-blue-500 ring-2 ring-blue-500/40 shadow-[0_0_24px_rgba(59,130,246,0.35)]',
        d.dimmed && 'opacity-25',
      )}
    >
      {(d.kind === 'geo' || d.kind === 'cidr') && d.onRemoveCustom && (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            d.onRemoveCustom?.(id);
          }}
          title="从画布移除此 IP 规则入口"
          className="nodrag absolute -top-2 -right-2 z-20 h-5 w-5 rounded-full border border-rose-500/40 bg-[var(--topo-surface)] text-rose-500 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center hover:bg-rose-500 hover:text-white shadow"
        >
          <X className="h-3 w-3" />
        </button>
      )}
      <div className="flex items-center gap-2.5 px-3 py-2.5">
        <div
          className={cn(
            'flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border text-base',
            iconBoxStyle,
          )}
        >
          {d.kind === 'all' ? (
            <Globe className="h-4.5 w-4.5" />
          ) : d.kind === 'cidr' ? (
            <Shield className="h-4 w-4" />
          ) : d.kind === 'geo' ? (
            <span className="leading-none">{geoCodeIcon(d.geoCode)}</span>
          ) : (
            <Puzzle className="h-4 w-4" />
          )}
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[12.5px] font-semibold leading-tight">{d.title}</div>
          <div className="truncate text-[10px] text-[var(--topo-fg-muted)] mt-0.5">
            {d.subtitle}
          </div>
          <div className="mt-1 flex items-center gap-1">
            <span
              className={cn(
                'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium truncate max-w-[162px]',
                iconBoxStyle,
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
        className={cn(
          '!h-3 !w-3 !border-2 !bg-[var(--topo-surface)] hover:!scale-125 transition-transform',
          handleBorder,
        )}
      />
    </div>
  );
});

export const ServerNode = memo(function ServerNode({ data, selected }: NodeProps) {
  const d = data as ServerNodeData;
  const { server, inbounds, manualRules, traceSlots = [] } = d;
  const traceSet = new Set(traceSlots);
  const flag = isoToFlagEmoji(server.region);
  const isOnline = server.online;

  return (
    <div
      className={cn(
        'group relative w-[342px] rounded-[12px] border bg-[var(--topo-surface)] text-[var(--topo-fg)] shadow-[var(--topo-shadow-card)] transition-all overflow-visible',
        isOnline
          ? 'border-[var(--topo-border)] hover:border-[var(--topo-border-strong)]'
          : 'border-rose-500/45 border-dashed bg-[var(--topo-surface)]',
        selected && 'border-blue-500 border-solid ring-2 ring-blue-500/30 shadow-[var(--topo-shadow-float)]',
        d.traceHit && 'border-blue-500 border-solid ring-2 ring-blue-500/40 shadow-[0_0_26px_rgba(59,130,246,0.38)]',
        d.dimmed && 'opacity-25',
      )}
    >
      {d.onHideServer && (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            d.onHideServer?.(server.uuid);
          }}
          title="从画布移除此服务器展示（不删除节点，可在左侧组件库随时重新添加）"
          className="nodrag absolute -top-2.5 -right-2.5 z-20 h-5 w-5 rounded-full border border-rose-500/45 bg-[var(--topo-surface)] text-rose-500 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center hover:bg-rose-500 hover:text-white shadow"
        >
          <X className="h-3 w-3" />
        </button>
      )}
      {/* Rich Header: Flag Badge + Name/IP + Prominent Online/Offline Status Pill + SSH Lock */}
      <div
        className={cn(
          'flex items-center justify-between gap-2 rounded-t-[11px] border-b border-[var(--topo-border)] px-3 py-2.5',
          isOnline
            ? 'bg-[var(--topo-surface-2)]'
            : 'bg-rose-500/[0.06] dark:bg-rose-500/[0.09]',
        )}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className={cn(
              'relative flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border text-lg shadow-sm',
              isOnline
                ? 'border-[var(--topo-border)] bg-[var(--topo-surface)]'
                : 'border-rose-500/35 bg-rose-500/10 grayscale-[40%]',
            )}
            title={server.region ? `地区：${server.region}` : '服务器节点'}
          >
            {flag ? (
              <span className="leading-none">{flag}</span>
            ) : (
              <Server className="h-4 w-4 text-blue-500" />
            )}
            <span
              className={cn(
                'absolute -bottom-1 -right-1 h-3 w-3 rounded-full border-2 border-[var(--topo-surface)]',
                isOnline
                  ? 'bg-emerald-500 shadow-[0_0_8px_rgba(34,197,94,0.8)]'
                  : 'bg-rose-500',
              )}
            />
          </div>

          <div className="min-w-0">
            <div className="flex items-center gap-1.5 min-w-0">
              <span className="truncate text-[13px] font-semibold tracking-tight">
                {server.name}
              </span>
              {server.region && (
                <span className="rounded bg-[var(--topo-muted)] border border-[var(--topo-border)] px-1 py-0 text-[9.5px] font-mono font-semibold text-[var(--topo-fg-muted)] uppercase shrink-0">
                  {server.region}
                </span>
              )}
            </div>
            <div className="truncate font-mono text-[10.5px] text-[var(--topo-fg-muted)] mt-0.5">
              {server.ipv4 || server.ipv6 || '待上报 IP'}
            </div>
          </div>
        </div>

        <div className="flex flex-col items-end gap-1 shrink-0">
          {isOnline ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
              <Wifi className="h-2.5 w-2.5" /> 在线
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-600 dark:text-rose-400">
              <WifiOff className="h-2.5 w-2.5" /> 离线
            </span>
          )}
          <span
            className={cn(
              'inline-flex items-center gap-0.5 rounded border px-1.5 py-0 font-mono text-[9.5px]',
              server.ssh_whitelist_enabled
                ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                : 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30',
            )}
            title="SSH 规则独立隔离保护（主机默认拒绝/禁Ping 请点击节点在右侧抽屉查看）"
          >
            {server.ssh_whitelist_enabled ? (
              <Lock className="h-2.5 w-2.5" />
            ) : (
              <LockOpen className="h-2.5 w-2.5" />
            )}
            SSH:{server.ssh_port}
          </span>
        </div>
      </div>

      {/* Inbound Group Section Header */}
      <div className="flex items-center justify-between px-3 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--topo-fg-muted)]">
        <span>入站小组（左连入口放行）</span>
        <span>右: 唯一路由</span>
      </div>

      {/* Physical Inbound Group Cards (with nested Virtual Inbound Sub-Groups!) */}
      {inbounds.length === 0 ? (
        <div className="px-3 pb-3 pt-1">
          <div className="rounded-lg border border-dashed border-[var(--topo-border)] bg-[var(--topo-surface-2)] py-3 text-center text-[11px] text-[var(--topo-fg-muted)]">
            暂无托管入站
          </div>
        </div>
      ) : (
        <div className="px-2.5 pb-2.5 space-y-2">
          {inbounds.map((inb) => {
            const virtuals = inb.virtual_inbounds ?? [];
            const hasVirtuals = virtuals.length > 0;
            const anyChildHit = virtuals.some((v) => traceSet.has(`${inb.id}::${v.id}`));
            const inbHit = traceSet.has(inb.id);
            const groupActive = inbHit || anyChildHit;
            const dimGroup = Boolean(d.traceHit && traceSet.size > 0 && !groupActive);

            return (
              <div
                key={inb.id}
                className={cn(
                  'rounded-lg border transition-all',
                  groupActive
                    ? 'border-blue-500/75 bg-blue-500/[0.07] shadow-[0_0_0_1px_rgba(59,130,246,0.28)]'
                    : hasVirtuals
                      ? 'border-violet-500/30 bg-[var(--topo-surface-2)]'
                      : 'border-[var(--topo-border)] bg-[var(--topo-surface-2)]',
                  !inb.enabled && 'opacity-50',
                  dimGroup && 'opacity-30',
                )}
              >
                {/* Physical Inbound Row (Group Header) */}
                <div
                  className={cn(
                    'relative flex items-center justify-between gap-1.5 px-2.5 py-2 rounded-t-lg transition-colors hover:bg-[var(--topo-surface-hover)]',
                    !hasVirtuals && 'rounded-b-lg',
                    inbHit && !anyChildHit && 'bg-blue-500/14',
                  )}
                >
                  <Handle
                    id={`in:${inb.id}`}
                    type="target"
                    position={Position.Left}
                    style={{ left: -17 }}
                    className="!h-3 !w-3 !border-2 !border-emerald-500 !bg-[var(--topo-surface)] hover:!scale-125 transition-transform"
                  />
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="rounded-md bg-blue-500/14 border border-blue-500/35 px-1.5 py-0.5 font-mono text-[10.5px] font-bold text-blue-600 dark:text-blue-400 shrink-0">
                      :{inb.port}
                    </span>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1 min-w-0">
                        <span className="truncate text-[11.5px] font-semibold">
                          {inb.name}
                        </span>
                      </div>
                      <div className="flex items-center gap-1 mt-0.5">
                        <span className="text-[9.5px] font-mono uppercase text-[var(--topo-fg-muted)]">
                          {inb.core === 'xray' ? 'Xray' : inb.core === 'sing-box' ? 'Sing-Box' : 'MTProto'} · {inb.protocol}
                        </span>
                        {hasVirtuals && (
                          <span className="inline-flex items-center gap-0.5 rounded bg-violet-500/14 border border-violet-500/30 px-1 py-0 text-[9px] font-semibold text-violet-600 dark:text-violet-400">
                            <Layers className="h-2.5 w-2.5" />
                            {virtuals.length} 虚拟组
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <InboundFirewallPill inb={inb} />
                  </div>
                  <Handle
                    id={`out:${inb.id}`}
                    type="source"
                    position={Position.Right}
                    style={{ right: -17 }}
                    className="!h-3 !w-3 !border-2 !border-blue-500 !bg-[var(--topo-surface)] hover:!scale-125 transition-transform"
                  />
                </div>

                {/* Nested Virtual Inbound Sub-Group Container (小组展示) */}
                {hasVirtuals && (
                  <div className="border-t border-violet-500/20 bg-violet-500/[0.04] dark:bg-violet-500/[0.07] rounded-b-lg px-2 py-1.5 space-y-1">
                    <div className="flex items-center justify-between px-1 text-[9.5px] font-medium text-violet-600/80 dark:text-violet-400/85">
                      <span>↳ 虚拟入站小组（共用 :{inb.port} 独立路由）</span>
                    </div>
                    <div className="space-y-1 pl-2 border-l-2 border-violet-500/45 ml-1">
                      {virtuals.map((v) => {
                        const vKey = `${inb.id}::${v.id}`;
                        const vUsers = inb.virtual_user_counts?.[String(v.id)] ?? 0;
                        const vHit = traceSet.has(vKey);
                        const dimVirt = Boolean(d.traceHit && traceSet.size > 0 && !vHit);
                        return (
                          <div
                            key={v.id}
                            className={cn(
                              'relative flex items-center justify-between gap-2 rounded-md border px-2 py-1.5 transition-all',
                              vHit
                                ? 'border-blue-500 bg-blue-500/18 shadow-[0_0_0_1px_rgba(59,130,246,0.35)]'
                                : 'border-violet-500/25 bg-[var(--topo-surface)] hover:border-violet-500/50',
                              dimVirt && 'opacity-35',
                            )}
                          >
                            {/* Small branch tick connecting vertical group rail to this virtual card */}
                            <span className="pointer-events-none absolute -left-[10px] top-1/2 h-[1.5px] w-2 bg-violet-500/50" />
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="rounded bg-violet-500/15 border border-violet-500/35 px-1 py-0 text-[9px] font-bold text-violet-600 dark:text-violet-400 shrink-0">
                                虚拟
                              </span>
                              <span className="truncate text-[11px] font-semibold">
                                {v.name}
                              </span>
                            </div>
                            <span
                              className={cn(
                                'inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 text-[9.5px] font-medium border shrink-0',
                                vUsers > 0
                                  ? 'bg-violet-500/14 text-violet-600 dark:text-violet-400 border-violet-500/35'
                                  : 'bg-[var(--topo-muted)] text-[var(--topo-fg-muted)] border-[var(--topo-border)]',
                              )}
                              title={vUsers === 0 ? '暂无活跃授权用户，路由将在授权后自动生效' : undefined}
                            >
                              <Users className="h-2.5 w-2.5" />
                              {vUsers > 0 ? `${vUsers} 人` : '待激活'}
                            </span>
                            <Handle
                              id={`out:${vKey}`}
                              type="source"
                              position={Position.Right}
                              style={{ right: -26 }}
                              className="!h-2.5 !w-2.5 !border-2 !border-violet-500 !bg-[var(--topo-surface)] hover:!scale-125 transition-transform"
                            />
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Optional Manual Unmanaged Host Ports */}
      {manualRules.length > 0 && (
        <div className="border-t border-[var(--topo-border)] px-2.5 py-2 space-y-1.5 bg-[var(--topo-surface-2)] rounded-b-[11px]">
          <div className="flex items-center justify-between px-0.5 text-[9.5px] font-semibold uppercase tracking-wider text-[var(--topo-fg-muted)]">
            <span>非托管宿主机端口</span>
            <span>仅防火墙</span>
          </div>
          {manualRules.map((mr) => (
            <div
              key={mr.id}
              className="relative flex items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-[var(--topo-surface)] px-2.5 py-1.5 text-[11px]"
            >
              <Handle
                id={`in:manual:${mr.id}`}
                type="target"
                position={Position.Left}
                style={{ left: -17 }}
                className="!h-2.5 !w-2.5 !border-2 !border-amber-500 !bg-[var(--topo-surface)]"
              />
              <div className="flex items-center gap-1.5 min-w-0">
                <span className="rounded bg-amber-500/14 border border-amber-500/35 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-600 dark:text-amber-400">
                  :{mr.port}
                </span>
                <span className="truncate text-[var(--topo-fg-muted)]">
                  {mr.comment || `${mr.protocol.toUpperCase()} 手动规则`}
                </span>
              </div>
              <span className="font-mono text-[10px] text-[var(--topo-fg-muted)] shrink-0">
                {mr.source_kind === 'geoip_not'
                  ? `!${mr.source_ref}`
                  : mr.source_kind === 'geoip'
                    ? mr.source_ref
                    : mr.source || '全网'}
              </span>
            </div>
          ))}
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
        'group relative w-[330px] rounded-[12px] border border-[var(--topo-border)] bg-[var(--topo-surface)] text-[var(--topo-fg)] shadow-[var(--topo-shadow-card)] transition-all hover:border-[var(--topo-border-strong)]',
        selected && 'border-violet-500 ring-2 ring-violet-500/30 shadow-[var(--topo-shadow-float)]',
        d.traceHit && 'border-blue-500 ring-2 ring-blue-500/40 shadow-[0_0_24px_rgba(59,130,246,0.35)]',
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
          className="nodrag absolute -top-2 -right-2 z-20 h-5 w-5 rounded-full border border-rose-500/40 bg-[var(--topo-surface)] text-rose-500 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center hover:bg-rose-500 hover:text-white shadow"
        >
          <Trash2 className="h-2.5 w-2.5" />
        </button>
      )}

      <div
        className="relative flex items-center justify-between gap-2 rounded-t-[11px] border-b border-[var(--topo-border)] px-3 py-2.5"
        style={{
          background:
            'linear-gradient(90deg, rgba(139, 92, 246, 0.14), var(--topo-surface-2) 72%)',
        }}
      >
        <Handle
          id="in"
          type="target"
          position={Position.Left}
          className="!h-3.5 !w-3.5 !border-2 !border-violet-500 !bg-[var(--topo-surface)] hover:!scale-125"
        />
        <div className="flex items-center gap-2 min-w-0">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-violet-500/35 bg-violet-500/15 text-violet-600 dark:text-violet-400">
            <GitBranch className="h-3.5 w-3.5" />
          </div>
          <div className="min-w-0">
            <div className="truncate text-[12.5px] font-semibold">{group.name}</div>
            <div className="text-[10px] text-[var(--topo-fg-muted)]">
              1:1 唯一路由 · {group.inherit_global_base && hasGlobalBase ? '继承全局前置' : '独立分流'}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            d.onEditGroup?.(group);
          }}
          className="nodrag inline-flex h-7 w-7 items-center justify-center rounded-lg border border-[var(--topo-border)] bg-[var(--topo-surface)] text-[var(--topo-fg-muted)] hover:text-[var(--topo-fg)] hover:border-violet-500/45 transition-colors"
          title="编辑分流开关板与规则"
        >
          <Pencil className="h-3 w-3" />
        </button>
      </div>

      <div className="divide-y divide-[var(--topo-border)]/70">
        {group.rules.length === 0 ? (
          <div className="px-3 py-3 text-center text-[11px] text-[var(--topo-fg-muted)]">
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
                  'group/row relative flex items-center justify-between gap-1.5 px-3 py-2 hover:bg-[var(--topo-surface-hover)] transition-colors',
                  !r.enabled && 'opacity-45',
                  rHit && 'bg-blue-500/14 shadow-[inset_3px_0_0_#3b82f6]',
                )}
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span className="rounded border border-[var(--topo-border)] bg-[var(--topo-muted)] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[var(--topo-fg-muted)] shrink-0">
                    #{r.priority}
                  </span>
                  <div className="min-w-0">
                    <div className="truncate font-mono text-[11px] font-semibold max-w-[164px]">
                      {condSummary}
                    </div>
                    <div className="truncate text-[10px] text-[var(--topo-fg-muted)]">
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
                      className="h-5 w-5 rounded hover:bg-[var(--topo-muted)] inline-flex items-center justify-center text-[var(--topo-fg-muted)] hover:text-blue-500"
                      title="上移优先级"
                    >
                      <ArrowUp className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        d.onMoveRule?.(group.id, idx, 1);
                      }}
                      className="h-5 w-5 rounded hover:bg-[var(--topo-muted)] inline-flex items-center justify-center text-[var(--topo-fg-muted)] hover:text-blue-500"
                      title="下移优先级"
                    >
                      <ArrowDown className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        d.onDeleteRule?.(group.id, r.id);
                      }}
                      className="h-5 w-5 rounded hover:bg-rose-500/15 inline-flex items-center justify-center text-[var(--topo-fg-muted)] hover:text-rose-500"
                      title="删除此规则"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </div>
                  {isDirect ? (
                    <span className="rounded-md border border-emerald-500/35 bg-emerald-500/14 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                      Direct
                    </span>
                  ) : isBlock ? (
                    <span className="rounded-md border border-rose-500/35 bg-rose-500/14 px-1.5 py-0.5 text-[10px] font-semibold text-rose-600 dark:text-rose-400">
                      Block
                    </span>
                  ) : (
                    <span className="rounded-md border border-blue-500/35 bg-blue-500/14 px-1.5 py-0.5 text-[10px] font-semibold text-blue-600 dark:text-blue-400">
                      {r.failover_policy === 'failover' ? '主+备' : '转发'}
                    </span>
                  )}
                </div>
                {!isDirect && !isBlock && (
                  <Handle
                    id={`out:${r.id}`}
                    type="source"
                    position={Position.Right}
                    className="!h-3 !w-3 !border-2 !border-blue-500 !bg-[var(--topo-surface)] hover:!scale-125"
                  />
                )}
              </div>
            );
          })
        )}

        {/* Final fallback row */}
        <div className="relative flex items-center justify-between gap-2 rounded-b-[11px] bg-[var(--topo-surface-2)] px-3 py-2">
          <div className="flex items-center gap-1.5">
            <span className="rounded border border-[var(--topo-border)] bg-[var(--topo-surface)] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[var(--topo-fg-muted)]">
              Final
            </span>
            <span className="text-[11px] text-[var(--topo-fg-muted)]">未命中兜底</span>
          </div>
          <span
            className={cn(
              'rounded-md border px-1.5 py-0.5 text-[10px] font-semibold',
              group.final_outbound_tag === 'block'
                ? 'border-rose-500/35 bg-rose-500/14 text-rose-600 dark:text-rose-400'
                : hasCustomFinal
                  ? 'border-blue-500/35 bg-blue-500/14 text-blue-600 dark:text-blue-400'
                  : 'border-emerald-500/35 bg-emerald-500/14 text-emerald-600 dark:text-emerald-400',
            )}
          >
            {group.final_outbound_tag || 'direct'}
          </span>
          {hasCustomFinal && (
            <Handle
              id="out:final"
              type="source"
              position={Position.Right}
              className="!h-3 !w-3 !border-2 !border-blue-500 !bg-[var(--topo-surface)]"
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
        'relative w-[258px] rounded-[11px] border border-[var(--topo-border)] border-r-[4px] border-r-pink-500 bg-[var(--topo-surface)] text-[var(--topo-fg)] shadow-[var(--topo-shadow-card)] transition-all hover:border-[var(--topo-border-strong)]',
        selected && 'border-pink-500 ring-2 ring-pink-500/30 shadow-[var(--topo-shadow-float)]',
        d.traceHit && 'border-blue-500 ring-2 ring-blue-500/40 shadow-[0_0_24px_rgba(59,130,246,0.35)]',
        d.dimmed && 'opacity-25',
      )}
    >
      <Handle
        id="in"
        type="target"
        position={Position.Left}
        className="!h-3 !w-3 !border-2 !border-blue-500 !bg-[var(--topo-surface)] hover:!scale-125"
      />
      <div className="flex items-center gap-2.5 px-3 py-2.5">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-pink-500/35 bg-pink-500/14 text-pink-600 dark:text-pink-400">
          <Cloud className="h-4.5 w-4.5" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[12.5px] font-semibold">{outbound.tag}</div>
          <div className="truncate font-mono text-[10px] text-[var(--topo-fg-muted)] mt-0.5">
            {outbound.protocol.toUpperCase()} · {outbound.address}:{outbound.port}
          </div>
          <div className="mt-1 flex items-center gap-1">
            <span className="rounded border border-pink-500/35 bg-pink-500/14 px-1.5 py-0.5 text-[10px] font-medium text-pink-600 dark:text-pink-400">
              外部出站 · 右●可链式套娃
            </span>
          </div>
        </div>
      </div>
      <Handle
        id="out"
        type="source"
        position={Position.Right}
        className="!h-3 !w-3 !border-2 !border-pink-500 !bg-[var(--topo-surface)] hover:!scale-125"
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
