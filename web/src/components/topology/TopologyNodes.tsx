import { Handle, Position, type NodeProps } from '@xyflow/react';
import {
  ArrowDown,
  ArrowUp,
  Ban,
  Cloud,
  GitBranch,
  Globe,
  Lock,
  LockOpen,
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
  LaneNodeData,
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
  const flag = isoToFlagEmoji(low);
  return flag || '🛡️';
}

function coreShortLabel(core: string): string {
  if (core === 'xray') return 'X';
  if (core === 'sing-box') return 'S';
  return 'MT';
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
      <span className="inline-flex items-center gap-1 rounded-[5px] px-1.5 py-0.5 text-[10.5px] font-medium bg-emerald-500/14 text-emerald-600 dark:text-emerald-400 border border-emerald-500/38 whitespace-nowrap">
        <LockOpen className="h-2.5 w-2.5" /> 公开
      </span>
    );
  }
  if (geoRules.length > 0) {
    const first = geoRules[0]!;
    return (
      <span className="inline-flex items-center gap-1 rounded-[5px] px-1.5 py-0.5 text-[10.5px] font-medium bg-cyan-500/14 text-cyan-600 dark:text-cyan-400 border border-cyan-500/38 whitespace-nowrap">
        <Shield className="h-2.5 w-2.5" />
        {first.mode === 'exclude' ? `!${first.code.toUpperCase()}` : first.code.toUpperCase()}
        {geoRules.length > 1 ? `+${geoRules.length - 1}` : ''}
      </span>
    );
  }
  if (wlCount > 0) {
    return (
      <span className="inline-flex items-center gap-1 rounded-[5px] px-1.5 py-0.5 text-[10.5px] font-medium bg-blue-500/14 text-blue-600 dark:text-blue-400 border border-blue-500/40 whitespace-nowrap">
        <Lock className="h-2.5 w-2.5" /> 白名单({wlCount})
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded-[5px] px-1.5 py-0.5 text-[10.5px] font-medium bg-rose-500/14 text-rose-600 dark:text-rose-400 border border-rose-500/38 whitespace-nowrap"
      title="左侧未连入任何流量入口，端口自动封禁"
    >
      <ShieldBan className="h-2.5 w-2.5" /> 已封禁
    </span>
  );
}

/**
 * Non-interactive numbered dashed swimlane backdrop column (exact reference guide style).
 */
export const LaneNode = memo(function LaneNode({ data }: NodeProps) {
  const d = data as LaneNodeData;
  return (
    <div
      style={{
        width: d.width,
        height: d.height,
        background: 'var(--topo-lane-bg)',
      }}
      className="pointer-events-none select-none rounded-2xl border border-dashed border-[var(--topo-border)]/85 relative"
    >
      <div className="absolute left-3 top-2.5 flex items-center gap-1.5 text-[11px] font-semibold tracking-wide text-[var(--topo-fg-muted)]/85 whitespace-nowrap">
        <span className="inline-flex h-[18px] w-[18px] items-center justify-center rounded-[5px] border border-[var(--topo-border)] bg-[var(--topo-muted)] font-mono text-[10px] font-bold text-[var(--topo-fg-muted)]">
          {d.index}
        </span>
        <span>{d.title}</span>
      </div>
    </div>
  );
});

export const IngressNode = memo(function IngressNode({ id, data, selected }: NodeProps) {
  const d = data as IngressNodeData;
  const accentBorder =
    d.kind === 'all'
      ? 'border-l-[#22c55e]'
      : d.kind === 'geo' || d.kind === 'cidr'
        ? 'border-l-[#06b6d4]'
        : 'border-l-[#f59e0b]';
  const pillStyle =
    d.kind === 'all'
      ? 'bg-emerald-500/14 text-emerald-600 dark:text-emerald-400 border-emerald-500/38'
      : d.kind === 'geo' || d.kind === 'cidr'
        ? 'bg-cyan-500/14 text-cyan-600 dark:text-cyan-400 border-cyan-500/38'
        : 'bg-amber-500/14 text-amber-600 dark:text-amber-400 border-amber-500/38';
  const iconTone =
    d.kind === 'all'
      ? 'text-emerald-500'
      : d.kind === 'geo' || d.kind === 'cidr'
        ? 'text-cyan-500'
        : 'text-amber-500';
  const handleBorder =
    d.kind === 'all'
      ? '!border-[#22c55e]'
      : d.kind === 'geo' || d.kind === 'cidr'
        ? '!border-[#06b6d4]'
        : '!border-[#f59e0b]';

  return (
    <div
      className={cn(
        'group relative w-[230px] rounded-[10px] border border-[var(--topo-border)] border-l-[3.5px] bg-[var(--topo-surface)] text-[var(--topo-fg)] shadow-[var(--topo-shadow-card)] transition-all hover:border-[var(--topo-border-strong)]',
        accentBorder,
        selected && 'border-blue-500 ring-2 ring-blue-500/25 shadow-[var(--topo-shadow-float)]',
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
          className="nodrag absolute -top-2 -right-2 z-20 h-5 w-5 rounded-full border border-rose-500/45 bg-[var(--topo-surface)] text-rose-500 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center hover:bg-rose-500 hover:text-white shadow"
        >
          <X className="h-3 w-3" />
        </button>
      )}
      <div className="flex items-center gap-2.5 px-3 py-2.5">
        <div className={cn('flex h-7 w-7 shrink-0 items-center justify-center text-lg', iconTone)}>
          {d.kind === 'all' ? (
            <Globe className="h-5 w-5" />
          ) : d.kind === 'cidr' ? (
            <Shield className="h-5 w-5" />
          ) : d.kind === 'geo' ? (
            <span className="leading-none">{geoCodeIcon(d.geoCode)}</span>
          ) : (
            <Puzzle className="h-5 w-5" />
          )}
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[12.5px] font-semibold leading-tight">{d.title}</div>
          <div className="mt-1.5 flex items-center gap-1">
            <span
              className={cn(
                'inline-flex items-center rounded-[5px] border px-1.5 py-0.5 font-mono text-[10px] font-medium truncate max-w-[164px]',
                pillStyle,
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
          '!h-[11px] !w-[11px] !border-2 !bg-[var(--topo-surface)] hover:!scale-125 transition-transform',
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
        'group relative w-[316px] rounded-[10px] border bg-[var(--topo-surface)] text-[var(--topo-fg)] shadow-[var(--topo-shadow-card)] transition-all overflow-visible',
        isOnline
          ? 'border-[var(--topo-border)] hover:border-[var(--topo-border-strong)]'
          : 'border-rose-500/45 border-dashed',
        selected && 'border-blue-500 border-solid ring-2 ring-blue-500/25 shadow-[var(--topo-shadow-float)]',
        d.traceHit && 'border-blue-500 border-solid ring-2 ring-blue-500/40 shadow-[0_0_24px_rgba(59,130,246,0.35)]',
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
          title="从画布移除此服务器展示（有连线引用时需先断开连线）"
          className="nodrag absolute -top-2.5 -right-2.5 z-20 h-5 w-5 rounded-full border border-rose-500/45 bg-[var(--topo-surface)] text-rose-500 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center hover:bg-rose-500 hover:text-white shadow"
        >
          <X className="h-3 w-3" />
        </button>
      )}

      {/* Sleek Reference Header: Status Dot + Inline Flag + Name/IP/Status + SSH Pill */}
      <div
        className={cn(
          'flex items-center justify-between gap-2 rounded-t-[9px] border-b border-[var(--topo-border)] px-3 py-2.5',
          isOnline
            ? 'bg-[var(--topo-surface-2)]'
            : 'bg-rose-500/[0.07] dark:bg-rose-500/[0.1]',
        )}
      >
        <div className="flex items-center gap-2 min-w-0">
          <span
            className={cn(
              'h-2 w-2 shrink-0 rounded-full',
              isOnline
                ? 'bg-[#22c55e] shadow-[0_0_0_3px_rgba(34,197,94,0.22)]'
                : 'bg-[#ef4444] shadow-[0_0_0_3px_rgba(239,68,68,0.22)]',
            )}
            title={isOnline ? '节点在线' : '节点离线'}
          />
          {flag ? (
            <span className="text-base leading-none shrink-0" title={server.region}>
              {flag}
            </span>
          ) : (
            <Server className="h-4 w-4 shrink-0 text-blue-500" />
          )}
          <div className="min-w-0">
            <div className="flex items-center gap-1.5 min-w-0">
              <span className="truncate text-[12.5px] font-semibold tracking-tight">
                {server.name}
              </span>
              {!isOnline && (
                <span className="rounded bg-rose-500/18 border border-rose-500/40 px-1 py-0 text-[9.5px] font-semibold text-rose-500 shrink-0">
                  离线
                </span>
              )}
            </div>
            <div className="truncate font-mono text-[10.5px] text-[var(--topo-fg-muted)] mt-0.5">
              {server.ipv4 || server.ipv6 || '待上报 IP'}
              {server.region ? ` · ${server.region}` : ''}
              {isOnline ? ' · 在线' : ''}
            </div>
          </div>
        </div>

        <span
          className={cn(
            'inline-flex shrink-0 items-center gap-1 rounded-[5px] border px-1.5 py-0.5 font-mono text-[10px] font-medium',
            server.ssh_whitelist_enabled
              ? 'bg-emerald-500/14 text-emerald-600 dark:text-emerald-400 border-emerald-500/38'
              : 'bg-amber-500/14 text-amber-600 dark:text-amber-400 border-amber-500/38',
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

      {/* Schema-style Column Caption */}
      <div className="flex items-center justify-between px-3 pt-1.5 pb-1 text-[10px] font-semibold uppercase tracking-wide text-[var(--topo-fg-muted)]">
        <span>入站插槽（左侧连入口即放行）</span>
        <span>右: 唯一路由/下跳</span>
      </div>

      {/* Clean Schema-Style Rows with Clear Inbound + Virtual Inbound Sub-Group Shading */}
      {inbounds.length === 0 ? (
        <div className="border-t border-[var(--topo-border)]/70 px-3 py-3 text-center text-[11px] text-[var(--topo-fg-muted)]">
          暂无托管入站
        </div>
      ) : (
        <div>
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
                  'border-t border-[var(--topo-border)]/80 transition-opacity',
                  !inb.enabled && 'opacity-50',
                  dimGroup && 'opacity-28',
                )}
              >
                {/* Physical Inbound Row */}
                <div
                  className={cn(
                    'relative flex items-center justify-between gap-2 px-3.5 py-2 hover:bg-[var(--topo-surface-hover)] transition-colors',
                    inbHit && !anyChildHit && 'bg-blue-500/14 shadow-[inset_3px_0_0_#3b82f6]',
                  )}
                >
                  <Handle
                    id={`in:${inb.id}`}
                    type="target"
                    position={Position.Left}
                    className="!h-[11px] !w-[11px] !border-2 !border-[#22c55e] !bg-[var(--topo-surface)] hover:!scale-125 transition-transform"
                  />
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="rounded-[5px] bg-blue-500/15 border border-blue-500/40 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-blue-600 dark:text-blue-400 shrink-0">
                      :{inb.port}
                    </span>
                    <span className="truncate text-[11.5px] font-semibold">{inb.name}</span>
                    <span className="text-[10px] font-mono text-[var(--topo-fg-muted)] shrink-0">
                      {coreShortLabel(inb.core)}
                    </span>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <InboundFirewallPill inb={inb} />
                  </div>
                  <Handle
                    id={`out:${inb.id}`}
                    type="source"
                    position={Position.Right}
                    className="!h-[11px] !w-[11px] !border-2 !border-[#3b82f6] !bg-[var(--topo-surface)] hover:!scale-125 transition-transform"
                  />
                </div>

                {/* Virtual Inbound Sub-Group Rows (clean L-branch tree under parent inbound!) */}
                {hasVirtuals && (
                  <div className="bg-[var(--topo-muted)]/45">
                    {virtuals.map((v) => {
                      const vKey = `${inb.id}::${v.id}`;
                      const vUsers = inb.virtual_user_counts?.[String(v.id)] ?? 0;
                      const vHit = traceSet.has(vKey);
                      const dimVirt = Boolean(d.traceHit && traceSet.size > 0 && !vHit);
                      return (
                        <div
                          key={v.id}
                          className={cn(
                            'relative flex items-center justify-between gap-2 pl-6 pr-3.5 py-1.5 border-t border-[var(--topo-border)]/50 hover:bg-[var(--topo-surface-hover)] transition-colors',
                            vHit && 'bg-blue-500/15 shadow-[inset_3px_0_0_#3b82f6]',
                            dimVirt && 'opacity-30',
                          )}
                        >
                          {/* L-shaped tree branch connector */}
                          <span className="pointer-events-none absolute left-3.5 top-0 bottom-1/2 w-2 border-l-[1.5px] border-b-[1.5px] border-[var(--topo-border-strong)] rounded-bl-[3px]" />
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="truncate text-[11.5px] font-medium">[{v.name}]</span>
                            <span className="text-[10px] text-[var(--topo-fg-muted)] shrink-0">
                              虚拟入站
                            </span>
                          </div>
                          <span
                            className={cn(
                              'rounded-[5px] px-1.5 py-0.5 text-[10px] font-medium border shrink-0',
                              vUsers > 0
                                ? 'bg-violet-500/15 text-violet-600 dark:text-violet-400 border-violet-500/38'
                                : 'bg-[var(--topo-surface)] text-[var(--topo-fg-muted)] border-[var(--topo-border)]',
                            )}
                            title={vUsers === 0 ? '暂无活跃授权用户，路由将在授权后自动生效' : undefined}
                          >
                            {vUsers > 0 ? `${vUsers} 人` : '0人·待激活'}
                          </span>
                          <Handle
                            id={`out:${vKey}`}
                            type="source"
                            position={Position.Right}
                            className="!h-[11px] !w-[11px] !border-2 !border-[#a78bfa] !bg-[var(--topo-surface)] hover:!scale-125 transition-transform"
                          />
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Optional Manual Unmanaged Host Ports */}
      {manualRules.length > 0 && (
        <div className="border-t border-[var(--topo-border)]">
          <div className="flex items-center justify-between px-3 pt-1.5 pb-1 text-[10px] font-semibold uppercase tracking-wide text-[var(--topo-fg-muted)]">
            <span>非托管宿主机端口</span>
            <span>仅防火墙</span>
          </div>
          {manualRules.map((mr) => (
            <div
              key={mr.id}
              className="relative flex items-center justify-between gap-2 px-3.5 py-2 border-t border-[var(--topo-border)]/65 text-[11.5px] hover:bg-[var(--topo-surface-hover)]"
            >
              <Handle
                id={`in:manual:${mr.id}`}
                type="target"
                position={Position.Left}
                className="!h-[11px] !w-[11px] !border-2 !border-[#f59e0b] !bg-[var(--topo-surface)]"
              />
              <div className="flex items-center gap-1.5 min-w-0">
                <span className="rounded-[5px] bg-amber-500/14 border border-amber-500/38 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-600 dark:text-amber-400">
                  :{mr.port}
                </span>
                <span className="truncate font-medium">
                  {mr.comment || `${mr.protocol.toUpperCase()} 手动端口`}
                </span>
              </div>
              <span className="rounded-[5px] bg-amber-500/14 border border-amber-500/38 px-1.5 py-0.5 font-mono text-[10px] text-amber-600 dark:text-amber-400 shrink-0">
                {mr.source || '全网'}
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
        'group relative w-[320px] rounded-[10px] border border-[var(--topo-border)] bg-[var(--topo-surface)] text-[var(--topo-fg)] shadow-[var(--topo-shadow-card)] transition-all hover:border-[var(--topo-border-strong)]',
        selected && 'border-violet-500 ring-2 ring-violet-500/25 shadow-[var(--topo-shadow-float)]',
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
          className="nodrag absolute -top-2.5 -right-2.5 z-20 h-5 w-5 rounded-full border border-rose-500/45 bg-[var(--topo-surface)] text-rose-500 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center hover:bg-rose-500 hover:text-white shadow"
        >
          <Trash2 className="h-2.5 w-2.5" />
        </button>
      )}

      {/* Violet-Gradient Header matching reference screenshot */}
      <div
        className="relative flex items-center justify-between gap-2 rounded-t-[9px] border-b border-[var(--topo-border)] px-3 py-2.5"
        style={{
          background:
            'linear-gradient(90deg, rgba(167, 139, 250, 0.16), var(--topo-surface-2) 70%)',
        }}
      >
        <Handle
          id="in"
          type="target"
          position={Position.Left}
          className="!h-3 !w-3 !border-2 !border-[#a78bfa] !bg-[var(--topo-surface)] hover:!scale-125"
        />
        <div className="flex items-center gap-2 min-w-0">
          <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-blue-500/20 text-blue-500 dark:text-blue-400">
            <GitBranch className="h-3.5 w-3.5" />
          </div>
          <div className="min-w-0">
            <div className="truncate text-[12.5px] font-semibold">{group.name}</div>
            <div className="text-[10.5px] text-[var(--topo-fg-muted)]">
              {group.bindings.length > 0
                ? `已绑定 ${group.bindings.length} 个入口`
                : '拖入左侧入站完成 1:1 绑定'}
              {group.inherit_global_base && hasGlobalBase ? ' · 继承全局前置' : ''}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            d.onEditGroup?.(group);
          }}
          className="nodrag inline-flex items-center gap-1 rounded-[5px] border border-violet-500/40 bg-violet-500/15 px-2 py-0.5 text-[10.5px] font-medium text-violet-600 dark:text-violet-300 hover:bg-violet-500/25 transition-colors shrink-0"
          title="点击编辑分流开关板与规则"
        >
          虚拟路由
        </button>
      </div>

      {/* Ordered Rule Rows */}
      <div className="divide-y divide-[var(--topo-border)]/70">
        {group.rules.length === 0 ? (
          <div className="px-3 py-3 text-center text-[11px] text-[var(--topo-fg-muted)]">
            暂无条件规则（点击右上角「虚拟路由」新增）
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
                  'group/row relative flex items-center justify-between gap-2 px-3 py-2 hover:bg-[var(--topo-surface-hover)] transition-colors',
                  !r.enabled && 'opacity-45',
                  rHit && 'bg-blue-500/14 shadow-[inset_3px_0_0_#3b82f6]',
                )}
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span className="rounded-[4px] border border-[var(--topo-border)] bg-[var(--topo-muted)] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[var(--topo-fg-muted)] shrink-0">
                    #{r.priority}
                  </span>
                  <div className="min-w-0">
                    <div className="truncate font-mono text-[11px] font-medium max-w-[162px]">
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
                    <span className="inline-flex items-center gap-1 rounded-[5px] border border-emerald-500/38 bg-emerald-500/14 px-1.5 py-0.5 text-[10.5px] font-medium text-emerald-600 dark:text-emerald-400">
                      <Globe className="h-2.5 w-2.5" /> Direct
                    </span>
                  ) : isBlock ? (
                    <span className="inline-flex items-center gap-1 rounded-[5px] border border-rose-500/38 bg-rose-500/14 px-1.5 py-0.5 text-[10.5px] font-medium text-rose-600 dark:text-rose-400">
                      <Ban className="h-2.5 w-2.5" /> Block
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 rounded-[5px] border border-blue-500/40 bg-blue-500/15 px-1.5 py-0.5 text-[10.5px] font-medium text-blue-600 dark:text-blue-400">
                      {r.failover_policy === 'failover' ? '主+备' : '转发'}
                    </span>
                  )}
                </div>
                {!isDirect && !isBlock && (
                  <Handle
                    id={`out:${r.id}`}
                    type="source"
                    position={Position.Right}
                    className="!h-[11px] !w-[11px] !border-2 !border-[#3b82f6] !bg-[var(--topo-surface)] hover:!scale-125"
                  />
                )}
              </div>
            );
          })
        )}

        {/* Final Fallback Row */}
        <div className="relative flex items-center justify-between gap-2 rounded-b-[9px] bg-[var(--topo-surface-2)]/70 px-3 py-2">
          <div className="flex items-center gap-2">
            <span className="rounded-[4px] border border-[var(--topo-border)] bg-[var(--topo-muted)] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[var(--topo-fg-muted)]">
              Final
            </span>
            <span className="text-[11px] text-[var(--topo-fg-muted)]">未命中兜底出口</span>
          </div>
          <span
            className={cn(
              'inline-flex items-center gap-1 rounded-[5px] border px-1.5 py-0.5 text-[10.5px] font-medium',
              group.final_outbound_tag === 'block'
                ? 'border-rose-500/38 bg-rose-500/14 text-rose-600 dark:text-rose-400'
                : hasCustomFinal
                  ? 'border-blue-500/40 bg-blue-500/15 text-blue-600 dark:text-blue-400'
                  : 'border-emerald-500/38 bg-emerald-500/14 text-emerald-600 dark:text-emerald-400',
            )}
          >
            {group.final_outbound_tag === 'block' ? (
              <Ban className="h-2.5 w-2.5" />
            ) : !hasCustomFinal ? (
              <Globe className="h-2.5 w-2.5" />
            ) : null}
            {group.final_outbound_tag || 'Direct'}
          </span>
          {hasCustomFinal && (
            <Handle
              id="out:final"
              type="source"
              position={Position.Right}
              className="!h-[11px] !w-[11px] !border-2 !border-[#3b82f6] !bg-[var(--topo-surface)]"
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
        'relative w-[254px] rounded-[10px] border border-[var(--topo-border)] border-r-[3.5px] border-r-[#f472b6] bg-[var(--topo-surface)] text-[var(--topo-fg)] shadow-[var(--topo-shadow-card)] transition-all hover:border-[var(--topo-border-strong)]',
        selected && 'border-pink-500 ring-2 ring-pink-500/25 shadow-[var(--topo-shadow-float)]',
        d.traceHit && 'border-blue-500 ring-2 ring-blue-500/40 shadow-[0_0_24px_rgba(59,130,246,0.35)]',
        d.dimmed && 'opacity-25',
      )}
    >
      <Handle
        id="in"
        type="target"
        position={Position.Left}
        className="!h-[11px] !w-[11px] !border-2 !border-[#3b82f6] !bg-[var(--topo-surface)] hover:!scale-125"
      />
      <div className="px-3 py-2.5 space-y-2">
        <div className="flex items-center gap-2 min-w-0">
          <Cloud className="h-4.5 w-4.5 shrink-0 text-pink-500" />
          <div className="min-w-0 flex-1">
            <div className="truncate text-[12.5px] font-semibold">{outbound.tag}</div>
            <div className="truncate font-mono text-[10px] text-[var(--topo-fg-muted)] mt-0.5">
              {outbound.protocol.toUpperCase()} · {outbound.address}:{outbound.port}
            </div>
          </div>
        </div>
        <div className="flex items-center justify-between gap-1.5">
          <span className="rounded-[5px] border border-pink-500/40 bg-pink-500/14 px-1.5 py-0.5 text-[10px] font-medium text-pink-600 dark:text-pink-400">
            外部出站 · 右●可链式套娃
          </span>
        </div>
      </div>
      <Handle
        id="out"
        type="source"
        position={Position.Right}
        className="!h-[11px] !w-[11px] !border-2 !border-[#f472b6] !bg-[var(--topo-surface)] hover:!scale-125"
      />
    </div>
  );
});

export const TOPOLOGY_NODE_TYPES = {
  lane: LaneNode,
  ingress: IngressNode,
  server: ServerNode,
  router: RouterNode,
  externalOutbound: ExternalOutboundNode,
};
