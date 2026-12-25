import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  GitBranch,
  Loader2,
  Play,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { toast } from 'sonner';
import {
  useApplyTopologyBatchMutation,
  useRouteHitTestMutation,
} from '@/api/endpoints';
import type {
  RouteGroup,
  RouteGroupInput,
  RouteGroupRuleInput,
  RouteHitTestResult,
  RouteSourceRef,
  TopologyApplyResult,
  TopologyGraphSnapshot,
  TopologyInboundItem,
  TopologyOperation,
} from '@/api/types';
import { Button } from '@/components/ui/button';
import { Modal } from '@/components/ui/Modal';
import { Switch } from '@/components/ui/Switch';
import { formatApiError } from '@/lib/format';
import { cn } from '@/lib/utils';

// ============================================================================
// 1. Path Simulator Modal (Select User -> Owned Inbounds/Virtual Inbounds -> URL)
// ============================================================================
const QUICK_TARGETS = [
  { label: 'chatgpt.com', target: 'chatgpt.com', port: 443 },
  { label: 'netflix.com', target: 'netflix.com', port: 443 },
  { label: 'baidu.com', target: 'baidu.com', port: 443 },
  { label: 'youtube.com', target: 'youtube.com', port: 443 },
  { label: '1.1.1.1:443', target: '1.1.1.1', port: 443 },
];

export function PathSimulatorModal({
  open,
  onClose,
  snapshot,
  onApplyTrace,
}: {
  open: boolean;
  onClose: () => void;
  snapshot: TopologyGraphSnapshot;
  onApplyTrace: (summary: string, res: RouteHitTestResult) => void;
}) {
  const [userId, setUserId] = useState<string>('');
  const [slotKey, setSlotKey] = useState<string>('');
  const [target, setTarget] = useState<string>('chatgpt.com');
  const [port, setPort] = useState<string>('443');
  const [network, setNetwork] = useState<'tcp' | 'udp'>('tcp');
  const [result, setResult] = useState<RouteHitTestResult | null>(null);

  const hitTestMut = useRouteHitTestMutation();

  const serverNameByUuid = useMemo(() => {
    const m = new Map<string, string>();
    for (const s of snapshot.servers) m.set(s.uuid, s.name);
    return m;
  }, [snapshot.servers]);

  const inboundById = useMemo(() => {
    const m = new Map<string, TopologyInboundItem>();
    for (const i of snapshot.inbounds) m.set(i.id, i);
    return m;
  }, [snapshot.inbounds]);

  // Available inbound/virtual inbound options filtered by chosen user (or all inbounds when userId === '')
  const availableSlots = useMemo(() => {
    const opts: Array<{
      key: string;
      node_uuid: string;
      inbound_id: string;
      virtual_inbound_id?: number | null;
      label: string;
    }> = [];

    const selectedUser = snapshot.users.find((u) => u.id === userId);
    if (selectedUser && selectedUser.grants.length > 0) {
      const seen = new Set<string>();
      for (const g of selectedUser.grants) {
        const inb = inboundById.get(g.inbound_id);
        if (!inb) continue;
        const k = g.virtual_inbound_id != null ? `${inb.id}::${g.virtual_inbound_id}` : inb.id;
        if (seen.has(k)) continue;
        seen.add(k);
        const srvName = serverNameByUuid.get(inb.node_uuid) ?? inb.node_uuid.slice(0, 8);
        const vName =
          g.virtual_inbound_id != null
            ? g.virtual_inbound_name ||
              inb.virtual_inbounds?.find((v) => v.id === g.virtual_inbound_id)?.name ||
              `#${g.virtual_inbound_id}`
            : null;
        opts.push({
          key: k,
          node_uuid: inb.node_uuid,
          inbound_id: inb.id,
          virtual_inbound_id: g.virtual_inbound_id ?? null,
          label: vName
            ? `${srvName} · ${inb.name} (:${inb.port}) / [${vName}]`
            : `${srvName} · ${inb.name} (:${inb.port})`,
        });
      }
      return opts;
    }

    // All inbounds + virtual inbounds when no user selected or user has no explicit grants
    for (const inb of snapshot.inbounds) {
      const srvName = serverNameByUuid.get(inb.node_uuid) ?? inb.node_uuid.slice(0, 8);
      opts.push({
        key: inb.id,
        node_uuid: inb.node_uuid,
        inbound_id: inb.id,
        virtual_inbound_id: null,
        label: `${srvName} · ${inb.name} (:${inb.port})`,
      });
      for (const v of inb.virtual_inbounds ?? []) {
        opts.push({
          key: `${inb.id}::${v.id}`,
          node_uuid: inb.node_uuid,
          inbound_id: inb.id,
          virtual_inbound_id: v.id,
          label: `${srvName} · ${inb.name} (:${inb.port}) / [${v.name}]`,
        });
      }
    }
    return opts;
  }, [snapshot.users, snapshot.inbounds, userId, inboundById, serverNameByUuid]);

  useEffect(() => {
    if (!open) return;
    if (availableSlots.length > 0 && !availableSlots.some((s) => s.key === slotKey)) {
      setSlotKey(availableSlots[0]!.key);
    }
  }, [open, availableSlots, slotKey]);

  const parseTargetInput = (raw: string): { host: string; parsedPort?: number } => {
    const trimmed = raw.trim();
    if (!trimmed) return { host: '' };
    try {
      if (trimmed.includes('://')) {
        const u = new URL(trimmed);
        return {
          host: u.hostname,
          parsedPort: u.port ? Number(u.port) : u.protocol === 'http:' ? 80 : 443,
        };
      }
    } catch {
      // Fallback to host[:port] parsing
    }
    const stripped = trimmed.split('/')[0] ?? trimmed;
    const colonIdx = stripped.lastIndexOf(':');
    if (colonIdx > 0 && !stripped.includes(']') && /^\d+$/.test(stripped.slice(colonIdx + 1))) {
      return {
        host: stripped.slice(0, colonIdx),
        parsedPort: Number(stripped.slice(colonIdx + 1)),
      };
    }
    return { host: stripped };
  };

  const handleRun = async () => {
    const slot = availableSlots.find((s) => s.key === slotKey);
    if (!slot) {
      toast.error('请先选择一个入站或虚拟入站');
      return;
    }
    const { host, parsedPort } = parseTargetInput(target);
    if (!host) {
      toast.error('请输入目标网址、域名或 IP');
      return;
    }
    const finalPort = parsedPort || Number(port) || 443;
    try {
      const res = await hitTestMut.mutateAsync({
        node_uuid: slot.node_uuid,
        inbound_id: slot.inbound_id,
        virtual_inbound_id: slot.virtual_inbound_id ?? undefined,
        user_id: userId || undefined,
        target: host,
        port: finalPort,
        network,
      });
      setResult(res);
      const uName = snapshot.users.find((u) => u.id === userId)?.username || '不限用户';
      const summary = `${uName} · ${slot.label} → ${host}:${finalPort} (${res.final_outbound || 'direct'})`;
      onApplyTrace(summary, res);
    } catch (err) {
      toast.error(formatApiError(err));
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="md"
      title="模拟流量路径追踪"
      subtitle="选择用户及其拥有的入站/虚拟入站，实时推演多跳路由、规则命中与出口链路并在画布高亮"
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            关闭
          </Button>
          <Button onClick={() => void handleRun()} disabled={hitTestMut.isPending || !slotKey}>
            {hitTestMut.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            开始推演并高亮画布
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <label className="text-[11px] font-medium text-muted-foreground">1. 选择代理用户</label>
            <select
              value={userId}
              onChange={(e) => {
                setUserId(e.target.value);
                setResult(null);
              }}
              className="w-full h-8 rounded-md border border-input bg-background px-2.5 text-xs"
            >
              <option value="">全部用户（按入站直接推演）</option>
              {snapshot.users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.username} ({u.grants.length} 个已授权入站
                  {u.status !== 'active' ? ` · ${u.status}` : ''})
                </option>
              ))}
            </select>
          </div>
          <div className="space-y-1">
            <label className="text-[11px] font-medium text-muted-foreground">
              2. 选择入口（入站 / 虚拟入站）
            </label>
            <select
              value={slotKey}
              onChange={(e) => {
                setSlotKey(e.target.value);
                setResult(null);
              }}
              className="w-full h-8 rounded-md border border-input bg-background px-2.5 text-xs"
            >
              {availableSlots.length === 0 ? (
                <option value="">当前无可用入站</option>
              ) : (
                availableSlots.map((s) => (
                  <option key={s.key} value={s.key}>
                    {s.label}
                  </option>
                ))
              )}
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
          <div className="sm:col-span-7 space-y-1">
            <label className="text-[11px] font-medium text-muted-foreground">
              3. 目标网址 / 域名 / IP
            </label>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleRun();
                }}
                placeholder="例如 https://chatgpt.com 或 8.8.8.8"
                className="w-full h-8 rounded-md border border-input bg-background pl-8 pr-2.5 text-xs font-mono"
              />
            </div>
          </div>
          <div className="sm:col-span-2 space-y-1">
            <label className="text-[11px] font-medium text-muted-foreground">端口</label>
            <input
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(e.target.value)}
              className="w-full h-8 rounded-md border border-input bg-background px-2.5 text-xs font-mono"
            />
          </div>
          <div className="sm:col-span-3 space-y-1">
            <label className="text-[11px] font-medium text-muted-foreground">传输协议</label>
            <select
              value={network}
              onChange={(e) => setNetwork(e.target.value as 'tcp' | 'udp')}
              className="w-full h-8 rounded-md border border-input bg-background px-2.5 text-xs"
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[10px] text-muted-foreground">快捷测试：</span>
          {QUICK_TARGETS.map((q) => (
            <button
              key={q.label}
              type="button"
              onClick={() => {
                setTarget(q.target);
                setPort(String(q.port));
              }}
              className="rounded-full border border-border bg-muted/50 px-2 py-0.5 font-mono text-[10px] text-muted-foreground hover:border-primary/40 hover:text-foreground transition"
            >
              {q.label}
            </button>
          ))}
        </div>

        {result && (
          <div className="rounded-lg border border-border bg-muted/25 p-3 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {result.user_authorized === false ? (
                  <span className="pill-error rounded-full px-2 py-0.5 text-[10px] font-medium gap-1">
                    <XCircle className="h-3 w-3" /> 用户未授权此入站
                  </span>
                ) : (
                  <span className="pill-success rounded-full px-2 py-0.5 text-[10px] font-medium gap-1">
                    <CheckCircle2 className="h-3 w-3" /> 命中出站：{result.final_outbound || 'direct'}
                  </span>
                )}
                {result.matched_rule_name && (
                  <span className="pill-primary rounded-full px-2 py-0.5 text-[10px]">
                    规则：{result.matched_rule_name}
                  </span>
                )}
              </div>
              {result.dns_ips.length > 0 && (
                <span className="font-mono text-[10px] text-muted-foreground">
                  DNS: {result.dns_ips.slice(0, 2).join(', ')}
                </span>
              )}
            </div>

            {result.warnings.length > 0 && (
              <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-500 space-y-0.5">
                {result.warnings.map((w, i) => (
                  <div key={i} className="flex items-start gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                    <span>{w}</span>
                  </div>
                ))}
              </div>
            )}

            {(result.trace_hops?.length ?? 0) > 0 && (
              <div className="space-y-1.5">
                <div className="text-[11px] font-medium text-muted-foreground">多跳路径详情</div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {result.trace_hops!.map((hop, idx) => (
                    <div key={`${hop.hop_index}-${idx}`} className="flex items-center gap-1.5">
                      <div className="rounded-md border border-border bg-card px-2 py-1 text-[11px]">
                        <div className="font-medium text-foreground">{hop.label}</div>
                        {(hop.node_name || hop.outbound_tag) && (
                          <div className="text-[10px] text-muted-foreground font-mono">
                            {hop.node_name || hop.outbound_tag}
                          </div>
                        )}
                      </div>
                      {idx < result.trace_hops!.length - 1 && (
                        <ArrowRight className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}

// ============================================================================
// 2. Relay -> Managed Landing Linkage Confirmation Modal
// ============================================================================
export interface PendingLinkageState {
  relayNodeUuid: string;
  relayNodeName: string;
  landingInbound: TopologyInboundItem;
  landingServerName: string;
  source?: RouteSourceRef;
  sourceLabel: string;
  // Optional: when dragging from a RouteGroup rule handle
  routeGroupId?: string;
  routeRuleId?: string;
}

export function LinkageConfirmModal({
  pending,
  onClose,
  onConfirm,
}: {
  pending: PendingLinkageState | null;
  onClose: () => void;
  onConfirm: (opts: { firewallAutoAllow: boolean; outboundTag: string }) => void;
}) {
  const [firewallAutoAllow, setFirewallAutoAllow] = useState(true);
  const [outboundTag, setOutboundTag] = useState('');

  useEffect(() => {
    if (pending) {
      setFirewallAutoAllow(true);
      setOutboundTag(`${pending.landingInbound.name}-out`);
    }
  }, [pending]);

  if (!pending) return null;

  return (
    <Modal
      open={Boolean(pending)}
      onClose={onClose}
      size="sm"
      title="确认中转 → 落地联动放行"
      subtitle="此操作将暂存到草稿，点击顶部「变更预览与下发」统一执行"
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            取消
          </Button>
          <Button
            onClick={() =>
              onConfirm({
                firewallAutoAllow,
                outboundTag: outboundTag.trim() || `${pending.landingInbound.name}-out`,
              })
            }
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            暂存联动配置
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="rounded-lg border border-border bg-muted/30 p-3 space-y-1.5 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">上游来源</span>
            <span className="font-medium text-right">{pending.sourceLabel}</span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">中转出口节点</span>
            <span className="font-medium">{pending.relayNodeName}</span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">目标落地入站</span>
            <span className="font-mono font-medium">
              {pending.landingServerName} · {pending.landingInbound.name} (:
              {pending.landingInbound.port})
            </span>
          </div>
        </div>

        <div className="space-y-1">
          <label className="text-[11px] font-medium text-muted-foreground">
            自动创建/复用的出站 Tag
          </label>
          <input
            value={outboundTag}
            onChange={(e) => setOutboundTag(e.target.value)}
            className="w-full h-8 rounded-md border border-input bg-background px-2.5 text-xs font-mono"
            placeholder="例如 jp-landing-out"
          />
        </div>

        <div className="rounded-lg border border-border bg-card p-3 flex items-start justify-between gap-3">
          <div className="space-y-0.5">
            <div className="text-xs font-medium">自动加白落地机防火墙</div>
            <div className="text-[11px] text-muted-foreground">
              开启后，自动将「{pending.relayNodeName}」的出口 IPv4/IPv6 加入落地机 :
              {pending.landingInbound.port} 端口的防火墙白名单（支持 IP 变更自动联动同步）。
            </div>
          </div>
          <Switch checked={firewallAutoAllow} onChange={setFirewallAutoAllow} />
        </div>
      </div>
    </Modal>
  );
}

// ============================================================================
// 3. Dry-Run Diff Preview & Batch Apply Modal
// ============================================================================
export function DryRunApplyModal({
  open,
  onClose,
  operations,
  onApplied,
}: {
  open: boolean;
  onClose: () => void;
  operations: TopologyOperation[];
  onApplied: (res: TopologyApplyResult) => void;
}) {
  const applyMut = useApplyTopologyBatchMutation();
  const [preview, setPreview] = useState<TopologyApplyResult | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || operations.length === 0) {
      setPreview(null);
      setPreviewError(null);
      return;
    }
    let cancelled = false;
    setPreview(null);
    setPreviewError(null);
    void applyMut
      .mutateAsync({ dry_run: true, operations })
      .then((res) => {
        if (!cancelled) setPreview(res);
      })
      .catch((err) => {
        if (!cancelled) setPreviewError(formatApiError(err));
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, operations]);

  const handleCommit = async () => {
    try {
      const res = await applyMut.mutateAsync({ dry_run: false, operations });
      toast.success(`已成功下发 ${res.applied_count} 项拓扑变更，影响 ${res.affected_nodes.length} 台节点`);
      onApplied(res);
      onClose();
    } catch (err) {
      toast.error(formatApiError(err));
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="md"
      title="变更预览与批量下发 (Dry-Run)"
      subtitle="一次性落地所有防火墙、白名单与路由变更，Agent 防火墙采用 6 秒看门狗自动回滚保护"
      footerLeft={
        preview ? (
          <span className="text-[11px] text-muted-foreground">
            共 {preview.changes.length} 项变更 · 影响 {preview.affected_nodes.length} 台节点
          </span>
        ) : undefined
      }
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={applyMut.isPending}>
            返回继续编辑
          </Button>
          <Button
            onClick={() => void handleCommit()}
            disabled={applyMut.isPending || !preview || Boolean(previewError)}
          >
            {applyMut.isPending && preview ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <ShieldCheck className="h-3.5 w-3.5" />
            )}
            确认批量下发
          </Button>
        </>
      }
    >
      {previewError ? (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-500 flex items-start gap-2">
          <XCircle className="h-4 w-4 shrink-0 mt-0.5" />
          <div>
            <div className="font-semibold">预检校验失败</div>
            <div className="mt-0.5">{previewError}</div>
          </div>
        </div>
      ) : !preview ? (
        <div className="py-10 flex items-center justify-center gap-2 text-xs text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" />
          <span>正在执行 Dry-Run 预检与受影响节点分析...</span>
        </div>
      ) : (
        <div className="space-y-3">
          {(preview.warnings?.length ?? 0) > 0 && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-[11px] text-amber-500 space-y-1">
              <div className="font-semibold flex items-center gap-1.5">
                <AlertTriangle className="h-3.5 w-3.5" /> 预检提醒
              </div>
              {preview.warnings!.map((w, i) => (
                <div key={i}>• {w}</div>
              ))}
            </div>
          )}

          <div className="space-y-1.5">
            <div className="text-[11px] font-medium text-muted-foreground">待生效变更清单</div>
            <div className="divide-y divide-border rounded-lg border border-border overflow-hidden">
              {preview.changes.map((c) => (
                <div key={c.index} className="bg-card px-3 py-2 flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-foreground">{c.summary}</div>
                    {c.detail && (
                      <div className="text-[11px] text-muted-foreground font-mono mt-0.5">
                        {c.detail}
                      </div>
                    )}
                  </div>
                  <span className="pill-muted rounded px-1.5 py-0.5 font-mono text-[10px]">
                    {c.kind}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/8 px-3 py-2 text-[11px] text-emerald-600 dark:text-emerald-400">
            所有防火墙改动会合并为每个节点一次原子 nftables 事务下发，SSH 独立白名单受硬件级硬隔离保护，不会误锁管理通道。
          </div>
        </div>
      )}
    </Modal>
  );
}

// ============================================================================
// 4. Virtual Route Group (Switchboard) Editor Modal
// ============================================================================
interface DraftRuleRow {
  id?: string;
  name: string;
  domainsText: string;
  ipsText: string;
  ports: string;
  target_outbound_tag: string;
  failover_policy: 'none' | 'failover';
  backup_outbound_tag: string;
  enabled: boolean;
}

export function RouteGroupEditorModal({
  open,
  onClose,
  initialGroup,
  isGlobalBaseDefault,
  outboundTags,
  onSave,
}: {
  open: boolean;
  onClose: () => void;
  initialGroup: RouteGroup | null;
  isGlobalBaseDefault?: boolean;
  outboundTags: string[];
  onSave: (groupId: string | undefined, input: RouteGroupInput) => void;
}) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [isGlobalBase, setIsGlobalBase] = useState(false);
  const [inheritGlobalBase, setInheritGlobalBase] = useState(true);
  const [finalTag, setFinalTag] = useState('direct');
  const [rules, setRules] = useState<DraftRuleRow[]>([]);

  useEffect(() => {
    if (!open) return;
    if (initialGroup) {
      setName(initialGroup.name);
      setDescription(initialGroup.description ?? '');
      setIsGlobalBase(initialGroup.is_global_base);
      setInheritGlobalBase(initialGroup.inherit_global_base);
      setFinalTag(initialGroup.final_outbound_tag || 'direct');
      setRules(
        initialGroup.rules.map((r) => ({
          id: r.id,
          name: r.name,
          domainsText: (r.domains ?? []).join(', '),
          ipsText: (r.ips ?? []).join(', '),
          ports: r.ports ?? '',
          target_outbound_tag: r.target_outbound_tag || 'direct',
          failover_policy: r.failover_policy ?? 'none',
          backup_outbound_tag: r.backup_outbound_tag ?? '',
          enabled: r.enabled,
        })),
      );
    } else {
      const globalMode = Boolean(isGlobalBaseDefault);
      setName(globalMode ? '全局公共前置规则' : '新建分流开关板');
      setDescription(globalMode ? '所有启用「继承全局前置」的开关板自动在最前面执行这些规则' : '');
      setIsGlobalBase(globalMode);
      setInheritGlobalBase(!globalMode);
      setFinalTag('direct');
      setRules(
        globalMode
          ? [
              {
                name: '拦截广告与 BT',
                domainsText: 'geosite:category-ads-all',
                ipsText: '',
                ports: '',
                target_outbound_tag: 'block',
                failover_policy: 'none',
                backup_outbound_tag: '',
                enabled: true,
              },
            ]
          : [
              {
                name: 'AI 分流',
                domainsText: 'geosite:openai',
                ipsText: '',
                ports: '',
                target_outbound_tag: outboundTags[0] || 'direct',
                failover_policy: 'none',
                backup_outbound_tag: '',
                enabled: true,
              },
            ],
      );
    }
  }, [open, initialGroup, isGlobalBaseDefault, outboundTags]);

  const splitList = (raw: string) =>
    raw
      .split(/[,\n\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  const handleSave = () => {
    if (!name.trim()) {
      toast.error('请填写分流开关板名称');
      return;
    }
    const mappedRules: RouteGroupRuleInput[] = rules.map((r, idx) => ({
      id: r.id,
      name: r.name.trim() || `规则 #${idx + 1}`,
      priority: (idx + 1) * 10,
      enabled: r.enabled,
      domains: splitList(r.domainsText),
      ips: splitList(r.ipsText),
      ports: r.ports.trim() || undefined,
      target_outbound_tag: r.target_outbound_tag || 'direct',
      failover_policy: r.failover_policy,
      backup_outbound_tag:
        r.failover_policy === 'failover' && r.backup_outbound_tag ? r.backup_outbound_tag : undefined,
    }));

    onSave(initialGroup?.id, {
      name: name.trim(),
      description: description.trim() || undefined,
      is_global_base: isGlobalBase,
      inherit_global_base: isGlobalBase ? false : inheritGlobalBase,
      final_outbound_tag: finalTag || 'direct',
      rules: mappedRules,
    });
    onClose();
  };

  const allTargetOptions = useMemo(() => {
    const base = ['direct', 'block'];
    for (const t of outboundTags) {
      if (!base.includes(t)) base.push(t);
    }
    return base;
  }, [outboundTags]);

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={initialGroup ? `编辑分流开关板：${initialGroup.name}` : isGlobalBase ? '配置全局公共前置规则' : '新建虚拟分流开关板'}
      subtitle="一个入站或虚拟入站至多绑定 1 个开关板（1:1 唯一路由），组内规则按从上到下严格优先级匹配"
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            取消
          </Button>
          <Button onClick={handleSave}>
            <GitBranch className="h-3.5 w-3.5" />
            暂存开关板变更
          </Button>
        </>
      }
    >
      <div className="space-y-3.5">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <label className="text-[11px] font-medium text-muted-foreground">开关板名称</label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full h-8 rounded-md border border-input bg-background px-2.5 text-xs"
              placeholder="例如 AI + 流媒体分流"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[11px] font-medium text-muted-foreground">
              未命中兜底出口 (Final)
            </label>
            <select
              value={finalTag}
              onChange={(e) => setFinalTag(e.target.value)}
              className="w-full h-8 rounded-md border border-input bg-background px-2.5 text-xs font-mono"
            >
              {allTargetOptions.map((t) => (
                <option key={t} value={t}>
                  {t === 'direct' ? 'direct (本机直连)' : t === 'block' ? 'block (拒绝)' : t}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/25 px-3 py-2">
          {!isGlobalBase ? (
            <div className="flex items-center gap-2.5">
              <Switch checked={inheritGlobalBase} onChange={setInheritGlobalBase} />
              <div>
                <div className="text-xs font-medium">自动继承全局公共前置规则</div>
                <div className="text-[10px] text-muted-foreground">
                  在评估下方规则之前，自动优先执行「全局公共前置规则」（如广告拦截、国内直连）。
                </div>
              </div>
            </div>
          ) : (
            <div className="text-[11px] text-primary font-medium">
              当前编辑的是「全局公共前置规则」，所有启用继承的分流开关板均会自动前置生效。
            </div>
          )}
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-muted-foreground">
              有序分流规则（从上到下依次匹配）
            </span>
            <Button
              size="xs"
              variant="outline"
              onClick={() =>
                setRules((prev) => [
                  ...prev,
                  {
                    name: `规则 #${prev.length + 1}`,
                    domainsText: '',
                    ipsText: '',
                    ports: '',
                    target_outbound_tag: outboundTags[0] || 'direct',
                    failover_policy: 'none',
                    backup_outbound_tag: '',
                    enabled: true,
                  },
                ])
              }
            >
              <Plus className="h-3 w-3" /> 添加规则
            </Button>
          </div>

          {rules.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
              暂无规则，所有流量将直接走兜底出口 ({finalTag})。
            </div>
          ) : (
            <div className="space-y-2">
              {rules.map((r, idx) => (
                <div
                  key={idx}
                  className={cn(
                    'rounded-lg border border-border bg-card p-2.5 space-y-2',
                    !r.enabled && 'opacity-60',
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 flex-1 min-w-0">
                      <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                        #{(idx + 1) * 10}
                      </span>
                      <input
                        value={r.name}
                        onChange={(e) =>
                          setRules((prev) =>
                            prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)),
                          )
                        }
                        className="h-7 flex-1 min-w-0 rounded border border-input bg-background px-2 text-xs"
                        placeholder="规则名称"
                      />
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <Switch
                        checked={r.enabled}
                        onChange={(next) =>
                          setRules((prev) =>
                            prev.map((x, i) => (i === idx ? { ...x, enabled: next } : x)),
                          )
                        }
                      />
                      <button
                        type="button"
                        onClick={() => setRules((prev) => prev.filter((_, i) => i !== idx))}
                        className="rounded p-1 text-muted-foreground hover:bg-rose-500/15 hover:text-rose-500"
                        title="删除规则"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <input
                      value={r.domainsText}
                      onChange={(e) =>
                        setRules((prev) =>
                          prev.map((x, i) => (i === idx ? { ...x, domainsText: e.target.value } : x)),
                        )
                      }
                      className="h-7 rounded border border-input bg-background px-2 text-[11px] font-mono"
                      placeholder="域名 / geosite:openai"
                    />
                    <input
                      value={r.ipsText}
                      onChange={(e) =>
                        setRules((prev) =>
                          prev.map((x, i) => (i === idx ? { ...x, ipsText: e.target.value } : x)),
                        )
                      }
                      className="h-7 rounded border border-input bg-background px-2 text-[11px] font-mono"
                      placeholder="IP / geoip:cn"
                    />
                    <select
                      value={r.target_outbound_tag}
                      onChange={(e) =>
                        setRules((prev) =>
                          prev.map((x, i) =>
                            i === idx ? { ...x, target_outbound_tag: e.target.value } : x,
                          ),
                        )
                      }
                      className="h-7 rounded border border-input bg-background px-2 text-[11px] font-mono"
                    >
                      {allTargetOptions.map((t) => (
                        <option key={t} value={t}>
                          → {t}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </Modal>
  );
}
