import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  useAddSshWhitelistMutation,
  useDeleteFirewallRuleMutation,
  useDeleteSshWhitelistMutation,
  useFirewallNode,
  useServers,
  useSshAccessState,
  useSshTempActionMutation,
  useUpdateFirewallPolicyMutation,
  useUpsertFirewallRuleMutation,
  useUpsertServerMutation,
} from '../api/endpoints';
import type { FirewallRuleItem } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { formatDateTime } from '../lib/format';

type FwTab = 'rules' | 'ssh';

interface ManualRuleDraft {
  id?: string;
  action: 'allow' | 'deny';
  protocol: 'tcp' | 'udp';
  port: string;
  source: string;
  stack: 'v4' | 'v6';
  priority: number;
  comment: string;
}

const EMPTY_RULE: ManualRuleDraft = {
  action: 'allow',
  protocol: 'tcp',
  port: '443',
  source: '',
  stack: 'v4',
  priority: 100,
  comment: '',
};

export function FirewallPage() {
  const navigate = useNavigate();
  const serversQuery = useServers();
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);

  const [tab, setTab] = useState<FwTab>('rules');
  const [selectedNodeUuid, setSelectedNodeUuid] = useState<string>('');
  const [originFilter, setOriginFilter] = useState<'all' | 'inbound' | 'manual'>('all');
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [ruleDraft, setRuleDraft] = useState<ManualRuleDraft>(EMPTY_RULE);

  // Tab 2 SSH Whitelist & Temp Open state
  const [newCidr, setNewCidr] = useState('');
  const [newNote, setNewNote] = useState('');
  const [sshPortEdits, setSshPortEdits] = useState<Record<string, number>>({});
  const [tempOpenNode, setTempOpenNode] = useState<string | null>(null);
  const [tempScope, setTempScope] = useState<'my_ip' | 'all'>('my_ip');
  const [tempTtlSec, setTempTtlSec] = useState(1800);

  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const activeNodeUuid = selectedNodeUuid || servers[0]?.uuid || null;
  const fwQuery = useFirewallNode(activeNodeUuid);
  const sshQuery = useSshAccessState();

  const updatePolicyMutation = useUpdateFirewallPolicyMutation();
  const upsertRuleMutation = useUpsertFirewallRuleMutation();
  const deleteRuleMutation = useDeleteFirewallRuleMutation();
  const addSshWlMutation = useAddSshWhitelistMutation();
  const deleteSshWlMutation = useDeleteSshWhitelistMutation();
  const sshTempMutation = useSshTempActionMutation();
  const upsertServerMutation = useUpsertServerMutation();

  const policy = fwQuery.data?.policy ?? {
    node_uuid: activeNodeUuid ?? '',
    revision: 1,
    default_deny_v4: false,
    default_deny_v6: false,
    block_ping_v4: false,
    block_ping_v6: false,
    protection_enabled: true,
  };

  const activeServer = useMemo(
    () => servers.find((s) => s.uuid === activeNodeUuid) ?? null,
    [servers, activeNodeUuid],
  );

  // Strict Red Line: NEVER show SSH rules in Tab 1 (filter out SSH priority-1 / ssh-comment rules defensively)
  const rules = useMemo(() => {
    const raw = fwQuery.data?.rules ?? [];
    const sshPortStr = String(activeServer?.ssh_port ?? 22);
    return raw
      .filter(
        (r) =>
          !r.comment.toLowerCase().includes('[ssh]') &&
          !(r.priority === 1 && r.port === sshPortStr),
      )
      .filter((r) => {
        if (originFilter === 'inbound') return r.origin === 'inbound';
        if (originFilter === 'manual') return r.origin !== 'inbound';
        return true;
      })
      .sort((a, b) => a.priority - b.priority);
  }, [fwQuery.data, originFilter, activeServer]);

  const whitelist = useMemo(() => sshQuery.data?.whitelist ?? [], [sshQuery.data]);
  const globalWhitelist = useMemo(
    () => whitelist.filter((w) => w.scope === 'global'),
    [whitelist],
  );
  const tempGrants = useMemo(() => sshQuery.data?.temp_grants ?? [], [sshQuery.data]);

  const handleTogglePolicy = async (patch: Partial<typeof policy>) => {
    if (!activeNodeUuid) return;
    setErrorState(null);
    setNotice(null);
    try {
      await updatePolicyMutation.mutateAsync({ ...policy, ...patch, node_uuid: activeNodeUuid });
      setNotice('节点防火墙策略已下发（6s 防失联看门狗保护）');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveManualRule = async () => {
    if (!activeNodeUuid) return;
    setErrorState(null);
    setNotice(null);
    try {
      await upsertRuleMutation.mutateAsync({
        id: ruleDraft.id,
        node_uuid: activeNodeUuid,
        origin: 'web',
        action: ruleDraft.action,
        protocol: ruleDraft.protocol,
        port: ruleDraft.port.trim(),
        source: ruleDraft.source.trim(),
        stack: ruleDraft.stack,
        priority: ruleDraft.priority,
        enabled: true,
        comment: ruleDraft.comment.trim(),
      });
      setRuleModalOpen(false);
      setNotice('手动防火墙规则已保存并同步下发');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleAddWhitelist = async () => {
    const cidr = newCidr.trim();
    if (!cidr) return;
    setErrorState(null);
    try {
      await addSshWlMutation.mutateAsync({
        scope: 'global',
        cidr,
        note: newNote.trim(),
      });
      setNewCidr('');
      setNewNote('');
      setNotice(`已添加全局可信 SSH IP/CIDR：${cidr}`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleDeleteWhitelist = async (id: string) => {
    const anyLocked = servers.some((s) => s.ssh_whitelist_enabled);
    if (globalWhitelist.length <= 1 && anyLocked) {
      setErrorState(
        new Error('防锁死校验：已有服务器启用了 SSH 收紧，全局可信白名单至少保留 1 条有效 IP/CIDR'),
      );
      return;
    }
    setErrorState(null);
    try {
      await deleteSshWlMutation.mutateAsync(id);
      setNotice('已移除该白名单 IP');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleToggleSshLockdown = async (srvUuid: string, nextEnabled: boolean) => {
    if (nextEnabled && globalWhitelist.length === 0) {
      setErrorState(
        new Error('防锁死拦截：开启 SSH 收紧前请先在上方登记至少 1 条全局可信 IP/CIDR'),
      );
      return;
    }
    setErrorState(null);
    setNotice(null);
    try {
      await upsertServerMutation.mutateAsync({
        uuid: srvUuid,
        ssh_whitelist_enabled: nextEnabled,
      });
      setNotice(
        nextEnabled
          ? '已开启 SSH 白名单收紧（仅放行登记 IP 与临时放行集合，6s 防失联看门狗保护）'
          : '已关闭 SSH 收紧（保留外部 SSH 可达）',
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveSshPort = async (srvUuid: string, port: number) => {
    setErrorState(null);
    try {
      await upsertServerMutation.mutateAsync({
        uuid: srvUuid,
        ssh_port: Math.max(1, Math.min(65535, port)),
      });
      setNotice(`SSH 端口已更新为 ${port}（与服务器管理双向同步）`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleTempOpenSubmit = async () => {
    if (!tempOpenNode) return;
    setErrorState(null);
    try {
      await sshTempMutation.mutateAsync({
        node_uuid: tempOpenNode,
        action: 'open',
        scope: tempScope,
        ttl_sec: tempTtlSec,
      });
      setTempOpenNode(null);
      setNotice('已下发内核 nftables 临时 SSH 放行集合（到点自动关闭）');
    } catch (err) {
      setErrorState(err);
    }
  };

  const openEditRule = (r: FirewallRuleItem) => {
    setRuleDraft({
      id: r.id,
      action: r.action,
      protocol: r.protocol,
      port: r.port,
      source: r.source,
      stack: r.stack,
      priority: r.priority,
      comment: r.comment,
    });
    setRuleModalOpen(true);
  };

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'rules', label: '端口与入站规则' },
          { key: 'ssh', label: 'SSH 开放规则', badge: `白名单 ${globalWhitelist.length}` },
        ]}
        active={tab}
        onChange={setTab}
      />

      <FeedbackBanner
        error={errorState || fwQuery.error || sshQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Port & Inbound Rules (ZERO SSH rules shown!) */}
      {tab === 'rules' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">端口与入站规则（不含 SSH 规则 · 非 root nftables）</h2>
              <p className="text-[var(--muted-foreground)] mt-0.5">
                入站管理开启「同时放行该端口」的规则实时同步至此（含落地白名单自动追加的 [deny-others]）
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={activeNodeUuid ?? ''}
                onChange={(e) => setSelectedNodeUuid(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
              >
                {servers.length === 0 && <option value="">暂无节点</option>}
                {servers.map((s) => (
                  <option key={s.uuid} value={s.uuid}>
                    {s.name}
                  </option>
                ))}
              </select>
              <select
                value={originFilter}
                onChange={(e) => setOriginFilter(e.target.value as 'all' | 'inbound' | 'manual')}
                className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
              >
                <option value="all">全部来源</option>
                <option value="inbound">仅入站联动</option>
                <option value="manual">仅手动规则</option>
              </select>
              <button
                type="button"
                disabled={!activeNodeUuid}
                onClick={() => {
                  setRuleDraft(EMPTY_RULE);
                  setRuleModalOpen(true);
                }}
                className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
              >
                + 新建手动规则
              </button>
            </div>
          </div>

          {/* Policy Guardrails Strip */}
          <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-4">
              <div className="flex items-center gap-2">
                <Switch
                  checked={policy.default_deny_v4}
                  onChange={(next) =>
                    void handleTogglePolicy({ default_deny_v4: next, default_deny_v6: next })
                  }
                  ariaLabel="默认拒绝入站"
                />
                <span>
                  默认拒绝入站 <code className="font-mono text-[11px] text-[var(--muted-foreground)]">(default_deny 双栈联锁)</code>
                </span>
              </div>
              <div className="flex items-center gap-2">
                <Switch
                  checked={policy.block_ping_v4}
                  onChange={(next) =>
                    void handleTogglePolicy({ block_ping_v4: next, block_ping_v6: next })
                  }
                  ariaLabel="禁 Ping"
                />
                <span>
                  禁 Ping <code className="font-mono text-[11px] text-[var(--muted-foreground)]">(block_ping)</code>
                </span>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Pill variant="success">🛡️ 6s 防失联回滚</Pill>
              <Pill variant="muted" className="font-mono">
                CAP_NET_ADMIN · 零 root
              </Pill>
            </div>
          </div>

          {fwQuery.isLoading ? (
            <LoadingBar text="正在加载防火墙规则..." />
          ) : rules.length === 0 ? (
            <EmptyState
              title="当前节点暂无常规端口规则"
              description="开启入站防火墙联动或点击「+ 新建手动规则」添加规则（SSH 规则请切换至 Tab 2 管理）"
            />
          ) : (
            <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[780px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-3 px-4 font-medium">优先级</th>
                      <th className="py-3 px-4 font-medium">来源</th>
                      <th className="py-3 px-4 font-medium">动作</th>
                      <th className="py-3 px-4 font-medium">协议 · 端口 · 栈</th>
                      <th className="py-3 px-4 font-medium">源 IP 与说明</th>
                      <th className="py-3 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {rules.map((r) => {
                      const isDenyOthers = r.comment.includes('[deny-others]');
                      return (
                        <tr key={r.id} className="hover:bg-[var(--content)]">
                          <td className="py-3 px-4 font-mono tabular-nums">{r.priority}</td>
                          <td className="py-3 px-4">
                            <Pill variant={r.origin === 'inbound' ? 'primary' : 'muted'}>
                              {r.origin === 'inbound' ? '🔗 入站联动' : r.origin}
                            </Pill>
                          </td>
                          <td className="py-3 px-4">
                            <Pill variant={r.action === 'allow' ? 'success' : 'error'}>
                              {r.action.toUpperCase()}
                            </Pill>
                          </td>
                          <td className="py-3 px-4 font-mono">
                            {r.protocol.toUpperCase()} :{r.port} · IP{r.stack}
                          </td>
                          <td className="py-3 px-4">
                            <span className="font-mono">{r.source || '0.0.0.0/0 (全部)'}</span>
                            {isDenyOthers && (
                              <Pill variant="warning" className="ml-1.5">
                                [deny-others]
                              </Pill>
                            )}
                            {r.comment && (
                              <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                                {r.comment}
                              </div>
                            )}
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                            {r.origin === 'inbound' ? (
                              <button
                                type="button"
                                onClick={() => navigate('/inbounds')}
                                className="px-2.5 py-1 rounded border border-[var(--primary)] text-[var(--primary)]"
                              >
                                去入站编辑
                              </button>
                            ) : (
                              <>
                                <button
                                  type="button"
                                  onClick={() => openEditRule(r)}
                                  className="px-2.5 py-1 rounded border border-[var(--border)] text-[var(--primary)]"
                                >
                                  编辑
                                </button>
                                <button
                                  type="button"
                                  onClick={() =>
                                    activeNodeUuid &&
                                    deleteRuleMutation.mutate({ node_uuid: activeNodeUuid, id: r.id })
                                  }
                                  className="px-2.5 py-1 rounded border border-[var(--border)] text-[var(--error)]"
                                >
                                  删除
                                </button>
                              </>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: SSH Open Rules */}
      {tab === 'ssh' && (
        <div className="space-y-4">
          {/* Global Trusted IP Whitelist with ≥1 anti-lockout guard */}
          <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold">全局 SSH 登记可信 IP 白名单</h3>
                <p className="text-[var(--muted-foreground)] mt-0.5">
                  开启某机 SSH 收紧后，底层自动生成 Priority=1 规则放行以下可信 IP + 动态集合 @ssh_temp4/@ssh_temp6
                </p>
              </div>
              <Pill variant="success">防锁死校验：启用收紧时至少保留 1 条</Pill>
            </div>

            <div className="flex flex-wrap gap-2">
              {globalWhitelist.length === 0 ? (
                <span className="text-[var(--muted-foreground)]">尚未登记任何可信 IP/CIDR</span>
              ) : (
                globalWhitelist.map((entry) => (
                  <div
                    key={entry.id}
                    className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--content)]"
                  >
                    <span className="font-mono font-medium">{entry.cidr}</span>
                    {entry.note && (
                      <span className="text-[var(--muted-foreground)]">({entry.note})</span>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleDeleteWhitelist(entry.id)}
                      className="text-[var(--error)] hover:opacity-80"
                      aria-label={`移除 ${entry.cidr}`}
                    >
                      ✕
                    </button>
                  </div>
                ))
              )}
            </div>

            <div className="flex flex-wrap gap-2 pt-1">
              <input
                type="text"
                value={newCidr}
                onChange={(e) => setNewCidr(e.target.value)}
                placeholder="IP 或 CIDR（如 203.0.113.5/32）"
                className="w-56 px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
              <input
                type="text"
                value={newNote}
                onChange={(e) => setNewNote(e.target.value)}
                placeholder="备注（如 家庭宽带 / 跳板机）"
                className="flex-1 min-w-[160px] px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              />
              <button
                type="button"
                disabled={addSshWlMutation.isPending || !newCidr.trim()}
                onClick={() => void handleAddWhitelist()}
                className="px-3.5 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
              >
                + 添加登记 IP
              </button>
            </div>
          </div>

          {/* Per-Server Explicit ssh_whitelist_enabled (Default OFF) + Manual ssh_port + Temp Open/Close */}
          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)]">
              <div className="text-sm font-semibold">各服务器 SSH 收紧开关、端口与临时放行</div>
              <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                新部署探针默认 <strong>ssh_whitelist_enabled = OFF</strong>（防部署即失联），确认白名单后按需手动开启
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse min-w-[740px]">
                <thead>
                  <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                    <th className="py-3 px-4 font-medium">服务器</th>
                    <th className="py-3 px-4 font-medium">启用 SSH 收紧（默认关）</th>
                    <th className="py-3 px-4 font-medium">SSH 端口（手动登记）</th>
                    <th className="py-3 px-4 font-medium">临时放行状态</th>
                    <th className="py-3 px-4 font-medium text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--card-border)]">
                  {servers.map((srv) => {
                    const activeGrant = tempGrants.find(
                      (g) => g.node_uuid === srv.uuid && !g.revoked_at && Date.parse(g.expires_at) > Date.now(),
                    );
                    const portVal = sshPortEdits[srv.uuid] ?? srv.ssh_port ?? 22;
                    return (
                      <tr key={srv.uuid} className="hover:bg-[var(--content)]">
                        <td className="py-3 px-4 font-semibold">{srv.name}</td>
                        <td className="py-3 px-4">
                          <div className="flex items-center gap-2">
                            <Switch
                              checked={srv.ssh_whitelist_enabled}
                              onChange={(next) => void handleToggleSshLockdown(srv.uuid, next)}
                              ariaLabel={`切换 ${srv.name} SSH 收紧`}
                            />
                            <Pill variant={srv.ssh_whitelist_enabled ? 'success' : 'muted'}>
                              {srv.ssh_whitelist_enabled ? '已收紧' : '默认未收紧'}
                            </Pill>
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="inline-flex items-center gap-1.5">
                            <input
                              type="number"
                              min={1}
                              max={65535}
                              value={portVal}
                              onChange={(e) =>
                                setSshPortEdits((prev) => ({
                                  ...prev,
                                  [srv.uuid]: Number(e.target.value),
                                }))
                              }
                              className="w-20 px-2 py-1 rounded bg-[var(--content)] border border-[var(--border)] font-mono"
                            />
                            {portVal !== srv.ssh_port && (
                              <button
                                type="button"
                                onClick={() => void handleSaveSshPort(srv.uuid, portVal)}
                                className="px-2 py-1 rounded bg-[var(--primary)] text-[var(--primary-foreground)] text-[11px]"
                              >
                                保存
                              </button>
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          {activeGrant ? (
                            <Pill variant="warning">
                              开放中 ({activeGrant.scope === 'my_ip' ? activeGrant.client_ip : '全公网'}) 至{' '}
                              {formatDateTime(activeGrant.expires_at).slice(11, 16)}
                            </Pill>
                          ) : (
                            <span className="text-[var(--muted-foreground)]">无临时放行</span>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                          <button
                            type="button"
                            onClick={() => setTempOpenNode(srv.uuid)}
                            className="px-2.5 py-1 rounded border border-[var(--primary)] text-[var(--primary)]"
                          >
                            临时开启 SSH
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              sshTempMutation.mutate(
                                { node_uuid: srv.uuid, action: 'close' },
                                { onSuccess: () => setNotice(`已立即关闭「${srv.name}」的临时 SSH 放行`) },
                              )
                            }
                            className="px-2.5 py-1 rounded border border-[var(--border)] text-[var(--error)]"
                          >
                            立即关闭
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Manual Firewall Rule Modal (.modal-sm) */}
      <Modal
        open={ruleModalOpen}
        size="sm"
        title={ruleDraft.id ? '编辑手动防火墙规则' : '新建手动防火墙规则'}
        subtitle="应用时自动触发 6 秒防失联看门狗，断连自动回滚"
        onClose={() => setRuleModalOpen(false)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setRuleModalOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={upsertRuleMutation.isPending || !ruleDraft.port.trim()}
              onClick={() => void handleSaveManualRule()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              保存并下发
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">动作</span>
              <select
                value={ruleDraft.action}
                onChange={(e) =>
                  setRuleDraft({ ...ruleDraft, action: e.target.value as 'allow' | 'deny' })
                }
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="allow">ALLOW (放行)</option>
                <option value="deny">DENY (拒绝)</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">协议</span>
              <select
                value={ruleDraft.protocol}
                onChange={(e) =>
                  setRuleDraft({ ...ruleDraft, protocol: e.target.value as 'tcp' | 'udp' })
                }
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">端口 (* / 单口 / 区间)</span>
              <input
                type="text"
                value={ruleDraft.port}
                onChange={(e) => setRuleDraft({ ...ruleDraft, port: e.target.value })}
                placeholder="443 或 8000-8080"
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">协议栈</span>
              <select
                value={ruleDraft.stack}
                onChange={(e) =>
                  setRuleDraft({ ...ruleDraft, stack: e.target.value as 'v4' | 'v6' })
                }
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="v4">IPv4</option>
                <option value="v6">IPv6</option>
              </select>
            </label>
          </div>
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">源 IP / CIDR (留空=全部)</span>
            <input
              type="text"
              value={ruleDraft.source}
              onChange={(e) => setRuleDraft({ ...ruleDraft, source: e.target.value })}
              placeholder="203.0.113.0/24"
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
            />
          </label>
          <div className="grid grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">优先级 (1..9999)</span>
              <input
                type="number"
                min={2}
                max={9999}
                value={ruleDraft.priority}
                onChange={(e) => setRuleDraft({ ...ruleDraft, priority: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">说明</span>
              <input
                type="text"
                value={ruleDraft.comment}
                onChange={(e) => setRuleDraft({ ...ruleDraft, comment: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              />
            </label>
          </div>
        </div>
      </Modal>

      {/* Temp SSH Open Modal (.modal-sm) */}
      <Modal
        open={Boolean(tempOpenNode)}
        size="sm"
        title="临时开启 SSH 放行"
        subtitle="Agent 直接写入 Linux nftables 带原生 timeout 的动态 Set，到点内核自动关门"
        onClose={() => setTempOpenNode(null)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setTempOpenNode(null)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={sshTempMutation.isPending}
              onClick={() => void handleTempOpenSubmit()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              立即临时放行
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">放行范围</span>
            <select
              value={tempScope}
              onChange={(e) => setTempScope(e.target.value as 'my_ip' | 'all')}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            >
              <option value="my_ip">仅当前来源公网 IP（推荐）</option>
              <option value="all">全公网 0.0.0.0/0（临时）</option>
            </select>
          </label>
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">自动关门 TTL</span>
            <select
              value={tempTtlSec}
              onChange={(e) => setTempTtlSec(Number(e.target.value))}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            >
              <option value={900}>15 分钟</option>
              <option value={1800}>30 分钟（默认）</option>
              <option value={7200}>2 小时</option>
              <option value={21600}>6 小时</option>
            </select>
          </label>
        </div>
      </Modal>
    </section>
  );
}
