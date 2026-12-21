import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  useAddSshWhitelistMutation,
  useDeleteFirewallRuleMutation,
  useDeleteSshWhitelistMutation,
  useFirewallNode,
  useProtectionConfig,
  useServers,
  useSshAccessState,
  useSshTempActionMutation,
  useUpdateFirewallPolicyMutation,
  useUpdateProtectionConfigMutation,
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
  const [selectedNodeUuid, setSelectedNodeUuid] = useState<string>('all');
  const [originFilter, setOriginFilter] = useState<'all' | 'inbound' | 'manual'>('all');
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [ruleDraft, setRuleDraft] = useState<ManualRuleDraft>(EMPTY_RULE);

  // Tab 2 SSH Whitelist & Temp Open state
  const [newCidr, setNewCidr] = useState('');
  const [newNote, setNewNote] = useState('');
  const [newWlScope, setNewWlScope] = useState<string>('global');
  const [sshPortEdits, setSshPortEdits] = useState<Record<string, number>>({});
  const [tempOpenNode, setTempOpenNode] = useState<string | null>(null);
  const [tempScope, setTempScope] = useState<'my_ip' | 'all'>('my_ip');
  const [tempTtlSec, setTempTtlSec] = useState(1800);

  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const activeNodeUuid =
    selectedNodeUuid !== 'all' ? selectedNodeUuid : (servers[0]?.uuid ?? null);
  const fwQuery = useFirewallNode(activeNodeUuid);
  const protectionQuery = useProtectionConfig(activeNodeUuid);
  const sshQuery = useSshAccessState();

  const updatePolicyMutation = useUpdateFirewallPolicyMutation();
  const updateProtectionMutation = useUpdateProtectionConfigMutation();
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
    protection_enabled: false,
  };
  const protectionEnabled = protectionQuery.data?.enabled ?? Boolean(policy.protection_enabled);

  const activeServer = useMemo(
    () => servers.find((s) => s.uuid === activeNodeUuid) ?? null,
    [servers, activeNodeUuid],
  );
  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);

  // Strict Red Line: NEVER show SSH rules in Tab 1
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

  const handleToggleRuleEnabled = async (r: FirewallRuleItem, next: boolean) => {
    if (!activeNodeUuid || r.origin === 'inbound') return;
    setErrorState(null);
    try {
      await upsertRuleMutation.mutateAsync({
        ...r,
        node_uuid: activeNodeUuid,
        enabled: next,
      });
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleToggleProtection = async (nextEnabled: boolean) => {
    if (!activeNodeUuid) return;
    setErrorState(null);
    setNotice(null);
    const current = protectionQuery.data ?? {
      node_uuid: activeNodeUuid,
      revision: 1,
      enabled: false,
      runtime_enabled: false,
      whitelist: [],
      policies: [],
      log_sources: [],
    };
    try {
      await updateProtectionMutation.mutateAsync({
        ...current,
        node_uuid: activeNodeUuid,
        enabled: nextEnabled,
      });
      setNotice(
        nextEnabled ? '已启用节点动态防护策略 (nftables -200)' : '已关闭节点动态防护策略',
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleAddWhitelist = async () => {
    const cidr = newCidr.trim();
    if (!cidr) return;
    setErrorState(null);
    const isGlobal = newWlScope === 'global';
    try {
      await addSshWlMutation.mutateAsync({
        scope: isGlobal ? 'global' : 'node',
        node_uuid: isGlobal ? null : newWlScope,
        cidr,
        note: newNote.trim(),
      });
      setNewCidr('');
      setNewNote('');
      setNotice(
        isGlobal
          ? `已添加全局可信 SSH IP/CIDR：${cidr}`
          : `已为节点「${serverNameMap.get(newWlScope) || newWlScope}」添加 SSH 白名单：${cidr}`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleDeleteWhitelist = async (id: string) => {
    const entry = whitelist.find((w) => w.id === id);
    const anyLocked = servers.some((s) => s.ssh_whitelist_enabled);
    if (entry?.scope === 'global' && globalWhitelist.length <= 1 && anyLocked) {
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
    const nodeScopedCount = whitelist.filter(
      (w) => w.scope === 'node' && w.node_uuid === srvUuid,
    ).length;
    if (nextEnabled && globalWhitelist.length === 0 && nodeScopedCount === 0) {
      setErrorState(
        new Error('防锁死拦截：开启 SSH 收紧前请先在上方登记至少 1 条全局或该节点的可信 IP/CIDR'),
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
          { key: 'ssh', label: 'SSH 开放规则', badge: `白名单 ${whitelist.length}` },
        ]}
        active={tab}
        onChange={setTab}
      />

      <FeedbackBanner
        error={errorState || fwQuery.error || sshQuery.error || protectionQuery.error}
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
              <h2 className="text-sm font-semibold">
                主机防火墙规则（入站放行自动同步 · nftables 非 root）
              </h2>
              <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
                入站管理中开启「同时放行该端口」的规则会自动同步至此；每次应用带 6 秒防失联自动回滚看门狗
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={selectedNodeUuid}
                onChange={(e) => setSelectedNodeUuid(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="all">全部节点</option>
                {servers.map((s) => (
                  <option key={s.uuid} value={s.uuid}>
                    {s.name}
                  </option>
                ))}
              </select>
              <select
                value={originFilter}
                onChange={(e) => setOriginFilter(e.target.value as 'all' | 'inbound' | 'manual')}
                className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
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
                className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition disabled:opacity-50"
              >
                + 新建防火墙规则
              </button>
            </div>
          </div>

          {/* Host Policy Switches & Guardrails Strip (All 3 Switches) */}
          <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-wrap items-center justify-between gap-3 text-xs">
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
                  默认拒绝入站{' '}
                  <code className="font-mono text-[11px] text-[var(--muted-foreground)]">
                    (default_deny)
                  </code>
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
                  禁 Ping{' '}
                  <code className="font-mono text-[11px] text-[var(--muted-foreground)]">
                    (block_ping)
                  </code>
                </span>
              </div>
              <div className="flex items-center gap-2">
                <Switch
                  checked={protectionEnabled}
                  disabled={updateProtectionMutation.isPending}
                  onChange={(next) => void handleToggleProtection(next)}
                  ariaLabel="单 IP 并发动态防护"
                />
                <span>
                  单 IP 并发动态防护{' '}
                  <code className="font-mono text-[11px] text-[var(--muted-foreground)]">
                    (nftables -200)
                  </code>
                </span>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="px-2 py-0.5 rounded-full pill-success">🛡️ 6s 防失联回滚</span>
              <span className="px-2 py-0.5 rounded-full pill-muted font-mono">
                CAP_NET_ADMIN · 零 root
              </span>
            </div>
          </div>

          {fwQuery.isLoading ? (
            <LoadingBar text="正在加载防火墙规则..." />
          ) : rules.length === 0 ? (
            <EmptyState
              title="当前节点暂无常规端口规则"
              description="开启入站防火墙联动或点击「+ 新建防火墙规则」添加规则（SSH 规则请切换至 Tab 2 管理）"
            />
          ) : (
            <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[820px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-3 px-4 font-medium">优先级</th>
                      <th className="py-3 px-4 font-medium">状态</th>
                      <th className="py-3 px-4 font-medium">来源</th>
                      <th className="py-3 px-4 font-medium">所属节点</th>
                      <th className="py-3 px-4 font-medium">动作</th>
                      <th className="py-3 px-4 font-medium">协议 · 端口 · 栈</th>
                      <th className="py-3 px-4 font-medium">源 IP 范围 &amp; 规则说明</th>
                      <th className="py-3 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {rules.map((r) => {
                      const isDenyOthers = r.comment.includes('[deny-others]');
                      const nodeName =
                        serverNameMap.get(r.node_uuid) ||
                        activeServer?.name ||
                        r.node_uuid;
                      return (
                        <tr
                          key={r.id}
                          className={`hover:bg-[var(--content)] transition ${r.enabled ? '' : 'opacity-60'}`}
                        >
                          <td className="py-3 px-4 font-mono tabular-nums text-[var(--muted-foreground)]">
                            #{r.priority}
                          </td>
                          <td className="py-3 px-4">
                            <Switch
                              checked={r.enabled}
                              disabled={r.origin === 'inbound'}
                              onChange={(next) => void handleToggleRuleEnabled(r, next)}
                              ariaLabel={`切换规则 #${r.priority}`}
                            />
                          </td>
                          <td className="py-3 px-4">
                            <Pill variant={r.origin === 'inbound' ? 'primary' : 'muted'}>
                              {r.origin === 'inbound' ? '🔗 入站联动' : r.origin}
                            </Pill>
                          </td>
                          <td className="py-3 px-4 font-medium whitespace-nowrap">{nodeName}</td>
                          <td className="py-3 px-4">
                            <Pill variant={r.action === 'allow' ? 'success' : 'error'}>
                              {r.action.toUpperCase()}
                            </Pill>
                          </td>
                          <td className="py-3 px-4 font-mono whitespace-nowrap">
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
                                  className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                                >
                                  编辑
                                </button>
                                <button
                                  type="button"
                                  onClick={() =>
                                    activeNodeUuid &&
                                    deleteRuleMutation.mutate(
                                      { node_uuid: activeNodeUuid, id: r.id },
                                      {
                                        onSuccess: () => setNotice('手动防火墙规则已删除'),
                                        onError: (err) => setErrorState(err),
                                      },
                                    )
                                  }
                                  className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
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

          {/* Bottom 2-Item Info Strip (1:1 Prototype L1554-1557) */}
          <div className="px-4 py-2.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted-foreground)]">
            <span>
              🔗 <strong>入站自动联动</strong>：在「入站管理」开关、改端口或改中转白名单时，本表规则实时同步增删（含落地{' '}
              <code className="font-mono">[deny-others]</code> 兜底）
            </span>
            <span>
              🔒 <strong>SSH 规则独立隔离</strong>：本页不展示 SSH 端口配置，请在「SSH 开放规则」标签页单独管控与开关
            </span>
          </div>
        </div>
      )}

      {/* TAB 2: SSH Open Rules */}
      {tab === 'ssh' && (
        <div className="space-y-4">
          <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold">全局 SSH 登记可信 IP 白名单</h3>
                <p className="text-[var(--muted-foreground)] mt-0.5">
                  所有节点的 SSH 端口默认仅放行下方已登记 IP/CIDR（自动写入{' '}
                  <code className="font-mono">Priority=1</code> 防火墙规则），其余公网流量一律拒绝
                </p>
              </div>
              <span className="px-2.5 py-0.5 rounded-full pill-success">
                防锁死校验：至少保留 1 条
              </span>
            </div>

            <div className="flex flex-wrap gap-2">
              {whitelist.length === 0 ? (
                <span className="text-[var(--muted-foreground)]">尚未登记任何可信 IP/CIDR</span>
              ) : (
                whitelist.map((entry) => (
                  <div
                    key={entry.id}
                    className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--content)]"
                  >
                    <Pill variant={entry.scope === 'global' ? 'primary' : 'muted'}>
                      {entry.scope === 'global'
                        ? '全局'
                        : serverNameMap.get(entry.node_uuid ?? '') || entry.node_uuid || '节点'}
                    </Pill>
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
              <select
                value={newWlScope}
                onChange={(e) => setNewWlScope(e.target.value)}
                className="px-2.5 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="global">全局生效 (全部节点)</option>
                {servers.map((s) => (
                  <option key={s.uuid} value={s.uuid}>
                    仅节点：{s.name}
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={newCidr}
                onChange={(e) => setNewCidr(e.target.value)}
                placeholder="IP 或 CIDR（如 203.0.113.5/32）"
                className="w-52 px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
              />
              <input
                type="text"
                value={newNote}
                onChange={(e) => setNewNote(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    void handleAddWhitelist();
                  }
                }}
                placeholder="备注（如：公司出口）"
                className="flex-1 min-w-[160px] px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              />
              <button
                type="button"
                disabled={addSshWlMutation.isPending || !newCidr.trim()}
                onClick={() => void handleAddWhitelist()}
                className="px-3.5 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 disabled:opacity-50"
              >
                + 添加登记 IP
              </button>
            </div>
          </div>

          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-sm font-semibold">各服务器 SSH 收紧开关、端口与临时放行状态</div>
                <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                  ⚠️ <strong>防失联保护</strong>：刚部署探针的服务器默认<strong>关闭</strong>
                  「仅登记 IP 收紧」开关（不封 SSH 端口）；确认白名单无误后再手动开启，开启后支持 CF 2FA 临时开门
                </div>
              </div>
              <button
                type="button"
                disabled={servers.length === 0}
                onClick={() => {
                  const preferred =
                    servers.find((s) => s.ssh_whitelist_enabled)?.uuid ?? servers[0]?.uuid ?? null;
                  if (preferred) setTempOpenNode(preferred);
                }}
                className="px-3 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium hover:opacity-85 disabled:opacity-50"
              >
                🔑 测试 CF 2FA 临时敲门
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse min-w-[740px]">
                <thead>
                  <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                    <th className="py-3 px-4 font-medium">服务器</th>
                    <th className="py-3 px-4 font-medium">启用 SSH 收紧（默认关）</th>
                    <th className="py-3 px-4 font-medium">SSH 端口（手动登记）</th>
                    <th className="py-3 px-4 font-medium">当前放行状态</th>
                    <th className="py-3 px-4 font-medium text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--card-border)]">
                  {servers.map((srv) => {
                    const activeGrant = tempGrants.find(
                      (g) =>
                        g.node_uuid === srv.uuid &&
                        !g.revoked_at &&
                        Date.parse(g.expires_at) > Date.now(),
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
                              className="w-20 px-2 py-1 rounded bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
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
                                {
                                  onSuccess: () =>
                                    setNotice(`已立即关闭「${srv.name}」的临时 SSH 放行`),
                                  onError: (err) => setErrorState(err),
                                },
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
          <div className="w-full flex items-center justify-end gap-2">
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
          </div>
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
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">协议栈</span>
              <select
                value={ruleDraft.stack}
                onChange={(e) =>
                  setRuleDraft({ ...ruleDraft, stack: e.target.value as 'v4' | 'v6' })
                }
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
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
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">说明</span>
              <input
                type="text"
                value={ruleDraft.comment}
                onChange={(e) => setRuleDraft({ ...ruleDraft, comment: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
          <div className="w-full flex items-center justify-end gap-2">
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
          </div>
        }
      >
        <div className="space-y-3">
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">目标节点</span>
            <select
              value={tempOpenNode ?? ''}
              onChange={(e) => setTempOpenNode(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              {servers.map((s) => (
                <option key={s.uuid} value={s.uuid}>
                  {s.name} (:{s.ssh_port || 22})
                </option>
              ))}
            </select>
          </label>
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">放行范围</span>
            <select
              value={tempScope}
              onChange={(e) => setTempScope(e.target.value as 'my_ip' | 'all')}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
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
