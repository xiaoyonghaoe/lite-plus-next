import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  useAddSshWhitelistMutation,
  useBroadcastGroupBanMutation,
  useCreateProtectionBanMutation,
  useCreateProtectionGroupMutation,
  useDeleteFirewallRuleMutation,
  useDeleteProtectionGroupMutation,
  useDeleteSshWhitelistMutation,
  useFirewallNode,
  useLeaveProtectionGroupMutation,
  useProtectionBans,
  useProtectionConfig,
  useProtectionGroups,
  useRevokeProtectionBanMutation,
  useServers,
  useSshAccessState,
  useSshKnockTestMutation,
  useSshTempActionMutation,
  useUpdateFirewallPolicyMutation,
  useUpdateProtectionConfigMutation,
  useUpsertFirewallRuleMutation,
  useUpsertServerMutation,
} from '../api/endpoints';
import type {
  FirewallRuleItem,
  ProtectionLogSource,
  ProtectionNodeConfig,
  ProtectionPolicy,
} from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { formatDateTime, generateUuidV4 } from '../lib/format';

type FwTab = 'rules' | 'ssh' | 'protection';

interface ManualRuleDraft {
  id?: string;
  node_uuid: string;
  action: 'allow' | 'deny';
  protocol: 'tcp' | 'udp' | 'both';
  port: string;
  source: string;
  stack: 'v4' | 'v6' | 'dual';
  priority: number;
  comment: string;
}

const EMPTY_RULE: ManualRuleDraft = {
  node_uuid: '',
  action: 'allow',
  protocol: 'tcp',
  port: '443',
  source: '',
  stack: 'dual',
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

  // Tab 2 SSH Whitelist, Temp Open & CF 2FA Knock Modal state
  const [newCidr, setNewCidr] = useState('');
  const [newNote, setNewNote] = useState('');
  const [newWlScope, setNewWlScope] = useState<string>('global');
  const [sshPortEdits, setSshPortEdits] = useState<Record<string, number>>({});
  const [tempOpenNode, setTempOpenNode] = useState<string | null>(null);
  const [tempScope, setTempScope] = useState<'my_ip' | 'all'>('my_ip');
  const [tempTtlSec, setTempTtlSec] = useState(1800);
  const [knockModalOpen, setKnockModalOpen] = useState(false);
  const [knockNodeUuid, setKnockNodeUuid] = useState<string>('');
  const [knockScope, setKnockScope] = useState<'my_ip' | 'all'>('my_ip');
  const [knockTtlSec, setKnockTtlSec] = useState(1800);
  const [knockCode, setKnockCode] = useState('');
  const [knockError, setKnockError] = useState<unknown>(null);
  const [knockSuccess, setKnockSuccess] = useState<string | null>(null);

  // Tab 3 Dynamic Protection state
  const [protWhitelistInput, setProtWhitelistInput] = useState('');
  const [showRevokedBans, setShowRevokedBans] = useState(false);
  const [banIp, setBanIp] = useState('');
  const [banDurationSec, setBanDurationSec] = useState(600);
  const [banDetail, setBanDetail] = useState('');
  const [banGroupId, setBanGroupId] = useState('');
  const [newGroupName, setNewGroupName] = useState('');
  const [newPolicyDraft, setNewPolicyDraft] = useState<{
    name: string;
    mode: 'observe' | 'enforce';
    protocol: 'tcp' | 'udp';
    port: number;
    syn_rate: number;
    conn_limit: number;
    ban_duration_sec: number;
    log_source_id: string;
    request_threshold: number;
    request_window_sec: number;
    paths_csv: string;
    group_id: string;
  }>({
    name: '',
    mode: 'observe',
    protocol: 'tcp',
    port: 443,
    syn_rate: 60,
    conn_limit: 80,
    ban_duration_sec: 600,
    log_source_id: '',
    request_threshold: 120,
    request_window_sec: 60,
    paths_csv: '',
    group_id: '',
  });
  const [newLogSourceDraft, setNewLogSourceDraft] = useState<{
    parser: ProtectionLogSource['parser'];
    path: string;
    deploy_mode: 'direct' | 'proxy';
  }>({
    parser: 'nginx_combined',
    path: '/var/log/nginx/access.log',
    deploy_mode: 'direct',
  });

  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const activeNodeUuid =
    selectedNodeUuid && servers.some((s) => s.uuid === selectedNodeUuid)
      ? selectedNodeUuid
      : (servers[0]?.uuid ?? null);
  const fwQuery = useFirewallNode(activeNodeUuid);
  const protectionQuery = useProtectionConfig(activeNodeUuid);
  const protectionBansQuery = useProtectionBans(activeNodeUuid, showRevokedBans);
  const protectionGroupsQuery = useProtectionGroups();
  const sshQuery = useSshAccessState();

  const updatePolicyMutation = useUpdateFirewallPolicyMutation();
  const updateProtectionMutation = useUpdateProtectionConfigMutation();
  const createBanMutation = useCreateProtectionBanMutation();
  const broadcastBanMutation = useBroadcastGroupBanMutation();
  const revokeBanMutation = useRevokeProtectionBanMutation();
  const createGroupMutation = useCreateProtectionGroupMutation();
  const deleteGroupMutation = useDeleteProtectionGroupMutation();
  const leaveGroupMutation = useLeaveProtectionGroupMutation();
  const upsertRuleMutation = useUpsertFirewallRuleMutation();
  const deleteRuleMutation = useDeleteFirewallRuleMutation();
  const addSshWlMutation = useAddSshWhitelistMutation();
  const deleteSshWlMutation = useDeleteSshWhitelistMutation();
  const sshTempMutation = useSshTempActionMutation();
  const sshKnockMutation = useSshKnockTestMutation();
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
  const protectionConfig: ProtectionNodeConfig = useMemo(
    () =>
      protectionQuery.data ?? {
        node_uuid: activeNodeUuid ?? '',
        revision: 1,
        enabled: Boolean(policy.protection_enabled),
        runtime_enabled: false,
        whitelist: [],
        policies: [],
        log_sources: [],
      },
    [protectionQuery.data, activeNodeUuid, policy.protection_enabled],
  );
  const protectionEffectiveActive = protectionConfig.enabled && protectionConfig.runtime_enabled;
  const protectionBans = useMemo(
    () => protectionBansQuery.data ?? [],
    [protectionBansQuery.data],
  );
  const protectionGroups = useMemo(
    () => protectionGroupsQuery.data ?? [],
    [protectionGroupsQuery.data],
  );
  const groupNameMap = useMemo(
    () => new Map(protectionGroups.map((g) => [g.id, g.name])),
    [protectionGroups],
  );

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
    const targetNode = ruleDraft.node_uuid || activeNodeUuid;
    if (!targetNode) return;
    setErrorState(null);
    setNotice(null);
    try {
      await upsertRuleMutation.mutateAsync({
        id: ruleDraft.id,
        node_uuid: targetNode,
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
      if (targetNode !== activeNodeUuid) {
        setSelectedNodeUuid(targetNode);
      }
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

  const saveProtectionPatch = async (
    patch: Partial<ProtectionNodeConfig>,
    successMsg: string,
  ) => {
    if (!activeNodeUuid) return;
    setErrorState(null);
    setNotice(null);
    try {
      await updateProtectionMutation.mutateAsync({
        ...protectionConfig,
        ...patch,
        node_uuid: activeNodeUuid,
      });
      setNotice(successMsg);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleToggleQuickProtection = async (nextEnabled: boolean) => {
    await saveProtectionPatch(
      { enabled: nextEnabled, runtime_enabled: nextEnabled },
      nextEnabled
        ? '已启用节点动态防护策略并激活内核规则 (nftables -200)'
        : '已关闭节点动态防护策略与内核规则',
    );
  };

  const handleToggleProtection = async (nextEnabled: boolean) => {
    await saveProtectionPatch(
      { enabled: nextEnabled },
      nextEnabled ? '已启用节点动态防护策略 (nftables -200)' : '已关闭节点动态防护策略',
    );
  };

  const handleAddProtectionWhitelist = async () => {
    const cidr = protWhitelistInput.trim();
    if (!cidr) return;
    if (protectionConfig.whitelist.includes(cidr)) {
      setErrorState(new Error(`白名单中已存在 ${cidr}`));
      return;
    }
    await saveProtectionPatch(
      { whitelist: [...protectionConfig.whitelist, cidr] },
      `已加入动态防护白名单：${cidr}（命中该网段的现有封禁已自动解封）`,
    );
    setProtWhitelistInput('');
  };

  const handleRemoveProtectionWhitelist = async (cidr: string) => {
    await saveProtectionPatch(
      { whitelist: protectionConfig.whitelist.filter((w) => w !== cidr) },
      `已从动态防护白名单移除 ${cidr}`,
    );
  };

  const handleAddProtectionLogSource = async () => {
    const pathVal = newLogSourceDraft.path.trim();
    if (!pathVal) return;
    const item: ProtectionLogSource = {
      id: generateUuidV4(),
      parser: newLogSourceDraft.parser,
      path: pathVal,
      deploy_mode: newLogSourceDraft.deploy_mode,
    };
    await saveProtectionPatch(
      { log_sources: [...protectionConfig.log_sources, item] },
      `已新增 L7 日志源 (${item.parser} · ${item.deploy_mode})`,
    );
  };

  const handleRemoveProtectionLogSource = async (id: string) => {
    await saveProtectionPatch(
      {
        log_sources: protectionConfig.log_sources.filter((ls) => ls.id !== id),
        policies: protectionConfig.policies.map((p) =>
          p.log_source_id === id ? { ...p, log_source_id: '' } : p,
        ),
      },
      '已移除 L7 日志源并同步配置',
    );
  };

  const handleAddProtectionPolicy = async () => {
    const parsedPaths = newPolicyDraft.paths_csv
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const pol: ProtectionPolicy = {
      id: generateUuidV4(),
      name: newPolicyDraft.name.trim() || `${newPolicyDraft.protocol.toUpperCase()}:${newPolicyDraft.port}`,
      mode: newPolicyDraft.mode,
      protocol: newPolicyDraft.protocol,
      port: Math.max(1, Math.min(65535, Number(newPolicyDraft.port) || 443)),
      syn_rate: Math.max(0, Number(newPolicyDraft.syn_rate) || 0),
      conn_limit: Math.max(0, Number(newPolicyDraft.conn_limit) || 0),
      ban_duration_sec:
        Number.isFinite(Number(newPolicyDraft.ban_duration_sec)) &&
        Number(newPolicyDraft.ban_duration_sec) !== 0
          ? Number(newPolicyDraft.ban_duration_sec)
          : 600,
      ...(newPolicyDraft.log_source_id
        ? {
            log_source_id: newPolicyDraft.log_source_id,
            ...(newPolicyDraft.request_threshold > 0
              ? { request_threshold: Number(newPolicyDraft.request_threshold) }
              : {}),
            ...(newPolicyDraft.request_window_sec > 0
              ? { request_window_sec: Number(newPolicyDraft.request_window_sec) }
              : {}),
            ...(parsedPaths.length > 0 ? { paths: parsedPaths } : {}),
          }
        : {}),
      ...(newPolicyDraft.group_id ? { group_id: newPolicyDraft.group_id } : {}),
    };
    await saveProtectionPatch(
      { policies: [...protectionConfig.policies, pol] },
      `已新增动态防护策略「${pol.name}」并下发节点`,
    );
    setNewPolicyDraft((prev) => ({ ...prev, name: '', paths_csv: '' }));
  };

  const handleRemoveProtectionPolicy = async (id: string) => {
    await saveProtectionPatch(
      { policies: protectionConfig.policies.filter((p) => p.id !== id) },
      '已删除动态防护策略并同步节点',
    );
  };

  const handleCreateManualBan = async () => {
    if (!activeNodeUuid || !banIp.trim()) return;
    setErrorState(null);
    setNotice(null);
    const ipVal = banIp.trim();
    const detailVal = banDetail.trim();
    try {
      if (banGroupId) {
        const grpRes = await broadcastBanMutation.mutateAsync({
          group_id: banGroupId,
          source_node_uuid: '',
          ip: ipVal,
          duration_sec: banDurationSec,
          detail: detailVal || '管理员组广播手动封禁',
        });
        setBanIp('');
        setBanDetail('');
        const gName = groupNameMap.get(banGroupId) || banGroupId.slice(0, 8);
        setNotice(
          `已向联动组「${gName}」广播封禁 IP ${ipVal}（覆盖 ${grpRes.broadcast_count} 个成员节点${banDurationSec < 0 ? '，永久封禁' : `，${Math.round(banDurationSec / 60)} 分钟`}）`,
        );
      } else {
        const created = await createBanMutation.mutateAsync({
          node_uuid: activeNodeUuid,
          ip: ipVal,
          duration_sec: banDurationSec,
          detail: detailVal,
        });
        setBanIp('');
        setBanDetail('');
        setNotice(
          `已封禁 IP ${created.ip}${banDurationSec < 0 ? '（永久封禁）' : `（${Math.round(banDurationSec / 60)} 分钟）`}`,
        );
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleCreateProtectionGroup = async () => {
    const name = newGroupName.trim();
    if (!name) return;
    setErrorState(null);
    setNotice(null);
    try {
      const g = await createGroupMutation.mutateAsync(name);
      setNewGroupName('');
      setNotice(`已创建跨节点联动防护组「${g.name}」`);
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

  const handleKnockTestSubmit = async (action: 'open' | 'close') => {
    const target = knockNodeUuid || servers[0]?.uuid;
    if (!target) return;
    setKnockError(null);
    setKnockSuccess(null);
    try {
      const grant = await sshKnockMutation.mutateAsync({
        node_uuid: target,
        action,
        scope: knockScope,
        ttl_sec: knockTtlSec,
        totp_code: knockCode.trim(),
      });
      setKnockCode('');
      setKnockSuccess(
        action === 'open'
          ? `2FA 校验通过！已下发临时 SSH 放行（source=${grant.source}，到期 ${formatDateTime(grant.expires_at)}）`
          : `2FA 校验通过！已立即撤销该节点临时 SSH 放行`,
      );
    } catch (err) {
      setKnockError(err);
    }
  };

  const openEditRule = (r: FirewallRuleItem) => {
    setRuleDraft({
      id: r.id,
      node_uuid: r.node_uuid,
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
          {
            key: 'protection',
            label: '动态防护 (nftables)',
            badge: `封禁 ${protectionBans.filter((b) => !b.revoked_at).length}`,
          },
        ]}
        active={tab}
        onChange={setTab}
      />

      <FeedbackBanner
        error={
          errorState ||
          fwQuery.error ||
          sshQuery.error ||
          protectionQuery.error ||
          protectionBansQuery.error ||
          protectionGroupsQuery.error
        }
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
                value={activeNodeUuid ?? ''}
                onChange={(e) => setSelectedNodeUuid(e.target.value)}
                disabled={servers.length === 0}
                className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
              >
                {servers.length === 0 ? (
                  <option value="">暂无服务器</option>
                ) : (
                  servers.map((s) => (
                    <option key={s.uuid} value={s.uuid}>
                      {s.name} ({s.ipv4 || s.uuid.slice(0, 8)})
                    </option>
                  ))
                )}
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
                  setRuleDraft({ ...EMPTY_RULE, node_uuid: activeNodeUuid ?? '' });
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
                  checked={protectionEffectiveActive}
                  disabled={updateProtectionMutation.isPending}
                  onChange={(next) => void handleToggleQuickProtection(next)}
                  ariaLabel="单 IP 并发动态防护"
                />
                <span>
                  单 IP 并发动态防护{' '}
                  <code className="font-mono text-[11px] text-[var(--muted-foreground)]">
                    (nftables -200)
                  </code>
                </span>
                <button
                  type="button"
                  onClick={() => setTab('protection')}
                  className="px-2 py-0.5 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[11px] text-[var(--primary)]"
                >
                  策略与封禁 →
                </button>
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
                    servers.find((s) => s.ssh_whitelist_enabled)?.uuid ?? servers[0]?.uuid ?? '';
                  setKnockNodeUuid(preferred);
                  setKnockCode('');
                  setKnockError(null);
                  setKnockSuccess(null);
                  setKnockModalOpen(true);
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

      {/* TAB 3: Dynamic Protection (/api/v1/protection/*) */}
      {tab === 'protection' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">
                动态防护管理（nftables -200 · 节点策略 / 封禁列表 / 跨节点联动组）
              </h2>
              <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
                直连主控 <code className="font-mono">/api/v1/protection/*</code>：修改白名单自动解封命中 IP，支持 L4 限流、L7 日志检测与跨节点共享封禁组
              </p>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-[var(--muted-foreground)]">当前节点：</span>
              <select
                value={activeNodeUuid ?? ''}
                onChange={(e) => setSelectedNodeUuid(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)]"
              >
                {servers.map((s) => (
                  <option key={s.uuid} value={s.uuid}>
                    {s.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {!activeNodeUuid ? (
            <EmptyState title="暂无可用节点" description="请先在「服务器管理」添加并上线节点" />
          ) : (
            <>
              {/* Node Protection Config & Whitelist */}
              <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[var(--border)]">
                  <div className="flex flex-wrap items-center gap-4">
                    <div className="flex items-center gap-2">
                      <Switch
                        checked={protectionConfig.enabled}
                        disabled={updateProtectionMutation.isPending}
                        onChange={(next) => void handleToggleProtection(next)}
                        ariaLabel="启用节点动态防护"
                      />
                      <span className="font-semibold">启用动态防护 (enabled)</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <Switch
                        checked={protectionConfig.runtime_enabled}
                        disabled={updateProtectionMutation.isPending}
                        onChange={(next) =>
                          void saveProtectionPatch(
                            { runtime_enabled: next },
                            next ? '已开启运行时封禁执行 (runtime_enabled)' : '已切换为仅配置不执行',
                          )
                        }
                        ariaLabel="启用运行时封禁"
                      />
                      <span>运行时生效 (runtime_enabled)</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Pill variant="muted">rev #{protectionConfig.revision}</Pill>
                    {protectionConfig.updated_at && (
                      <span className="text-[11px] text-[var(--muted-foreground)] tabular-nums">
                        更新于 {formatDateTime(protectionConfig.updated_at)}
                      </span>
                    )}
                  </div>
                </div>

                {/* Whitelist CIDRs */}
                <div className="space-y-2">
                  <div className="font-semibold">节点防护白名单（命中网段永不封禁，新增后自动解封）</div>
                  <div className="flex flex-wrap gap-2">
                    {protectionConfig.whitelist.length === 0 ? (
                      <span className="text-[var(--muted-foreground)]">暂无白名单网段</span>
                    ) : (
                      protectionConfig.whitelist.map((cidr) => (
                        <span
                          key={cidr}
                          className="inline-flex items-center gap-2 px-2.5 py-1 rounded-lg border border-[var(--border)] bg-[var(--content)] font-mono"
                        >
                          {cidr}
                          <button
                            type="button"
                            disabled={updateProtectionMutation.isPending}
                            onClick={() => void handleRemoveProtectionWhitelist(cidr)}
                            className="text-[var(--error)] hover:opacity-80"
                            aria-label={`移除防护白名单 ${cidr}`}
                          >
                            ✕
                          </button>
                        </span>
                      ))
                    )}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <input
                      type="text"
                      value={protWhitelistInput}
                      onChange={(e) => setProtWhitelistInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          void handleAddProtectionWhitelist();
                        }
                      }}
                      placeholder="输入 IP 或 CIDR（如 203.0.113.10/32）"
                      className="w-64 px-3 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                    />
                    <button
                      type="button"
                      disabled={updateProtectionMutation.isPending || !protWhitelistInput.trim()}
                      onClick={() => void handleAddProtectionWhitelist()}
                      className="px-3 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
                    >
                      + 添加白名单
                    </button>
                  </div>
                </div>

                {/* L4/L7 Policies & L7 Log Sources */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-[var(--card-border)]">
                  <div className="space-y-2.5">
                    <div className="font-semibold">
                      防护策略 ({protectionConfig.policies.length})
                    </div>
                    {protectionConfig.policies.length === 0 ? (
                      <div className="text-[var(--muted-foreground)]">暂无防护策略</div>
                    ) : (
                      <div className="space-y-1.5">
                        {protectionConfig.policies.map((pol) => (
                          <div
                            key={pol.id}
                            className="p-2.5 rounded-lg border border-[var(--border)] bg-[var(--content)] flex items-center justify-between gap-2"
                          >
                            <div className="space-y-0.5 min-w-0">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-semibold">{pol.name || pol.id.slice(0, 8)}</span>
                                <Pill variant={pol.mode === 'enforce' ? 'error' : 'warning'}>
                                  {pol.mode}
                                </Pill>
                                <span className="font-mono text-[11px]">
                                  {pol.protocol.toUpperCase()} :{pol.port}
                                </span>
                                {pol.group_id && (
                                  <Pill variant="primary">
                                    组：{groupNameMap.get(pol.group_id) || pol.group_id.slice(0, 8)}
                                  </Pill>
                                )}
                              </div>
                              <div className="text-[11px] text-[var(--muted-foreground)] font-mono">
                                syn={pol.syn_rate ?? 0}/s · conn={pol.conn_limit ?? 0} · ban=
                                {(pol.ban_duration_sec ?? 600) < 0
                                  ? '永久'
                                  : `${pol.ban_duration_sec ?? 600}s`}
                                {pol.log_source_id && (
                                  <>
                                    {' · '}L7=
                                    {protectionConfig.log_sources.find(
                                      (ls) => ls.id === pol.log_source_id,
                                    )?.parser || pol.log_source_id.slice(0, 6)}
                                    {pol.request_threshold
                                      ? ` (${pol.request_threshold}/${pol.request_window_sec ?? 60}s)`
                                      : ''}
                                  </>
                                )}
                              </div>
                            </div>
                            <button
                              type="button"
                              disabled={updateProtectionMutation.isPending}
                              onClick={() => void handleRemoveProtectionPolicy(pol.id)}
                              className="shrink-0 px-2 py-1 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
                            >
                              删除
                            </button>
                          </div>
                        ))}
                      </div>
                    )}

                    <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--border)] space-y-2.5">
                      <div className="text-[11px] font-medium text-[var(--muted-foreground)]">
                        新增防护策略（支持 L4 限速/并发 + L7 日志源关联）
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                        <label className="space-y-0.5">
                          <span className="text-[10px] text-[var(--muted-foreground)]">策略名称</span>
                          <input
                            type="text"
                            value={newPolicyDraft.name}
                            onChange={(e) =>
                              setNewPolicyDraft((p) => ({ ...p, name: e.target.value }))
                            }
                            placeholder="如 HTTPS-防护"
                            className="w-full px-2.5 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                          />
                        </label>
                        <label className="space-y-0.5">
                          <span className="text-[10px] text-[var(--muted-foreground)]">执行模式</span>
                          <select
                            value={newPolicyDraft.mode}
                            onChange={(e) =>
                              setNewPolicyDraft((p) => ({
                                ...p,
                                mode: e.target.value as 'observe' | 'enforce',
                              }))
                            }
                            className="w-full px-2 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                          >
                            <option value="observe">observe (仅观察)</option>
                            <option value="enforce">enforce (自动封禁)</option>
                          </select>
                        </label>
                        <label className="space-y-0.5">
                          <span className="text-[10px] text-[var(--muted-foreground)]">协议</span>
                          <select
                            value={newPolicyDraft.protocol}
                            onChange={(e) =>
                              setNewPolicyDraft((p) => ({
                                ...p,
                                protocol: e.target.value as 'tcp' | 'udp',
                              }))
                            }
                            className="w-full px-2 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                          >
                            <option value="tcp">TCP</option>
                            <option value="udp">UDP</option>
                          </select>
                        </label>
                        <label className="space-y-0.5">
                          <span className="text-[10px] text-[var(--muted-foreground)]">目标端口</span>
                          <input
                            type="number"
                            min={1}
                            max={65535}
                            value={newPolicyDraft.port}
                            onChange={(e) =>
                              setNewPolicyDraft((p) => ({ ...p, port: Number(e.target.value) }))
                            }
                            placeholder="端口"
                            className="w-full px-2.5 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                          />
                        </label>
                        <label className="space-y-0.5">
                          <span className="text-[10px] text-[var(--muted-foreground)]">SYN 限速 (/s)</span>
                          <input
                            type="number"
                            min={0}
                            value={newPolicyDraft.syn_rate}
                            onChange={(e) =>
                              setNewPolicyDraft((p) => ({ ...p, syn_rate: Number(e.target.value) }))
                            }
                            placeholder="syn_rate"
                            className="w-full px-2.5 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                          />
                        </label>
                        <label className="space-y-0.5">
                          <span className="text-[10px] text-[var(--muted-foreground)]">单 IP 并发上限</span>
                          <input
                            type="number"
                            min={0}
                            value={newPolicyDraft.conn_limit}
                            onChange={(e) =>
                              setNewPolicyDraft((p) => ({ ...p, conn_limit: Number(e.target.value) }))
                            }
                            placeholder="conn_limit"
                            className="w-full px-2.5 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                          />
                        </label>
                        <label className="space-y-0.5">
                          <span className="text-[10px] text-[var(--muted-foreground)]">封禁时长 (秒, -1永久)</span>
                          <input
                            type="number"
                            value={newPolicyDraft.ban_duration_sec}
                            onChange={(e) =>
                              setNewPolicyDraft((p) => ({
                                ...p,
                                ban_duration_sec: Number(e.target.value),
                              }))
                            }
                            placeholder="600"
                            className="w-full px-2.5 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                          />
                        </label>
                        <label className="space-y-0.5">
                          <span className="text-[10px] text-[var(--muted-foreground)]">关联 L7 日志源</span>
                          <select
                            value={newPolicyDraft.log_source_id}
                            onChange={(e) =>
                              setNewPolicyDraft((p) => ({ ...p, log_source_id: e.target.value }))
                            }
                            className="w-full px-2 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                          >
                            <option value="">不关联 L7 日志源</option>
                            {protectionConfig.log_sources.map((ls) => (
                              <option key={ls.id} value={ls.id}>
                                {ls.parser} ({ls.deploy_mode}) · {ls.path}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label className="space-y-0.5">
                          <span className="text-[10px] text-[var(--muted-foreground)]">关联联动组</span>
                          <select
                            value={newPolicyDraft.group_id}
                            onChange={(e) =>
                              setNewPolicyDraft((p) => ({ ...p, group_id: e.target.value }))
                            }
                            className="w-full px-2 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                          >
                            <option value="">不关联联动组</option>
                            {protectionGroups.map((g) => (
                              <option key={g.id} value={g.id}>
                                联动组：{g.name}
                              </option>
                            ))}
                          </select>
                        </label>
                      </div>
                      {newPolicyDraft.log_source_id && (
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2 border-t border-[var(--card-border)]">
                          <label className="space-y-0.5">
                            <span className="text-[10px] text-[var(--muted-foreground)]">L7 请求阈值</span>
                            <input
                              type="number"
                              min={0}
                              value={newPolicyDraft.request_threshold}
                              onChange={(e) =>
                                setNewPolicyDraft((p) => ({
                                  ...p,
                                  request_threshold: Number(e.target.value),
                                }))
                              }
                              className="w-full px-2.5 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                            />
                          </label>
                          <label className="space-y-0.5">
                            <span className="text-[10px] text-[var(--muted-foreground)]">统计窗口 (秒)</span>
                            <input
                              type="number"
                              min={1}
                              value={newPolicyDraft.request_window_sec}
                              onChange={(e) =>
                                setNewPolicyDraft((p) => ({
                                  ...p,
                                  request_window_sec: Number(e.target.value),
                                }))
                              }
                              className="w-full px-2.5 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                            />
                          </label>
                          <label className="space-y-0.5">
                            <span className="text-[10px] text-[var(--muted-foreground)]">监控路径 (逗号分隔)</span>
                            <input
                              type="text"
                              value={newPolicyDraft.paths_csv}
                              onChange={(e) =>
                                setNewPolicyDraft((p) => ({ ...p, paths_csv: e.target.value }))
                              }
                              placeholder="/api/, /login"
                              className="w-full px-2.5 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                            />
                          </label>
                        </div>
                      )}
                      <button
                        type="button"
                        disabled={updateProtectionMutation.isPending}
                        onClick={() => void handleAddProtectionPolicy()}
                        className="px-3 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
                      >
                        + 添加并下发策略
                      </button>
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    <div className="font-semibold">
                      L7 日志源 ({protectionConfig.log_sources.length})
                    </div>
                    {protectionConfig.log_sources.length === 0 ? (
                      <div className="text-[var(--muted-foreground)]">暂无 L7 日志源</div>
                    ) : (
                      <div className="space-y-1.5">
                        {protectionConfig.log_sources.map((ls) => (
                          <div
                            key={ls.id}
                            className="p-2.5 rounded-lg border border-[var(--border)] bg-[var(--content)] flex items-center justify-between gap-2"
                          >
                            <div className="space-y-0.5 min-w-0">
                              <div className="flex items-center gap-1.5">
                                <Pill variant="primary">{ls.parser}</Pill>
                                <Pill variant={ls.deploy_mode === 'proxy' ? 'warning' : 'success'}>
                                  {ls.deploy_mode}
                                </Pill>
                              </div>
                              <div className="font-mono text-[11px] text-[var(--muted-foreground)] truncate">
                                {ls.path}
                              </div>
                            </div>
                            <button
                              type="button"
                              disabled={updateProtectionMutation.isPending}
                              onClick={() => void handleRemoveProtectionLogSource(ls.id)}
                              className="shrink-0 px-2 py-1 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
                            >
                              移除
                            </button>
                          </div>
                        ))}
                      </div>
                    )}

                    <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--border)] space-y-2">
                      <div className="text-[11px] font-medium text-[var(--muted-foreground)]">
                        新增 L7 日志源（proxy 模式严禁关联 enforce 策略，防止误封 CDN）
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        <select
                          value={newLogSourceDraft.parser}
                          onChange={(e) =>
                            setNewLogSourceDraft((prev) => ({
                              ...prev,
                              parser: e.target.value as ProtectionLogSource['parser'],
                              path:
                                e.target.value === 'sshd'
                                  ? 'journal:sshd'
                                  : prev.path === 'journal:sshd'
                                    ? '/var/log/nginx/access.log'
                                    : prev.path,
                            }))
                          }
                          className="px-2 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                        >
                          <option value="nginx_combined">nginx_combined</option>
                          <option value="nginx_json">nginx_json</option>
                          <option value="caddy_json">caddy_json</option>
                          <option value="sshd">sshd (每节点最多 1 条)</option>
                        </select>
                        <select
                          value={newLogSourceDraft.deploy_mode}
                          onChange={(e) =>
                            setNewLogSourceDraft((prev) => ({
                              ...prev,
                              deploy_mode: e.target.value as 'direct' | 'proxy',
                            }))
                          }
                          className="px-2 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                        >
                          <option value="direct">direct (直连真实 IP)</option>
                          <option value="proxy">proxy (经反代/CDN · 仅 observe)</option>
                        </select>
                        <input
                          type="text"
                          value={newLogSourceDraft.path}
                          onChange={(e) =>
                            setNewLogSourceDraft((prev) => ({ ...prev, path: e.target.value }))
                          }
                          placeholder="/var/log/nginx/access.log 或 journal:sshd"
                          className="sm:col-span-2 px-2.5 py-1.5 rounded bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                        />
                      </div>
                      <button
                        type="button"
                        disabled={
                          updateProtectionMutation.isPending || !newLogSourceDraft.path.trim()
                        }
                        onClick={() => void handleAddProtectionLogSource()}
                        className="px-3 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium disabled:opacity-50"
                      >
                        + 添加日志源
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              {/* Active Bans Table + Manual Ban Form */}
              <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
                <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-sm font-semibold">
                      节点封禁列表（/api/v1/protection/nodes/{activeNodeUuid.slice(0, 8)}.../bans）
                    </div>
                    <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                      单节点保留最近 50 条封禁记录；撤销联动组共享封禁将自动向同组全部节点广播解封
                    </div>
                  </div>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer text-[var(--muted-foreground)]">
                    <input
                      type="checkbox"
                      checked={showRevokedBans}
                      onChange={(e) => setShowRevokedBans(e.target.checked)}
                      className="accent-[var(--primary)]"
                    />
                    显示已解封历史
                  </label>
                </div>

                <div className="p-4 border-b border-[var(--card-border)] bg-[var(--content)]/50 flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={banIp}
                    onChange={(e) => setBanIp(e.target.value)}
                    placeholder="封禁 IP（如 198.51.100.25）"
                    className="w-48 px-3 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                  />
                  <select
                    value={banDurationSec}
                    onChange={(e) => setBanDurationSec(Number(e.target.value))}
                    className="px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value={600}>10 分钟</option>
                    <option value={3600}>1 小时</option>
                    <option value={86400}>24 小时</option>
                    <option value={-1}>永久封禁</option>
                  </select>
                  <select
                    value={banGroupId}
                    onChange={(e) => setBanGroupId(e.target.value)}
                    className="px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                  >
                    <option value="">仅本节点</option>
                    {protectionGroups.map((g) => (
                      <option key={g.id} value={g.id}>
                        关联组：{g.name}
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    value={banDetail}
                    onChange={(e) => setBanDetail(e.target.value)}
                    placeholder="封禁原因备注（可选）"
                    className="flex-1 min-w-[160px] px-3 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                  />
                  <button
                    type="button"
                    disabled={createBanMutation.isPending || !banIp.trim()}
                    onClick={() => void handleCreateManualBan()}
                    className="px-3.5 py-1.5 rounded-lg bg-[var(--error)] text-white font-medium disabled:opacity-50"
                  >
                    {createBanMutation.isPending ? '封禁中...' : '+ 手动封禁 IP'}
                  </button>
                </div>

                {protectionBansQuery.isLoading ? (
                  <div className="p-4">
                    <LoadingBar text="正在加载封禁记录..." />
                  </div>
                ) : protectionBans.length === 0 ? (
                  <div className="p-4">
                    <EmptyState title="当前节点暂无封禁 IP" />
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left border-collapse min-w-[700px]">
                      <thead>
                        <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                          <th className="py-2.5 px-4 font-medium">IP 地址</th>
                          <th className="py-2.5 px-3 font-medium">来源</th>
                          <th className="py-2.5 px-3 font-medium">说明 / 联动组</th>
                          <th className="py-2.5 px-3 font-medium">到期时间</th>
                          <th className="py-2.5 px-3 font-medium">状态</th>
                          <th className="py-2.5 px-4 font-medium text-right">操作</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--card-border)]">
                        {protectionBans.map((ban) => {
                          const revoked = Boolean(ban.revoked_at);
                          const isPermanent = ban.expires_at.startsWith('9999-');
                          return (
                            <tr key={ban.id} className="hover:bg-[var(--content)]">
                              <td className="py-2.5 px-4 font-mono font-semibold">{ban.ip}</td>
                              <td className="py-2.5 px-3">
                                <Pill
                                  variant={
                                    ban.reason_type === 'shared'
                                      ? 'primary'
                                      : ban.reason_type === 'manual'
                                        ? 'warning'
                                        : 'muted'
                                  }
                                >
                                  {ban.reason_type}
                                </Pill>
                              </td>
                              <td className="py-2.5 px-3">
                                <span>{ban.detail || '--'}</span>
                                {ban.group_id && (
                                  <Pill variant="primary" className="ml-1.5">
                                    {groupNameMap.get(ban.group_id) || ban.group_id.slice(0, 8)}
                                  </Pill>
                                )}
                              </td>
                              <td className="py-2.5 px-3 font-mono tabular-nums text-[var(--muted-foreground)]">
                                {isPermanent ? '永久封禁' : formatDateTime(ban.expires_at)}
                              </td>
                              <td className="py-2.5 px-3">
                                <Pill variant={revoked ? 'muted' : 'error'}>
                                  {revoked ? '已解封' : '封禁中'}
                                </Pill>
                              </td>
                              <td className="py-2.5 px-4 text-right">
                                {!revoked && (
                                  <button
                                    type="button"
                                    disabled={revokeBanMutation.isPending}
                                    onClick={() =>
                                      revokeBanMutation.mutate(
                                        { node_uuid: activeNodeUuid, id: ban.id },
                                        {
                                          onSuccess: () =>
                                            setNotice(
                                              ban.group_id
                                                ? `已全组广播解封 ${ban.ip}`
                                                : `已解封 ${ban.ip}`,
                                            ),
                                          onError: (err) => setErrorState(err),
                                        },
                                      )
                                    }
                                    className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                                  >
                                    {ban.group_id ? '全组解封' : '解封'}
                                  </button>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Cross-Node Protection Groups */}
              <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold">
                      跨节点联动防护组（/api/v1/protection/groups）
                    </h3>
                    <p className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                      将策略关联至同一联动组后，成员节点可共享封禁；退组或删组自动清空对应共享封禁快照
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={newGroupName}
                      onChange={(e) => setNewGroupName(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          void handleCreateProtectionGroup();
                        }
                      }}
                      placeholder="联动组名称（如 美西落地联防）"
                      className="w-56 px-3 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                    />
                    <button
                      type="button"
                      disabled={createGroupMutation.isPending || !newGroupName.trim()}
                      onClick={() => void handleCreateProtectionGroup()}
                      className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
                    >
                      + 新建联动组
                    </button>
                  </div>
                </div>

                {protectionGroups.length === 0 ? (
                  <EmptyState
                    title="暂无跨节点联动防护组"
                    description="创建联动组后，可在上方节点策略中关联该组实现攻击 IP 跨机共享封禁"
                  />
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {protectionGroups.map((g) => (
                      <div
                        key={g.id}
                        className="p-3.5 rounded-xl border border-[var(--border)] bg-[var(--content)] space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold">{g.name}</span>
                            <Pill variant="muted">rev #{g.revision}</Pill>
                          </div>
                          <button
                            type="button"
                            disabled={deleteGroupMutation.isPending}
                            onClick={() => {
                              if (
                                window.confirm(
                                  `确认删除联动组「${g.name}」？（将清空所有成员节点的共享封禁）`,
                                )
                              ) {
                                deleteGroupMutation.mutate(g.id, {
                                  onSuccess: () => setNotice(`联动组「${g.name}」已删除`),
                                  onError: (err) => setErrorState(err),
                                });
                              }
                            }}
                            className="px-2 py-0.5 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
                          >
                            删除组
                          </button>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {g.members.length === 0 ? (
                            <span className="text-[11px] text-[var(--muted-foreground)]">
                              暂无关联成员节点（请在节点策略中选择该组）
                            </span>
                          ) : (
                            g.members.map((mUuid) => (
                              <span
                                key={mUuid}
                                className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border border-[var(--border)] bg-[var(--card)] text-[11px]"
                              >
                                {serverNameMap.get(mUuid) || mUuid.slice(0, 8)}
                                <button
                                  type="button"
                                  disabled={leaveGroupMutation.isPending}
                                  onClick={() =>
                                    leaveGroupMutation.mutate(
                                      { group_id: g.id, node_uuid: mUuid },
                                      {
                                        onSuccess: () =>
                                          setNotice(
                                            `已将节点「${serverNameMap.get(mUuid) || mUuid}」移出联动组「${g.name}」`,
                                          ),
                                        onError: (err) => setErrorState(err),
                                      },
                                    )
                                  }
                                  className="text-[var(--error)] hover:opacity-80"
                                  title="移出该联动组并清空共享封禁"
                                >
                                  ✕
                                </button>
                              </span>
                            ))
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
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
              <span className="text-[var(--muted-foreground)]">目标服务器</span>
              <select
                value={ruleDraft.node_uuid || activeNodeUuid || ''}
                disabled={Boolean(ruleDraft.id)}
                onChange={(e) => setRuleDraft({ ...ruleDraft, node_uuid: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)] disabled:opacity-60"
              >
                {servers.map((s) => (
                  <option key={s.uuid} value={s.uuid}>
                    {s.name} ({s.ipv4 || s.uuid.slice(0, 8)})
                  </option>
                ))}
              </select>
            </label>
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
                  setRuleDraft({
                    ...ruleDraft,
                    protocol: e.target.value as 'tcp' | 'udp' | 'both',
                  })
                }
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                {!ruleDraft.id && <option value="both">TCP + UDP</option>}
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
              <span className="text-[var(--muted-foreground)]">地址栈</span>
              <select
                value={ruleDraft.stack}
                onChange={(e) =>
                  setRuleDraft({ ...ruleDraft, stack: e.target.value as 'v4' | 'v6' | 'dual' })
                }
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              >
                {!ruleDraft.id && <option value="dual">双栈 (v4+v6)</option>}
                <option value="v4">仅 IPv4</option>
                <option value="v6">仅 IPv6</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">优先级 (2..9999)</span>
              <input
                type="number"
                min={2}
                max={9999}
                value={ruleDraft.priority}
                onChange={(e) => setRuleDraft({ ...ruleDraft, priority: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
              />
            </label>
          </div>
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">源 IP / CIDR（留空表示全公网；填写 CIDR 时请选单栈 v4/v6）</span>
            <input
              type="text"
              value={ruleDraft.source}
              onChange={(e) => setRuleDraft({ ...ruleDraft, source: e.target.value })}
              placeholder="203.0.113.0/24"
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--foreground)]"
            />
          </label>
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">说明</span>
            <input
              type="text"
              value={ruleDraft.comment}
              onChange={(e) => setRuleDraft({ ...ruleDraft, comment: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            />
          </label>
        </div>
      </Modal>

      {/* CF SSH 2FA Knock Test Modal (.modal-sm — 1:1 Prototype L2898-2952 #sshKnockModal) */}
      <Modal
        open={knockModalOpen}
        size="sm"
        title="🔒 SSH 临时访问控制（CF KV + 2FA 校验）"
        subtitle="验证 6 位 SSH 2FA TOTP 验证码 · 到点由 nftables 内核自动关门"
        onClose={() => setKnockModalOpen(false)}
        footer={
          <div className="w-full flex items-center justify-between gap-2">
            <button
              type="button"
              disabled={sshKnockMutation.isPending || knockCode.trim().length !== 6}
              onClick={() => void handleKnockTestSubmit('close')}
              className="px-3 py-2 rounded-lg border border-[var(--error)] text-[var(--error)] font-medium disabled:opacity-50"
            >
              立即关闭临时 SSH
            </button>
            <button
              type="button"
              disabled={sshKnockMutation.isPending || knockCode.trim().length !== 6}
              onClick={() => void handleKnockTestSubmit('open')}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              {sshKnockMutation.isPending ? '校验中...' : '验证并临时开启'}
            </button>
          </div>
        }
      >
        <div className="space-y-4">
          <FeedbackBanner
            error={knockError}
            success={knockSuccess}
            onDismiss={() => {
              setKnockError(null);
              setKnockSuccess(null);
            }}
          />
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">目标服务器</span>
            <select
              value={knockNodeUuid || servers[0]?.uuid || ''}
              onChange={(e) => setKnockNodeUuid(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              {servers.map((s) => (
                <option key={s.uuid} value={s.uuid}>
                  {s.name} (SSH :{s.ssh_port || 22})
                </option>
              ))}
            </select>
          </label>

          <div className="space-y-1.5">
            <span className="text-[var(--muted-foreground)]">放行范围</span>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setKnockScope('my_ip')}
                className={`py-2 px-2.5 rounded-lg font-medium transition ${
                  knockScope === 'my_ip'
                    ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                    : 'border border-[var(--border)] text-[var(--muted-foreground)]'
                }`}
              >
                仅放行当前 IP (推荐)
              </button>
              <button
                type="button"
                onClick={() => setKnockScope('all')}
                className={`py-2 px-2.5 rounded-lg font-medium transition ${
                  knockScope === 'all'
                    ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                    : 'border border-[var(--border)] text-[var(--muted-foreground)]'
                }`}
              >
                临时放行全部公网
              </button>
            </div>
            <div className="text-[11px] text-[var(--muted-foreground)]">
              边缘端采用 Cloudflare 不可伪造头 <code className="font-mono">CF-Connecting-IP</code>
            </div>
          </div>

          <div className="space-y-1.5">
            <span className="text-[var(--muted-foreground)]">自动关闭时长（nftables 原生 timeout）</span>
            <div className="grid grid-cols-4 gap-1.5">
              {(
                [
                  [900, '15 分钟'],
                  [1800, '30 分钟'],
                  [7200, '2 小时'],
                  [21600, '6 小时'],
                ] as const
              ).map(([ttl, label]) => (
                <button
                  key={ttl}
                  type="button"
                  onClick={() => setKnockTtlSec(ttl)}
                  className={`py-1.5 rounded-lg transition ${
                    knockTtlSec === ttl
                      ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-medium'
                      : 'border border-[var(--border)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <label className="block space-y-1.5">
            <span className="text-[var(--muted-foreground)]">6 位 SSH 2FA TOTP 动态验证码</span>
            <input
              type="text"
              inputMode="numeric"
              maxLength={6}
              value={knockCode}
              onChange={(e) => setKnockCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="例如：482915"
              className="w-full px-3 py-2.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-center text-base font-mono tracking-[0.4em] text-[var(--foreground)]"
            />
          </label>

          <div className="text-[11px] text-[var(--muted-foreground)] leading-relaxed">
            安全机制：TOTP 密钥与「CF 凭证与订阅设置 → SSH 2FA」同步校验，验证通过后以{' '}
            <code className="font-mono">source=cf_2fa</code> 写入临时放行集合并立即下发 Agent。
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
