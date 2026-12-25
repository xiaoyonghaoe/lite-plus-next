import {
  Activity,
  ArrowRight,
  Ban,
  Check,
  FileText,
  Info,
  KeyRound,
  Link2,
  Lock,
  Network,
  Pencil,
  Plus,
  Shield,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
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
} from '@/api/endpoints';
import type {
  FirewallRuleItem,
  ProtectionLogSource,
  ProtectionNodeConfig,
  ProtectionPolicy,
} from '@/api/types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { confirmAction } from '@/components/ui/confirm-dialog';
import { SegmentedTabs } from '@/components/ui/tabs';
import {
  Card,
  CardContent,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '@/components/ui/Feedback';
import { Input, Label } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { NumberInput } from '@/components/ui/NumberInput';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';
import { formatDateTime, generateUuidV4 } from '@/lib/format';

const NUMBER_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs font-mono text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70';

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

function parserLabel(parser: string): string {
  switch (parser) {
    case 'nginx_combined':
      return 'Nginx 标准日志';
    case 'nginx_json':
      return 'Nginx JSON 日志';
    case 'caddy_json':
      return 'Caddy JSON 日志';
    case 'sshd':
      return 'SSH 登录日志';
    default:
      return parser;
  }
}

export function FirewallPage() {
  const navigate = useNavigate();
  const serversQuery = useServers();
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);

  const [tab, setTab] = useState<FwTab>('rules');
  const [selectedNodeUuid, setSelectedNodeUuid] = useState<string>('');
  const [originFilter, setOriginFilter] = useState<'all' | 'inbound' | 'outbound' | 'manual'>('all');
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
  const [protSubTab, setProtSubTab] = useState<'policies' | 'bans' | 'access'>('policies');
  const [policyModalOpen, setPolicyModalOpen] = useState(false);
  const [editingPolicyId, setEditingPolicyId] = useState<string | null>(null);
  const [logSourceModalOpen, setLogSourceModalOpen] = useState(false);
  const [manualBanModalOpen, setManualBanModalOpen] = useState(false);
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
        if (originFilter === 'outbound') return r.origin === 'outbound';
        if (originFilter === 'manual') return r.origin !== 'inbound' && r.origin !== 'outbound';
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
        port: (ruleDraft.port ?? '').trim(),
        source: (ruleDraft.source ?? '').trim(),
        stack: ruleDraft.stack,
        priority: ruleDraft.priority,
        enabled: true,
        comment: (ruleDraft.comment ?? '').trim(),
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
    if (!activeNodeUuid || r.origin === 'inbound' || r.origin === 'outbound') return;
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
  ): Promise<boolean> => {
    if (!activeNodeUuid) return false;
    setErrorState(null);
    setNotice(null);
    try {
      await updateProtectionMutation.mutateAsync({
        ...protectionConfig,
        ...patch,
        node_uuid: activeNodeUuid,
      });
      setNotice(successMsg);
      return true;
    } catch (err) {
      setErrorState(err);
      return false;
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
    const ok = await saveProtectionPatch(
      { log_sources: [...protectionConfig.log_sources, item] },
      `已新增 L7 日志源 (${item.parser} · ${item.deploy_mode === 'proxy' ? '经 CDN/反代' : '直连'})`,
    );
    if (ok) {
      setLogSourceModalOpen(false);
    }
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

  const isInboundPolicy = (pol: ProtectionPolicy) =>
    pol.origin === 'inbound' || pol.id.startsWith('inb-');

  const openCreatePolicyModal = () => {
    setEditingPolicyId(null);
    setNewPolicyDraft({
      name: '',
      mode: 'observe',
      protocol: 'tcp',
      port: 443,
      syn_rate: 40,
      conn_limit: 60,
      ban_duration_sec: 600,
      log_source_id: '',
      request_threshold: 120,
      request_window_sec: 60,
      paths_csv: '',
      group_id: '',
    });
    setPolicyModalOpen(true);
  };

  const openEditPolicyModal = (pol: ProtectionPolicy) => {
    if (isInboundPolicy(pol)) return;
    setEditingPolicyId(pol.id);
    setNewPolicyDraft({
      name: pol.name ?? '',
      mode: pol.mode ?? 'observe',
      protocol: pol.protocol ?? 'tcp',
      port: pol.port || 443,
      syn_rate: pol.syn_rate ?? 0,
      conn_limit: pol.conn_limit ?? 0,
      ban_duration_sec: pol.ban_duration_sec ?? 600,
      log_source_id: pol.log_source_id ?? '',
      request_threshold: pol.request_threshold ?? 120,
      request_window_sec: pol.request_window_sec ?? 60,
      paths_csv: (pol.paths ?? []).join(', '),
      group_id: pol.group_id ?? '',
    });
    setPolicyModalOpen(true);
  };

  const handleSaveProtectionPolicy = async () => {
    const parsedPaths = newPolicyDraft.paths_csv
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const portNum = Math.max(1, Math.min(65535, Number(newPolicyDraft.port) || 443));
    const synRate = Math.max(0, Number(newPolicyDraft.syn_rate) || 0);
    const connLimit = Math.max(0, Number(newPolicyDraft.conn_limit) || 0);
    const linkedLog = newPolicyDraft.log_source_id
      ? protectionConfig.log_sources.find((ls) => ls.id === newPolicyDraft.log_source_id)
      : null;
    const defaultDetailedName = linkedLog
      ? `L7 ${parserLabel(linkedLog.parser)} 防护 · ${newPolicyDraft.protocol.toUpperCase()} :${portNum}`
      : `${newPolicyDraft.protocol.toUpperCase()} :${portNum} ${newPolicyDraft.mode === 'enforce' ? '自动封禁' : '观察限流'}${connLimit > 0 ? ` (单IP≤${connLimit})` : ''}`;

    const pol: ProtectionPolicy = {
      id: editingPolicyId ?? generateUuidV4(),
      name: newPolicyDraft.name.trim() || defaultDetailedName,
      origin: 'manual',
      mode: newPolicyDraft.mode,
      protocol: newPolicyDraft.protocol,
      port: portNum,
      syn_rate: synRate,
      conn_limit: connLimit,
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
    const nextPolicies = editingPolicyId
      ? protectionConfig.policies.map((p) => (p.id === editingPolicyId ? pol : p))
      : [...protectionConfig.policies, pol];
    const ok = await saveProtectionPatch(
      { policies: nextPolicies },
      editingPolicyId
        ? `已更新动态防护策略「${pol.name}」并下发节点`
        : `已新增动态防护策略「${pol.name}」并下发节点`,
    );
    if (ok) {
      setEditingPolicyId(null);
      setNewPolicyDraft((prev) => ({ ...prev, name: '', paths_csv: '' }));
      setPolicyModalOpen(false);
    }
  };

  const handleRemoveProtectionPolicy = async (pol: ProtectionPolicy) => {
    if (isInboundPolicy(pol)) return;
    await saveProtectionPatch(
      { policies: protectionConfig.policies.filter((p) => p.id !== pol.id) },
      `已删除动态防护策略「${pol.name || pol.id.slice(0, 8)}」并同步节点`,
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
        setManualBanModalOpen(false);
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
        setManualBanModalOpen(false);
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
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-foreground">
                主机防火墙规则（入站放行自动同步 · nftables 非 root）
              </h2>
              <p className="text-xs text-muted-foreground mt-0.5">
                入站管理中开启「同时放行该端口」的规则会自动同步至此；每次应用带 6 秒防失联自动回滚看门狗
              </p>
            </div>
            <div className="flex flex-col sm:flex-row sm:flex-wrap items-stretch sm:items-center gap-2 text-xs shrink-0">
              <AppSelect
                value={activeNodeUuid ?? ''}
                onValueChange={setSelectedNodeUuid}
                disabled={servers.length === 0}
                className="w-full sm:w-52"
                options={
                  servers.length === 0
                    ? [{ value: '', label: '暂无服务器' }]
                    : servers.map((s) => ({
                        value: s.uuid,
                        label: `${s.name} (${s.ipv4 || s.uuid.slice(0, 8)})`,
                      }))
                }
              />
              <div className="grid grid-cols-2 sm:flex items-center gap-2">
                <AppSelect
                  value={originFilter}
                  onValueChange={(next) =>
                    setOriginFilter(next as 'all' | 'inbound' | 'outbound' | 'manual')
                  }
                  className="w-full sm:w-36"
                  options={[
                    { value: 'all', label: '全部来源' },
                    { value: 'inbound', label: '仅入站联动' },
                    { value: 'outbound', label: '仅出站联动' },
                    { value: 'manual', label: '仅手动规则' },
                  ]}
                />
                <Button
                  disabled={!activeNodeUuid}
                  className="w-full sm:w-auto justify-center"
                  onClick={() => {
                    setRuleDraft({ ...EMPTY_RULE, node_uuid: activeNodeUuid ?? '' });
                    setRuleModalOpen(true);
                  }}
                >
                  <Plus className="h-3.5 w-3.5 shrink-0" />
                  <span>新建防火墙规则</span>
                </Button>
              </div>
            </div>
          </div>

          {/* Host Policy Switches & Guardrails Strip (All 3 Switches) */}
          <Card>
            <CardContent className="p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs">
              <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-3 sm:gap-4">
                <div className="flex items-center justify-between sm:justify-start gap-2">
                  <span className="order-2 sm:order-none">
                    默认拒绝入站{' '}
                    <code className="font-mono text-[11px] text-muted-foreground">
                      (default_deny)
                    </code>
                  </span>
                  <Switch
                    checked={policy.default_deny_v4}
                    onChange={(next) =>
                      void handleTogglePolicy({ default_deny_v4: next, default_deny_v6: next })
                    }
                    ariaLabel="默认拒绝入站"
                  />
                </div>
                <div className="flex items-center justify-between sm:justify-start gap-2">
                  <span className="order-2 sm:order-none">
                    禁 Ping{' '}
                    <code className="font-mono text-[11px] text-muted-foreground">
                      (block_ping)
                    </code>
                  </span>
                  <Switch
                    checked={policy.block_ping_v4}
                    onChange={(next) =>
                      void handleTogglePolicy({ block_ping_v4: next, block_ping_v6: next })
                    }
                    ariaLabel="禁 Ping"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between sm:justify-start gap-2">
                  <div className="flex items-center gap-2">
                    <Switch
                      checked={protectionEffectiveActive}
                      disabled={updateProtectionMutation.isPending}
                      onChange={(next) => void handleToggleQuickProtection(next)}
                      ariaLabel="单 IP 并发动态防护"
                    />
                    <span>
                      单 IP 并发动态防护{' '}
                      <code className="font-mono text-[11px] text-muted-foreground">
                        (nftables -200)
                      </code>
                    </span>
                  </div>
                  <Button variant="outline" size="xs" onClick={() => setTab('protection')}>
                    <span>策略与封禁</span>
                    <ArrowRight className="h-3 w-3" />
                  </Button>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-[11px]">
                <Pill variant="success" className="gap-1">
                  <Shield className="h-3 w-3" />
                  <span>6s 防失联回滚</span>
                </Pill>
                <Pill variant="muted" className="font-mono">
                  CAP_NET_ADMIN · 零 root
                </Pill>
              </div>
            </CardContent>
          </Card>

          {fwQuery.isLoading ? (
            <LoadingBar text="正在加载防火墙规则..." />
          ) : rules.length === 0 ? (
            <EmptyState
              title="当前节点暂无常规端口规则"
              description="开启入站防火墙联动或点击「新建防火墙规则」添加规则（SSH 规则请切换至 Tab 2 管理）"
            />
          ) : (
            <>
              <Card className="hidden md:block overflow-hidden">
                <Table className="min-w-[820px]">
                  <TableHeader>
                    <TableRow>
                      <TableHead className="px-4">优先级</TableHead>
                      <TableHead className="px-4">状态</TableHead>
                      <TableHead className="px-4">来源</TableHead>
                      <TableHead className="px-4">所属节点</TableHead>
                      <TableHead className="px-4">动作</TableHead>
                      <TableHead className="px-4">协议 · 端口 · 栈</TableHead>
                      <TableHead className="px-4">源 IP 范围 &amp; 规则说明</TableHead>
                      <TableHead className="px-4 text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((r) => {
                      const isDenyOthers = r.comment.includes('[deny-others]');
                      const nodeName =
                        serverNameMap.get(r.node_uuid) || activeServer?.name || r.node_uuid;
                      return (
                        <TableRow key={r.id} className={r.enabled ? '' : 'opacity-60'}>
                          <TableCell className="px-4 font-mono tabular-nums text-muted-foreground">
                            #{r.priority}
                          </TableCell>
                          <TableCell className="px-4">
                            <Switch
                              checked={r.enabled}
                              disabled={r.origin === 'inbound' || r.origin === 'outbound'}
                              onChange={(next) => void handleToggleRuleEnabled(r, next)}
                              ariaLabel={`切换规则 #${r.priority}`}
                            />
                          </TableCell>
                          <TableCell className="px-4">
                            <Pill
                              variant={
                                r.origin === 'outbound'
                                  ? 'success'
                                  : r.origin === 'inbound'
                                    ? 'primary'
                                    : 'muted'
                              }
                              className="gap-1"
                            >
                              {r.origin === 'outbound' ? (
                                <>
                                  <Link2 className="h-3 w-3" />
                                  <span>
                                    出站联动{r.outbound_tag ? ` · ${r.outbound_tag}` : ''}
                                  </span>
                                </>
                              ) : r.origin === 'inbound' ? (
                                <>
                                  <Link2 className="h-3 w-3" />
                                  <span>
                                    {r.source_inbound_name
                                      ? `外部入站 · ${r.source_inbound_name}`
                                      : '入站联动'}
                                  </span>
                                </>
                              ) : (
                                r.origin
                              )}
                            </Pill>
                          </TableCell>
                          <TableCell className="px-4 font-medium whitespace-nowrap">
                            {nodeName}
                          </TableCell>
                          <TableCell className="px-4">
                            <Pill variant={r.action === 'allow' ? 'success' : 'error'}>
                              {r.action.toUpperCase()}
                            </Pill>
                          </TableCell>
                          <TableCell className="px-4 font-mono whitespace-nowrap">
                            {r.protocol.toUpperCase()} :{r.port} · IP{r.stack}
                          </TableCell>
                          <TableCell className="px-4">
                            <span className="font-mono">{r.source || '0.0.0.0/0 (全部)'}</span>
                            {isDenyOthers && (
                              <Pill variant="warning" className="ml-1.5">
                                [deny-others]
                              </Pill>
                            )}
                            {r.comment && (
                              <div className="text-[11px] text-muted-foreground mt-0.5">
                                {r.comment}
                              </div>
                            )}
                          </TableCell>
                          <TableCell className="px-4 text-right whitespace-nowrap">
                            {r.origin === 'outbound' ? (
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() =>
                                  navigate(
                                    r.outbound_id
                                      ? `/outbounds?edit=${encodeURIComponent(r.outbound_id)}`
                                      : '/outbounds',
                                  )
                                }
                              >
                                <span>去出站编辑</span>
                                <ArrowRight className="h-3 w-3" />
                              </Button>
                            ) : r.origin === 'inbound' ? (
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() =>
                                  navigate(
                                    r.inbound_id
                                      ? `/inbounds?edit=${encodeURIComponent(r.inbound_id)}`
                                      : '/inbounds',
                                  )
                                }
                              >
                                <span>去入站编辑</span>
                                <ArrowRight className="h-3 w-3" />
                              </Button>
                            ) : (
                              <div className="inline-flex items-center justify-end gap-1">
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  onClick={() => openEditRule(r)}
                                  title="编辑规则"
                                  aria-label={`编辑规则 #${r.priority}`}
                                >
                                  <Pencil className="h-3.5 w-3.5" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="text-destructive hover:text-destructive hover:bg-destructive/10"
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
                                  title="删除规则"
                                  aria-label={`删除规则 #${r.priority}`}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </Card>

              <div className="md:hidden space-y-2.5">
                {rules.map((r) => {
                  const isDenyOthers = r.comment.includes('[deny-others]');
                  const nodeName =
                    serverNameMap.get(r.node_uuid) || activeServer?.name || r.node_uuid;
                  return (
                    <Card
                      key={r.id}
                      className={`p-3.5 space-y-2.5 ${r.enabled ? '' : 'opacity-60'}`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                          <Pill variant={r.action === 'allow' ? 'success' : 'error'}>
                            {r.action.toUpperCase()}
                          </Pill>
                          <span className="font-mono font-semibold text-foreground">
                            {r.protocol.toUpperCase()} :{r.port}
                          </span>
                          <span className="font-mono text-[11px] text-muted-foreground">
                            IP{r.stack} · #{r.priority}
                          </span>
                        </div>
                        <Switch
                          checked={r.enabled}
                          disabled={r.origin === 'inbound' || r.origin === 'outbound'}
                          onChange={(next) => void handleToggleRuleEnabled(r, next)}
                          ariaLabel={`切换规则 #${r.priority}`}
                        />
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                        <Pill
                          variant={
                            r.origin === 'outbound'
                              ? 'success'
                              : r.origin === 'inbound'
                                ? 'primary'
                                : 'muted'
                          }
                          className="gap-1"
                        >
                          {r.origin === 'outbound' ? (
                            <>
                              <Link2 className="h-3 w-3" />
                              <span>出站联动{r.outbound_tag ? ` · ${r.outbound_tag}` : ''}</span>
                            </>
                          ) : r.origin === 'inbound' ? (
                            <>
                              <Link2 className="h-3 w-3" />
                              <span>
                                {r.source_inbound_name
                                  ? `外部入站 · ${r.source_inbound_name}`
                                  : '入站联动'}
                              </span>
                            </>
                          ) : (
                            r.origin
                          )}
                        </Pill>
                        <span className="font-medium text-foreground">{nodeName}</span>
                        {isDenyOthers && <Pill variant="warning">[deny-others]</Pill>}
                      </div>

                      <div className="p-2.5 rounded-lg bg-muted/40 border border-border/70 space-y-1 text-[11px]">
                        <div className="flex items-start gap-1.5">
                          <span className="text-muted-foreground shrink-0">源 IP:</span>
                          <span className="font-mono text-foreground break-all">
                            {r.source || '0.0.0.0/0 (全部)'}
                          </span>
                        </div>
                        {r.comment && (
                          <div className="text-muted-foreground break-words">{r.comment}</div>
                        )}
                      </div>

                      <div className="pt-2 border-t border-border/70">
                        {r.origin === 'outbound' ? (
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-8 w-full justify-center"
                            onClick={() =>
                              navigate(
                                r.outbound_id
                                  ? `/outbounds?edit=${encodeURIComponent(r.outbound_id)}`
                                  : '/outbounds',
                              )
                            }
                          >
                            <span>去出站编辑</span>
                            <ArrowRight className="h-3.5 w-3.5" />
                          </Button>
                        ) : r.origin === 'inbound' ? (
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-8 w-full justify-center"
                            onClick={() =>
                              navigate(
                                r.inbound_id
                                  ? `/inbounds?edit=${encodeURIComponent(r.inbound_id)}`
                                  : '/inbounds',
                              )
                            }
                          >
                            <span>去入站编辑</span>
                            <ArrowRight className="h-3.5 w-3.5" />
                          </Button>
                        ) : (
                          <div className="grid grid-cols-2 gap-2">
                            <Button
                              variant="outline"
                              size="sm"
                              className="h-8 w-full justify-center"
                              onClick={() => openEditRule(r)}
                            >
                              <Pencil className="h-3.5 w-3.5" />
                              <span>编辑规则</span>
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              className="h-8 w-full justify-center border-destructive/30 text-destructive hover:text-destructive hover:bg-destructive/10"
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
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              <span>删除</span>
                            </Button>
                          </div>
                        )}
                      </div>
                    </Card>
                  );
                })}
              </div>
            </>
          )}

          {/* Bottom 2-Item Info Strip (1:1 Prototype L1554-1557) */}
          <Card>
            <CardContent className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <Link2 className="h-3.5 w-3.5 shrink-0" />
                <span>
                  <strong className="text-foreground">入站自动联动</strong>：在「入站管理」开关、改端口或改中转白名单时，本表规则实时同步增删（含落地{' '}
                  <code className="font-mono">[deny-others]</code> 兜底）
                </span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 shrink-0" />
                <span>
                  <strong className="text-foreground">SSH 规则独立隔离</strong>：本页不展示 SSH 端口配置，请在「SSH 开放规则」标签页单独管控与开关
                </span>
              </span>
            </CardContent>
          </Card>
        </div>
      )}

      {/* TAB 2: SSH Open Rules */}
      {tab === 'ssh' && (
        <div className="space-y-4">
          <Card>
            <CardContent className="p-3.5 sm:p-5 space-y-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-foreground">
                    全局 SSH 登记可信 IP 白名单
                  </h3>
                  <p className="text-muted-foreground mt-0.5">
                    所有节点的 SSH 端口默认仅放行下方已登记 IP/CIDR（自动写入{' '}
                    <code className="font-mono">Priority=1</code> 防火墙规则），其余公网流量一律拒绝
                  </p>
                </div>
                <Pill variant="success" className="shrink-0">
                  防锁死校验：至少保留 1 条
                </Pill>
              </div>

              {whitelist.length === 0 ? (
                <div className="text-muted-foreground">尚未登记任何可信 IP/CIDR</div>
              ) : (
                <>
                  <div className="hidden md:flex flex-wrap gap-2">
                    {whitelist.map((entry) => (
                      <div
                        key={entry.id}
                        className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border border-border bg-muted/50"
                      >
                        <Pill variant={entry.scope === 'global' ? 'primary' : 'muted'}>
                          {entry.scope === 'global'
                            ? '全局'
                            : serverNameMap.get(entry.node_uuid ?? '') || entry.node_uuid || '节点'}
                        </Pill>
                        <span className="font-mono font-medium text-foreground">{entry.cidr}</span>
                        {entry.note && (
                          <span className="text-muted-foreground">({entry.note})</span>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleDeleteWhitelist(entry.id)}
                          className="rounded p-0.5 text-destructive hover:bg-destructive/10 transition"
                          aria-label={`移除 ${entry.cidr}`}
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>

                  <div className="md:hidden space-y-2">
                    {whitelist.map((entry) => (
                      <div
                        key={entry.id}
                        className="p-3 rounded-xl border border-border bg-muted/40 flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Pill variant={entry.scope === 'global' ? 'primary' : 'muted'}>
                              {entry.scope === 'global'
                                ? '全局'
                                : serverNameMap.get(entry.node_uuid ?? '') ||
                                  entry.node_uuid ||
                                  '节点'}
                            </Pill>
                            <span className="font-mono font-semibold text-foreground break-all">
                              {entry.cidr}
                            </span>
                          </div>
                          {entry.note && (
                            <div className="text-[11px] text-muted-foreground break-words">
                              {entry.note}
                            </div>
                          )}
                        </div>
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={() => void handleDeleteWhitelist(entry.id)}
                          className="h-8 w-8 shrink-0 text-destructive hover:text-destructive hover:bg-destructive/10"
                          aria-label={`移除 ${entry.cidr}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    ))}
                  </div>
                </>
              )}

              <div className="grid grid-cols-1 sm:flex sm:flex-wrap items-stretch sm:items-center gap-2 pt-1">
                <AppSelect
                  value={newWlScope}
                  onValueChange={setNewWlScope}
                  className="w-full sm:w-48"
                  options={[
                    { value: 'global', label: '全局生效 (全部节点)' },
                    ...servers.map((s) => ({
                      value: s.uuid,
                      label: `仅节点：${s.name}`,
                    })),
                  ]}
                />
                <Input
                  type="text"
                  value={newCidr}
                  onChange={(e) => setNewCidr(e.target.value)}
                  placeholder="IP 或 CIDR（如 203.0.113.5/32）"
                  className="w-full sm:w-56 font-mono"
                />
                <Input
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
                  className="w-full sm:flex-1 sm:min-w-[160px]"
                />
                <Button
                  disabled={addSshWlMutation.isPending || !newCidr.trim()}
                  className="w-full sm:w-auto justify-center"
                  onClick={() => void handleAddWhitelist()}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>添加登记 IP</span>
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card className="overflow-hidden">
            <div className="px-3.5 sm:px-4 py-3 border-b border-border flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="min-w-0">
                <div className="text-sm font-semibold text-foreground">
                  各服务器 SSH 收紧开关、端口与临时放行状态
                </div>
                <div className="text-[11px] text-muted-foreground mt-0.5">
                  ⚠️ <strong className="text-foreground">防失联保护</strong>：刚部署探针的服务器默认
                  <strong className="text-foreground">关闭</strong>
                  「仅登记 IP 收紧」开关（不封 SSH 端口）；确认白名单无误后再手动开启，开启后支持 CF 2FA 临时开门
                </div>
              </div>
              <Button
                variant="outline"
                size="sm"
                className="w-full sm:w-auto justify-center shrink-0"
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
              >
                <KeyRound className="h-3.5 w-3.5" />
                <span>测试 CF 2FA 临时敲门</span>
              </Button>
            </div>
            <div className="hidden md:block">
              <Table className="min-w-[740px]">
                <TableHeader>
                  <TableRow>
                    <TableHead className="px-4">服务器</TableHead>
                    <TableHead className="px-4">启用 SSH 收紧（默认关）</TableHead>
                    <TableHead className="px-4">SSH 端口（手动登记）</TableHead>
                    <TableHead className="px-4">当前放行状态</TableHead>
                    <TableHead className="px-4 text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {servers.map((srv) => {
                    const activeGrant = tempGrants.find(
                      (g) =>
                        g.node_uuid === srv.uuid &&
                        !g.revoked_at &&
                        Date.parse(g.expires_at) > Date.now(),
                    );
                    const portVal = sshPortEdits[srv.uuid] ?? srv.ssh_port ?? 22;
                    return (
                      <TableRow key={srv.uuid}>
                        <TableCell className="px-4 font-semibold text-foreground">
                          {srv.name}
                        </TableCell>
                        <TableCell className="px-4">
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
                        </TableCell>
                        <TableCell className="px-4">
                          <div className="inline-flex items-center gap-1.5">
                            <NumberInput
                              min={1}
                              max={65535}
                              value={portVal}
                              onChange={(v) =>
                                setSshPortEdits((prev) => ({
                                  ...prev,
                                  [srv.uuid]: v,
                                }))
                              }
                              className="flex h-7 w-20 rounded-md border border-input bg-card px-2 py-1 text-xs font-mono text-foreground shadow-sm hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                            />
                            {portVal !== srv.ssh_port && (
                              <Button
                                size="xs"
                                onClick={() => void handleSaveSshPort(srv.uuid, portVal)}
                              >
                                保存
                              </Button>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="px-4">
                          {activeGrant ? (
                            <Pill variant="warning">
                              开放中 ({activeGrant.scope === 'my_ip' ? activeGrant.client_ip : '全公网'}) 至{' '}
                              {formatDateTime(activeGrant.expires_at).slice(11, 16)}
                            </Pill>
                          ) : (
                            <span className="text-muted-foreground">无临时放行</span>
                          )}
                        </TableCell>
                        <TableCell className="px-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center justify-end gap-1.5">
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => setTempOpenNode(srv.uuid)}
                            >
                              <Lock className="h-3 w-3" />
                              <span>临时开启 SSH</span>
                            </Button>
                            <Button
                              variant="outline"
                              size="xs"
                              className="border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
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
                            >
                              立即关闭
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>

            <div className="md:hidden p-3 space-y-2.5">
              {servers.map((srv) => {
                const activeGrant = tempGrants.find(
                  (g) =>
                    g.node_uuid === srv.uuid &&
                    !g.revoked_at &&
                    Date.parse(g.expires_at) > Date.now(),
                );
                const portVal = sshPortEdits[srv.uuid] ?? srv.ssh_port ?? 22;
                return (
                  <div
                    key={srv.uuid}
                    className="p-3.5 rounded-xl border border-border bg-muted/30 space-y-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[13px] text-foreground truncate">
                        {srv.name}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        <Pill variant={srv.ssh_whitelist_enabled ? 'success' : 'muted'}>
                          {srv.ssh_whitelist_enabled ? '已收紧' : '默认未收紧'}
                        </Pill>
                        <Switch
                          checked={srv.ssh_whitelist_enabled}
                          onChange={(next) => void handleToggleSshLockdown(srv.uuid, next)}
                          ariaLabel={`切换 ${srv.name} SSH 收紧`}
                        />
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-1 text-[11px]">
                      <span className="text-muted-foreground">SSH 端口</span>
                      <div className="inline-flex items-center gap-1.5">
                        <NumberInput
                          min={1}
                          max={65535}
                          value={portVal}
                          onChange={(v) =>
                            setSshPortEdits((prev) => ({
                              ...prev,
                              [srv.uuid]: v,
                            }))
                          }
                          className="flex h-8 w-24 rounded-md border border-input bg-card px-2 py-1 text-xs font-mono text-foreground shadow-sm hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                        />
                        {portVal !== srv.ssh_port && (
                          <Button
                            size="xs"
                            className="h-8 px-2.5"
                            onClick={() => void handleSaveSshPort(srv.uuid, portVal)}
                          >
                            保存
                          </Button>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-1.5 text-[11px]">
                      <span className="text-muted-foreground">临时放行状态</span>
                      {activeGrant ? (
                        <Pill variant="warning" className="break-all">
                          开放中 ({activeGrant.scope === 'my_ip' ? activeGrant.client_ip : '全公网'}) 至{' '}
                          {formatDateTime(activeGrant.expires_at).slice(11, 16)}
                        </Pill>
                      ) : (
                        <span className="text-muted-foreground">无临时放行</span>
                      )}
                    </div>

                    <div className="grid grid-cols-2 gap-2 pt-2 border-t border-border/70">
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 w-full justify-center"
                        onClick={() => setTempOpenNode(srv.uuid)}
                      >
                        <Lock className="h-3.5 w-3.5" />
                        <span>临时开启 SSH</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 w-full justify-center border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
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
                      >
                        立即关闭
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          </Card>
        </div>
      )}

      {/* TAB 3: Dynamic Protection (/api/v1/protection/*) */}
      {tab === 'protection' && (() => {
        const activeBanCount = protectionBans.filter((b) => !b.revoked_at).length;
        const formatBanDur = (sec?: number) => {
          const v = sec ?? 600;
          if (v < 0) return '永久封禁';
          if (v >= 86400 && v % 86400 === 0) return `${v / 86400} 天`;
          if (v >= 3600 && v % 3600 === 0) return `${v / 3600} 小时`;
          if (v >= 60 && v % 60 === 0) return `${v / 60} 分钟`;
          return `${v} 秒`;
        };
        const banSourceLabel = (reasonType: string) => {
          switch (reasonType) {
            case 'manual':
              return '手动封禁';
            case 'shared':
              return '跨节点联防';
            case 'l4':
              return 'L4 端口限流';
            case 'l7':
              return 'L7 日志触发';
            default:
              return reasonType || '自动封禁';
          }
        };
        const selectedDraftLogSource = protectionConfig.log_sources.find(
          (ls) => ls.id === newPolicyDraft.log_source_id,
        );
        const proxyEnforceConflict =
          newPolicyDraft.mode === 'enforce' && selectedDraftLogSource?.deploy_mode === 'proxy';

        return (
          <div className="space-y-4">
            {/* Header + Node selector */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-sm font-semibold text-foreground">节点动态防护</h2>
                  {activeNodeUuid && (
                    <Pill
                      variant={
                        !protectionConfig.enabled
                          ? 'muted'
                          : protectionConfig.runtime_enabled
                            ? 'success'
                            : 'warning'
                      }
                    >
                      {!protectionConfig.enabled
                        ? '已关闭'
                        : protectionConfig.runtime_enabled
                          ? '实时拦截中'
                          : '仅观察记录'}
                    </Pill>
                  )}
                </div>
                <p className="text-xs text-muted-foreground mt-0.5">
                  自动拦截端口高频扫描、单 IP 并发滥用及应用层暴力破解，支持白名单豁免与多节点联防
                </p>
              </div>
              <div className="flex items-center gap-2 w-full sm:w-auto shrink-0">
                <span className="text-muted-foreground shrink-0">当前节点：</span>
                <AppSelect
                  value={activeNodeUuid ?? ''}
                  onValueChange={setSelectedNodeUuid}
                  disabled={servers.length === 0}
                  className="flex-1 sm:w-44"
                  options={
                    servers.length === 0
                      ? [{ value: '', label: '暂无服务器' }]
                      : servers.map((s) => ({ value: s.uuid, label: s.name }))
                  }
                />
              </div>
            </div>

            {!activeNodeUuid ? (
              <EmptyState title="暂无可用节点" description="请先在「服务器管理」添加并上线节点" />
            ) : (
              <>
                {/* Unified Status & Switches Card */}
                <Card>
                  <CardContent className="p-4 space-y-4">
                    <div className="grid grid-cols-1 lg:grid-cols-12 gap-3.5 items-center">
                      {/* Left 7 Cols: Master switches */}
                      <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div className="rounded-xl border border-border bg-muted/30 px-3.5 py-3 flex items-center justify-between gap-3">
                          <div className="min-w-0">
                            <div className="font-semibold text-foreground">启用动态防护</div>
                            <div className="text-[11px] text-muted-foreground mt-0.5">
                              开启后由节点 Agent 加载限流与检测引擎
                            </div>
                          </div>
                          <Switch
                            checked={protectionConfig.enabled}
                            disabled={updateProtectionMutation.isPending}
                            onChange={(next) => void handleToggleProtection(next)}
                            ariaLabel="启用节点动态防护"
                          />
                        </div>

                        <div className="rounded-xl border border-border bg-muted/30 px-3.5 py-3 flex items-center justify-between gap-3">
                          <div className="min-w-0">
                            <div className="font-semibold text-foreground">自动执行封禁</div>
                            <div className="text-[11px] text-muted-foreground mt-0.5">
                              关闭时仅观察记录，不会真正拉黑 IP
                            </div>
                          </div>
                          <Switch
                            checked={protectionConfig.runtime_enabled}
                            disabled={updateProtectionMutation.isPending}
                            onChange={(next) =>
                              void saveProtectionPatch(
                                { runtime_enabled: next },
                                next ? '已开启自动封禁执行' : '已切换为仅观察模式（不执行拉黑）',
                              )
                            }
                            ariaLabel="启用自动封禁执行"
                          />
                        </div>
                      </div>

                      {/* Right 5 Cols: 4 clickable KPI summary tiles */}
                      <div className="lg:col-span-5 grid grid-cols-2 sm:grid-cols-4 gap-2">
                        <button
                          type="button"
                          onClick={() => setProtSubTab('policies')}
                          className={`rounded-xl border px-3 py-2.5 text-left transition-colors ${
                            protSubTab === 'policies'
                              ? 'border-primary/50 bg-primary/[0.04]'
                              : 'border-border bg-card hover:bg-muted/40'
                          }`}
                        >
                          <div className="text-[11px] text-muted-foreground">防护策略</div>
                          <div className="text-base font-semibold text-foreground tabular-nums mt-0.5">
                            {protectionConfig.policies.length}
                          </div>
                        </button>
                        <button
                          type="button"
                          onClick={() => setProtSubTab('policies')}
                          className="rounded-xl border border-border bg-card hover:bg-muted/40 px-3 py-2.5 text-left transition-colors"
                        >
                          <div className="text-[11px] text-muted-foreground">L7 日志源</div>
                          <div className="text-base font-semibold text-foreground tabular-nums mt-0.5">
                            {protectionConfig.log_sources.length}
                          </div>
                        </button>
                        <button
                          type="button"
                          onClick={() => setProtSubTab('bans')}
                          className={`rounded-xl border px-3 py-2.5 text-left transition-colors ${
                            protSubTab === 'bans'
                              ? 'border-primary/50 bg-primary/[0.04]'
                              : 'border-border bg-card hover:bg-muted/40'
                          }`}
                        >
                          <div className="text-[11px] text-muted-foreground">生效封禁</div>
                          <div
                            className={`text-base font-semibold tabular-nums mt-0.5 ${
                              activeBanCount > 0 ? 'text-destructive' : 'text-foreground'
                            }`}
                          >
                            {activeBanCount}
                          </div>
                        </button>
                        <button
                          type="button"
                          onClick={() => setProtSubTab('access')}
                          className={`rounded-xl border px-3 py-2.5 text-left transition-colors ${
                            protSubTab === 'access'
                              ? 'border-primary/50 bg-primary/[0.04]'
                              : 'border-border bg-card hover:bg-muted/40'
                          }`}
                        >
                          <div className="text-[11px] text-muted-foreground">白名单 / 联防</div>
                          <div className="text-base font-semibold text-foreground tabular-nums mt-0.5">
                            {protectionConfig.whitelist.length} / {protectionGroups.length}
                          </div>
                        </button>
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* Sub-Tab Navigation */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                  <SegmentedTabs
                    value={protSubTab}
                    onValueChange={(v) => setProtSubTab(v as 'policies' | 'bans' | 'access')}
                    tabs={[
                      {
                        key: 'policies',
                        label: `策略与日志源 (${protectionConfig.policies.length + protectionConfig.log_sources.length})`,
                      },
                      { key: 'bans', label: `封禁列表 (${activeBanCount})` },
                      {
                        key: 'access',
                        label: `白名单与跨节点联防 (${protectionConfig.whitelist.length})`,
                      },
                    ]}
                  />
                  {protectionConfig.updated_at && (
                    <span className="text-[11px] text-muted-foreground tabular-nums">
                      配置版本 #{protectionConfig.revision} · 更新于{' '}
                      {formatDateTime(protectionConfig.updated_at)}
                    </span>
                  )}
                </div>

                {/* SUB-TAB 1: Policies & L7 Log Sources */}
                {protSubTab === 'policies' && (
                  <div className="space-y-4">
                    {/* Concise concept explainer */}
                    <div className="rounded-xl border border-border/80 bg-muted/35 px-4 py-3 flex items-start gap-2.5 text-[11px] text-muted-foreground leading-relaxed">
                      <Info className="h-4 w-4 text-primary shrink-0 mt-0.5" />
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1 flex-1">
                        <div>
                          <span className="font-semibold text-foreground">① 防护策略（核心规则）：</span>
                          对指定端口做 L4 速率与单 IP 并发限制，超限后按策略观察或自动封禁（纯代理节点只配此项即可）。
                        </div>
                        <div>
                          <span className="font-semibold text-foreground">② L7 日志源（可选增强）：</span>
                          类似 Fail2ban，监控 Nginx / Caddy / SSH 日志识别扫站或爆破；添加到下方后，在策略里勾选关联即生效。
                        </div>
                      </div>
                    </div>

                    {/* Policies Card */}
                    <Card className="overflow-hidden">
                      <div className="px-4 py-3.5 border-b border-border flex flex-wrap items-center justify-between gap-2.5">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className="w-8 h-8 rounded-lg pill-primary inline-flex items-center justify-center shrink-0">
                            <Activity className="h-4 w-4" />
                          </span>
                          <div className="min-w-0">
                            <div className="font-semibold text-foreground flex items-center gap-2">
                              <span>防护策略</span>
                              <Pill variant="muted">{protectionConfig.policies.length} 条</Pill>
                            </div>
                            <div className="text-[11px] text-muted-foreground">
                              定义要保护的端口、新建连接速率、并发上限与封禁时长
                            </div>
                          </div>
                        </div>
                        <Button size="sm" onClick={openCreatePolicyModal}>
                          <Plus className="h-3.5 w-3.5" />
                          <span>新增防护策略</span>
                        </Button>
                      </div>

                      {protectionConfig.policies.length === 0 ? (
                        <div className="p-6">
                          <EmptyState
                            title="暂无防护策略"
                            description="点击右上角「新增防护策略」为代理端口或 Web 端口添加限流与自动封禁规则"
                          />
                        </div>
                      ) : (
                        <div className="overflow-x-auto">
                          <Table>
                            <TableHeader>
                              <TableRow>
                                <TableHead className="px-4">策略名称与明细</TableHead>
                                <TableHead>保护端口</TableHead>
                                <TableHead>执行模式</TableHead>
                                <TableHead>L4 限流阈值</TableHead>
                                <TableHead>封禁时长</TableHead>
                                <TableHead>关联扩展</TableHead>
                                <TableHead className="px-4 text-right">操作</TableHead>
                              </TableRow>
                            </TableHeader>
                            <TableBody>
                              {protectionConfig.policies.map((pol) => {
                                const inboundManaged = isInboundPolicy(pol);
                                const linkedSource = pol.log_source_id
                                  ? protectionConfig.log_sources.find(
                                      (ls) => ls.id === pol.log_source_id,
                                    )
                                  : null;
                                const detailParts: string[] = [];
                                if ((pol.syn_rate ?? 0) > 0) {
                                  detailParts.push(`SYN ≤ ${pol.syn_rate}/s`);
                                }
                                if ((pol.conn_limit ?? 0) > 0) {
                                  detailParts.push(`单IP并发 ≤ ${pol.conn_limit}`);
                                }
                                if (linkedSource) {
                                  detailParts.push(
                                    `L7 ${parserLabel(linkedSource.parser)}${pol.request_threshold ? ` ${pol.request_threshold}次/${pol.request_window_sec ?? 60}s` : ''}`,
                                  );
                                }
                                if (pol.paths && pol.paths.length > 0) {
                                  detailParts.push(`路径: ${pol.paths.join(', ')}`);
                                }
                                return (
                                  <TableRow
                                    key={pol.id}
                                    className={inboundManaged ? 'bg-primary/[0.025]' : ''}
                                  >
                                    <TableCell className="px-4 max-w-[300px]">
                                      <div className="flex flex-wrap items-center gap-1.5">
                                        <span className="font-semibold text-foreground break-words">
                                          {pol.name ||
                                            `${pol.protocol.toUpperCase()} :${pol.port} 防护策略`}
                                        </span>
                                        {inboundManaged ? (
                                          <Pill variant="primary" className="gap-1 shrink-0">
                                            <Link2 className="h-3 w-3" />
                                            <span>入站托管</span>
                                          </Pill>
                                        ) : (
                                          <Pill variant="muted" className="shrink-0">
                                            手动策略
                                          </Pill>
                                        )}
                                      </div>
                                      <div className="text-[11px] text-muted-foreground mt-0.5 truncate">
                                        {detailParts.length > 0
                                          ? detailParts.join(' · ')
                                          : '默认端口观察/防护规则'}
                                      </div>
                                    </TableCell>
                                    <TableCell className="font-mono text-foreground whitespace-nowrap">
                                      {pol.protocol.toUpperCase()} :{pol.port}
                                    </TableCell>
                                    <TableCell className="whitespace-nowrap">
                                      <Pill variant={pol.mode === 'enforce' ? 'error' : 'warning'}>
                                        {pol.mode === 'enforce' ? '自动封禁' : '仅观察'}
                                      </Pill>
                                    </TableCell>
                                    <TableCell className="font-mono text-[11px] text-muted-foreground whitespace-nowrap">
                                      SYN ≤ {pol.syn_rate ?? 0}/s · 并发 ≤ {pol.conn_limit ?? 0}
                                    </TableCell>
                                    <TableCell className="text-muted-foreground whitespace-nowrap">
                                      {formatBanDur(pol.ban_duration_sec)}
                                    </TableCell>
                                    <TableCell>
                                      <div className="flex flex-wrap items-center gap-1.5">
                                        {linkedSource && (
                                          <Pill variant="primary">
                                            L7: {parserLabel(linkedSource.parser)}
                                            {pol.request_threshold
                                              ? ` (${pol.request_threshold}次/${pol.request_window_sec ?? 60}s)`
                                              : ''}
                                          </Pill>
                                        )}
                                        {pol.group_id && (
                                          <Pill variant="success">
                                            联防：{groupNameMap.get(pol.group_id) || pol.group_id.slice(0, 8)}
                                          </Pill>
                                        )}
                                        {!linkedSource && !pol.group_id && (
                                          <span className="text-muted-foreground">仅本机 L4</span>
                                        )}
                                      </div>
                                    </TableCell>
                                    <TableCell className="px-4 text-right whitespace-nowrap">
                                      {inboundManaged ? (
                                        <Button
                                          variant="outline"
                                          size="xs"
                                          onClick={() => {
                                            const targetInboundId =
                                              pol.inbound_id ||
                                              (pol.id.startsWith('inb-') ? pol.id.slice(4) : '');
                                            navigate(
                                              targetInboundId
                                                ? `/inbounds?edit=${encodeURIComponent(targetInboundId)}`
                                                : '/inbounds',
                                            );
                                          }}
                                          title="由入站单 IP 并发限制自动生成，点击跳转该入站编辑页面"
                                        >
                                          <span>去入站编辑</span>
                                          <ArrowRight className="h-3 w-3" />
                                        </Button>
                                      ) : (
                                        <div className="inline-flex items-center justify-end gap-1">
                                          <Button
                                            variant="ghost"
                                            size="xs"
                                            disabled={updateProtectionMutation.isPending}
                                            onClick={() => openEditPolicyModal(pol)}
                                          >
                                            <Pencil className="h-3.5 w-3.5" />
                                            <span>编辑</span>
                                          </Button>
                                          <Button
                                            variant="ghost"
                                            size="xs"
                                            className="text-destructive hover:text-destructive hover:bg-destructive/10"
                                            disabled={updateProtectionMutation.isPending}
                                            onClick={() => {
                                              void confirmAction({
                                                title: '删除动态防护策略',
                                                description: `确认删除防护策略「${pol.name || pol.id.slice(0, 8)}」？`,
                                                confirmText: '删除',
                                              }).then((ok) => {
                                                if (!ok) return;
                                                void handleRemoveProtectionPolicy(pol);
                                              });
                                            }}
                                          >
                                            <Trash2 className="h-3.5 w-3.5" />
                                            <span>删除</span>
                                          </Button>
                                        </div>
                                      )}
                                    </TableCell>
                                  </TableRow>
                                );
                              })}
                            </TableBody>
                          </Table>
                        </div>
                      )}
                    </Card>

                    {/* L7 Log Sources Card */}
                    <Card className="overflow-hidden">
                      <div className="px-4 py-3.5 border-b border-border flex flex-wrap items-center justify-between gap-2.5">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className="w-8 h-8 rounded-lg bg-violet-500/12 text-violet-600 dark:text-violet-400 inline-flex items-center justify-center shrink-0">
                            <FileText className="h-4 w-4" />
                          </span>
                          <div className="min-w-0">
                            <div className="font-semibold text-foreground flex items-center gap-2">
                              <span>L7 应用日志源（可选）</span>
                              <Pill variant="muted">{protectionConfig.log_sources.length} 个</Pill>
                            </div>
                            <div className="text-[11px] text-muted-foreground">
                              仅在节点额外运行 Nginx / Caddy 建站或公网 SSH 防爆破时需要配置；纯代理节点可留空
                            </div>
                          </div>
                        </div>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => setLogSourceModalOpen(true)}
                        >
                          <Plus className="h-3.5 w-3.5" />
                          <span>新增日志源</span>
                        </Button>
                      </div>

                      {protectionConfig.log_sources.length === 0 ? (
                        <div className="px-4 py-6 text-center text-muted-foreground">
                          暂无 L7 日志源。若此节点仅提供代理转发，无需配置此项。
                        </div>
                      ) : (
                        <div className="overflow-x-auto">
                          <Table>
                            <TableHeader>
                              <TableRow>
                                <TableHead className="px-4">日志类型</TableHead>
                                <TableHead>接入方式</TableHead>
                                <TableHead>日志路径</TableHead>
                                <TableHead>关联策略</TableHead>
                                <TableHead className="px-4 text-right">操作</TableHead>
                              </TableRow>
                            </TableHeader>
                            <TableBody>
                              {protectionConfig.log_sources.map((ls) => {
                                const usedBy = protectionConfig.policies.filter(
                                  (p) => p.log_source_id === ls.id,
                                ).length;
                                return (
                                  <TableRow key={ls.id}>
                                    <TableCell className="px-4 font-medium text-foreground">
                                      {parserLabel(ls.parser)}
                                    </TableCell>
                                    <TableCell>
                                      <Pill variant={ls.deploy_mode === 'proxy' ? 'warning' : 'success'}>
                                        {ls.deploy_mode === 'proxy'
                                          ? '经反代/CDN（仅观察）'
                                          : '直连真实 IP'}
                                      </Pill>
                                    </TableCell>
                                    <TableCell className="font-mono text-[11px] text-muted-foreground">
                                      {ls.path}
                                    </TableCell>
                                    <TableCell>
                                      <Pill variant={usedBy > 0 ? 'primary' : 'muted'}>
                                        {usedBy > 0 ? `已关联 ${usedBy} 条策略` : '未关联'}
                                      </Pill>
                                    </TableCell>
                                    <TableCell className="px-4 text-right">
                                      <Button
                                        variant="ghost"
                                        size="xs"
                                        className="text-destructive hover:text-destructive hover:bg-destructive/10"
                                        disabled={updateProtectionMutation.isPending}
                                        onClick={() => void handleRemoveProtectionLogSource(ls.id)}
                                      >
                                        <Trash2 className="h-3.5 w-3.5" />
                                        <span>移除</span>
                                      </Button>
                                    </TableCell>
                                  </TableRow>
                                );
                              })}
                            </TableBody>
                          </Table>
                        </div>
                      )}
                    </Card>
                  </div>
                )}

                {/* SUB-TAB 2: Active Bans List */}
                {protSubTab === 'bans' && (
                  <Card className="overflow-hidden">
                    <div className="px-4 py-3.5 border-b border-border flex flex-wrap items-center justify-between gap-2.5">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span className="w-8 h-8 rounded-lg bg-rose-500/12 text-rose-600 dark:text-rose-400 inline-flex items-center justify-center shrink-0">
                          <Ban className="h-4 w-4" />
                        </span>
                        <div className="min-w-0">
                          <div className="font-semibold text-foreground">节点封禁列表</div>
                          <div className="text-[11px] text-muted-foreground">
                            保留最近 50 条记录；解封跨节点联防 IP 时会自动同步解封同组全部节点
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center gap-3 shrink-0">
                        <label className="inline-flex items-center gap-1.5 cursor-pointer text-muted-foreground">
                          <Checkbox
                            checked={showRevokedBans}
                            onCheckedChange={(next) => setShowRevokedBans(next === true)}
                          />
                          <span>显示已解封历史</span>
                        </label>
                        <Button
                          variant="destructive"
                          size="sm"
                          onClick={() => setManualBanModalOpen(true)}
                        >
                          <Shield className="h-3.5 w-3.5" />
                          <span>手动封禁 IP</span>
                        </Button>
                      </div>
                    </div>

                    {protectionBansQuery.isLoading ? (
                      <div className="p-4">
                        <LoadingBar text="正在加载封禁记录..." />
                      </div>
                    ) : protectionBans.length === 0 ? (
                      <div className="p-6">
                        <EmptyState
                          title="当前节点暂无封禁 IP"
                          description="触发策略自动拉黑或手动封禁的 IP 会展示在这里"
                        />
                      </div>
                    ) : (
                      <div className="overflow-x-auto">
                        <Table className="min-w-[680px]">
                          <TableHeader>
                            <TableRow>
                              <TableHead className="px-4">IP 地址</TableHead>
                              <TableHead>触发来源</TableHead>
                              <TableHead>说明 / 联动组</TableHead>
                              <TableHead>到期时间</TableHead>
                              <TableHead>状态</TableHead>
                              <TableHead className="px-4 text-right">操作</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {protectionBans.map((ban) => {
                              const revoked = Boolean(ban.revoked_at);
                              const isPermanent = ban.expires_at.startsWith('9999-');
                              return (
                                <TableRow key={ban.id}>
                                  <TableCell className="px-4 font-mono font-semibold text-foreground">
                                    {ban.ip}
                                  </TableCell>
                                  <TableCell>
                                    <Pill
                                      variant={
                                        ban.reason_type === 'shared'
                                          ? 'primary'
                                          : ban.reason_type === 'manual'
                                            ? 'warning'
                                            : 'muted'
                                      }
                                    >
                                      {banSourceLabel(ban.reason_type)}
                                    </Pill>
                                  </TableCell>
                                  <TableCell>
                                    <span>{ban.detail || '--'}</span>
                                    {ban.group_id && (
                                      <Pill variant="primary" className="ml-1.5">
                                        {groupNameMap.get(ban.group_id) || ban.group_id.slice(0, 8)}
                                      </Pill>
                                    )}
                                  </TableCell>
                                  <TableCell className="font-mono tabular-nums text-muted-foreground">
                                    {isPermanent ? '永久封禁' : formatDateTime(ban.expires_at)}
                                  </TableCell>
                                  <TableCell>
                                    <Pill variant={revoked ? 'muted' : 'error'}>
                                      {revoked ? '已解封' : '封禁中'}
                                    </Pill>
                                  </TableCell>
                                  <TableCell className="px-4 text-right">
                                    {!revoked && (
                                      <Button
                                        variant="outline"
                                        size="xs"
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
                                      >
                                        {ban.group_id ? '全组解封' : '解封'}
                                      </Button>
                                    )}
                                  </TableCell>
                                </TableRow>
                              );
                            })}
                          </TableBody>
                        </Table>
                      </div>
                    )}
                  </Card>
                )}

                {/* SUB-TAB 3: Whitelist & Cross-Node Protection Groups */}
                {protSubTab === 'access' && (
                  <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 items-start">
                    {/* Left: Node Whitelist */}
                    <Card className="overflow-hidden">
                      <div className="px-4 py-3.5 border-b border-border flex items-center gap-2.5">
                        <span className="w-8 h-8 rounded-lg bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 inline-flex items-center justify-center shrink-0">
                          <ShieldCheck className="h-4 w-4" />
                        </span>
                        <div className="min-w-0">
                          <div className="font-semibold text-foreground">节点防护白名单</div>
                          <div className="text-[11px] text-muted-foreground">
                            命中网段永不封禁，加入后自动解封该网段内已有封禁记录
                          </div>
                        </div>
                      </div>
                      <CardContent className="p-4 space-y-3.5">
                        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                          <Input
                            type="text"
                            value={protWhitelistInput}
                            onChange={(e) => setProtWhitelistInput(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') {
                                e.preventDefault();
                                void handleAddProtectionWhitelist();
                              }
                            }}
                            placeholder="输入可信 IP 或 CIDR（如 203.0.113.10/32）"
                            className="flex-1 font-mono"
                          />
                          <Button
                            size="sm"
                            disabled={updateProtectionMutation.isPending || !protWhitelistInput.trim()}
                            onClick={() => void handleAddProtectionWhitelist()}
                          >
                            <Plus className="h-3.5 w-3.5" />
                            <span>添加白名单</span>
                          </Button>
                        </div>

                        {protectionConfig.whitelist.length === 0 ? (
                          <div className="rounded-xl border border-dashed border-border py-6 text-center text-muted-foreground">
                            暂未登记白名单网段（建议把你常用的家宽或中转节点 IP 加入白名单防误封）
                          </div>
                        ) : (
                          <div className="flex flex-wrap gap-2">
                            {protectionConfig.whitelist.map((cidr) => (
                              <span
                                key={cidr}
                                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-border bg-muted/40 font-mono text-foreground"
                              >
                                <span className="break-all">{cidr}</span>
                                <button
                                  type="button"
                                  disabled={updateProtectionMutation.isPending}
                                  onClick={() => void handleRemoveProtectionWhitelist(cidr)}
                                  className="rounded p-0.5 text-destructive hover:bg-destructive/10 transition disabled:opacity-50"
                                  aria-label={`移除防护白名单 ${cidr}`}
                                >
                                  <X className="h-3.5 w-3.5" />
                                </button>
                              </span>
                            ))}
                          </div>
                        )}
                      </CardContent>
                    </Card>

                    {/* Right: Cross-Node Protection Groups */}
                    <Card className="overflow-hidden">
                      <div className="px-4 py-3.5 border-b border-border flex items-center gap-2.5">
                        <span className="w-8 h-8 rounded-lg pill-primary inline-flex items-center justify-center shrink-0">
                          <Network className="h-4 w-4" />
                        </span>
                        <div className="min-w-0">
                          <div className="font-semibold text-foreground">跨节点联动防护组</div>
                          <div className="text-[11px] text-muted-foreground">
                            多个节点的策略关联同一联防组后，任意一台封禁攻击 IP 会同步广播到全组
                          </div>
                        </div>
                      </div>
                      <CardContent className="p-4 space-y-3.5">
                        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                          <Input
                            type="text"
                            value={newGroupName}
                            onChange={(e) => setNewGroupName(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') {
                                e.preventDefault();
                                void handleCreateProtectionGroup();
                              }
                            }}
                            placeholder="输入联动组名称（如 美西落地联防）"
                            className="flex-1"
                          />
                          <Button
                            size="sm"
                            disabled={createGroupMutation.isPending || !newGroupName.trim()}
                            onClick={() => void handleCreateProtectionGroup()}
                          >
                            <Plus className="h-3.5 w-3.5" />
                            <span>新建联动组</span>
                          </Button>
                        </div>

                        {protectionGroups.length === 0 ? (
                          <div className="rounded-xl border border-dashed border-border py-6 text-center text-muted-foreground">
                            暂无跨节点联动组；创建后在「新增防护策略」中选择该组即可加入联防
                          </div>
                        ) : (
                          <div className="space-y-2.5">
                            {protectionGroups.map((g) => (
                              <div
                                key={g.id}
                                className="p-3 rounded-xl border border-border bg-muted/30 space-y-2"
                              >
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-semibold text-foreground truncate">
                                    {g.name}
                                  </span>
                                  <Button
                                    variant="ghost"
                                    size="xs"
                                    className="text-destructive hover:text-destructive hover:bg-destructive/10"
                                    disabled={deleteGroupMutation.isPending}
                                    onClick={() => {
                                      void confirmAction({
                                        title: '删除联动组',
                                        description: `确认删除联动组「${g.name}」？（将清空所有成员节点的共享封禁）`,
                                        confirmText: '删除',
                                      }).then((ok) => {
                                        if (!ok) return;
                                        deleteGroupMutation.mutate(g.id, {
                                          onSuccess: () => setNotice(`联动组「${g.name}」已删除`),
                                          onError: (err) => setErrorState(err),
                                        });
                                      });
                                    }}
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                    <span>删除</span>
                                  </Button>
                                </div>
                                <div className="flex flex-wrap gap-1.5">
                                  {g.members.length === 0 ? (
                                    <span className="text-[11px] text-muted-foreground">
                                      暂无成员节点（请在节点策略中关联此联动组）
                                    </span>
                                  ) : (
                                    g.members.map((mUuid) => (
                                      <span
                                        key={mUuid}
                                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-border bg-card text-[11px] text-foreground"
                                      >
                                        <span>
                                          {serverNameMap.get(mUuid) || mUuid.slice(0, 8)}
                                        </span>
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
                                          className="rounded p-0.5 text-destructive hover:bg-destructive/10 transition disabled:opacity-50"
                                          title="移出联动组"
                                        >
                                          <X className="h-3 w-3" />
                                        </button>
                                      </span>
                                    ))
                                  )}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </CardContent>
                    </Card>
                  </div>
                )}

                {/* Modal 1: Add / Edit Protection Policy */}
                <Modal
                  open={policyModalOpen}
                  size="md"
                  title={editingPolicyId ? '编辑动态防护策略' : '新增动态防护策略'}
                  subtitle="针对目标端口设置 L4 速率与单 IP 并发上限，并可选关联 L7 日志源或跨节点联防组"
                  onClose={() => {
                    setPolicyModalOpen(false);
                    setEditingPolicyId(null);
                  }}
                  footer={
                    <>
                      <Button
                        variant="outline"
                        onClick={() => {
                          setPolicyModalOpen(false);
                          setEditingPolicyId(null);
                        }}
                      >
                        取消
                      </Button>
                      <Button
                        disabled={updateProtectionMutation.isPending || proxyEnforceConflict}
                        onClick={() => void handleSaveProtectionPolicy()}
                      >
                        {editingPolicyId ? (
                          <Check className="h-3.5 w-3.5" />
                        ) : (
                          <Plus className="h-3.5 w-3.5" />
                        )}
                        <span>
                          {updateProtectionMutation.isPending
                            ? '保存中...'
                            : editingPolicyId
                              ? '保存并下发'
                              : '添加并下发'}
                        </span>
                      </Button>
                    </>
                  }
                >
                  <div className="space-y-4">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div className="space-y-1.5">
                        <Label>策略名称</Label>
                        <Input
                          type="text"
                          value={newPolicyDraft.name}
                          onChange={(e) =>
                            setNewPolicyDraft((p) => ({ ...p, name: e.target.value }))
                          }
                          placeholder="如 HTTPS-防扫描"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label>触发后动作</Label>
                        <AppSelect
                          value={newPolicyDraft.mode}
                          onValueChange={(next) =>
                            setNewPolicyDraft((p) => ({
                              ...p,
                              mode: next as 'observe' | 'enforce',
                            }))
                          }
                          options={[
                            { value: 'observe', label: '仅观察记录（不拉黑 IP）' },
                            { value: 'enforce', label: '自动封禁 IP（写入防火墙黑名单）' },
                          ]}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label>协议</Label>
                        <AppSelect
                          value={newPolicyDraft.protocol}
                          onValueChange={(next) =>
                            setNewPolicyDraft((p) => ({ ...p, protocol: next as 'tcp' | 'udp' }))
                          }
                          options={[
                            { value: 'tcp', label: 'TCP' },
                            { value: 'udp', label: 'UDP' },
                          ]}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label>保护端口</Label>
                        <NumberInput
                          min={1}
                          max={65535}
                          value={newPolicyDraft.port}
                          onChange={(v) => setNewPolicyDraft((p) => ({ ...p, port: v }))}
                          className={NUMBER_INPUT_CLASS}
                        />
                      </div>
                    </div>

                    <div className="pt-3 border-t border-border grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <div className="space-y-1.5">
                        <Label>SYN 建连限速 (/秒)</Label>
                        <NumberInput
                          min={0}
                          value={newPolicyDraft.syn_rate}
                          onChange={(v) => setNewPolicyDraft((p) => ({ ...p, syn_rate: v }))}
                          className={NUMBER_INPUT_CLASS}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label>单 IP 并发上限</Label>
                        <NumberInput
                          min={0}
                          value={newPolicyDraft.conn_limit}
                          onChange={(v) => setNewPolicyDraft((p) => ({ ...p, conn_limit: v }))}
                          className={NUMBER_INPUT_CLASS}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label>自动封禁时长</Label>
                        <AppSelect
                          value={String(newPolicyDraft.ban_duration_sec)}
                          onValueChange={(v) =>
                            setNewPolicyDraft((p) => ({ ...p, ban_duration_sec: Number(v) }))
                          }
                          options={[
                            { value: '600', label: '10 分钟' },
                            { value: '1800', label: '30 分钟' },
                            { value: '3600', label: '1 小时' },
                            { value: '86400', label: '24 小时' },
                            { value: '-1', label: '永久封禁' },
                          ]}
                        />
                      </div>
                    </div>

                    <div className="pt-3 border-t border-border space-y-3">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div className="space-y-1.5">
                          <Label>关联 L7 日志源（选填）</Label>
                          <AppSelect
                            value={newPolicyDraft.log_source_id}
                            onValueChange={(next) =>
                              setNewPolicyDraft((p) => ({ ...p, log_source_id: next }))
                            }
                            options={[
                              { value: '', label: '不关联（仅使用 L4 端口限流）' },
                              ...protectionConfig.log_sources.map((ls) => ({
                                value: ls.id,
                                label: `${parserLabel(ls.parser)} (${ls.deploy_mode === 'proxy' ? 'CDN/反代' : '直连'}) · ${ls.path}`,
                              })),
                            ]}
                          />
                        </div>
                        <div className="space-y-1.5">
                          <Label>加入跨节点联动组（选填）</Label>
                          <AppSelect
                            value={newPolicyDraft.group_id}
                            onValueChange={(next) =>
                              setNewPolicyDraft((p) => ({ ...p, group_id: next }))
                            }
                            options={[
                              { value: '', label: '仅本节点独立生效' },
                              ...protectionGroups.map((g) => ({
                                value: g.id,
                                label: `联防组：${g.name}`,
                              })),
                            ]}
                          />
                        </div>
                      </div>

                      {proxyEnforceConflict && (
                        <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-200">
                          安全拦截：所选日志源为「经 CDN/反代 (proxy)」模式，严禁关联「自动封禁」策略以防误封 CDN 回源 IP，请将触发后动作改为「仅观察记录」。
                        </div>
                      )}

                      {newPolicyDraft.log_source_id && (
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 rounded-xl bg-muted/40 border border-border p-3">
                          <div className="space-y-1.5">
                            <Label>窗口内请求阈值</Label>
                            <NumberInput
                              min={1}
                              value={newPolicyDraft.request_threshold}
                              onChange={(v) =>
                                setNewPolicyDraft((p) => ({ ...p, request_threshold: v }))
                              }
                              className={NUMBER_INPUT_CLASS}
                            />
                          </div>
                          <div className="space-y-1.5">
                            <Label>统计窗口 (秒)</Label>
                            <NumberInput
                              min={1}
                              value={newPolicyDraft.request_window_sec}
                              onChange={(v) =>
                                setNewPolicyDraft((p) => ({ ...p, request_window_sec: v }))
                              }
                              className={NUMBER_INPUT_CLASS}
                            />
                          </div>
                          <div className="space-y-1.5">
                            <Label>监控路径（逗号分隔）</Label>
                            <Input
                              type="text"
                              value={newPolicyDraft.paths_csv}
                              onChange={(e) =>
                                setNewPolicyDraft((p) => ({ ...p, paths_csv: e.target.value }))
                              }
                              placeholder="/api/, /login"
                              className="font-mono"
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </Modal>

                {/* Modal 2: Add L7 Log Source */}
                <Modal
                  open={logSourceModalOpen}
                  size="sm"
                  title="新增 L7 应用日志源"
                  subtitle="让探针实时读取节点上的 Web 或 SSH 日志，识别暴力破解与高频扫站"
                  onClose={() => setLogSourceModalOpen(false)}
                  footer={
                    <>
                      <Button variant="outline" onClick={() => setLogSourceModalOpen(false)}>
                        取消
                      </Button>
                      <Button
                        disabled={
                          updateProtectionMutation.isPending || !newLogSourceDraft.path.trim()
                        }
                        onClick={() => void handleAddProtectionLogSource()}
                      >
                        <Plus className="h-3.5 w-3.5" />
                        <span>添加日志源</span>
                      </Button>
                    </>
                  }
                >
                  <div className="space-y-3.5">
                    <div className="space-y-1.5">
                      <Label>日志格式</Label>
                      <AppSelect
                        value={newLogSourceDraft.parser}
                        onValueChange={(next) =>
                          setNewLogSourceDraft((prev) => ({
                            ...prev,
                            parser: next as ProtectionLogSource['parser'],
                            path:
                              next === 'sshd'
                                ? 'journal:sshd'
                                : prev.path === 'journal:sshd'
                                  ? '/var/log/nginx/access.log'
                                  : prev.path,
                          }))
                        }
                        options={[
                          { value: 'nginx_combined', label: 'Nginx 标准访问日志 (nginx_combined)' },
                          { value: 'nginx_json', label: 'Nginx JSON 日志 (nginx_json)' },
                          { value: 'caddy_json', label: 'Caddy JSON 日志 (caddy_json)' },
                          { value: 'sshd', label: '系统 SSH 登录日志 (journal:sshd)' },
                        ]}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label>流量接入方式</Label>
                      <AppSelect
                        value={newLogSourceDraft.deploy_mode}
                        onValueChange={(next) =>
                          setNewLogSourceDraft((prev) => ({
                            ...prev,
                            deploy_mode: next as 'direct' | 'proxy',
                          }))
                        }
                        options={[
                          { value: 'direct', label: '直连真实 IP（可安全启用自动封禁）' },
                          { value: 'proxy', label: '经 CDN / 反代（仅允许观察，防误封 CDN）' },
                        ]}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label>日志文件路径</Label>
                      <Input
                        type="text"
                        value={newLogSourceDraft.path}
                        onChange={(e) =>
                          setNewLogSourceDraft((prev) => ({ ...prev, path: e.target.value }))
                        }
                        placeholder="/var/log/nginx/access.log 或 journal:sshd"
                        className="font-mono"
                      />
                    </div>
                  </div>
                </Modal>

                {/* Modal 3: Manual Ban IP */}
                <Modal
                  open={manualBanModalOpen}
                  size="sm"
                  title="手动封禁 IP"
                  subtitle="立即写入节点防火墙黑名单，或向跨节点联动组全组广播封禁"
                  onClose={() => setManualBanModalOpen(false)}
                  footer={
                    <>
                      <Button variant="outline" onClick={() => setManualBanModalOpen(false)}>
                        取消
                      </Button>
                      <Button
                        variant="destructive"
                        disabled={
                          createBanMutation.isPending ||
                          broadcastBanMutation.isPending ||
                          !banIp.trim()
                        }
                        onClick={() => void handleCreateManualBan()}
                      >
                        <Shield className="h-3.5 w-3.5" />
                        <span>
                          {createBanMutation.isPending || broadcastBanMutation.isPending
                            ? '下发中...'
                            : banGroupId
                              ? '全组广播封禁'
                              : '确认封禁'}
                        </span>
                      </Button>
                    </>
                  }
                >
                  <div className="space-y-3.5">
                    <div className="space-y-1.5">
                      <Label>目标 IP 地址</Label>
                      <Input
                        type="text"
                        value={banIp}
                        onChange={(e) => setBanIp(e.target.value)}
                        placeholder="如 198.51.100.25"
                        className="font-mono"
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div className="space-y-1.5">
                        <Label>封禁时长</Label>
                        <AppSelect
                          value={String(banDurationSec)}
                          onValueChange={(next) => setBanDurationSec(Number(next))}
                          options={[
                            { value: '600', label: '10 分钟' },
                            { value: '3600', label: '1 小时' },
                            { value: '86400', label: '24 小时' },
                            { value: '-1', label: '永久封禁' },
                          ]}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label>生效范围</Label>
                        <AppSelect
                          value={banGroupId}
                          onValueChange={setBanGroupId}
                          options={[
                            { value: '', label: '仅当前节点' },
                            ...protectionGroups.map((g) => ({
                              value: g.id,
                              label: `联防组：${g.name}`,
                            })),
                          ]}
                        />
                      </div>
                    </div>
                    <div className="space-y-1.5">
                      <Label>封禁备注（选填）</Label>
                      <Input
                        type="text"
                        value={banDetail}
                        onChange={(e) => setBanDetail(e.target.value)}
                        placeholder="如 恶意扫描 / CC 攻击源"
                      />
                    </div>
                  </div>
                </Modal>
              </>
            )}
          </div>
        );
      })()}

      {/* Manual Firewall Rule Modal (.modal-sm) */}
      <Modal
        open={ruleModalOpen}
        size="sm"
        title={ruleDraft.id ? '编辑手动防火墙规则' : '新建手动防火墙规则'}
        subtitle="应用时自动触发 6 秒防失联看门狗，断连自动回滚"
        onClose={() => setRuleModalOpen(false)}
        footer={
          <>
            <Button variant="outline" onClick={() => setRuleModalOpen(false)}>
              取消
            </Button>
            <Button
              disabled={upsertRuleMutation.isPending || !ruleDraft.port.trim()}
              onClick={() => void handleSaveManualRule()}
            >
              保存并下发
            </Button>
          </>
        }
      >
        <div className="space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label>目标服务器</Label>
              <AppSelect
                value={ruleDraft.node_uuid || activeNodeUuid || ''}
                disabled={Boolean(ruleDraft.id)}
                onValueChange={(next) => setRuleDraft({ ...ruleDraft, node_uuid: next })}
                options={servers.map((s) => ({
                  value: s.uuid,
                  label: `${s.name} (${s.ipv4 || s.uuid.slice(0, 8)})`,
                }))}
              />
            </div>
            <div className="space-y-1.5">
              <Label>动作</Label>
              <AppSelect
                value={ruleDraft.action}
                onValueChange={(next) =>
                  setRuleDraft({ ...ruleDraft, action: next as 'allow' | 'deny' })
                }
                options={[
                  { value: 'allow', label: 'ALLOW (放行)' },
                  { value: 'deny', label: 'DENY (拒绝)' },
                ]}
              />
            </div>
            <div className="space-y-1.5">
              <Label>协议</Label>
              <AppSelect
                value={ruleDraft.protocol}
                onValueChange={(next) =>
                  setRuleDraft({
                    ...ruleDraft,
                    protocol: next as 'tcp' | 'udp' | 'both',
                  })
                }
                options={[
                  { value: 'tcp', label: 'TCP' },
                  { value: 'udp', label: 'UDP' },
                  ...(!ruleDraft.id ? [{ value: 'both', label: 'TCP + UDP' }] : []),
                ]}
              />
            </div>
            <div className="space-y-1.5">
              <Label>端口 (* / 单口 / 区间)</Label>
              <Input
                type="text"
                value={ruleDraft.port}
                onChange={(e) => setRuleDraft({ ...ruleDraft, port: e.target.value })}
                placeholder="443 或 8000-8080"
                className="font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <Label>地址栈</Label>
              <AppSelect
                value={ruleDraft.stack}
                onValueChange={(next) =>
                  setRuleDraft({ ...ruleDraft, stack: next as 'v4' | 'v6' | 'dual' })
                }
                options={[
                  ...(!ruleDraft.id ? [{ value: 'dual', label: '双栈 (v4+v6)' }] : []),
                  { value: 'v4', label: '仅 IPv4' },
                  { value: 'v6', label: '仅 IPv6' },
                ]}
              />
            </div>
            <div className="space-y-1.5">
              <Label>优先级 (2..9999)</Label>
              <NumberInput
                min={2}
                max={9999}
                value={ruleDraft.priority}
                onChange={(v) => setRuleDraft({ ...ruleDraft, priority: v })}
                className={NUMBER_INPUT_CLASS}
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label>源 IP / CIDR（留空表示全公网；填写 CIDR 时请选单栈 v4/v6）</Label>
            <Input
              type="text"
              value={ruleDraft.source}
              onChange={(e) => setRuleDraft({ ...ruleDraft, source: e.target.value })}
              placeholder="203.0.113.0/24"
              className="font-mono"
            />
          </div>
          <div className="space-y-1.5">
            <Label>说明</Label>
            <Input
              type="text"
              value={ruleDraft.comment}
              onChange={(e) => setRuleDraft({ ...ruleDraft, comment: e.target.value })}
            />
          </div>
        </div>
      </Modal>

      {/* CF SSH 2FA Knock Test Modal (.modal-sm — 1:1 Prototype L2898-2952 #sshKnockModal) */}
      <Modal
        open={knockModalOpen}
        size="sm"
        title="SSH 临时访问控制（CF KV + 2FA 校验）"
        subtitle="验证 6 位 SSH 2FA TOTP 验证码 · 到点由 nftables 内核自动关门"
        onClose={() => setKnockModalOpen(false)}
        footerLeft={
          <Button
            variant="outline"
            className="border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
            disabled={sshKnockMutation.isPending || knockCode.trim().length !== 6}
            onClick={() => void handleKnockTestSubmit('close')}
          >
            立即关闭临时 SSH
          </Button>
        }
        footer={
          <Button
            disabled={sshKnockMutation.isPending || knockCode.trim().length !== 6}
            onClick={() => void handleKnockTestSubmit('open')}
          >
            {sshKnockMutation.isPending ? '校验中...' : '验证并临时开启'}
          </Button>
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
          <div className="space-y-1.5">
            <Label>目标服务器</Label>
            <AppSelect
              value={knockNodeUuid || servers[0]?.uuid || ''}
              onValueChange={setKnockNodeUuid}
              options={servers.map((s) => ({
                value: s.uuid,
                label: `${s.name} (SSH :${s.ssh_port || 22})`,
              }))}
            />
          </div>

          <div className="space-y-1.5">
            <Label>放行范围</Label>
            <SegmentedTabs
              value={knockScope}
              onValueChange={setKnockScope}
              listClassName="grid w-full grid-cols-1 sm:grid-cols-2"
              triggerClassName="py-1.5"
              tabs={[
                { key: 'my_ip', label: '仅放行当前 IP (推荐)' },
                { key: 'all', label: '临时放行全部公网' },
              ]}
            />
            <div className="text-[11px] text-muted-foreground">
              边缘端采用 Cloudflare 不可伪造头 <code className="font-mono">CF-Connecting-IP</code>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label>自动关闭时长（nftables 原生 timeout）</Label>
            <SegmentedTabs
              value={String(knockTtlSec)}
              onValueChange={(v) => setKnockTtlSec(Number(v))}
              listClassName="grid w-full grid-cols-2 sm:grid-cols-4"
              triggerClassName="py-1.5"
              tabs={[
                { key: '900', label: '15 分钟' },
                { key: '1800', label: '30 分钟' },
                { key: '7200', label: '2 小时' },
                { key: '21600', label: '6 小时' },
              ]}
            />
          </div>

          <div className="space-y-1.5">
            <Label>6 位 SSH 2FA TOTP 动态验证码</Label>
            <Input
              type="text"
              inputMode="numeric"
              maxLength={6}
              value={knockCode}
              onChange={(e) => setKnockCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="例如：482915"
              className="h-10 text-center text-base font-mono tracking-[0.4em]"
            />
          </div>

          <div className="text-[11px] text-muted-foreground leading-relaxed">
            安全机制：TOTP 密钥与「系统与安全设置 → SSH 2FA」同步校验，验证通过后以{' '}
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
          <>
            <Button variant="outline" onClick={() => setTempOpenNode(null)}>
              取消
            </Button>
            <Button disabled={sshTempMutation.isPending} onClick={() => void handleTempOpenSubmit()}>
              立即临时放行
            </Button>
          </>
        }
      >
        <div className="space-y-3.5">
          <div className="space-y-1.5">
            <Label>目标节点</Label>
            <AppSelect
              value={tempOpenNode ?? ''}
              onValueChange={setTempOpenNode}
              options={servers.map((s) => ({
                value: s.uuid,
                label: `${s.name} (:${s.ssh_port || 22})`,
              }))}
            />
          </div>
          <div className="space-y-1.5">
            <Label>放行范围</Label>
            <AppSelect
              value={tempScope}
              onValueChange={(next) => setTempScope(next as 'my_ip' | 'all')}
              options={[
                { value: 'my_ip', label: '仅当前来源公网 IP（推荐）' },
                { value: 'all', label: '全公网 0.0.0.0/0（临时）' },
              ]}
            />
          </div>
          <div className="space-y-1.5">
            <Label>自动关门 TTL</Label>
            <AppSelect
              value={String(tempTtlSec)}
              onValueChange={(next) => setTempTtlSec(Number(next))}
              options={[
                { value: '900', label: '15 分钟' },
                { value: '1800', label: '30 分钟（默认）' },
                { value: '7200', label: '2 小时' },
                { value: '21600', label: '6 小时' },
              ]}
            />
          </div>
        </div>
      </Modal>
    </section>
  );
}
