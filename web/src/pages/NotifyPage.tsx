import {
  AlertTriangle,
  BellOff,
  BellRing,
  Bot,
  CalendarClock,
  Check,
  CheckCircle2,
  Eye,
  GitCompareArrows,
  MessageSquare,
  Plus,
  RefreshCw,
  Search,
  Send,
  ServerOff,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { Input, Label, SecretInput } from '@/components/ui/input';
import { AppSelect } from '@/components/ui/select';
import { SegmentedTabs } from '@/components/ui/tabs';
import {
  useAlertEvents,
  useDeleteNotifyNodeSilenceMutation,
  useNotifyConfig,
  useNotifyNodeSilences,
  useSaveNotifyConfigMutation,
  useServers,
  useTelegramPreview,
  useTestTelegramNotifyMutation,
  useUpsertNotifyNodeSilenceMutation,
} from '../api/endpoints';
import type { NotifyTelegramConfig } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { formatDateTime } from '../lib/format';

type NotifyTab = 'config' | 'history';
type EventKey = 'login' | 'node_online_offline' | 'renewal_expiry' | 'return_route';

const DEFAULT_CFG: NotifyTelegramConfig = {
  enabled: false,
  bot_token_masked: '',
  has_bot_token: false,
  chat_id: '',
  message_thread_id: '',
  api_base_url: 'https://api.telegram.org',
  event_login: true,
  event_node_online_offline: true,
  event_renewal_expiry: true,
  event_return_route: true,
  enable_inline_actions: true,
  silence_mode: 'off',
  silence_until: null,
};

const EVENT_META: ReadonlyArray<{
  key: EventKey;
  field: keyof Pick<
    NotifyTelegramConfig,
    'event_login' | 'event_node_online_offline' | 'event_renewal_expiry' | 'event_return_route'
  >;
  title: string;
  previewTag: string;
  desc: string;
  badge: string;
  icon: typeof ShieldAlert;
  accentClass: string;
}> = [
  {
    key: 'login',
    field: 'event_login',
    title: '管理员登录安全',
    previewTag: '登录安全通知',
    desc: '登录成功或 3 分钟内连续 5 次失败锁定时即时推送，永不受静默拦截',
    badge: '安全必达',
    icon: ShieldAlert,
    accentClass: 'bg-sky-500/12 text-sky-600 dark:text-sky-400',
  },
  {
    key: 'node_online_offline',
    field: 'event_node_online_offline',
    title: '节点上线 / 下线',
    previewTag: '节点上下线通知',
    desc: '180s 宽限防抖后确认离线发 🔴，恢复上线发 🟢 并附精确离线时长',
    badge: '180s 防抖',
    icon: ServerOff,
    accentClass: 'bg-rose-500/12 text-rose-600 dark:text-rose-400',
  },
  {
    key: 'renewal_expiry',
    field: 'event_renewal_expiry',
    title: '续费与到期提醒',
    previewTag: '续费与到期提醒',
    desc: '每日 09:00 CST 汇总 7 天内即将到期节点，以及自动续费完成通知',
    badge: '每日 09:00',
    icon: CalendarClock,
    accentClass: 'bg-amber-500/12 text-amber-600 dark:text-amber-400',
  },
  {
    key: 'return_route',
    field: 'event_return_route',
    title: '回程切线与恢复',
    previewTag: '回程切线 / 恢复',
    desc: '定时探测连续 2 次偏离仅告警 1 次不刷屏，连续 3 次恢复再发恢复通知',
    badge: '单次边沿触发',
    icon: GitCompareArrows,
    accentClass: 'bg-violet-500/12 text-violet-600 dark:text-violet-400',
  },
];

const SILENCE_TIERS: ReadonlyArray<{ mode: NotifyTelegramConfig['silence_mode']; label: string }> = [
  { mode: 'off', label: '关闭' },
  { mode: '24h', label: '24小时' },
  { mode: '3d', label: '3天' },
  { mode: '7d', label: '7天' },
  { mode: 'forever', label: '永久' },
];

const ALERT_KIND_LABELS: Record<string, string> = {
  offline: '节点离线',
  login: '登录安全',
  renewal: '续费/日报',
  return_route: '线路/延迟',
  latency: '延迟告警',
  traffic: '流量报表',
  load: '负载告警',
};

function severityPillVariant(
  severity: string,
): 'error' | 'warning' | 'success' | 'primary' | 'muted' {
  switch (severity) {
    case 'critical':
      return 'error';
    case 'warning':
      return 'warning';
    case 'recovery':
      return 'success';
    case 'info':
      return 'primary';
    default:
      return 'muted';
  }
}

function severityLabel(severity: string): string {
  switch (severity) {
    case 'critical':
      return '严重';
    case 'warning':
      return '告警';
    case 'recovery':
      return '恢复';
    case 'info':
      return '通知';
    default:
      return severity || '事件';
  }
}

export function NotifyPage() {
  const cfgQuery = useNotifyConfig();
  const serversQuery = useServers();
  const alertEventsQuery = useAlertEvents(100);
  const nodeSilencesQuery = useNotifyNodeSilences();
  const saveMutation = useSaveNotifyConfigMutation();
  const testMutation = useTestTelegramNotifyMutation();
  const upsertSilenceMutation = useUpsertNotifyNodeSilenceMutation();
  const deleteSilenceMutation = useDeleteNotifyNodeSilenceMutation();

  const [tab, setTab] = useState<NotifyTab>('config');
  const [draft, setDraft] = useState<NotifyTelegramConfig | null>(null);
  const [newBotToken, setNewBotToken] = useState('');
  const [showAdvancedApi, setShowAdvancedApi] = useState(false);
  const [previewKey, setPreviewKey] = useState<EventKey>('node_online_offline');
  const previewQuery = useTelegramPreview(previewKey);

  // Per-node silence form
  const [silenceNodeUUID, setSilenceNodeUUID] = useState('');
  const [silenceScope, setSilenceScope] = useState<'latency' | 'all'>('latency');
  const [silenceDuration, setSilenceDuration] = useState<
    '1h' | '6h' | '24h' | '3d' | '7d' | 'forever'
  >('24h');

  // History filters
  const [historyKind, setHistoryKind] = useState('all');
  const [historySeverity, setHistorySeverity] = useState('all');
  const [historySearch, setHistorySearch] = useState('');

  const [inlineFeedback, setInlineFeedback] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const cfg = draft ?? cfgQuery.data ?? DEFAULT_CFG;
  const activePreview = EVENT_META.find((e) => e.key === previewKey) ?? EVENT_META[1]!;
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);
  const alertEvents = useMemo(() => alertEventsQuery.data ?? [], [alertEventsQuery.data]);
  const nodeSilences = useMemo(() => nodeSilencesQuery.data ?? [], [nodeSilencesQuery.data]);
  const inlineActionsEnabled = cfg.enable_inline_actions !== false;
  const effectiveSilenceNodeUUID = silenceNodeUUID || servers[0]?.uuid || '';

  const filteredEvents = useMemo(() => {
    const q = historySearch.trim().toLowerCase();
    return alertEvents.filter((ev) => {
      if (historyKind !== 'all' && ev.kind !== historyKind) return false;
      if (historySeverity !== 'all' && ev.severity !== historySeverity) return false;
      if (q) {
        const nodeName = ev.node_uuid ? serverNameMap.get(ev.node_uuid) ?? ev.node_uuid : '';
        const haystack = `${ev.title} ${ev.body} ${nodeName} ${ev.kind}`.toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [alertEvents, historyKind, historySeverity, historySearch, serverNameMap]);

  const enabledEventsCount = EVENT_META.filter((ev) => cfg[ev.field]).length;
  const hasCredentials = Boolean(
    (newBotToken.trim() || cfg.has_bot_token) && (cfg.chat_id ?? '').trim(),
  );
  const hasUnsavedChanges = Boolean(draft !== null || newBotToken.trim() !== '');
  const isCustomApi =
    Boolean((cfg.api_base_url ?? '').trim()) &&
    (cfg.api_base_url ?? '').trim().replace(/\/+$/, '') !== 'https://api.telegram.org';
  const currentSilenceLabel =
    SILENCE_TIERS.find((t) => t.mode === cfg.silence_mode)?.label ?? '关闭';

  const updateCfg = (patch: Partial<NotifyTelegramConfig>) => {
    setDraft({ ...cfg, ...patch });
  };

  const applyAndPersistRulePatch = async (patch: Partial<NotifyTelegramConfig>, label: string) => {
    const nextCfg: NotifyTelegramConfig = { ...cfg, ...patch };
    setDraft(nextCfg);
    const canAutoSave =
      !nextCfg.enabled ||
      Boolean((newBotToken.trim() || nextCfg.has_bot_token) && (nextCfg.chat_id ?? '').trim());
    if (!canAutoSave) {
      setInlineFeedback('请先填写 Bot Token 与 Chat ID，再点击「保存配置」启用推送');
      return;
    }
    setErrorState(null);
    setNotice(null);
    try {
      await saveMutation.mutateAsync({
        ...nextCfg,
        ...(newBotToken.trim() ? { bot_token: newBotToken.trim() } : {}),
      });
      if (newBotToken.trim()) {
        setNewBotToken('');
      }
      setDraft(null);
      setInlineFeedback(`✓ ${label}已保存并立即生效`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSave = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    const tok = newBotToken.trim();
    const chatId = (cfg.chat_id ?? '').trim();
    const shouldAutoEnable = !cfg.has_bot_token && !cfg.enabled && Boolean(tok && chatId);
    const payload: NotifyTelegramConfig & { bot_token?: string } = {
      ...cfg,
      enabled: shouldAutoEnable ? true : cfg.enabled,
      ...(tok ? { bot_token: tok } : {}),
    };
    try {
      await saveMutation.mutateAsync(payload);
      setNewBotToken('');
      setDraft(null);
      setInlineFeedback('✓ 配置已保存');
      setNotice(
        shouldAutoEnable
          ? 'Telegram Bot 配置已保存，并已自动开启推送总开关'
          : payload.enabled
            ? 'Telegram Bot 通知配置已保存并生效'
            : '配置已保存（注意：当前推送总开关仍为关闭状态，开启后才会发送告警）',
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleTest = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    const tok = newBotToken.trim();
    const chatId = (cfg.chat_id ?? '').trim();
    const threadId = (cfg.message_thread_id ?? '').trim();
    const apiBase = (cfg.api_base_url ?? '').trim();
    try {
      const res = await testMutation.mutateAsync({
        ...(tok ? { bot_token: tok } : {}),
        ...(chatId ? { chat_id: chatId } : {}),
        ...(threadId ? { message_thread_id: threadId } : {}),
        ...(apiBase ? { api_base_url: apiBase } : {}),
      });
      setInlineFeedback('✓ 测试消息已发送');
      setNotice(
        cfg.enabled
          ? res.message || '测试消息已发送至 Telegram 会话'
          : `${res.message || '测试消息已发送至 Telegram 会话'}（提示：当前推送总开关未开启，实际告警仍需开启总开关才会推送）`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleAddNodeSilence = async () => {
    if (!effectiveSilenceNodeUUID) return;
    setErrorState(null);
    setNotice(null);
    try {
      const created = await upsertSilenceMutation.mutateAsync({
        node_uuid: effectiveSilenceNodeUUID,
        scope: silenceScope,
        duration: silenceDuration,
        reason: '面板手动设置',
      });
      setNotice(
        `已为节点「${created.node_name}」开启${created.scope === 'latency' ? '延迟告警' : '全部告警'}静默`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRemoveNodeSilence = async (node_uuid: string, scope: 'all' | 'latency', name: string) => {
    setErrorState(null);
    setNotice(null);
    try {
      await deleteSilenceMutation.mutateAsync({ node_uuid, scope });
      setNotice(`已取消节点「${name}」的${scope === 'latency' ? '延迟告警' : '全部告警'}静默`);
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'config', label: 'Telegram 通知配置' },
          { key: 'history', label: `最近告警记录 (${alertEvents.length})` },
        ]}
        active={tab}
        onChange={setTab}
        right={
          <div className="flex items-center gap-2.5">
            <Pill variant={cfg.enabled ? 'success' : 'warning'}>
              {cfg.enabled ? '推送已启用' : '总开关未启用'}
            </Pill>
            <div className="flex items-center gap-2 pl-2 border-l border-border">
              <span className="text-xs font-medium text-foreground whitespace-nowrap">
                推送总开关
              </span>
              <Switch
                checked={cfg.enabled}
                disabled={saveMutation.isPending}
                onChange={(next) =>
                  void applyAndPersistRulePatch(
                    { enabled: next },
                    next ? '推送总开关（已启用）' : '推送总开关（已关闭）',
                  )
                }
                ariaLabel="启用 Telegram 通知总开关"
              />
            </div>
          </div>
        }
      />

      {/* Unmissable disabled warning banner */}
      {!cfg.enabled && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl bg-amber-500/8 border border-amber-500/25 px-4 py-3">
          <div className="flex items-start sm:items-center gap-2.5 text-xs text-amber-800 dark:text-amber-200 min-w-0">
            <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5 sm:mt-0" />
            <span className="leading-relaxed">
              {hasCredentials
                ? '已检测到 Bot Token 与 Chat ID，但「推送总开关」处于关闭状态——所有离线、登录与回程告警均不会发送到 Telegram。'
                : '尚未配置 Telegram Bot，填写 Bot Token 与 Chat ID 并保存后将自动启用实时推送。'}
            </span>
          </div>
          {hasCredentials && (
            <Button
              size="sm"
              className="shrink-0 w-full sm:w-auto"
              disabled={saveMutation.isPending}
              onClick={() =>
                void applyAndPersistRulePatch({ enabled: true }, '推送总开关（已启用）')
              }
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              <span>立即启用推送</span>
            </Button>
          )}
        </div>
      )}

      <FeedbackBanner
        error={errorState || cfgQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Balanced 2-Row Configuration Layout */}
      {tab === 'config' && (
        <div className="space-y-4">
          {/* Row 1: Bot Credentials (Left 5) + 4 Core Event Rules (Right 7), equal height */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
            {/* Left 5 Cols: Bot Credentials */}
            <Card className="xl:col-span-5 flex flex-col overflow-hidden">
              <div className="px-4 py-3.5 border-b border-border flex items-center justify-between gap-2">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="w-8 h-8 rounded-lg pill-primary inline-flex items-center justify-center shrink-0">
                    <Bot className="h-4 w-4" />
                  </span>
                  <div className="min-w-0">
                    <div className="font-semibold text-foreground truncate">Bot 凭证与会话目标</div>
                    <div className="text-[11px] text-muted-foreground">
                      Token 经 AES-256-GCM 加密存库 · 失败自动重试 3 次
                    </div>
                  </div>
                </div>
                {hasUnsavedChanges && (
                  <Pill variant="warning" className="shrink-0">
                    未保存
                  </Pill>
                )}
              </div>

              <div className="p-4 space-y-3.5 flex-1">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <Label className="text-foreground">Bot Token</Label>
                    {cfg.has_bot_token ? (
                      <span className="text-[11px] text-emerald-600 dark:text-emerald-400 font-mono">
                        已配置 {cfg.bot_token_masked || '***'}
                      </span>
                    ) : (
                      <span className="text-[11px] text-muted-foreground">通过 @BotFather 获取</span>
                    )}
                  </div>
                  <SecretInput
                    value={newBotToken}
                    onChange={(e) => setNewBotToken(e.target.value)}
                    placeholder={
                      cfg.has_bot_token ? '留空保持当前加密 Token 不变' : '123456789:AAH...'
                    }
                    className="font-mono"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <Label className="text-foreground">Chat ID *</Label>
                    <Input
                      type="text"
                      value={cfg.chat_id ?? ''}
                      onChange={(e) => updateCfg({ chat_id: e.target.value })}
                      placeholder="个人或群组数字 ID"
                      className="font-mono tabular-nums"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label className="text-foreground">话题 Thread ID（选填）</Label>
                    <Input
                      type="text"
                      value={cfg.message_thread_id ?? ''}
                      onChange={(e) => updateCfg({ message_thread_id: e.target.value })}
                      placeholder="留空发主会话"
                      className="font-mono tabular-nums"
                    />
                  </div>
                </div>

                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => setShowAdvancedApi((prev) => !prev)}
                    className="inline-flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground hover:text-foreground transition-colors"
                  >
                    <SlidersHorizontal className="h-3 w-3" />
                    <span>
                      {showAdvancedApi || isCustomApi
                        ? '自定义 API 反代端点'
                        : '高级设置：自定义 Telegram API 反代端点'}
                    </span>
                    {isCustomApi && (
                      <Pill variant="primary" className="text-[10px]">
                        已自定义
                      </Pill>
                    )}
                  </button>
                  {(showAdvancedApi || isCustomApi) && (
                    <div className="mt-2 space-y-1.5">
                      <Input
                        type="text"
                        value={cfg.api_base_url ?? ''}
                        onChange={(e) => updateCfg({ api_base_url: e.target.value })}
                        placeholder="https://api.telegram.org"
                        className="font-mono"
                      />
                      <div className="text-[11px] text-muted-foreground">
                        主控服务器无法直连 Telegram 官方 API 时，可填自建 HTTPS 反代地址
                      </div>
                    </div>
                  )}
                </div>

                <div className="pt-2 border-t border-border/60 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-medium text-foreground">TG 消息快捷静默按钮</div>
                    <div className="text-[11px] text-muted-foreground leading-relaxed">
                      在节点告警下方附带「静默 1h / 6h / 24h / 仅静默延迟」按钮（30s 长轮询自动响应）
                    </div>
                  </div>
                  <Switch
                    checked={inlineActionsEnabled}
                    disabled={saveMutation.isPending}
                    onChange={(next) =>
                      void applyAndPersistRulePatch(
                        { enable_inline_actions: next },
                        next ? 'TG 快捷静默按钮（已开启）' : 'TG 快捷静默按钮（已关闭）',
                      )
                    }
                    ariaLabel="开启 Telegram 消息下方快捷静默按钮"
                  />
                </div>
              </div>

              <div className="px-4 py-3 bg-muted/25 border-t border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5 mt-auto">
                <div className="min-h-[18px] flex items-center min-w-0">
                  {inlineFeedback ? (
                    <span className="text-[11px] text-[var(--success)] font-medium truncate">
                      {inlineFeedback}
                    </span>
                  ) : (
                    <span className="text-[11px] text-muted-foreground">
                      保存前可直接发送测试消息验证
                    </span>
                  )}
                </div>
                <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 shrink-0">
                  <Button
                    variant="outline"
                    size="sm"
                    className="w-full sm:w-auto"
                    disabled={testMutation.isPending || !hasCredentials}
                    onClick={() => void handleTest()}
                  >
                    <Send className="h-3.5 w-3.5" />
                    <span>{testMutation.isPending ? '发送中...' : '发送测试'}</span>
                  </Button>
                  <Button
                    size="sm"
                    className="w-full sm:w-auto"
                    disabled={saveMutation.isPending}
                    onClick={() => void handleSave()}
                  >
                    <Check className="h-3.5 w-3.5" />
                    <span>{saveMutation.isPending ? '保存中...' : '保存配置'}</span>
                  </Button>
                </div>
              </div>
            </Card>

            {/* Right 7 Cols: 4 Core Event Rules */}
            <Card className="xl:col-span-7 flex flex-col overflow-hidden">
              <div className="px-4 py-3.5 border-b border-border flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-foreground">推送事件规则</div>
                  <div className="text-[11px] text-muted-foreground mt-0.5">
                    开关变更即时自动保存；点击任意卡片可在下方预览对应 Telegram 消息模板
                  </div>
                </div>
                <Pill variant="primary">{enabledEventsCount} / 4 已开启</Pill>
              </div>

              <div className="p-3.5 sm:p-4 grid grid-cols-1 sm:grid-cols-2 gap-3 flex-1">
                {EVENT_META.map((ev) => {
                  const Icon = ev.icon;
                  const active = cfg[ev.field];
                  const selected = previewKey === ev.key;
                  return (
                    <div
                      key={ev.key}
                      onClick={() => setPreviewKey(ev.key)}
                      className={`group rounded-xl border p-3.5 transition-all cursor-pointer flex flex-col justify-between gap-3 ${
                        selected
                          ? 'border-primary/60 bg-primary/[0.04] ring-1 ring-primary/20'
                          : 'border-border bg-card hover:border-foreground/20 hover:bg-muted/30'
                      }`}
                    >
                      <div className="space-y-2">
                        <div className="flex items-start justify-between gap-2.5">
                          <div className="flex items-start gap-2.5 min-w-0">
                            <span
                              className={`w-8 h-8 rounded-lg inline-flex items-center justify-center shrink-0 ${ev.accentClass}`}
                            >
                              <Icon className="h-4 w-4" />
                            </span>
                            <div className="min-w-0 space-y-1">
                              <div className="font-semibold text-foreground leading-snug">
                                {ev.title}
                              </div>
                              <Pill variant="muted" className="text-[10px]">
                                {ev.badge}
                              </Pill>
                            </div>
                          </div>
                          <div className="shrink-0 pt-0.5" onClick={(e) => e.stopPropagation()}>
                            <Switch
                              checked={active}
                              disabled={saveMutation.isPending}
                              onChange={(next) =>
                                void applyAndPersistRulePatch({ [ev.field]: next }, ev.title)
                              }
                              ariaLabel={ev.title}
                            />
                          </div>
                        </div>
                        <div className="text-[11px] text-muted-foreground leading-relaxed">
                          {ev.desc}
                        </div>
                      </div>

                      <div className="pt-2 border-t border-border/60 flex items-center justify-between gap-2 text-[11px]">
                        <span
                          className={`inline-flex items-center gap-1.5 font-medium ${
                            active
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-muted-foreground'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              active ? 'bg-emerald-500' : 'bg-muted-foreground/40'
                            }`}
                          />
                          {active ? '已开启' : '已暂停'}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 transition-colors ${
                            selected
                              ? 'text-primary font-medium'
                              : 'text-muted-foreground group-hover:text-foreground'
                          }`}
                        >
                          <Eye className="h-3 w-3" />
                          <span>{selected ? '预览中' : '预览消息'}</span>
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </Card>
          </div>

          {/* Row 2: Global Silence Control (Left 5) + Telegram Live Message Preview (Right 7), equal height */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
            {/* Left 5 Cols: 5-Tier Silence Control */}
            <Card className="xl:col-span-5 p-4 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span
                      className={`w-8 h-8 rounded-lg inline-flex items-center justify-center shrink-0 ${
                        cfg.silence_mode === 'off'
                          ? 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400'
                          : 'bg-amber-500/12 text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      {cfg.silence_mode === 'off' ? (
                        <BellRing className="h-4 w-4" />
                      ) : (
                        <BellOff className="h-4 w-4" />
                      )}
                    </span>
                    <div className="min-w-0">
                      <div className="font-semibold text-foreground">全局静默窗口</div>
                      <div className="text-[11px] text-muted-foreground">
                        临时屏蔽异常告警，防止维护期间刷屏
                      </div>
                    </div>
                  </div>
                  <Pill
                    variant={cfg.silence_mode === 'off' ? 'muted' : 'warning'}
                    className="shrink-0"
                  >
                    {cfg.silence_mode === 'off' ? '未静默' : currentSilenceLabel}
                  </Pill>
                </div>

                <SegmentedTabs
                  value={cfg.silence_mode}
                  onValueChange={(nextMode) => {
                    const found = SILENCE_TIERS.find((t) => t.mode === nextMode);
                    void applyAndPersistRulePatch(
                      { silence_mode: nextMode },
                      `静默模式（${found?.label ?? nextMode}）`,
                    );
                  }}
                  className="w-full"
                  listClassName="grid grid-cols-5 w-full"
                  triggerClassName="px-1.5 sm:px-2 text-[11px] sm:text-xs"
                  tabs={SILENCE_TIERS.map((tier) => ({ key: tier.mode, label: tier.label }))}
                />
              </div>

              <div className="rounded-xl bg-muted/40 border border-border/70 px-3.5 py-3 space-y-1.5 text-[11px] text-muted-foreground leading-relaxed">
                <div className="font-medium text-foreground">静默放行策略</div>
                <div>
                  {cfg.silence_mode === 'off'
                    ? '当前未开启静默，所有已启用的告警与恢复通知均正常推送。'
                    : cfg.silence_mode === 'forever'
                      ? '当前处于永久静默状态：普通异常告警已屏蔽，仅放行管理员登录安全与故障恢复通知。'
                      : cfg.silence_until
                        ? `静默生效至 ${formatDateTime(cfg.silence_until)}（到期后自动恢复）；静默期间仍强制放行登录安全与故障恢复通知。`
                        : '静默生效中，仅放行管理员登录安全与故障恢复通知。'}
                </div>
              </div>
            </Card>

            {/* Right 7 Cols: Live Telegram Message Preview */}
            <Card className="xl:col-span-7 flex flex-col overflow-hidden">
              <div className="px-4 py-3 border-b border-border flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <MessageSquare className="h-4 w-4 text-muted-foreground shrink-0" />
                  <span className="font-semibold text-foreground">Telegram 推送消息预览</span>
                </div>
                <div className="flex flex-wrap gap-1">
                  {EVENT_META.map((ev) => (
                    <Button
                      key={ev.key}
                      variant={previewKey === ev.key ? 'secondary' : 'ghost'}
                      size="xs"
                      onClick={() => setPreviewKey(ev.key)}
                    >
                      {ev.title}
                    </Button>
                  ))}
                </div>
              </div>

              <div className="p-4 flex-1 flex flex-col justify-center">
                <div className="rounded-2xl bg-muted/35 border border-border/80 p-3.5 sm:p-4">
                  <div className="flex items-start gap-2.5">
                    <div className="w-8 h-8 rounded-full bg-primary/15 text-primary inline-flex items-center justify-center shrink-0 mt-0.5">
                      <Bot className="h-4 w-4" />
                    </div>
                    <div className="min-w-0 flex-1 rounded-2xl rounded-tl-sm bg-card border border-border shadow-xs p-3.5 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-foreground text-xs">Lite-Plus Bot</span>
                        <Pill variant="primary" className="text-[10px]">
                          {activePreview.previewTag}
                        </Pill>
                      </div>
                      <pre className="font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-words text-foreground">
                        {previewQuery.isLoading
                          ? '正在渲染真实推送文案...'
                          : previewQuery.error
                            ? '无法获取服务端预览文案，请稍后重试'
                            : previewQuery.data?.text || '暂无预览文案'}
                      </pre>
                      {inlineActionsEnabled && previewKey !== 'login' && (
                        <div className="pt-2 border-t border-border/60 space-y-1.5">
                          <div className="grid grid-cols-3 gap-1.5">
                            {['🔕 静默此节点 1h', '🔕 6h', '🔕 24h'].map((label) => (
                              <div
                                key={label}
                                className="rounded-lg bg-muted/65 border border-border/80 px-2 py-1 text-center text-[10px] font-medium text-foreground/90"
                              >
                                {label}
                              </div>
                            ))}
                          </div>
                          {previewKey === 'return_route' && (
                            <div className="grid grid-cols-2 gap-1.5">
                              {['🔇 仅静默延迟 24h', '🚫 永久静默延迟'].map((label) => (
                                <div
                                  key={label}
                                  className="rounded-lg bg-muted/65 border border-border/80 px-2 py-1 text-center text-[10px] font-medium text-foreground/90"
                                >
                                  {label}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </Card>
          </div>

          {/* Row 3: Per-Node Targeted Silence Rules (Synced with Telegram Inline Buttons) */}
          <Card className="overflow-hidden">
            <div className="px-4 py-3.5 border-b border-border flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="w-8 h-8 rounded-lg bg-amber-500/12 text-amber-600 dark:text-amber-400 inline-flex items-center justify-center shrink-0">
                  <BellOff className="h-4 w-4" />
                </span>
                <div className="min-w-0">
                  <div className="font-semibold text-foreground flex items-center gap-2">
                    <span>单节点定向静默</span>
                    <Pill variant={nodeSilences.length > 0 ? 'warning' : 'muted'}>
                      {nodeSilences.length} 条生效中
                    </Pill>
                  </div>
                  <div className="text-[11px] text-muted-foreground mt-0.5">
                    支持在面板或直接在 Telegram 告警消息下方点击按钮静默单个节点（可仅静默延迟抖动，保留离线/回程切线提醒）
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <div className="w-[155px]">
                  <AppSelect
                    value={effectiveSilenceNodeUUID}
                    onValueChange={setSilenceNodeUUID}
                    ariaLabel="选择静默节点"
                    options={
                      servers.length > 0
                        ? servers.map((s) => ({ value: s.uuid, label: s.name }))
                        : [{ value: '', label: '暂无可用节点' }]
                    }
                  />
                </div>
                <div className="w-[135px]">
                  <AppSelect
                    value={silenceScope}
                    onValueChange={(v) => setSilenceScope(v === 'all' ? 'all' : 'latency')}
                    ariaLabel="选择静默范围"
                    options={[
                      { value: 'latency', label: '仅静默延迟告警' },
                      { value: 'all', label: '静默全部告警' },
                    ]}
                  />
                </div>
                <div className="w-[100px]">
                  <AppSelect
                    value={silenceDuration}
                    onValueChange={(v) =>
                      setSilenceDuration(
                        v as '1h' | '6h' | '24h' | '3d' | '7d' | 'forever',
                      )
                    }
                    ariaLabel="选择静默时长"
                    options={[
                      { value: '1h', label: '1 小时' },
                      { value: '6h', label: '6 小时' },
                      { value: '24h', label: '24 小时' },
                      { value: '3d', label: '3 天' },
                      { value: '7d', label: '7 天' },
                      { value: 'forever', label: '永久静默' },
                    ]}
                  />
                </div>
                <Button
                  size="sm"
                  disabled={!effectiveSilenceNodeUUID || upsertSilenceMutation.isPending}
                  onClick={() => void handleAddNodeSilence()}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{upsertSilenceMutation.isPending ? '保存中...' : '添加静默'}</span>
                </Button>
              </div>
            </div>

            {nodeSilences.length === 0 ? (
              <div className="px-4 py-6 text-center text-muted-foreground">
                当前没有单节点静默规则，所有在线节点均正常推送告警；收到 TG 告警时也可直接点消息下方按钮一键静默。
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>节点</TableHead>
                      <TableHead>静默范围</TableHead>
                      <TableHead>到期时间</TableHead>
                      <TableHead>来源</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {nodeSilences.map((item) => (
                      <TableRow key={`${item.node_uuid}:${item.scope}`}>
                        <TableCell className="font-medium text-foreground">
                          {item.node_name || serverNameMap.get(item.node_uuid) || item.node_uuid}
                        </TableCell>
                        <TableCell>
                          <Pill variant={item.scope === 'latency' ? 'primary' : 'warning'}>
                            {item.scope === 'latency' ? '仅静默延迟告警' : '静默全部告警'}
                          </Pill>
                        </TableCell>
                        <TableCell className="font-mono text-[11px] tabular-nums text-muted-foreground">
                          {item.until_at ? formatDateTime(item.until_at) : '永久静默（需手动解除）'}
                        </TableCell>
                        <TableCell>
                          <Pill variant="muted">
                            {item.created_by === 'telegram' ? 'Telegram 按钮' : '面板设置'}
                          </Pill>
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            variant="ghost"
                            size="xs"
                            disabled={deleteSilenceMutation.isPending}
                            onClick={() =>
                              void handleRemoveNodeSilence(
                                item.node_uuid,
                                item.scope,
                                item.node_name || item.node_uuid,
                              )
                            }
                          >
                            <Trash2 className="h-3.5 w-3.5 text-destructive" />
                            <span>取消静默</span>
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 2: Full-Width Alert History View */}
      {tab === 'history' && (
        <div className="space-y-3">
          {/* Toolbar */}
          <Card className="p-3 sm:p-3.5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="flex flex-wrap items-center gap-2 flex-1">
                <div className="relative flex-1 min-w-[180px] sm:max-w-[260px]">
                  <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <Input
                    value={historySearch}
                    onChange={(e) => setHistorySearch(e.target.value)}
                    placeholder="搜索节点 / 标题 / 详情..."
                    className="pl-8"
                  />
                </div>
                <div className="w-[130px]">
                  <AppSelect
                    value={historyKind}
                    onValueChange={setHistoryKind}
                    ariaLabel="按事件类型筛选"
                    options={[
                      { value: 'all', label: '全部类型' },
                      { value: 'offline', label: '节点离线' },
                      { value: 'login', label: '登录安全' },
                      { value: 'return_route', label: '线路/延迟' },
                      { value: 'latency', label: '延迟告警' },
                      { value: 'renewal', label: '续费/日报' },
                      { value: 'traffic', label: '流量报表' },
                    ]}
                  />
                </div>
                <div className="w-[115px]">
                  <AppSelect
                    value={historySeverity}
                    onValueChange={setHistorySeverity}
                    ariaLabel="按告警级别筛选"
                    options={[
                      { value: 'all', label: '全部级别' },
                      { value: 'critical', label: '严重' },
                      { value: 'warning', label: '告警' },
                      { value: 'recovery', label: '恢复' },
                      { value: 'info', label: '通知' },
                    ]}
                  />
                </div>
              </div>

              <div className="flex items-center justify-between sm:justify-end gap-2 shrink-0">
                <span className="text-[11px] text-muted-foreground tabular-nums">
                  共 {filteredEvents.length} 条记录
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={alertEventsQuery.isFetching}
                  onClick={() => void alertEventsQuery.refetch()}
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${alertEventsQuery.isFetching ? 'animate-spin' : ''}`}
                  />
                  <span>刷新</span>
                </Button>
              </div>
            </div>
          </Card>

          {alertEventsQuery.isLoading ? (
            <LoadingBar text="正在加载最近告警记录..." />
          ) : filteredEvents.length === 0 ? (
            <EmptyState
              title="暂无匹配的告警记录"
              description={
                alertEvents.length > 0
                  ? '请调整上方类型、级别或关键字筛选条件'
                  : '系统尚未产生离线、登录或线路波动告警记录'
              }
            />
          ) : (
            <>
              {/* Desktop Full-Width Table */}
              <Card className="hidden md:block overflow-hidden">
                <Table className="min-w-[780px]">
                  <TableHeader>
                    <TableRow>
                      <TableHead className="px-4 w-[155px]">触发时间</TableHead>
                      <TableHead className="px-3 w-[80px]">级别</TableHead>
                      <TableHead className="px-3 w-[105px]">事件类型</TableHead>
                      <TableHead className="px-3 w-[120px]">关联节点</TableHead>
                      <TableHead className="px-4">标题与详情</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredEvents.map((ev) => {
                      const nodeName = ev.node_uuid
                        ? serverNameMap.get(ev.node_uuid) || ev.node_uuid.slice(0, 8)
                        : '—';
                      return (
                        <TableRow key={ev.id}>
                          <TableCell className="px-4 tabular-nums text-muted-foreground whitespace-nowrap align-top">
                            {formatDateTime(ev.created_at)}
                          </TableCell>
                          <TableCell className="px-3 whitespace-nowrap align-top">
                            <Pill variant={severityPillVariant(ev.severity)}>
                              {severityLabel(ev.severity)}
                            </Pill>
                          </TableCell>
                          <TableCell className="px-3 whitespace-nowrap align-top">
                            <Pill variant="muted">{ALERT_KIND_LABELS[ev.kind] || ev.kind}</Pill>
                          </TableCell>
                          <TableCell className="px-3 font-mono whitespace-nowrap align-top">
                            {nodeName}
                          </TableCell>
                          <TableCell className="px-4 align-top">
                            <div className="font-semibold text-foreground">{ev.title}</div>
                            {ev.body && (
                              <div className="text-[11px] text-muted-foreground mt-0.5 whitespace-pre-line leading-relaxed break-words">
                                {ev.body}
                              </div>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </Card>

              {/* Mobile Full-Width Cards */}
              <div className="md:hidden space-y-2.5">
                {filteredEvents.map((ev) => {
                  const nodeName = ev.node_uuid
                    ? serverNameMap.get(ev.node_uuid) || ev.node_uuid.slice(0, 8)
                    : null;
                  return (
                    <Card key={ev.id} className="p-3.5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Pill variant={severityPillVariant(ev.severity)}>
                            {severityLabel(ev.severity)}
                          </Pill>
                          <Pill variant="muted">{ALERT_KIND_LABELS[ev.kind] || ev.kind}</Pill>
                          {nodeName && (
                            <span className="font-mono text-[11px] font-medium text-foreground">
                              {nodeName}
                            </span>
                          )}
                        </div>
                        <span className="text-[10px] text-muted-foreground tabular-nums">
                          {formatDateTime(ev.created_at)}
                        </span>
                      </div>
                      <div className="font-semibold text-foreground">{ev.title}</div>
                      {ev.body && (
                        <div className="text-[11px] text-muted-foreground whitespace-pre-line leading-relaxed break-words">
                          {ev.body}
                        </div>
                      )}
                    </Card>
                  );
                })}
              </div>
            </>
          )}
        </div>
      )}
    </section>
  );
}
