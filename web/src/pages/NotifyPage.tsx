import {
  AlertTriangle,
  BellOff,
  BellRing,
  Bot,
  CalendarClock,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  GitCompareArrows,
  RefreshCw,
  Send,
  ServerOff,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input, Label } from '@/components/ui/input';
import { SegmentedTabs } from '@/components/ui/tabs';
import {
  useAlertEvents,
  useNotifyConfig,
  useSaveNotifyConfigMutation,
  useServers,
  useTelegramPreview,
  useTestTelegramNotifyMutation,
} from '../api/endpoints';
import type { NotifyTelegramConfig } from '../api/types';
import { FeedbackBanner } from '../components/ui/Feedback';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { formatDateTime } from '../lib/format';

type EventKey = 'login' | 'node_online_offline' | 'renewal_expiry' | 'return_route';
type InspectorTab = 'preview' | 'history';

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

function severityPillVariant(severity: string): 'error' | 'warning' | 'success' | 'primary' | 'muted' {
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
  const alertEventsQuery = useAlertEvents(20);
  const saveMutation = useSaveNotifyConfigMutation();
  const testMutation = useTestTelegramNotifyMutation();

  const [draft, setDraft] = useState<NotifyTelegramConfig | null>(null);
  const [newBotToken, setNewBotToken] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [showAdvancedApi, setShowAdvancedApi] = useState(false);
  const [previewKey, setPreviewKey] = useState<EventKey>('node_online_offline');
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('preview');
  const previewQuery = useTelegramPreview(previewKey);
  const [inlineFeedback, setInlineFeedback] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const cfg = draft ?? cfgQuery.data ?? DEFAULT_CFG;
  const activePreview = EVENT_META.find((e) => e.key === previewKey) ?? EVENT_META[1]!;
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);
  const alertEvents = useMemo(() => alertEventsQuery.data ?? [], [alertEventsQuery.data]);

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
    // Auto-enable channel on first-time credential setup so users never leave enabled=false accidentally.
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

  return (
    <section className="space-y-4 text-xs">
      {/* Top Status Hero Card */}
      <Card className="p-4 sm:p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-start gap-3 min-w-0">
            <div
              className={`w-10 h-10 rounded-xl inline-flex items-center justify-center shrink-0 border ${
                cfg.enabled
                  ? 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 border-emerald-500/25'
                  : 'bg-amber-500/12 text-amber-600 dark:text-amber-400 border-amber-500/25'
              }`}
            >
              {cfg.enabled ? <BellRing className="h-5 w-5" /> : <BellOff className="h-5 w-5" />}
            </div>
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm sm:text-base font-semibold tracking-tight text-foreground">
                  Telegram 通知中心
                </h2>
                <Pill variant={cfg.enabled ? 'success' : 'warning'}>
                  {cfg.enabled ? '推送已启用' : '总开关未启用'}
                </Pill>
                {cfg.silence_mode !== 'off' && (
                  <Pill variant="muted">
                    静默：{currentSilenceLabel}
                  </Pill>
                )}
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">
                统一管理 Bot 推送通道、4 类核心告警开关与全局静默窗口，支持实时消息预览与告警历史排查
              </p>
            </div>
          </div>

          {/* Right Status Metrics + Master Switch */}
          <div className="flex flex-wrap sm:flex-nowrap items-center justify-between lg:justify-end gap-3 pt-3 lg:pt-0 border-t lg:border-t-0 border-border">
            <div className="flex items-center gap-4 text-[11px]">
              <div>
                <div className="text-muted-foreground">已开启规则</div>
                <div className="font-semibold text-foreground tabular-nums mt-0.5">
                  {enabledEventsCount} / {EVENT_META.length} 项
                </div>
              </div>
              <div className="h-6 w-px bg-border" />
              <div>
                <div className="text-muted-foreground">目标 Chat ID</div>
                <div className="font-mono font-medium text-foreground mt-0.5 max-w-[140px] truncate">
                  {(cfg.chat_id ?? '').trim() || '未填写'}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2.5 pl-3 border-l border-border">
              <div className="text-right">
                <div className="font-medium text-foreground">推送总开关</div>
                <div className="text-[11px] text-muted-foreground">
                  {cfg.enabled ? '实时推送中' : '已暂停推送'}
                </div>
              </div>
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
        </div>

        {/* Unmissable disabled warning bar when credentials exist but master toggle is off */}
        {!cfg.enabled && (
          <div className="mt-4 pt-3.5 border-t border-border flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl bg-amber-500/8 border border-amber-500/25 px-3.5 py-2.5">
            <div className="flex items-start sm:items-center gap-2.5 text-xs text-amber-800 dark:text-amber-200 min-w-0">
              <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5 sm:mt-0" />
              <span className="leading-relaxed">
                {hasCredentials
                  ? '已检测到 Bot Token 与 Chat ID，但「推送总开关」处于关闭状态——所有离线、登录与回程告警均不会发送到 Telegram。'
                  : '请先在下方填写 Bot Token 和 Chat ID，保存后将自动启用 Telegram 实时推送。'}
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
      </Card>

      <FeedbackBanner
        error={errorState || cfgQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* Main 12-Col Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Left 5 Cols: Bot Channel Credentials + Silence Control */}
        <div className="xl:col-span-5 space-y-4">
          <Card className="overflow-hidden">
            <div className="px-4 py-3.5 border-b border-border flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="w-8 h-8 rounded-lg pill-primary inline-flex items-center justify-center shrink-0">
                  <Bot className="h-4 w-4" />
                </span>
                <div className="min-w-0">
                  <div className="font-semibold text-foreground truncate">Bot 凭证与会话目标</div>
                  <div className="text-[11px] text-muted-foreground">
                    Token 经 AES-256-GCM 加密存库 · 发送失败自动重试 3 次
                  </div>
                </div>
              </div>
              {hasUnsavedChanges && (
                <Pill variant="warning" className="shrink-0">
                  未保存
                </Pill>
              )}
            </div>

            <div className="p-4 space-y-3.5">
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
                <div className="relative">
                  <Input
                    type={showToken ? 'text' : 'password'}
                    value={newBotToken}
                    onChange={(e) => setNewBotToken(e.target.value)}
                    placeholder={
                      cfg.has_bot_token ? '留空保持当前加密 Token 不变' : '123456789:AAH...'
                    }
                    className="font-mono pr-9"
                  />
                  <button
                    type="button"
                    onClick={() => setShowToken((prev) => !prev)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors"
                    aria-label={showToken ? '隐藏 Bot Token' : '显示 Bot Token'}
                    title={showToken ? '隐藏' : '显示'}
                  >
                    {showToken ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-foreground">Chat ID *</Label>
                  <Input
                    type="text"
                    value={cfg.chat_id ?? ''}
                    onChange={(e) => updateCfg({ chat_id: e.target.value })}
                    placeholder="个人或群组 ID（如 8649167415）"
                    className="font-mono tabular-nums"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-foreground">话题 Thread ID（选填）</Label>
                  <Input
                    type="text"
                    value={cfg.message_thread_id ?? ''}
                    onChange={(e) => updateCfg({ message_thread_id: e.target.value })}
                    placeholder="超级群话题 ID，留空发主会话"
                    className="font-mono tabular-nums"
                  />
                </div>
              </div>

              {/* Optional API Proxy Endpoint */}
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
                      主控服务器无法直连 Telegram 官方 API 时，可填自建反代地址（需 HTTPS）
                    </div>
                  </div>
                )}
              </div>
            </div>

            <div className="px-4 py-3 bg-muted/25 border-t border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
              <div className="min-h-[18px] flex items-center">
                {inlineFeedback ? (
                  <span className="text-[11px] text-[var(--success)] font-medium">
                    {inlineFeedback}
                  </span>
                ) : (
                  <span className="text-[11px] text-muted-foreground">
                    测试消息支持在保存前直接验证当前输入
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

          {/* 5-Tier Silence Control */}
          <Card className="p-4 space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div className="space-y-0.5 min-w-0">
                <div className="font-semibold text-foreground flex items-center gap-1.5">
                  <BellOff className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                  <span>全局静默窗口</span>
                </div>
                <div className="text-[11px] text-muted-foreground">
                  仅抑制普通异常告警；登录安全通知与故障恢复通知永不静默
                </div>
              </div>
              <Pill variant={cfg.silence_mode === 'off' ? 'muted' : 'warning'} className="shrink-0">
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

            {cfg.silence_mode !== 'off' && (
              <div className="text-[11px] text-muted-foreground bg-muted/40 border border-border/70 rounded-lg px-3 py-2">
                {cfg.silence_mode === 'forever'
                  ? '当前处于永久静默状态，仅放行管理员登录与节点/线路恢复通知。'
                  : cfg.silence_until
                    ? `静默截止时间：${formatDateTime(cfg.silence_until)}（到期后自动恢复正常推送）`
                    : '静默策略已生效，到期后自动恢复。'}
              </div>
            )}
          </Card>
        </div>

        {/* Right 7 Cols: 4 Core Event Rules + Preview/History Inspector */}
        <div className="xl:col-span-7 space-y-4">
          {/* 4 Event Rules */}
          <Card className="overflow-hidden">
            <div className="px-4 py-3.5 border-b border-border flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="font-semibold text-foreground">推送事件规则</div>
                <div className="text-[11px] text-muted-foreground mt-0.5">
                  开关变更即时自动保存；点击卡片即可在下方预览对应 Telegram 消息模板
                </div>
              </div>
              <Pill variant="primary">{enabledEventsCount} / 4 已开启</Pill>
            </div>

            <div className="p-3.5 sm:p-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
              {EVENT_META.map((ev) => {
                const Icon = ev.icon;
                const active = cfg[ev.field];
                const selected = previewKey === ev.key && inspectorTab === 'preview';
                return (
                  <div
                    key={ev.key}
                    onClick={() => {
                      setPreviewKey(ev.key);
                      setInspectorTab('preview');
                    }}
                    className={`group rounded-xl border p-3.5 transition-all cursor-pointer flex flex-col justify-between gap-3 ${
                      selected
                        ? 'border-primary/60 bg-primary/[0.04] ring-1 ring-primary/20'
                        : 'border-border bg-card hover:border-foreground/20 hover:bg-muted/30'
                    }`}
                  >
                    <div className="space-y-2.5">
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
                        <div
                          className="shrink-0 pt-0.5"
                          onClick={(e) => e.stopPropagation()}
                        >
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
                          active ? 'text-emerald-600 dark:text-emerald-400' : 'text-muted-foreground'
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

          {/* Live Preview & Recent Alert History Inspector */}
          <Card className="overflow-hidden">
            <div className="px-4 py-3 border-b border-border flex flex-wrap items-center justify-between gap-2.5">
              <SegmentedTabs
                value={inspectorTab}
                onValueChange={setInspectorTab}
                tabs={[
                  { key: 'preview', label: '消息格式预览' },
                  { key: 'history', label: `最近告警记录 (${alertEvents.length})` },
                ]}
              />

              {inspectorTab === 'preview' ? (
                <Pill variant="primary" className="text-[10px]">
                  {activePreview.previewTag}
                </Pill>
              ) : (
                <Button
                  variant="outline"
                  size="xs"
                  disabled={alertEventsQuery.isFetching}
                  onClick={() => void alertEventsQuery.refetch()}
                >
                  <RefreshCw
                    className={`h-3 w-3 ${alertEventsQuery.isFetching ? 'animate-spin' : ''}`}
                  />
                  <span>刷新</span>
                </Button>
              )}
            </div>

            {inspectorTab === 'preview' ? (
              <div className="p-4 space-y-3">
                <div className="flex flex-wrap gap-1.5">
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

                {/* Telegram-like Message Bubble */}
                <div className="rounded-2xl bg-muted/35 border border-border/80 p-3.5 sm:p-4">
                  <div className="flex items-start gap-2.5">
                    <div className="w-8 h-8 rounded-full bg-primary/15 text-primary inline-flex items-center justify-center shrink-0 mt-0.5">
                      <Bot className="h-4 w-4" />
                    </div>
                    <div className="min-w-0 flex-1 rounded-2xl rounded-tl-sm bg-card border border-border shadow-xs p-3.5 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-foreground text-xs">Lite-Plus Bot</span>
                        <span className="text-[10px] text-muted-foreground font-mono">
                          {activePreview.previewTag}
                        </span>
                      </div>
                      <pre className="font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-words text-foreground">
                        {previewQuery.isLoading
                          ? '正在渲染真实推送文案...'
                          : previewQuery.error
                            ? '无法获取服务端预览文案，请稍后重试'
                            : previewQuery.data?.text || '暂无预览文案'}
                      </pre>
                    </div>
                  </div>
                </div>
              </div>
            ) : (
              <div className="p-3.5 sm:p-4 space-y-2.5">
                {!cfg.enabled && alertEvents.length > 0 && (
                  <div className="rounded-lg bg-amber-500/8 border border-amber-500/25 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-200">
                    提示：以下事件已由面板触发并入库，但当前推送总开关处于关闭状态，因此不会转发到 Telegram。
                  </div>
                )}

                {alertEventsQuery.isLoading ? (
                  <div className="py-8 text-center text-muted-foreground">正在加载告警记录...</div>
                ) : alertEvents.length === 0 ? (
                  <div className="py-8 text-center text-muted-foreground">暂无最近告警记录</div>
                ) : (
                  <div className="space-y-2 max-h-[360px] overflow-y-auto pr-1">
                    {alertEvents.map((ev) => {
                      const nodeName = ev.node_uuid
                        ? serverNameMap.get(ev.node_uuid) || ev.node_uuid.slice(0, 8)
                        : null;
                      return (
                        <div
                          key={ev.id}
                          className="rounded-xl border border-border bg-muted/20 p-3 space-y-1.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                              <Pill variant={severityPillVariant(ev.severity)}>
                                {severityLabel(ev.severity)}
                              </Pill>
                              <Pill variant="muted">
                                {ALERT_KIND_LABELS[ev.kind] || ev.kind}
                              </Pill>
                              {nodeName && (
                                <span className="font-mono text-[11px] font-medium text-foreground">
                                  {nodeName}
                                </span>
                              )}
                              <span className="font-semibold text-foreground truncate">
                                {ev.title}
                              </span>
                            </div>
                            <span className="text-[10px] text-muted-foreground tabular-nums shrink-0">
                              {formatDateTime(ev.created_at)}
                            </span>
                          </div>
                          {ev.body && (
                            <div className="text-[11px] text-muted-foreground whitespace-pre-line leading-relaxed break-words">
                              {ev.body}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </Card>
        </div>
      </div>
    </section>
  );
}
