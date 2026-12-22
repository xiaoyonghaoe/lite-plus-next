import { Bell, Check, Eye, MessageSquare, Send } from 'lucide-react';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input, Label } from '@/components/ui/input';
import { SegmentedTabs } from '@/components/ui/tabs';
import {
  useNotifyConfig,
  useSaveNotifyConfigMutation,
  useTelegramPreview,
  useTestTelegramNotifyMutation,
} from '../api/endpoints';
import type { NotifyTelegramConfig } from '../api/types';
import { FeedbackBanner } from '../components/ui/Feedback';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';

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
}> = [
  {
    key: 'login',
    field: 'event_login',
    title: '① 管理员登录安全通知',
    previewTag: '管理员登录通知',
    desc: '登录成功或触发 3 分钟 5 次失败锁定时即时推送（永不受全局静默拦截）',
    badge: '安全必达',
  },
  {
    key: 'node_online_offline',
    field: 'event_node_online_offline',
    title: '② 机器上线 / 下线通知',
    previewTag: '机器上线 / 下线',
    desc: '按 180s 宽限防抖；确认离线发 🔴，恢复上线发 🟢 并附精确离线时长（恢复永不静默）',
    badge: '180s 防抖',
  },
  {
    key: 'renewal_expiry',
    field: 'event_renewal_expiry',
    title: '③ 续费与到期提醒',
    previewTag: '续费与到期提醒',
    desc: '每日 09:00 CST 汇总推送 7 天内即将到期服务器（⏳）及自动续费完成通知（🔄）',
    badge: '每日 09:00',
  },
  {
    key: 'return_route',
    field: 'event_return_route',
    title: '④ 回程切线与线路恢复（定时探测 · 相同异常严格仅通知 1 次）',
    previewTag: '回程切线 / 恢复（仅通知 1 次）',
    desc: '每 180s 定时探测，连续 2 次偏离期望线路仅发 1 次切线告警，持续异常不刷屏，连续 3 次恢复再发 1 次',
    badge: 'Edge-Triggered',
  },
];

const SILENCE_TIERS: ReadonlyArray<{ mode: NotifyTelegramConfig['silence_mode']; label: string }> = [
  { mode: 'off', label: '关闭' },
  { mode: '24h', label: '24h' },
  { mode: '3d', label: '3天' },
  { mode: '7d', label: '7天' },
  { mode: 'forever', label: '永久' },
];

export function NotifyPage() {
  const cfgQuery = useNotifyConfig();
  const saveMutation = useSaveNotifyConfigMutation();
  const testMutation = useTestTelegramNotifyMutation();

  const [draft, setDraft] = useState<NotifyTelegramConfig | null>(null);
  const [newBotToken, setNewBotToken] = useState('');
  const [previewKey, setPreviewKey] = useState<EventKey>('return_route');
  const previewQuery = useTelegramPreview(previewKey);
  const [inlineFeedback, setInlineFeedback] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const cfg = draft ?? cfgQuery.data ?? DEFAULT_CFG;
  const activePreview = EVENT_META.find((e) => e.key === previewKey) ?? EVENT_META[3]!;

  const updateCfg = (patch: Partial<NotifyTelegramConfig>) => {
    setDraft({ ...cfg, ...patch });
  };

  const applyAndPersistRulePatch = async (patch: Partial<NotifyTelegramConfig>, label: string) => {
    const nextCfg: NotifyTelegramConfig = { ...cfg, ...patch };
    setDraft(nextCfg);
    // If channel can be persisted immediately (disabled, or has token+chat_id), persist right away so toggles never silently wait for left Save button.
    const canAutoSave =
      !nextCfg.enabled ||
      Boolean((newBotToken.trim() || nextCfg.bot_token_masked) && (nextCfg.chat_id ?? '').trim());
    if (!canAutoSave) {
      setInlineFeedback('已修改，填写 Bot Token 与 Chat ID 后点击左侧「保存配置」生效');
      return;
    }
    setErrorState(null);
    try {
      await saveMutation.mutateAsync({
        ...nextCfg,
        ...(newBotToken.trim() ? { bot_token: newBotToken.trim() } : {}),
      });
      setDraft(null);
      setInlineFeedback(`✓ ${label}已自动保存`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSave = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    try {
      await saveMutation.mutateAsync({
        ...cfg,
        ...(newBotToken.trim() ? { bot_token: newBotToken.trim() } : {}),
      });
      setNewBotToken('');
      setDraft(null);
      setInlineFeedback('✓ 配置已保存');
      setNotice('Telegram Bot 通知配置与 4 类事件规则已保存');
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
      setNotice(res.message || '测试消息已发送至 Telegram 会话');
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <Bell className="h-4 w-4 text-muted-foreground shrink-0" />
            <span>通知管理 · Telegram Bot 推送</span>
          </h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            首版聚焦 Telegram 单通道推送，覆盖登录、机器上线/下线、续费到期与回程切线/恢复（定时检测相同问题仅通知 1 次）
          </p>
        </div>
        <Pill variant="primary" className="gap-1 px-2.5 py-1 shrink-0">
          <Send className="h-3 w-3" />
          <span>Telegram 单通道</span>
        </Pill>
      </div>

      <FeedbackBanner
        error={errorState || cfgQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Left 5 Cols: Telegram Bot Channel Config + Silence */}
        <div className="lg:col-span-5 space-y-4">
          <Card className="p-4 space-y-3.5">
            <div className="flex items-center justify-between gap-3 pb-2.5 border-b border-border">
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="w-7 h-7 rounded-lg pill-primary inline-flex items-center justify-center shrink-0">
                  <Send className="h-3.5 w-3.5" />
                </span>
                <div className="min-w-0">
                  <div className="font-semibold truncate">Telegram Bot 通知通道</div>
                  <div className="text-[11px] text-muted-foreground">
                    当前仅启用 TG 推送 · 失败自动重试 3 次
                  </div>
                </div>
              </div>
              <div className="shrink-0">
                <Switch
                  checked={cfg.enabled}
                  onChange={(next) => updateCfg({ enabled: next })}
                  ariaLabel="启用 Telegram 通知"
                />
              </div>
            </div>

            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label className="text-muted-foreground">
                  Bot Token（AES-256-GCM 加密存库
                  {cfg.has_bot_token ? ` · 当前：${cfg.bot_token_masked || '已配置'}` : ''}）
                </Label>
                <Input
                  type="password"
                  value={newBotToken}
                  onChange={(e) => setNewBotToken(e.target.value)}
                  placeholder={cfg.has_bot_token ? '留空保持当前加密 Token 不变' : '123456789:AAH...'}
                  className="font-mono"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">Chat ID</Label>
                  <Input
                    type="text"
                    value={cfg.chat_id ?? ''}
                    onChange={(e) => updateCfg({ chat_id: e.target.value })}
                    placeholder="1082947123"
                    className="font-mono tabular-nums"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-muted-foreground">话题 Thread ID（选填）</Label>
                  <Input
                    type="text"
                    value={cfg.message_thread_id ?? ''}
                    onChange={(e) => updateCfg({ message_thread_id: e.target.value })}
                    placeholder="留空发主会话"
                    className="font-mono tabular-nums"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <Label className="text-muted-foreground">自定义 API 反代端点（选填）</Label>
                <Input
                  type="text"
                  value={cfg.api_base_url ?? ''}
                  onChange={(e) => updateCfg({ api_base_url: e.target.value })}
                  placeholder="默认 https://api.telegram.org"
                  className="font-mono"
                />
              </div>
            </div>

            <div className="pt-2.5 border-t border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
              {inlineFeedback ? (
                <span className="text-[11px] text-[var(--success)] font-medium">
                  {inlineFeedback}
                </span>
              ) : (
                <span className="hidden sm:inline" />
              )}
              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 w-full sm:w-auto">
                <Button
                  variant="outline"
                  className="w-full sm:w-auto"
                  disabled={testMutation.isPending}
                  onClick={() => void handleTest()}
                >
                  <Send className="h-3.5 w-3.5" />
                  <span>{testMutation.isPending ? '发送中...' : '发送测试消息'}</span>
                </Button>
                <Button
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
          <Card className="p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-1.5">
              <span className="font-semibold">全局静默控制</span>
              <span className="text-[11px] text-muted-foreground">
                永不拦截恢复与登录通知
              </span>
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
              listClassName="grid grid-cols-5 sm:flex w-full"
              triggerClassName="flex-1 px-1.5 sm:px-2.5 text-[11px] sm:text-xs"
              tabs={SILENCE_TIERS.map((tier) => ({ key: tier.mode, label: tier.label }))}
            />
          </Card>
        </div>

        {/* Right 7 Cols: 4 Core Event Rules + Live TG Message Preview */}
        <div className="lg:col-span-7 space-y-4">
          <Card className="overflow-hidden">
            <div className="px-4 py-3 border-b border-border">
              <div className="font-semibold">Telegram 通知事件规则（精简 4 大核心事件）</div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                点击「预览文案」可查看实际推送到 Telegram 的消息格式
              </div>
            </div>
            <div className="p-3.5 sm:p-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
              {EVENT_META.map((ev) => (
                <div
                  key={ev.key}
                  className="p-3.5 rounded-xl border border-border bg-muted/20 hover:bg-muted/40 transition flex flex-col justify-between gap-3"
                >
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2.5">
                      <div className="space-y-1 min-w-0">
                        <div className="font-semibold text-foreground leading-snug">{ev.title}</div>
                        <Pill variant="muted">{ev.badge}</Pill>
                      </div>
                      <div className="shrink-0 pt-0.5">
                        <Switch
                          checked={cfg[ev.field]}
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
                  <div className="pt-2 border-t border-border/60 flex items-center justify-between gap-2">
                    <span className="text-[11px] text-muted-foreground">
                      {cfg[ev.field] ? '已开启推送' : '已暂停推送'}
                    </span>
                    <Button
                      variant={previewKey === ev.key ? 'secondary' : 'outline'}
                      size="xs"
                      onClick={() => setPreviewKey(ev.key)}
                    >
                      <Eye className="h-3 w-3" />
                      <span>预览文案</span>
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </Card>

          <Card className="p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold inline-flex items-center gap-1.5">
                <MessageSquare className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                <span>Telegram 推送消息预览</span>
              </span>
              <Pill variant="primary" className="text-[10px]">
                {activePreview.previewTag}
              </Pill>
            </div>
            <pre className="p-3 rounded-lg bg-muted/45 border border-border font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-words overflow-x-auto text-foreground">
              {previewQuery.isLoading
                ? '正在从服务端渲染真实消息预览...'
                : previewQuery.error
                  ? '无法获取服务端预览文案，请检查登录状态或重试'
                  : previewQuery.data?.text || '暂无预览文案'}
            </pre>
          </Card>
        </div>
      </div>
    </section>
  );
}
