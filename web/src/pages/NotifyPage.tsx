import { useState } from 'react';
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
        <div>
          <h2 className="text-sm font-semibold">通知管理 · Telegram Bot 推送</h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            首版聚焦 Telegram 单通道推送，覆盖登录、机器上线/下线、续费到期与回程切线/恢复（定时检测相同问题仅通知 1 次）
          </p>
        </div>
        <span className="px-2.5 py-1 rounded-full pill-primary text-[11px] font-medium">
          ✈️ Telegram 单通道
        </span>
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
          <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3.5">
            <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-[var(--border)]">
              <div className="flex items-center gap-2">
                <span className="w-7 h-7 rounded-lg pill-primary justify-center text-sm">✈️</span>
                <div>
                  <div className="font-semibold">Telegram Bot 通知通道</div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    当前仅启用 TG 推送 · 失败自动重试 3 次
                  </div>
                </div>
              </div>
              <Switch
                checked={cfg.enabled}
                onChange={(next) => updateCfg({ enabled: next })}
                ariaLabel="启用 Telegram 通知"
              />
            </div>

            <div className="space-y-3">
              <label className="block space-y-1">
                <span className="text-[var(--muted-foreground)]">
                  Bot Token（AES-256-GCM 加密存库
                  {cfg.has_bot_token ? ` · 当前：${cfg.bot_token_masked || '已配置'}` : ''}）
                </span>
                <input
                  type="password"
                  value={newBotToken}
                  onChange={(e) => setNewBotToken(e.target.value)}
                  placeholder={cfg.has_bot_token ? '留空保持当前加密 Token 不变' : '123456789:AAH...'}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                />
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">Chat ID</span>
                  <input
                    type="text"
                    value={cfg.chat_id ?? ''}
                    onChange={(e) => updateCfg({ chat_id: e.target.value })}
                    placeholder="1082947123"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono tabular-nums text-[var(--foreground)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">话题 Thread ID（选填）</span>
                  <input
                    type="text"
                    value={cfg.message_thread_id ?? ''}
                    onChange={(e) => updateCfg({ message_thread_id: e.target.value })}
                    placeholder="留空发主会话"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono tabular-nums text-[var(--foreground)]"
                  />
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-[var(--muted-foreground)]">自定义 API 反代端点（选填）</span>
                <input
                  type="text"
                  value={cfg.api_base_url ?? ''}
                  onChange={(e) => updateCfg({ api_base_url: e.target.value })}
                  placeholder="默认 https://api.telegram.org"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono text-[var(--foreground)]"
                />
              </label>
            </div>

            <div className="pt-2 border-t border-[var(--card-border)] flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-[var(--success)] font-medium">
                {inlineFeedback ?? ''}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={testMutation.isPending}
                  onClick={() => void handleTest()}
                  className="px-3 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium hover:bg-[var(--primary-soft)] disabled:opacity-50"
                >
                  {testMutation.isPending ? '发送中...' : '发送测试消息'}
                </button>
                <button
                  type="button"
                  disabled={saveMutation.isPending}
                  onClick={() => void handleSave()}
                  className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
                >
                  {saveMutation.isPending ? '保存中...' : '保存配置'}
                </button>
              </div>
            </div>
          </div>

          {/* 5-Tier Silence Control */}
          <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold">全局静默控制</span>
              <span className="text-[11px] text-[var(--muted-foreground)]">
                永不拦截恢复与登录通知
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-1 bg-[var(--content)] p-1 rounded-lg border border-[var(--border)]">
              {SILENCE_TIERS.map((tier) => (
                <button
                  key={tier.mode}
                  type="button"
                  onClick={() =>
                    void applyAndPersistRulePatch({ silence_mode: tier.mode }, `静默模式（${tier.label}）`)
                  }
                  className={`flex-1 px-2 py-1 rounded-md transition ${
                    cfg.silence_mode === tier.mode
                      ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-medium'
                      : 'text-[var(--muted-foreground)]'
                  }`}
                >
                  {tier.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Right 7 Cols: 4 Core Event Rules + Live TG Message Preview */}
        <div className="lg:col-span-7 space-y-4">
          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)]">
              <div className="font-semibold">Telegram 通知事件规则（精简 4 大核心事件）</div>
              <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                点击右侧「预览文案」可查看实际推送到 Telegram 的消息格式
              </div>
            </div>
            <div className="divide-y divide-[var(--card-border)]">
              {EVENT_META.map((ev) => (
                <div
                  key={ev.key}
                  className="p-4 flex items-center justify-between gap-3 hover:bg-[var(--content)] transition"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-semibold">{ev.title}</span>
                      <Pill variant="muted">{ev.badge}</Pill>
                    </div>
                    <div className="text-[11px] text-[var(--muted-foreground)]">{ev.desc}</div>
                  </div>
                  <div className="flex items-center gap-2.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => setPreviewKey(ev.key)}
                      className={`px-2.5 py-1 rounded border text-[11px] transition ${
                        previewKey === ev.key
                          ? 'border-[var(--primary)] text-[var(--primary)] bg-[var(--primary-soft)]'
                          : 'border-[var(--border)] hover:border-[var(--primary)]'
                      }`}
                    >
                      预览文案
                    </button>
                    <Switch
                      checked={cfg[ev.field]}
                      onChange={(next) =>
                        void applyAndPersistRulePatch({ [ev.field]: next }, ev.title)
                      }
                      ariaLabel={ev.title}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold">📱 Telegram 推送消息预览</span>
              <span className="px-2 py-0.5 rounded-full pill-primary text-[10px]">
                {activePreview.previewTag}
              </span>
            </div>
            <pre className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)] font-mono text-[11px] leading-relaxed whitespace-pre-wrap text-[var(--foreground)]">
              {previewQuery.isLoading
                ? '正在从服务端渲染真实消息预览...'
                : previewQuery.error
                  ? '无法获取服务端预览文案，请检查登录状态或重试'
                  : previewQuery.data?.text || '暂无预览文案'}
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
}
