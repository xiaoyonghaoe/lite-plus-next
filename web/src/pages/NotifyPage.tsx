import { useState } from 'react';
import {
  useNotifyConfig,
  useSaveNotifyConfigMutation,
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
  desc: string;
  badge: string;
  preview: string;
}> = [
  {
    key: 'login',
    field: 'event_login',
    title: '① 管理员登录安全通知',
    desc: '登录成功或触发 3 分钟 5 次失败锁定时即时推送（永不受全局静默拦截）',
    badge: '安全必达',
    preview: `🔐 [Lite-Plus Next] 管理员登录通知\n账号：admin\n方式：密码 + TOTP 2FA\n来源 IP：203.0.113.10\n时间：2026-12-21 20:15:08 CST`,
  },
  {
    key: 'node_online_offline',
    field: 'event_node_online_offline',
    title: '② 机器上线 / 下线通知',
    desc: '按 180s 宽限防抖；确认离线发 🔴，恢复上线发 🟢 并附精确离线时长（恢复永不静默）',
    badge: '180s 防抖',
    preview: `🟢 [Lite-Plus Next] 服务器恢复上线\n节点：美国 -ps1 (ppfs2-1)\n离线时长：4 分 12 秒\n状态：Agent WSS 已恢复重连`,
  },
  {
    key: 'renewal_expiry',
    field: 'event_renewal_expiry',
    title: '③ 续费与到期提醒',
    desc: '每日 09:00 CST 汇总推送 7 天内即将到期服务器（⏳）及自动续费完成通知（🔄）',
    badge: '每日 09:00',
    preview: `⏳ [Lite-Plus Next] 服务器到期提醒\n1. 美国 -p (DMIT) · 剩余 3 天 · $12.90/月\n2. 芝加哥家宽 · 剩余 5 天 · $18.00/月`,
  },
  {
    key: 'return_route',
    field: 'event_return_route',
    title: '④ 回程切线与线路恢复（定时探测 · 相同异常严格仅通知 1 次）',
    desc: '每 180s 定时探测，连续 2 次偏离期望线路仅发 1 次切线告警，持续异常不刷屏，连续 3 次恢复再发 1 次',
    badge: 'Edge-Triggered',
    preview: `⚠️ [Lite-Plus Next] 回程线路切换告警（仅通知 1 次）\n节点：美国 -p (ppfmi-1)\n目标：北京电信 (IPv4)\n期望线路：CN2 GIA\n当前线路：163 骨干网\n说明：持续异常期间不再重复刷屏，恢复后将推送一次恢复通知。`,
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
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const cfg = draft ?? cfgQuery.data ?? DEFAULT_CFG;
  const activePreview = EVENT_META.find((e) => e.key === previewKey) ?? EVENT_META[3]!;

  const updateCfg = (patch: Partial<NotifyTelegramConfig>) => {
    setDraft({ ...cfg, ...patch });
  };

  const handleSave = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      await saveMutation.mutateAsync({
        ...cfg,
        ...(newBotToken.trim() ? { bot_token: newBotToken.trim() } : {}),
      });
      setNewBotToken('');
      setDraft(null);
      setNotice('Telegram Bot 通知配置与 4 类事件规则已保存');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleTest = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      const res = await testMutation.mutateAsync();
      setNotice(res.message || '测试消息已发送至 Telegram 会话');
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">通知管理 · Telegram Bot 单通道推送</h2>
          <p className="text-[var(--muted-foreground)] mt-0.5">
            精准聚焦 4 类核心事件（登录 / 机器上线下线 / 续费到期 / 回程切线与恢复各仅通知 1 次）
          </p>
        </div>
        <Pill variant="primary">✈️ Telegram 单通道</Pill>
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
        {/* Left 5 Cols: Telegram Bot Channel Config + 5-Tier Silence */}
        <div className="lg:col-span-5 space-y-4">
          <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3.5">
            <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-[var(--border)]">
              <div>
                <div className="font-semibold">Telegram Bot 通知通道</div>
                <div className="text-[11px] text-[var(--muted-foreground)]">
                  失败自动退避重试最多 3 次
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
                  Bot Token（AES-256-GCM 密文存库
                  {cfg.has_bot_token ? ` · 当前：${cfg.bot_token_masked || '已配置'}` : ''}）
                </span>
                <input
                  type="password"
                  value={newBotToken}
                  onChange={(e) => setNewBotToken(e.target.value)}
                  placeholder={cfg.has_bot_token ? '留空保持当前加密 Token 不变' : '123456789:AAH...'}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">Chat ID</span>
                  <input
                    type="text"
                    value={cfg.chat_id}
                    onChange={(e) => updateCfg({ chat_id: e.target.value })}
                    placeholder="1082947123"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted-foreground)]">话题 Thread ID (选填)</span>
                  <input
                    type="text"
                    value={cfg.message_thread_id}
                    onChange={(e) => updateCfg({ message_thread_id: e.target.value })}
                    placeholder="留空发主会话"
                    className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                  />
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-[var(--muted-foreground)]">自定义 API 反代端点 (选填)</span>
                <input
                  type="text"
                  value={cfg.api_base_url}
                  onChange={(e) => updateCfg({ api_base_url: e.target.value })}
                  placeholder="https://api.telegram.org"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
                />
              </label>
            </div>

            <div className="pt-2 border-t border-[var(--card-border)] flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={testMutation.isPending}
                onClick={() => void handleTest()}
                className="px-3 py-1.5 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium"
              >
                {testMutation.isPending ? '发送中...' : '发送测试消息'}
              </button>
              <button
                type="button"
                disabled={saveMutation.isPending}
                onClick={() => void handleSave()}
                className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
              >
                {saveMutation.isPending ? '保存中...' : '保存配置'}
              </button>
            </div>
          </div>

          {/* 5-Tier Global Silence */}
          <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold">5 档全局静默控制</span>
              <span className="text-[11px] text-[var(--muted-foreground)]">永不拦截恢复与登录通知</span>
            </div>
            <div className="flex items-center gap-1 bg-[var(--content)] p-1 rounded-lg border border-[var(--border)]">
              {SILENCE_TIERS.map((tier) => (
                <button
                  key={tier.mode}
                  type="button"
                  onClick={() => updateCfg({ silence_mode: tier.mode })}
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

        {/* Right 7 Cols: Exact 4 Core Events + Live Message Preview */}
        <div className="lg:col-span-7 space-y-4">
          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)]">
              <div className="font-semibold">精准 4 类核心事件开关</div>
              <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                点击「预览文案」查看实际推送到 Telegram 的消息格式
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
                      className={`px-2.5 py-1 rounded border text-[11px] ${
                        previewKey === ev.key
                          ? 'border-[var(--primary)] text-[var(--primary)] bg-[var(--primary-soft)]'
                          : 'border-[var(--border)]'
                      }`}
                    >
                      预览文案
                    </button>
                    <Switch
                      checked={cfg[ev.field]}
                      onChange={(next) => updateCfg({ [ev.field]: next })}
                      ariaLabel={ev.title}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold">📱 Telegram 实时消息预览</span>
              <Pill variant="primary">{activePreview.title}</Pill>
            </div>
            <pre className="p-3.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] font-mono text-[11px] leading-relaxed whitespace-pre-wrap text-[var(--foreground)]">
              {activePreview.preview}
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
}
