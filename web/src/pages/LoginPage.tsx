import { zodResolver } from '@hookform/resolvers/zod';
import { useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { useNavigate } from 'react-router-dom';
import {
  authKeys,
  loginWithPasskey,
  useLoginMutation,
  useLoginTotpMutation,
} from '../api/auth';
import { ApiClientError } from '../api/client';
import {
  LoginPasswordSchema,
  LoginTotpSchema,
  type LoginPasswordInput,
  type LoginTotpInput,
} from '../api/schemas';

export function LoginPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const loginMutation = useLoginMutation();
  const totpMutation = useLoginTotpMutation();

  const [step, setStep] = useState<'password' | 'totp'>('password');
  const [challengeToken, setChallengeToken] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const passwordForm = useForm<LoginPasswordInput>({
    resolver: zodResolver(LoginPasswordSchema),
    defaultValues: { username: 'admin', password: '' },
  });

  const totpForm = useForm<LoginTotpInput>({
    resolver: zodResolver(LoginTotpSchema),
    defaultValues: { code: '' },
  });

  const handlePasswordSubmit = async (values: LoginPasswordInput) => {
    setFeedback(null);
    try {
      const res = await loginMutation.mutateAsync(values);
      if (res.requires_totp && res.challenge_token) {
        setChallengeToken(res.challenge_token);
        setStep('totp');
        return;
      }
      navigate('/dashboard', { replace: true });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setFeedback(err.suggestion ? `${err.message}（${err.suggestion}）` : err.message);
      } else {
        setFeedback('登录失败，请重试');
      }
    }
  };

  const handleTotpSubmit = async (values: LoginTotpInput) => {
    setFeedback(null);
    try {
      await totpMutation.mutateAsync({
        challenge_token: challengeToken,
        code: values.code,
      });
      navigate('/dashboard', { replace: true });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setFeedback(err.suggestion ? `${err.message}（${err.suggestion}）` : err.message);
      } else {
        setFeedback('验证码校验失败');
      }
    }
  };

  const handlePasskeyLogin = async () => {
    setFeedback(null);
    setPasskeyBusy(true);
    try {
      await loginWithPasskey();
      await qc.invalidateQueries({ queryKey: authKeys.me });
      navigate('/dashboard', { replace: true });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setFeedback(err.message);
      } else if (err instanceof Error) {
        setFeedback(err.message);
      } else {
        setFeedback('Passkey 登录失败');
      }
    } finally {
      setPasskeyBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-[var(--background)] flex flex-col items-center justify-center p-4">
      <div className="w-full max-w-[390px] rounded-2xl bg-[var(--card)] border border-[var(--border)] shadow-xl p-6 space-y-5 text-xs">
        {/* Brand Header */}
        <div className="flex flex-col items-center text-center gap-2">
          <div className="w-11 h-11 rounded-xl bg-[var(--primary)] text-[var(--primary-foreground)] flex items-center justify-center font-bold text-base shadow-sm">
            L+
          </div>
          <div>
            <h2 className="text-base font-bold tracking-tight">Lite-Plus Next</h2>
            <p className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
              单管理员私密控制面 · 安全登录
            </p>
          </div>
        </div>

        {/* Step 1: Username & Password + Passkey */}
        {step === 'password' && (
          <form onSubmit={passwordForm.handleSubmit(handlePasswordSubmit)} className="space-y-3.5" noValidate>
            <label className="block space-y-1">
              <span className="text-[var(--muted-foreground)]">管理员账号</span>
              <input
                type="text"
                autoComplete="username"
                {...passwordForm.register('username')}
                className="w-full px-3 py-2.5 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)]"
              />
              {passwordForm.formState.errors.username && (
                <p className="text-[11px] text-[var(--error)]">
                  {passwordForm.formState.errors.username.message}
                </p>
              )}
            </label>

            <label className="block space-y-1">
              <span className="text-[var(--muted-foreground)]">登录密码</span>
              <div className="relative">
                <input
                  type={showPass ? 'text' : 'password'}
                  autoComplete="current-password"
                  {...passwordForm.register('password')}
                  className="w-full px-3 py-2.5 pr-12 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)]"
                />
                <button
                  type="button"
                  onClick={() => setShowPass((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
                >
                  {showPass ? '隐藏' : '显示'}
                </button>
              </div>
              {passwordForm.formState.errors.password && (
                <p className="text-[11px] text-[var(--error)]">
                  {passwordForm.formState.errors.password.message}
                </p>
              )}
            </label>

            <button
              type="submit"
              disabled={loginMutation.isPending}
              className="w-full py-2.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-semibold hover:opacity-90 transition disabled:opacity-60"
            >
              {loginMutation.isPending ? '正在验证...' : '继续登录'}
            </button>

            <div className="relative flex items-center py-0.5">
              <div className="flex-1 border-t border-[var(--border)]" />
              <span className="px-2.5 text-[10px] text-[var(--muted-foreground)]">或无密登录</span>
              <div className="flex-1 border-t border-[var(--border)]" />
            </div>

            <button
              type="button"
              onClick={() => void handlePasskeyLogin()}
              disabled={passkeyBusy}
              className="w-full py-2.5 rounded-lg border border-[var(--border)] bg-[var(--content)] hover:border-[var(--primary)] font-medium flex items-center justify-center gap-2 transition disabled:opacity-60"
            >
              <span>🔑</span>
              <span>{passkeyBusy ? '正在唤起认证器...' : '使用 Passkey (WebAuthn) 一键登录'}</span>
            </button>
          </form>
        )}

        {/* Step 2: 6-Digit TOTP 2FA */}
        {step === 'totp' && (
          <form onSubmit={totpForm.handleSubmit(handleTotpSubmit)} className="space-y-3.5" noValidate>
            <div className="p-3 rounded-lg bg-[var(--content)] border border-[var(--card-border)] text-center space-y-1">
              <div className="font-semibold">两步验证 (TOTP 2FA)</div>
              <div className="text-[11px] text-[var(--muted-foreground)]">
                请输入验证器 App 中的 6 位动态码（30s 有效 · 防重放）
              </div>
            </div>
            <div>
              <input
                type="text"
                maxLength={6}
                inputMode="numeric"
                placeholder="000000"
                {...totpForm.register('code')}
                className="w-full py-3 rounded-lg bg-[var(--content)] border border-[var(--border)] text-center font-mono text-xl font-bold tracking-[0.45em] tabular-nums text-[var(--foreground)]"
              />
              {totpForm.formState.errors.code && (
                <p className="text-[11px] text-[var(--error)] text-center mt-1">
                  {totpForm.formState.errors.code.message}
                </p>
              )}
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setStep('password');
                  setFeedback(null);
                }}
                className="px-3.5 py-2.5 rounded-lg border border-[var(--border)] text-[var(--muted-foreground)]"
              >
                返回
              </button>
              <button
                type="submit"
                disabled={totpMutation.isPending}
                className="flex-1 py-2.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-semibold hover:opacity-90 transition disabled:opacity-60"
              >
                {totpMutation.isPending ? '正在验证...' : '验证并进入后台'}
              </button>
            </div>
          </form>
        )}

        {feedback && (
          <div className="px-3 py-2 rounded-lg border border-[color-mix(in_srgb,var(--error)_30%,transparent)] bg-[color-mix(in_srgb,var(--error)_12%,transparent)] text-[var(--error)] w-full text-[11px] text-center font-medium whitespace-normal break-words leading-relaxed">
            {feedback}
          </div>
        )}

        <div className="pt-3 border-t border-[var(--card-border)] text-center text-[10px] text-[var(--muted-foreground)] space-y-1">
          <div>Argon2id 哈希 · 3 分钟 5 次失败锁定 · HttpOnly Session (24h)</div>
          <div>✈️ 登录成功将自动发送 Telegram 安全通知（含 IP 与时间）</div>
        </div>
      </div>
    </div>
  );
}
