import { zodResolver } from '@hookform/resolvers/zod';
import { useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  Check,
  ChevronDown,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Moon,
  Palette,
  Send,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { useForm } from 'react-hook-form';
import { useNavigate } from 'react-router-dom';
import {
  authKeys,
  clearAuthenticatedQueryCache,
  loginWithPasskey,
  useLoginMutation,
  useLoginTotpMutation,
} from '@/api/auth';
import { ApiClientError } from '@/api/client';
import {
  LoginPasswordSchema,
  LoginTotpSchema,
  type LoginPasswordInput,
  type LoginTotpInput,
} from '@/api/schemas';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input, Label } from '@/components/ui/input';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  Separator,
} from '@/components/ui/overlays';
import { useTheme } from '@/lib/theme';
import { cn } from '@/lib/utils';

export function LoginPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();

  useEffect(() => {
    try {
      if (window.self !== window.top && window.top) {
        window.top.location.assign('/login');
      }
    } catch {
      // ignore cross-origin iframe
    }
  }, []);
  const loginMutation = useLoginMutation();
  const totpMutation = useLoginTotpMutation();

  const [step, setStep] = useState<'password' | 'totp'>('password');
  const [challengeToken, setChallengeToken] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const {
    colorTheme,
    darkMode,
    themeOption,
    activeSwatch,
    themes,
    setColorTheme,
    toggleDarkMode,
  } = useTheme();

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
      clearAuthenticatedQueryCache(qc);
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
    <div className="min-h-[100dvh] auth-backdrop flex flex-col px-4 py-6 relative">
      <div className="w-full max-w-[390px] sm:max-w-none mx-auto flex items-center justify-between gap-2 mb-4 sm:mb-0 sm:fixed sm:top-4 sm:left-4 sm:right-4 sm:w-auto sm:z-20 sm:pointer-events-none">
        <Button
          variant="outline"
          size="default"
          onClick={() => window.location.assign('/')}
          className="h-9 sm:h-8 gap-1.5 px-2.5 bg-card/90 backdrop-blur sm:mr-auto sm:pointer-events-auto"
        >
          <ArrowLeft className="h-3.5 w-3.5 text-muted-foreground" />
          <span>返回探针</span>
        </Button>
        <div className="flex items-center gap-2 sm:pointer-events-auto">
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="outline"
              size="default"
              className="h-9 sm:h-8 gap-2 px-2.5 bg-card/90 backdrop-blur"
              title="切换主题配色"
              aria-label="切换主题配色"
            >
              <Palette className="h-3.5 w-3.5 text-muted-foreground" />
              <span
                className="h-2.5 w-2.5 rounded-full shrink-0 ring-1 ring-black/15 dark:ring-white/25"
                style={{ backgroundColor: activeSwatch }}
              />
              <span className="truncate max-w-[110px] sm:max-w-none">{themeOption.name}</span>
              <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-48">
            <DropdownMenuLabel>主题配色</DropdownMenuLabel>
            <DropdownMenuSeparator />
            {themes.map((t) => {
              const swatch = darkMode ? t.darkSwatch : t.lightSwatch;
              const active = t.id === colorTheme;
              return (
                <DropdownMenuItem
                  key={t.id}
                  onSelect={() => setColorTheme(t.id)}
                  className="justify-between py-2"
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <span
                      className="h-3.5 w-3.5 rounded-full shrink-0 ring-1 ring-black/15 dark:ring-white/25"
                      style={{ backgroundColor: swatch }}
                    />
                    <span className={cn('truncate', active && 'font-semibold text-foreground')}>
                      {t.name}
                    </span>
                  </span>
                  {active && <Check className="h-3.5 w-3.5 text-primary shrink-0" />}
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuContent>
        </DropdownMenu>
        <Button
          variant="outline"
          size="icon"
          onClick={toggleDarkMode}
          title="切换深色/浅色主题"
          aria-label="切换深色/浅色主题"
          className="h-9 w-9 sm:h-8 sm:w-8 bg-card/90 backdrop-blur shrink-0"
        >
          {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
        </Button>
        </div>
      </div>
      <div className="flex-1 flex flex-col items-center justify-center w-full">
        <Card className="w-full max-w-[390px] shadow-lg">
          <CardHeader className="items-center text-center space-y-2 pb-4">
            <div className="h-10 w-10 rounded-lg bg-primary text-primary-foreground flex items-center justify-center font-bold text-sm shadow-sm">
              L+
            </div>
            <div className="space-y-1">
              <CardTitle className="text-base">Lite-Plus Next</CardTitle>
              <CardDescription>单管理员私密控制面 · 安全登录</CardDescription>
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {step === 'password' && (
              <form
                onSubmit={passwordForm.handleSubmit(handlePasswordSubmit)}
                className="space-y-3.5"
                noValidate
              >
                <div className="space-y-1.5">
                  <Label htmlFor="login-username">管理员账号</Label>
                  <Input
                    id="login-username"
                    type="text"
                    autoComplete="username"
                    className="h-10 sm:h-9"
                    {...passwordForm.register('username')}
                  />
                  {passwordForm.formState.errors.username && (
                    <p className="text-[11px] text-[var(--error)]">
                      {passwordForm.formState.errors.username.message}
                    </p>
                  )}
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="login-password">登录密码</Label>
                  <div className="relative">
                    <Input
                      id="login-password"
                      type={showPass ? 'text' : 'password'}
                      autoComplete="current-password"
                      className="h-10 sm:h-9 pr-10"
                      {...passwordForm.register('password')}
                    />
                    <button
                      type="button"
                      onClick={() => setShowPass((v) => !v)}
                      className="absolute right-1.5 top-1/2 -translate-y-1/2 p-1.5 text-muted-foreground hover:text-foreground transition"
                      aria-label={showPass ? '隐藏密码' : '显示密码'}
                    >
                      {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  {passwordForm.formState.errors.password && (
                    <p className="text-[11px] text-[var(--error)]">
                      {passwordForm.formState.errors.password.message}
                    </p>
                  )}
                </div>

                <Button
                  type="submit"
                  size="lg"
                  className="w-full h-10 sm:h-9"
                  disabled={loginMutation.isPending}
                >
                  {loginMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  <span>{loginMutation.isPending ? '正在验证...' : '继续登录'}</span>
                </Button>

                <div className="relative flex items-center py-1">
                  <Separator className="flex-1" />
                  <span className="px-2.5 text-[10px] text-muted-foreground">或无密登录</span>
                  <Separator className="flex-1" />
                </div>

                <Button
                  type="button"
                  variant="outline"
                  size="lg"
                  className="w-full h-10 sm:h-9"
                  onClick={() => void handlePasskeyLogin()}
                  disabled={passkeyBusy}
                >
                  {passkeyBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <KeyRound className="h-3.5 w-3.5" />
                  )}
                  <span>{passkeyBusy ? '正在唤起认证器...' : '使用 Passkey (WebAuthn) 登录'}</span>
                </Button>
              </form>
            )}

            {step === 'totp' && (
              <form
                onSubmit={totpForm.handleSubmit(handleTotpSubmit)}
                className="space-y-3.5"
                noValidate
              >
                <div className="p-3 rounded-lg bg-muted/60 border border-border text-center space-y-1">
                  <div className="font-semibold flex items-center justify-center gap-1.5 text-xs">
                    <ShieldCheck className="h-4 w-4" />
                    <span>两步验证 (TOTP 2FA)</span>
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    请输入验证器 App 中的 6 位动态码（30s 有效 · 防重放）
                  </div>
                </div>
                <div>
                  <Input
                    type="text"
                    maxLength={6}
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    pattern="[0-9]*"
                    placeholder="000000"
                    {...totpForm.register('code')}
                    className="h-12 text-center font-mono text-xl font-bold tracking-[0.35em] sm:tracking-[0.45em] tabular-nums"
                  />
                  {totpForm.formState.errors.code && (
                    <p className="text-[11px] text-[var(--error)] text-center mt-1">
                      {totpForm.formState.errors.code.message}
                    </p>
                  )}
                </div>
                <div className="flex gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="lg"
                    className="h-10 sm:h-9 shrink-0"
                    onClick={() => {
                      setStep('password');
                      setFeedback(null);
                    }}
                  >
                    <ArrowLeft className="h-3.5 w-3.5" />
                    <span>返回</span>
                  </Button>
                  <Button
                    type="submit"
                    size="lg"
                    className="flex-1 h-10 sm:h-9"
                    disabled={totpMutation.isPending}
                  >
                    {totpMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    <span>{totpMutation.isPending ? '正在验证...' : '验证并进入后台'}</span>
                  </Button>
                </div>
              </form>
            )}

            {feedback && (
              <div className="px-3 py-2 rounded-md border border-[color-mix(in_srgb,var(--error)_35%,transparent)] bg-[color-mix(in_srgb,var(--error)_10%,transparent)] text-[var(--error)] text-[11px] text-center font-medium leading-relaxed break-words">
                {feedback}
              </div>
            )}

            <Separator />
            <div className="text-center text-[10px] text-muted-foreground space-y-1 leading-relaxed">
              <div>Argon2id 哈希 · 3 分钟 5 次失败锁定 · HttpOnly Session (24h)</div>
              <div className="inline-flex flex-wrap items-center justify-center gap-1">
                <Send className="h-3 w-3 shrink-0" />
                <span>登录成功将自动发送 Telegram 安全通知（含 IP 与时间）</span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
