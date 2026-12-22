import { zodResolver } from '@hookform/resolvers/zod';
import { Check, ChevronDown, Loader2, Moon, Palette, Sun } from 'lucide-react';
import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { useNavigate } from 'react-router-dom';
import { useInstallSetupMutation } from '@/api/auth';
import { ApiClientError } from '@/api/client';
import { InstallSetupSchema, type InstallSetupInput } from '@/api/schemas';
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
} from '@/components/ui/overlays';
import { useTheme } from '@/lib/theme';
import { cn } from '@/lib/utils';

export function InstallPage() {
  const navigate = useNavigate();
  const setupMutation = useInstallSetupMutation();
  const [serverError, setServerError] = useState<string | null>(null);
  const {
    colorTheme,
    darkMode,
    themeOption,
    activeSwatch,
    themes,
    setColorTheme,
    toggleDarkMode,
  } = useTheme();

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<InstallSetupInput>({
    resolver: zodResolver(InstallSetupSchema),
    defaultValues: {
      username: 'admin',
      password: '',
      confirmPassword: '',
    },
  });

  const onSubmit = async (values: InstallSetupInput) => {
    setServerError(null);
    try {
      await setupMutation.mutateAsync({
        username: values.username,
        password: values.password,
      });
      navigate('/dashboard', { replace: true });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setServerError(err.suggestion ? `${err.message}（${err.suggestion}）` : err.message);
      } else {
        setServerError('初始化失败，请检查后端服务状态');
      }
    }
  };

  return (
    <div className="min-h-[100dvh] auth-backdrop flex flex-col px-4 py-6 relative">
      <div className="w-full max-w-[420px] sm:max-w-none mx-auto flex items-center justify-end gap-2 mb-4 sm:mb-0 sm:fixed sm:top-4 sm:right-4 sm:z-20 sm:w-auto">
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
      <div className="flex-1 flex flex-col items-center justify-center w-full">
        <Card className="w-full max-w-[420px] shadow-lg">
          <CardHeader className="items-center text-center space-y-2 pb-4">
            <div className="h-10 w-10 rounded-lg bg-primary text-primary-foreground flex items-center justify-center font-bold text-sm shadow-sm">
              L+
            </div>
            <div className="space-y-1">
              <CardTitle className="text-base">Lite-Plus Next · 首次初始化</CardTitle>
              <CardDescription>创建唯一管理员账号（Argon2id 单并发加密落库）</CardDescription>
            </div>
          </CardHeader>

          <CardContent>
            <form onSubmit={handleSubmit(onSubmit)} className="space-y-3.5" noValidate>
              <div className="space-y-1.5">
                <Label htmlFor="install-username">管理员账号</Label>
                <Input
                  id="install-username"
                  type="text"
                  autoComplete="username"
                  className="h-10 sm:h-9"
                  {...register('username')}
                />
                {errors.username && (
                  <p className="text-[11px] text-[var(--error)]">{errors.username.message}</p>
                )}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="install-password">初始密码（≥8位，含大小写字母与数字）</Label>
                <Input
                  id="install-password"
                  type="password"
                  autoComplete="new-password"
                  className="h-10 sm:h-9"
                  {...register('password')}
                />
                {errors.password && (
                  <p className="text-[11px] text-[var(--error)]">{errors.password.message}</p>
                )}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="install-confirm">确认密码</Label>
                <Input
                  id="install-confirm"
                  type="password"
                  autoComplete="new-password"
                  className="h-10 sm:h-9"
                  {...register('confirmPassword')}
                />
                {errors.confirmPassword && (
                  <p className="text-[11px] text-[var(--error)]">{errors.confirmPassword.message}</p>
                )}
              </div>

              {serverError && (
                <div className="px-3 py-2 rounded-md border border-[color-mix(in_srgb,var(--error)_35%,transparent)] bg-[color-mix(in_srgb,var(--error)_10%,transparent)] text-[var(--error)] text-[11px] text-center font-medium leading-relaxed break-words">
                  {serverError}
                </div>
              )}

              <Button
                type="submit"
                size="lg"
                className="w-full h-10 sm:h-9"
                disabled={setupMutation.isPending}
              >
                {setupMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>{setupMutation.isPending ? '正在初始化...' : '完成初始化并进入后台'}</span>
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
