import { zodResolver } from '@hookform/resolvers/zod';
import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { useNavigate } from 'react-router-dom';
import { useInstallSetupMutation } from '../api/auth';
import { ApiClientError } from '../api/client';
import { InstallSetupSchema, type InstallSetupInput } from '../api/schemas';

export function InstallPage() {
  const navigate = useNavigate();
  const setupMutation = useInstallSetupMutation();
  const [serverError, setServerError] = useState<string | null>(null);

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
    <div className="min-h-screen bg-[var(--background)] flex flex-col items-center justify-center p-4">
      <div className="w-full max-w-[420px] rounded-2xl bg-[var(--card)] border border-[var(--border)] shadow-xl p-6 space-y-5 text-xs">
        <div className="flex flex-col items-center text-center gap-2">
          <div className="w-11 h-11 rounded-xl bg-[var(--primary)] text-[var(--primary-foreground)] flex items-center justify-center font-bold text-base shadow-sm">
            L+
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight">Lite-Plus Next · 首次初始化</h1>
            <p className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
              创建唯一管理员账号（Argon2id 单并发加密落库）
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit(onSubmit)} className="space-y-3.5" noValidate>
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">管理员账号</span>
            <input
              type="text"
              autoComplete="username"
              {...register('username')}
              className="w-full px-3 py-2.5 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)]"
            />
            {errors.username && (
              <p className="text-[11px] text-[var(--error)]">{errors.username.message}</p>
            )}
          </label>

          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">初始密码（≥8位，含大小写字母与数字）</span>
            <input
              type="password"
              autoComplete="new-password"
              {...register('password')}
              className="w-full px-3 py-2.5 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)]"
            />
            {errors.password && (
              <p className="text-[11px] text-[var(--error)]">{errors.password.message}</p>
            )}
          </label>

          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">确认密码</span>
            <input
              type="password"
              autoComplete="new-password"
              {...register('confirmPassword')}
              className="w-full px-3 py-2.5 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)]"
            />
            {errors.confirmPassword && (
              <p className="text-[11px] text-[var(--error)]">{errors.confirmPassword.message}</p>
            )}
          </label>

          {serverError && (
            <div className="px-3 py-2 rounded-lg pill-error w-full justify-center text-[11px]">
              {serverError}
            </div>
          )}

          <button
            type="submit"
            disabled={setupMutation.isPending}
            className="w-full py-2.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-semibold hover:opacity-90 transition disabled:opacity-60"
          >
            {setupMutation.isPending ? '正在初始化...' : '完成初始化并进入后台'}
          </button>
        </form>
      </div>
    </div>
  );
}
