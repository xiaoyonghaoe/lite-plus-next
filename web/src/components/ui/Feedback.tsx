import { Loader2 } from 'lucide-react';
import { useEffect, useRef, type ReactNode } from 'react';
import { toast } from 'sonner';
import { ApiClientError } from '@/api/client';
import { formatApiError } from '@/lib/format';
import { cn } from '@/lib/utils';
import { Pill, type PillVariant } from './Pill';
import { UnderlineTabs } from './tabs';

/**
 * Declarative Sonner Toast bridge: whenever `error` or `success` changes to a non-empty value,
 * displays a compact floating shadcn/ui Sonner toast that auto-dismisses smoothly without shifting layout.
 */
export function FeedbackBanner({
  error,
  success,
  onDismiss,
  durationMs,
}: {
  error?: unknown;
  success?: string | null;
  onDismiss?: () => void;
  durationMs?: number;
}) {
  // Global 401 handler already clears stale cache and redirects to /login;
  // suppress transient AUTH_REQUIRED toasts from lingering across login transitions.
  const effectiveError =
    error instanceof ApiClientError && error.status === 401 && error.code === 'AUTH_REQUIRED'
      ? null
      : error;
  const hasMessage = Boolean(effectiveError || success);
  const isErr = Boolean(effectiveError);
  const text = isErr ? formatApiError(effectiveError) : (success ?? '');
  const messageKey = hasMessage ? `${isErr ? 'e' : 's'}:${text}` : '';

  const lastShownKeyRef = useRef<string>('');
  const onDismissRef = useRef(onDismiss);
  onDismissRef.current = onDismiss;

  useEffect(() => {
    if (!messageKey) {
      lastShownKeyRef.current = '';
      return;
    }
    if (lastShownKeyRef.current === messageKey) return;
    lastShownKeyRef.current = messageKey;

    const ms = durationMs ?? (isErr ? 4200 : 2800);
    const opts = {
      duration: ms,
      onAutoClose: () => onDismissRef.current?.(),
      onDismiss: () => onDismissRef.current?.(),
    };
    if (isErr) {
      toast.error(text, opts);
    } else {
      toast.success(text, opts);
    }
  }, [messageKey, isErr, text, durationMs]);

  return null;
}

export function KpiCard({
  label,
  value,
  sub,
  badge,
  badgeVariant = 'muted',
  accent,
  valueClassName,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  badge?: string;
  badgeVariant?: PillVariant;
  accent?: 'primary' | 'success' | 'warning' | 'error';
  valueClassName?: string;
}) {
  const accentColor =
    accent === 'primary'
      ? 'text-foreground'
      : accent === 'success'
        ? 'text-[var(--success)]'
        : accent === 'warning'
          ? 'text-[var(--warning)]'
          : accent === 'error'
            ? 'text-[var(--error)]'
            : 'text-foreground';

  return (
    <div className="p-3 sm:p-4 rounded-xl bg-card border border-border shadow-sm flex flex-col justify-between min-w-0">
      <div className="flex items-center justify-between gap-1.5 min-w-0">
        <span className="text-[11px] sm:text-xs font-medium text-muted-foreground truncate">
          {label}
        </span>
        {badge && <Pill variant={badgeVariant}>{badge}</Pill>}
      </div>
      <div
        className={cn(
          'mt-1.5 tabular-nums truncate',
          valueClassName ?? 'text-lg sm:text-xl font-bold tracking-tight',
          accentColor,
        )}
      >
        {value}
      </div>
      {sub && <div className="mt-1 text-[11px] text-muted-foreground truncate">{sub}</div>}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="p-10 rounded-xl bg-card border border-dashed border-border text-center space-y-2 text-xs">
      <div className="text-sm font-semibold text-foreground">{title}</div>
      {description && <div className="text-muted-foreground max-w-md mx-auto">{description}</div>}
      {action && <div className="pt-2">{action}</div>}
    </div>
  );
}

export function LoadingBar({ text = '正在加载数据...' }: { text?: string }) {
  return (
    <div className="p-8 rounded-xl bg-card border border-border flex items-center justify-center gap-2 text-xs text-muted-foreground shadow-sm">
      <Loader2 className="h-4 w-4 animate-spin" />
      <span>{text}</span>
    </div>
  );
}

export interface TabDef<T extends string> {
  key: T;
  label: string;
  badge?: string;
}

export function PageTabs<T extends string>({
  tabs,
  active,
  onChange,
  right,
}: {
  tabs: readonly TabDef<T>[];
  active: T;
  onChange: (next: T) => void;
  right?: ReactNode;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2.5 sm:gap-3 border-b border-border text-xs">
      <div className="min-w-0 overflow-x-auto scrollbar-none">
        <UnderlineTabs tabs={tabs} value={active} onValueChange={onChange} />
      </div>
      {right && (
        <div className="flex flex-wrap items-center gap-2 pb-2.5 sm:pb-2 shrink-0">{right}</div>
      )}
    </div>
  );
}
