import type { ReactNode } from 'react';
import { formatApiError } from '../../lib/format';
import { Pill, type PillVariant } from './Pill';

export function FeedbackBanner({
  error,
  success,
  onDismiss,
}: {
  error?: unknown;
  success?: string | null;
  onDismiss?: () => void;
}) {
  if (!error && !success) return null;
  const isErr = Boolean(error);
  const text = isErr ? formatApiError(error) : (success ?? '');
  return (
    <div
      className={`px-3.5 py-2.5 rounded-xl border text-xs flex items-center justify-between gap-3 ${
        isErr
          ? 'border-[var(--error)] bg-[color-mix(in_srgb,var(--error)_8%,var(--card))] text-[var(--error)]'
          : 'border-[var(--success)] bg-[color-mix(in_srgb,var(--success)_8%,var(--card))] text-[var(--success)]'
      }`}
    >
      <span className="font-medium break-all">{text}</span>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="shrink-0 opacity-75 hover:opacity-100"
          aria-label="关闭提示"
        >
          ✕
        </button>
      )}
    </div>
  );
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
      ? 'text-[var(--primary)]'
      : accent === 'success'
        ? 'text-[var(--success)]'
        : accent === 'warning'
          ? 'text-[var(--warning)]'
          : accent === 'error'
            ? 'text-[var(--error)]'
            : 'text-[var(--foreground)]';

  return (
    <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-col justify-between">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-[var(--muted-foreground)]">{label}</span>
        {badge && <Pill variant={badgeVariant}>{badge}</Pill>}
      </div>
      <div
        className={`mt-1 ${
          valueClassName ?? 'text-xl font-bold tracking-tight'
        } tabular-nums ${accentColor}`}
      >
        {value}
      </div>
      {sub && <div className="mt-1 text-[11px] text-[var(--muted-foreground)] truncate">{sub}</div>}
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
    <div className="p-8 rounded-xl bg-[var(--card)] border border-dashed border-[var(--border)] text-center space-y-2 text-xs">
      <div className="font-semibold text-[var(--foreground)]">{title}</div>
      {description && <div className="text-[var(--muted-foreground)]">{description}</div>}
      {action && <div className="pt-2">{action}</div>}
    </div>
  );
}

export function LoadingBar({ text = '正在加载数据...' }: { text?: string }) {
  return (
    <div className="p-6 rounded-xl bg-[var(--card)] border border-[var(--card-border)] text-center text-xs text-[var(--muted-foreground)]">
      {text}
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
    <div className="border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2.5 text-xs">
      <div className="flex items-center gap-1 overflow-x-auto whitespace-nowrap -mb-px">
        {tabs.map((tab) => {
          const isActive = tab.key === active;
          return (
            <button
              key={tab.key}
              type="button"
              onClick={() => onChange(tab.key)}
              className={`px-4 py-2.5 border-b-2 transition flex items-center gap-1.5 ${
                isActive
                  ? 'border-[var(--primary)] text-[var(--primary)] font-semibold'
                  : 'border-transparent text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
              }`}
            >
              <span>{tab.label}</span>
              {tab.badge && (
                <Pill variant={isActive ? 'primary' : 'muted'} className="text-[10px] px-1.5 py-0">
                  {tab.badge}
                </Pill>
              )}
            </button>
          );
        })}
      </div>
      {right && <div className="pb-2 flex flex-wrap items-center gap-2">{right}</div>}
    </div>
  );
}
