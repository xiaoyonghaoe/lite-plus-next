import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { formatApiError } from '../../lib/format';
import { Pill, type PillVariant } from './Pill';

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
  const hasMessage = Boolean(error || success);
  const isErr = Boolean(error);
  const text = isErr ? formatApiError(error) : (success ?? '');
  const messageKey = hasMessage ? `${isErr ? 'e' : 's'}:${text}` : '';

  const [dismissedKey, setDismissedKey] = useState<string>('');
  const [leaving, setLeaving] = useState(false);
  const [paused, setPaused] = useState(false);
  const onDismissRef = useRef(onDismiss);
  onDismissRef.current = onDismiss;

  // Reset local dismiss/leave state whenever the message changes or clears.
  useEffect(() => {
    setLeaving(false);
    if (!messageKey) {
      setDismissedKey('');
    }
  }, [messageKey]);

  const visible = Boolean(messageKey) && dismissedKey !== messageKey;

  useEffect(() => {
    if (!visible || paused) return;
    const ms = durationMs ?? (isErr ? 4000 : 2800);
    let hideTimer: number | undefined;
    const fadeTimer = window.setTimeout(() => {
      setLeaving(true);
      hideTimer = window.setTimeout(() => {
        setDismissedKey(messageKey);
        setLeaving(false);
        onDismissRef.current?.();
      }, 200);
    }, ms);
    return () => {
      window.clearTimeout(fadeTimer);
      if (hideTimer !== undefined) window.clearTimeout(hideTimer);
    };
  }, [visible, paused, durationMs, isErr, messageKey]);

  if (!visible) return null;

  const handleClose = () => {
    setDismissedKey(messageKey);
    setLeaving(false);
    onDismissRef.current?.();
  };

  const toastNode = (
    <div
      className="fixed top-4 left-1/2 -translate-x-1/2 z-[120] pointer-events-none px-4 w-full flex justify-center"
      role={isErr ? 'alert' : 'status'}
      aria-live={isErr ? 'assertive' : 'polite'}
    >
      <div
        onMouseEnter={() => setPaused(true)}
        onMouseLeave={() => setPaused(false)}
        className={`pointer-events-auto inline-flex items-center gap-2 max-w-[420px] px-3.5 py-2 rounded-xl border shadow-lg text-xs backdrop-blur-md transition-all duration-200 ${
          leaving ? 'opacity-0 -translate-y-1.5 scale-95' : 'toast-pop-in opacity-100 translate-y-0 scale-100'
        } ${
          isErr
            ? 'border-[color-mix(in_srgb,var(--error)_45%,var(--border))] bg-[color-mix(in_srgb,var(--error)_10%,var(--card))] text-[var(--error)]'
            : 'border-[color-mix(in_srgb,var(--success)_45%,var(--border))] bg-[color-mix(in_srgb,var(--success)_10%,var(--card))] text-[var(--success)]'
        }`}
      >
        {isErr ? (
          <svg
            className="w-3.5 h-3.5 shrink-0"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="12" cy="12" r="10" />
            <line x1="12" y1="8" x2="12" y2="12" />
            <line x1="12" y1="16" x2="12.01" y2="16" />
          </svg>
        ) : (
          <svg
            className="w-3.5 h-3.5 shrink-0"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="12" cy="12" r="10" />
            <path d="m9 12 2 2 4-4" />
          </svg>
        )}
        <span className="font-medium leading-snug break-words">{text}</span>
        <button
          type="button"
          onClick={handleClose}
          className="shrink-0 p-0.5 rounded opacity-60 hover:opacity-100 transition"
          aria-label="关闭提示"
        >
          <svg
            className="w-3 h-3"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.2"
            strokeLinecap="round"
          >
            <path d="M18 6 6 18M6 6l12 12" />
          </svg>
        </button>
      </div>
    </div>
  );

  if (typeof document !== 'undefined') {
    return createPortal(toastNode, document.body);
  }
  return toastNode;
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
