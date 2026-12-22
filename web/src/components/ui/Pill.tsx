import type { ReactNode } from 'react';
import { cn } from '@/lib/utils';

export type PillVariant = 'primary' | 'success' | 'warning' | 'error' | 'muted';

const variantClassMap: Record<PillVariant, string> = {
  primary: 'pill-primary',
  success: 'pill-success',
  warning: 'pill-warning',
  error: 'pill-error',
  muted: 'pill-muted',
};

export function Pill({
  variant = 'muted',
  children,
  className = '',
}: {
  variant?: PillVariant;
  children: ReactNode;
  className?: string;
}) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-medium leading-tight whitespace-nowrap shrink-0',
        variantClassMap[variant],
        className,
      )}
    >
      {children}
    </span>
  );
}

export const Badge = Pill;
