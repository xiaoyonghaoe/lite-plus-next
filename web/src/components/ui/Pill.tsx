import type { ReactNode } from 'react';

export type PillVariant = 'primary' | 'success' | 'warning' | 'error' | 'muted';

interface PillProps {
  variant?: PillVariant;
  className?: string;
  children: ReactNode;
}

const variantClassMap: Record<PillVariant, string> = {
  primary: 'pill-primary',
  success: 'pill-success',
  warning: 'pill-warning',
  error: 'pill-error',
  muted: 'pill-muted',
};

export function Pill({ variant = 'muted', className = '', children }: PillProps) {
  return (
    <span className={`px-2 py-0.5 rounded-full text-xs ${variantClassMap[variant]} ${className}`.trim()}>
      {children}
    </span>
  );
}
