import { useEffect, type ReactNode } from 'react';

export type ModalSize = 'lg' | 'md' | 'sm';

interface ModalProps {
  open: boolean;
  size?: ModalSize;
  title: string;
  subtitle?: string;
  onClose: () => void;
  tabs?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
}

const sizeClassMap: Record<ModalSize, string> = {
  lg: 'modal-lg',
  md: 'modal-md',
  sm: 'modal-sm',
};

/**
 * Rock-solid fixed-height centered modal (.modal-lg / .modal-md / .modal-sm).
 * Header, optional Tabs, and Footer stay locked with shrink-0; only body scrolls.
 */
export function Modal({
  open,
  size = 'md',
  title,
  subtitle,
  onClose,
  tabs,
  footer,
  children,
}: ModalProps) {
  useEffect(() => {
    if (!open) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={onClose}
    >
      <div
        className={`${sizeClassMap[size]} rounded-2xl bg-[var(--card)] border border-[var(--border)] shadow-2xl text-xs`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="shrink-0 px-5 py-3.5 border-b border-[var(--border)] flex items-center justify-between gap-3">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold tracking-tight truncate">{title}</h3>
            {subtitle && (
              <p className="text-[11px] text-[var(--muted-foreground)] mt-0.5 truncate">{subtitle}</p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭弹框"
            className="p-1.5 rounded-lg text-[var(--muted-foreground)] hover:text-[var(--foreground)] hover:bg-[var(--content)] transition"
          >
            ✕
          </button>
        </div>

        {tabs && (
          <div className="shrink-0 px-5 py-2 border-b border-[var(--border)] bg-[var(--content)]">
            {tabs}
          </div>
        )}

        <div className="flex-1 overflow-y-auto scrollbar-thin p-5 space-y-4">{children}</div>

        {footer && (
          <div className="shrink-0 px-5 py-3 border-t border-[var(--border)] bg-[var(--content)] flex items-center justify-end gap-2">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
