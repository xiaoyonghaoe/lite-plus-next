import * as DialogPrimitive from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import type { ReactNode } from 'react';
import { cn } from '@/lib/utils';

export type ModalSize = 'lg' | 'md' | 'sm';

interface ModalProps {
  open: boolean;
  size?: ModalSize;
  title: string;
  subtitle?: string;
  onClose: () => void;
  tabs?: ReactNode;
  footer?: ReactNode;
  footerLeft?: ReactNode;
  children: ReactNode;
}

const sizeClassMap: Record<ModalSize, string> = {
  lg: 'modal-lg',
  md: 'modal-md',
  sm: 'modal-sm',
};

/**
 * Accessible Radix Dialog-backed centered fixed-height modal (.modal-lg / .modal-md / .modal-sm).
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
  footerLeft,
  children,
}: ModalProps) {
  return (
    <DialogPrimitive.Root
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
    >
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 modal-backdrop modal-overlay-anim" />
        <DialogPrimitive.Content
          aria-describedby={subtitle ? undefined : undefined}
          className={cn(
            sizeClassMap[size],
            'fixed z-50 modal-content-anim rounded-xl border border-border bg-card text-card-foreground shadow-xl text-xs outline-none',
          )}
        >
          {/* Mobile Bottom-Sheet Drag Indicator */}
          <div className="sm:hidden flex justify-center pt-2 pb-0.5 shrink-0" aria-hidden="true">
            <span className="h-1 w-10 rounded-full bg-border" />
          </div>

          {/* Fixed Header */}
          <div className="px-4 py-3 sm:px-5 sm:py-3.5 border-b border-border flex items-start justify-between gap-3 shrink-0">
            <div className="min-w-0">
              <DialogPrimitive.Title className="font-semibold text-sm tracking-tight truncate">
                {title}
              </DialogPrimitive.Title>
              {subtitle ? (
                <DialogPrimitive.Description className="text-[11px] text-muted-foreground mt-0.5 line-clamp-2 sm:truncate">
                  {subtitle}
                </DialogPrimitive.Description>
              ) : (
                <DialogPrimitive.Description className="sr-only">
                  {title}
                </DialogPrimitive.Description>
              )}
            </div>
            <DialogPrimitive.Close
              aria-label="关闭弹窗"
              className="rounded-md p-1.5 sm:p-1 text-muted-foreground hover:bg-accent hover:text-accent-foreground transition shrink-0"
            >
              <X className="h-4 w-4" />
            </DialogPrimitive.Close>
          </div>

          {/* Optional Fixed Tab Bar */}
          {tabs && (
            <div className="px-4 sm:px-5 pt-2 border-b border-border shrink-0 overflow-x-auto overflow-y-hidden scrollbar-none bg-card">
              {tabs}
            </div>
          )}

          {/* Scrollable Body */}
          <div className="flex-1 min-h-0 overflow-y-auto px-4 py-3.5 sm:px-5 sm:py-4 space-y-3.5 sm:space-y-4 scrollbar-thin">
            {children}
          </div>

          {/* Optional Fixed Footer */}
          {(footer || footerLeft) && (
            <div className="px-4 pt-3 pb-[calc(0.75rem+env(safe-area-inset-bottom))] sm:px-5 sm:py-3 border-t border-border bg-muted/35 flex flex-col-reverse sm:flex-row sm:items-center sm:justify-between gap-2.5 sm:gap-3 shrink-0">
              <div className="flex items-center gap-2 min-w-0">{footerLeft}</div>
              <div className="flex items-center justify-end gap-2 shrink-0 flex-wrap">{footer}</div>
            </div>
          )}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
