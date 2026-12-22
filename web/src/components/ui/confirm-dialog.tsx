import * as DialogPrimitive from '@radix-ui/react-dialog';
import { AlertTriangle } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';

export interface ConfirmOptions {
  title?: string;
  description: string;
  confirmText?: string;
  cancelText?: string;
  destructive?: boolean;
}

interface PendingConfirm extends Required<ConfirmOptions> {
  resolve: (accepted: boolean) => void;
}

type ConfirmListener = (req: PendingConfirm | null) => void;

const listeners = new Set<ConfirmListener>();
let activeRequest: PendingConfirm | null = null;

function notify(req: PendingConfirm | null) {
  activeRequest = req;
  listeners.forEach((fn) => fn(req));
}

/**
 * Imperative shadcn/Radix confirmation dialog replacing browser-native `window.confirm`.
 * Mount `<ConfirmDialogHost />` once at app root.
 */
export function confirmAction(input: string | ConfirmOptions): Promise<boolean> {
  const opts: ConfirmOptions = typeof input === 'string' ? { description: input } : input;
  return new Promise<boolean>((resolve) => {
    if (activeRequest) {
      activeRequest.resolve(false);
    }
    notify({
      title: opts.title ?? '确认操作',
      description: opts.description,
      confirmText: opts.confirmText ?? '确认执行',
      cancelText: opts.cancelText ?? '取消',
      destructive: opts.destructive ?? true,
      resolve,
    });
  });
}

export function ConfirmDialogHost() {
  const [req, setReq] = useState<PendingConfirm | null>(activeRequest);

  useEffect(() => {
    listeners.add(setReq);
    return () => {
      listeners.delete(setReq);
    };
  }, []);

  const settle = (accepted: boolean) => {
    const current = activeRequest;
    notify(null);
    current?.resolve(accepted);
  };

  return (
    <DialogPrimitive.Root
      open={Boolean(req)}
      onOpenChange={(open) => {
        if (!open) settle(false);
      }}
    >
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-[160] modal-backdrop data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0" />
        <DialogPrimitive.Content className="fixed left-1/2 top-1/2 z-[161] w-[calc(100vw-2rem)] max-w-[420px] -translate-x-1/2 -translate-y-1/2 rounded-xl border border-border bg-card p-5 text-card-foreground shadow-xl outline-none data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0 data-[state=closed]:zoom-out-95 data-[state=open]:zoom-in-95">
          <div className="flex items-start gap-3">
            <div
              className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${
                req?.destructive
                  ? 'border-destructive/30 bg-destructive/10 text-destructive'
                  : 'border-primary/25 bg-primary/10 text-primary'
              }`}
            >
              <AlertTriangle className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1 space-y-1.5">
              <DialogPrimitive.Title className="text-sm font-semibold text-foreground">
                {req?.title ?? '确认操作'}
              </DialogPrimitive.Title>
              <DialogPrimitive.Description className="text-xs leading-relaxed text-muted-foreground break-words">
                {req?.description}
              </DialogPrimitive.Description>
            </div>
          </div>

          <div className="mt-5 flex items-center justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => settle(false)}>
              {req?.cancelText ?? '取消'}
            </Button>
            <Button
              variant={req?.destructive ? 'destructive' : 'default'}
              size="sm"
              onClick={() => settle(true)}
            >
              {req?.confirmText ?? '确认执行'}
            </Button>
          </div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
