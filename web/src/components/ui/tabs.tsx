import * as TabsPrimitive from '@radix-ui/react-tabs';
import { forwardRef, type ComponentPropsWithoutRef, type ElementRef, type ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { Pill } from './Pill';

export const Tabs = TabsPrimitive.Root;
export const TabsContent = TabsPrimitive.Content;

export const TabsList = forwardRef<
  ElementRef<typeof TabsPrimitive.List>,
  ComponentPropsWithoutRef<typeof TabsPrimitive.List> & {
    variant?: 'underline' | 'segmented';
  }
>(({ className, variant = 'underline', ...props }, ref) => (
  <TabsPrimitive.List
    ref={ref}
    className={cn(
      variant === 'underline'
        ? 'inline-flex items-center gap-5 whitespace-nowrap overflow-x-auto overflow-y-hidden'
        : 'inline-flex items-center gap-0.5 rounded-lg border border-border/80 bg-muted/70 p-0.5 whitespace-nowrap',
      className,
    )}
    {...props}
  />
));
TabsList.displayName = 'TabsList';

export const TabsTrigger = forwardRef<
  ElementRef<typeof TabsPrimitive.Trigger>,
  ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger> & {
    variant?: 'underline' | 'segmented';
  }
>(({ className, variant = 'underline', ...props }, ref) => (
  <TabsPrimitive.Trigger
    ref={ref}
    className={cn(
      'inline-flex items-center justify-center gap-1.5 text-xs font-medium transition-all outline-none disabled:pointer-events-none disabled:opacity-50',
      variant === 'underline'
        ? 'relative rounded-t-md px-0.5 pb-2.5 pt-1 text-muted-foreground hover:text-foreground focus-visible:text-foreground after:pointer-events-none after:absolute after:inset-x-0 after:bottom-0 after:h-0.5 after:rounded-full after:bg-transparent after:transition-colors data-[state=active]:font-semibold data-[state=active]:text-primary data-[state=active]:after:bg-primary'
        : 'rounded-md px-2.5 py-1 text-muted-foreground hover:text-foreground focus-visible:ring-1 focus-visible:ring-ring data-[state=active]:bg-card data-[state=active]:text-foreground data-[state=active]:shadow-sm',
      className,
    )}
    {...props}
  />
));
TabsTrigger.displayName = 'TabsTrigger';

export interface TabOption<T extends string> {
  key: T;
  label: string;
  badge?: string;
  icon?: ReactNode;
}

export function UnderlineTabs<T extends string>({
  tabs,
  value,
  onValueChange,
  className,
  listClassName,
}: {
  tabs: readonly TabOption<T>[];
  value: T;
  onValueChange: (next: T) => void;
  className?: string;
  listClassName?: string;
}) {
  return (
    <Tabs value={value} onValueChange={(v) => onValueChange(v as T)} className={className}>
      <TabsList variant="underline" className={listClassName}>
        {tabs.map((tab) => {
          const isActive = tab.key === value;
          return (
            <TabsTrigger key={tab.key} value={tab.key} variant="underline">
              {tab.icon}
              <span>{tab.label}</span>
              {tab.badge && (
                <Pill variant={isActive ? 'primary' : 'muted'} className="text-[10px] px-1.5 py-0">
                  {tab.badge}
                </Pill>
              )}
            </TabsTrigger>
          );
        })}
      </TabsList>
    </Tabs>
  );
}

export function SegmentedTabs<T extends string>({
  tabs,
  value,
  onValueChange,
  className,
  listClassName,
  triggerClassName,
}: {
  tabs: readonly TabOption<T>[];
  value: T;
  onValueChange: (next: T) => void;
  className?: string;
  listClassName?: string;
  triggerClassName?: string;
}) {
  return (
    <Tabs value={value} onValueChange={(v) => onValueChange(v as T)} className={className}>
      <TabsList variant="segmented" className={listClassName}>
        {tabs.map((tab) => (
          <TabsTrigger
            key={tab.key}
            value={tab.key}
            variant="segmented"
            className={triggerClassName}
          >
            {tab.icon}
            <span>{tab.label}</span>
          </TabsTrigger>
        ))}
      </TabsList>
    </Tabs>
  );
}
