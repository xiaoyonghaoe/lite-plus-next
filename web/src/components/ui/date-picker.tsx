import * as PopoverPrimitive from '@radix-ui/react-popover';
import {
  Calendar,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  Clock,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { cn } from '@/lib/utils';

const WEEKDAYS = ['一', '二', '三', '四', '五', '六', '日'] as const;
const HOURS = Array.from({ length: 24 }, (_, i) => i);
const MINUTES = Array.from({ length: 60 }, (_, i) => i);

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function toYmd(year: number, monthIndex: number, day: number): string {
  return `${year}-${pad2(monthIndex + 1)}-${pad2(day)}`;
}

function getTodayYmd(): string {
  const now = new Date();
  return toYmd(now.getFullYear(), now.getMonth(), now.getDate());
}

function parseYmdParts(value: string): { year: number; monthIndex: number; day: number } | null {
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(value.trim());
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (!Number.isFinite(year) || month < 1 || month > 12 || day < 1 || day > 31) return null;
  return { year, monthIndex: month - 1, day };
}

function parseTimeParts(value: string): { hour: number; minute: number } | null {
  const match = /^(\d{1,2}):(\d{2})/.exec(value.trim());
  if (!match) return null;
  const hour = Number(match[1]);
  const minute = Number(match[2]);
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59) return null;
  return { hour, minute };
}

function parseDateTimeParts(
  value: string,
): { year: number; monthIndex: number; day: number; hour: number; minute: number } | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const [datePart, timePart] = trimmed.split(/[T ]/);
  const d = parseYmdParts(datePart ?? '');
  if (!d) return null;
  const t = parseTimeParts(timePart ?? '00:00') ?? { hour: 0, minute: 0 };
  return { ...d, ...t };
}

interface DayCell {
  ymd: string;
  day: number;
  inCurrentMonth: boolean;
}

function buildMonthGrid(year: number, monthIndex: number): DayCell[] {
  const firstOfMonth = new Date(year, monthIndex, 1);
  // Convert Sunday=0..Saturday=6 into Monday=0..Sunday=6
  const startOffset = (firstOfMonth.getDay() + 6) % 7;
  const daysInCurr = new Date(year, monthIndex + 1, 0).getDate();
  const daysInPrev = new Date(year, monthIndex, 0).getDate();

  const prevYear = monthIndex === 0 ? year - 1 : year;
  const prevMonth = monthIndex === 0 ? 11 : monthIndex - 1;
  const nextYear = monthIndex === 11 ? year + 1 : year;
  const nextMonth = monthIndex === 11 ? 0 : monthIndex + 1;

  const cells: DayCell[] = [];
  for (let i = startOffset - 1; i >= 0; i--) {
    const day = daysInPrev - i;
    cells.push({ ymd: toYmd(prevYear, prevMonth, day), day, inCurrentMonth: false });
  }
  for (let day = 1; day <= daysInCurr; day++) {
    cells.push({ ymd: toYmd(year, monthIndex, day), day, inCurrentMonth: true });
  }
  let nextDay = 1;
  while (cells.length < 42) {
    cells.push({ ymd: toYmd(nextYear, nextMonth, nextDay), day: nextDay, inCurrentMonth: false });
    nextDay++;
  }
  return cells;
}

interface CalendarGridProps {
  selectedYmd: string;
  viewYear: number;
  viewMonth: number;
  onChangeView: (year: number, monthIndex: number) => void;
  onSelectDay: (ymd: string) => void;
}

function CalendarGrid({
  selectedYmd,
  viewYear,
  viewMonth,
  onChangeView,
  onSelectDay,
}: CalendarGridProps) {
  const todayYmd = getTodayYmd();
  const cells = useMemo(() => buildMonthGrid(viewYear, viewMonth), [viewYear, viewMonth]);

  const shiftMonth = (delta: number) => {
    const d = new Date(viewYear, viewMonth + delta, 1);
    onChangeView(d.getFullYear(), d.getMonth());
  };

  return (
    <div className="w-[244px] select-none">
      <div className="mb-2.5 flex items-center justify-between gap-1">
        <div className="flex items-center gap-0.5">
          <button
            type="button"
            aria-label="上一年"
            onClick={() => onChangeView(viewYear - 1, viewMonth)}
            className="inline-flex h-6 w-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
          >
            <ChevronsLeft className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            aria-label="上个月"
            onClick={() => shiftMonth(-1)}
            className="inline-flex h-6 w-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
          </button>
        </div>

        <span className="text-xs font-semibold tabular-nums text-foreground">
          {viewYear}年 {pad2(viewMonth + 1)}月
        </span>

        <div className="flex items-center gap-0.5">
          <button
            type="button"
            aria-label="下个月"
            onClick={() => shiftMonth(1)}
            className="inline-flex h-6 w-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
          >
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            aria-label="下一年"
            onClick={() => onChangeView(viewYear + 1, viewMonth)}
            className="inline-flex h-6 w-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
          >
            <ChevronsRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div className="mb-1 grid grid-cols-7 gap-0.5 text-center">
        {WEEKDAYS.map((wd) => (
          <span
            key={wd}
            className="flex h-6 items-center justify-center text-[11px] font-medium text-muted-foreground"
          >
            {wd}
          </span>
        ))}
      </div>

      <div className="grid grid-cols-7 gap-0.5">
        {cells.map((cell) => {
          const isSelected = selectedYmd === cell.ymd;
          const isToday = todayYmd === cell.ymd;
          return (
            <button
              key={cell.ymd}
              type="button"
              onClick={() => onSelectDay(cell.ymd)}
              className={cn(
                'flex h-7 w-full items-center justify-center rounded-md text-xs tabular-nums transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-ring',
                isSelected
                  ? 'bg-primary font-semibold text-primary-foreground shadow-sm hover:opacity-90'
                  : cell.inCurrentMonth
                    ? 'font-medium text-foreground hover:bg-accent hover:text-accent-foreground'
                    : 'text-muted-foreground opacity-35 hover:bg-accent hover:opacity-75',
                !isSelected &&
                  isToday &&
                  (cell.inCurrentMonth
                    ? 'font-semibold text-primary ring-1 ring-inset ring-primary'
                    : 'font-semibold text-primary opacity-65 ring-1 ring-inset ring-primary'),
              )}
            >
              {cell.day}
            </button>
          );
        })}
      </div>
    </div>
  );
}

interface TimeColumnsProps {
  hour: number;
  minute: number;
  open: boolean;
  onSelectHour: (h: number) => void;
  onSelectMinute: (m: number) => void;
  heightClass?: string;
}

function TimeColumns({
  hour,
  minute,
  open,
  onSelectHour,
  onSelectMinute,
  heightClass = 'h-[212px]',
}: TimeColumnsProps) {
  const hourListRef = useRef<HTMLDivElement | null>(null);
  const minuteListRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const raf = requestAnimationFrame(() => {
      const hEl = hourListRef.current?.querySelector<HTMLElement>('[data-active="true"]');
      const mEl = minuteListRef.current?.querySelector<HTMLElement>('[data-active="true"]');
      hEl?.scrollIntoView({ block: 'center' });
      mEl?.scrollIntoView({ block: 'center' });
    });
    return () => cancelAnimationFrame(raf);
  }, [open]);

  return (
    <div className="grid grid-cols-2 gap-1.5">
      <div className="flex flex-col">
        <span className="mb-1 text-center text-[11px] font-medium text-muted-foreground">时</span>
        <div
          ref={hourListRef}
          className={cn(
            'overflow-y-auto rounded-md border border-border/60 bg-muted/25 p-0.5',
            heightClass,
          )}
        >
          {HOURS.map((h) => {
            const active = h === hour;
            return (
              <button
                key={h}
                type="button"
                data-active={active ? 'true' : undefined}
                onClick={() => onSelectHour(h)}
                className={cn(
                  'flex h-7 w-full items-center justify-center rounded text-xs tabular-nums transition-colors',
                  active
                    ? 'bg-primary font-semibold text-primary-foreground shadow-sm'
                    : 'text-foreground hover:bg-accent hover:text-accent-foreground',
                )}
              >
                {pad2(h)}
              </button>
            );
          })}
        </div>
      </div>

      <div className="flex flex-col">
        <span className="mb-1 text-center text-[11px] font-medium text-muted-foreground">分</span>
        <div
          ref={minuteListRef}
          className={cn(
            'overflow-y-auto rounded-md border border-border/60 bg-muted/25 p-0.5',
            heightClass,
          )}
        >
          {MINUTES.map((m) => {
            const active = m === minute;
            return (
              <button
                key={m}
                type="button"
                data-active={active ? 'true' : undefined}
                onClick={() => onSelectMinute(m)}
                className={cn(
                  'flex h-7 w-full items-center justify-center rounded text-xs tabular-nums transition-colors',
                  active
                    ? 'bg-primary font-semibold text-primary-foreground shadow-sm'
                    : 'text-foreground hover:bg-accent hover:text-accent-foreground',
                )}
              >
                {pad2(m)}
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}

const POPOVER_SURFACE_CLASS =
  'z-[150] rounded-xl border border-border bg-popover p-3 text-popover-foreground shadow-lg outline-none data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0 data-[state=closed]:zoom-out-95 data-[state=open]:zoom-in-95 data-[side=bottom]:slide-in-from-top-1 data-[side=top]:slide-in-from-bottom-1';

const TRIGGER_BASE_CLASS =
  'flex h-8 w-full items-center justify-between gap-2 rounded-md border border-input bg-card px-2.5 py-1.5 text-xs text-foreground shadow-sm transition-colors hover:border-foreground/30 focus:outline-none focus:ring-1 focus:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70';

export interface DatePickerProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  clearable?: boolean;
  disabled?: boolean;
  className?: string;
  ariaLabel?: string;
}

export function DatePicker({
  value,
  onChange,
  placeholder = '选择日期',
  clearable = true,
  disabled = false,
  className,
  ariaLabel,
}: DatePickerProps) {
  const [open, setOpen] = useState(false);
  const parsed = useMemo(() => parseYmdParts(value), [value]);
  const [viewYear, setViewYear] = useState(() => parsed?.year ?? new Date().getFullYear());
  const [viewMonth, setViewMonth] = useState(() => parsed?.monthIndex ?? new Date().getMonth());

  const handleOpenChange = (next: boolean) => {
    if (next) {
      const base = parseYmdParts(value);
      const now = new Date();
      setViewYear(base?.year ?? now.getFullYear());
      setViewMonth(base?.monthIndex ?? now.getMonth());
    }
    setOpen(next);
  };

  const selectedYmd = parsed ? toYmd(parsed.year, parsed.monthIndex, parsed.day) : '';

  return (
    <PopoverPrimitive.Root open={open} onOpenChange={handleOpenChange}>
      <PopoverPrimitive.Trigger asChild>
        <button
          type="button"
          disabled={disabled}
          aria-label={ariaLabel}
          className={cn(TRIGGER_BASE_CLASS, className)}
        >
          <span className="flex min-w-0 items-center gap-2">
            <Calendar className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
            <span
              className={cn(
                'truncate tabular-nums',
                selectedYmd ? 'text-foreground' : 'text-muted-foreground',
              )}
            >
              {selectedYmd || placeholder}
            </span>
          </span>
          {clearable && selectedYmd && !disabled && (
            <span
              role="button"
              tabIndex={0}
              aria-label="清空日期"
              onClick={(e) => {
                e.preventDefault();
                e.stopPropagation();
                onChange('');
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  e.stopPropagation();
                  onChange('');
                }
              }}
              className="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
            >
              <X className="h-3 w-3" />
            </span>
          )}
        </button>
      </PopoverPrimitive.Trigger>
      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content
          align="start"
          sideOffset={6}
          className={POPOVER_SURFACE_CLASS}
        >
          <CalendarGrid
            selectedYmd={selectedYmd}
            viewYear={viewYear}
            viewMonth={viewMonth}
            onChangeView={(y, m) => {
              setViewYear(y);
              setViewMonth(m);
            }}
            onSelectDay={(ymd) => {
              onChange(ymd);
              setOpen(false);
            }}
          />
          <div className="mt-2.5 flex items-center justify-between border-t border-border pt-2">
            <button
              type="button"
              onClick={() => {
                onChange(getTodayYmd());
                setOpen(false);
              }}
              className="rounded-md px-2 py-1 text-[11px] font-medium text-primary transition-colors hover:bg-accent"
            >
              今天
            </button>
            {clearable && (
              <button
                type="button"
                onClick={() => {
                  onChange('');
                  setOpen(false);
                }}
                className="rounded-md px-2 py-1 text-[11px] font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
              >
                清空
              </button>
            )}
          </div>
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  );
}

export interface DateTimePickerProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  clearable?: boolean;
  disabled?: boolean;
  className?: string;
  ariaLabel?: string;
}

export function DateTimePicker({
  value,
  onChange,
  placeholder = '选择日期与时间',
  clearable = false,
  disabled = false,
  className,
  ariaLabel,
}: DateTimePickerProps) {
  const [open, setOpen] = useState(false);
  const parsed = useMemo(() => parseDateTimeParts(value), [value]);
  const [viewYear, setViewYear] = useState(() => parsed?.year ?? new Date().getFullYear());
  const [viewMonth, setViewMonth] = useState(() => parsed?.monthIndex ?? new Date().getMonth());

  const handleOpenChange = (next: boolean) => {
    if (next) {
      const base = parseDateTimeParts(value);
      const now = new Date();
      setViewYear(base?.year ?? now.getFullYear());
      setViewMonth(base?.monthIndex ?? now.getMonth());
    }
    setOpen(next);
  };

  const selectedYmd = parsed ? toYmd(parsed.year, parsed.monthIndex, parsed.day) : '';
  const activeHour = parsed?.hour ?? 0;
  const activeMinute = parsed?.minute ?? 0;
  const displayText = parsed
    ? `${selectedYmd} ${pad2(parsed.hour)}:${pad2(parsed.minute)}`
    : '';

  const emit = (ymd: string, hour: number, minute: number) => {
    onChange(`${ymd}T${pad2(hour)}:${pad2(minute)}`);
  };

  return (
    <PopoverPrimitive.Root open={open} onOpenChange={handleOpenChange}>
      <PopoverPrimitive.Trigger asChild>
        <button
          type="button"
          disabled={disabled}
          aria-label={ariaLabel}
          className={cn(TRIGGER_BASE_CLASS, className)}
        >
          <span className="flex min-w-0 items-center gap-2">
            <Calendar className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
            <span
              className={cn(
                'truncate tabular-nums',
                displayText ? 'text-foreground' : 'text-muted-foreground',
              )}
            >
              {displayText || placeholder}
            </span>
          </span>
          {clearable && displayText && !disabled && (
            <span
              role="button"
              tabIndex={0}
              aria-label="清空日期时间"
              onClick={(e) => {
                e.preventDefault();
                e.stopPropagation();
                onChange('');
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  e.stopPropagation();
                  onChange('');
                }
              }}
              className="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
            >
              <X className="h-3 w-3" />
            </span>
          )}
        </button>
      </PopoverPrimitive.Trigger>
      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content
          align="start"
          sideOffset={6}
          className={POPOVER_SURFACE_CLASS}
        >
          <div className="flex flex-col gap-3 sm:flex-row">
            <CalendarGrid
              selectedYmd={selectedYmd}
              viewYear={viewYear}
              viewMonth={viewMonth}
              onChangeView={(y, m) => {
                setViewYear(y);
                setViewMonth(m);
              }}
              onSelectDay={(ymd) => {
                const parts = parseYmdParts(ymd);
                if (parts) {
                  setViewYear(parts.year);
                  setViewMonth(parts.monthIndex);
                }
                emit(ymd, activeHour, activeMinute);
              }}
            />
            <div className="w-full border-t border-border pt-2.5 sm:w-[116px] sm:border-l sm:border-t-0 sm:pl-3 sm:pt-0">
              <div className="mb-1.5 flex items-center justify-center gap-1 text-xs font-semibold tabular-nums text-foreground">
                <Clock className="h-3.5 w-3.5 text-muted-foreground" />
                <span>
                  {pad2(activeHour)}:{pad2(activeMinute)}
                </span>
              </div>
              <TimeColumns
                hour={activeHour}
                minute={activeMinute}
                open={open}
                heightClass="h-[196px]"
                onSelectHour={(h) => emit(selectedYmd || getTodayYmd(), h, activeMinute)}
                onSelectMinute={(m) => emit(selectedYmd || getTodayYmd(), activeHour, m)}
              />
            </div>
          </div>

          <div className="mt-2.5 flex items-center justify-between border-t border-border pt-2">
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => {
                  const now = new Date();
                  const ymd = toYmd(now.getFullYear(), now.getMonth(), now.getDate());
                  setViewYear(now.getFullYear());
                  setViewMonth(now.getMonth());
                  emit(ymd, now.getHours(), now.getMinutes());
                }}
                className="rounded-md px-2 py-1 text-[11px] font-medium text-primary transition-colors hover:bg-accent"
              >
                此刻
              </button>
              {clearable && (
                <button
                  type="button"
                  onClick={() => {
                    onChange('');
                    setOpen(false);
                  }}
                  className="rounded-md px-2 py-1 text-[11px] font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
                >
                  清空
                </button>
              )}
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="rounded-md bg-primary px-2.5 py-1 text-[11px] font-medium text-primary-foreground shadow-sm transition-colors hover:opacity-90"
            >
              确定
            </button>
          </div>
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  );
}

export interface TimePickerProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  className?: string;
  ariaLabel?: string;
}

const TIME_PRESETS = ['00:00', '04:00', '08:00'] as const;

export function TimePicker({
  value,
  onChange,
  placeholder = '选择时间',
  disabled = false,
  className,
  ariaLabel,
}: TimePickerProps) {
  const [open, setOpen] = useState(false);
  const parsed = useMemo(() => parseTimeParts(value), [value]);
  const activeHour = parsed?.hour ?? 0;
  const activeMinute = parsed?.minute ?? 0;
  const displayText = parsed ? `${pad2(parsed.hour)}:${pad2(parsed.minute)}` : '';

  return (
    <PopoverPrimitive.Root open={open} onOpenChange={setOpen}>
      <PopoverPrimitive.Trigger asChild>
        <button
          type="button"
          disabled={disabled}
          aria-label={ariaLabel}
          className={cn(TRIGGER_BASE_CLASS, className)}
        >
          <span className="flex min-w-0 items-center gap-2">
            <Clock className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
            <span
              className={cn(
                'truncate font-mono tabular-nums',
                displayText ? 'text-foreground' : 'text-muted-foreground',
              )}
            >
              {displayText || placeholder}
            </span>
          </span>
        </button>
      </PopoverPrimitive.Trigger>
      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content
          align="start"
          sideOffset={6}
          className={cn(POPOVER_SURFACE_CLASS, 'w-[184px] p-2.5')}
        >
          <div className="mb-2 flex items-center justify-between px-0.5">
            <span className="text-[11px] font-medium text-muted-foreground">选择时刻</span>
            <span className="font-mono text-xs font-semibold tabular-nums text-foreground">
              {pad2(activeHour)}:{pad2(activeMinute)}
            </span>
          </div>
          <TimeColumns
            hour={activeHour}
            minute={activeMinute}
            open={open}
            heightClass="h-[188px]"
            onSelectHour={(h) => onChange(`${pad2(h)}:${pad2(activeMinute)}`)}
            onSelectMinute={(m) => onChange(`${pad2(activeHour)}:${pad2(m)}`)}
          />
          <div className="mt-2 flex items-center justify-between gap-1 border-t border-border pt-2">
            <div className="flex items-center gap-1">
              {TIME_PRESETS.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => {
                    onChange(preset);
                    setOpen(false);
                  }}
                  className="rounded px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
                >
                  {preset}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="rounded-md bg-primary px-2 py-0.5 text-[11px] font-medium text-primary-foreground transition-colors hover:bg-primary/90"
            >
              确定
            </button>
          </div>
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  );
}
