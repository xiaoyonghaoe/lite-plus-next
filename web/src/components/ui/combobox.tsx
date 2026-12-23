import * as PopoverPrimitive from '@radix-ui/react-popover';
import { Check, ChevronDown, Plus, X } from 'lucide-react';
import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent,
  type KeyboardEvent,
} from 'react';
import { cn } from '@/lib/utils';

export interface ComboboxOption {
  value: string;
  label: string;
  description?: string;
  badge?: string;
  keywords?: string;
}

const POPOVER_CONTENT_CLASS =
  'z-[150] overflow-hidden rounded-md border border-border bg-popover text-popover-foreground shadow-md outline-none data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0 data-[state=closed]:zoom-out-95 data-[state=open]:zoom-in-95 data-[side=bottom]:slide-in-from-top-1 data-[side=top]:slide-in-from-bottom-1';

function matchesOption(opt: ComboboxOption, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return (
    opt.value.toLowerCase().includes(q) ||
    opt.label.toLowerCase().includes(q) ||
    (opt.description ? opt.description.toLowerCase().includes(q) : false) ||
    (opt.badge ? opt.badge.toLowerCase().includes(q) : false) ||
    (opt.keywords ? opt.keywords.toLowerCase().includes(q) : false)
  );
}

function splitTokens(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export interface MultiComboboxProps {
  values: readonly string[];
  onChange: (next: string[]) => void;
  options: readonly ComboboxOption[];
  placeholder?: string;
  emptyText?: string;
  creatable?: boolean;
  createLabelPrefix?: string;
  disabled?: boolean;
  mono?: boolean;
  tagTone?: 'primary' | 'warning' | 'neutral';
  className?: string;
  ariaLabel?: string;
  footerHint?: string;
  resolveTagLabel?: (value: string) => string;
}

const TAG_TONE_CLASS: Record<'primary' | 'warning' | 'neutral', string> = {
  primary: 'border-primary/25 bg-primary/10 text-primary',
  warning: 'border-amber-500/30 bg-amber-500/10 text-[var(--warning)]',
  neutral: 'border-border bg-muted/70 text-foreground',
};

/**
 * Searchable (and optionally creatable) multi-select combobox that echoes
 * selected items directly inside the input box as removable tags.
 */
export function MultiCombobox({
  values,
  onChange,
  options,
  placeholder = '点击选择或输入搜索...',
  emptyText = '无匹配项',
  creatable = false,
  createLabelPrefix = '添加自定义',
  disabled = false,
  mono = false,
  tagTone = 'primary',
  className,
  ariaLabel,
  footerHint,
  resolveTagLabel,
}: MultiComboboxProps) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [highlightIdx, setHighlightIdx] = useState(0);
  const [anchorWidth, setAnchorWidth] = useState<number | undefined>(undefined);

  const anchorRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  const selectedSet = useMemo(() => new Set(values), [values]);
  const optionMap = useMemo(() => new Map(options.map((o) => [o.value, o])), [options]);

  const filteredOptions = useMemo(
    () => options.filter((o) => matchesOption(o, query)),
    [options, query],
  );

  const trimmedQuery = query.trim();
  const canCreate = useMemo(() => {
    if (!creatable || !trimmedQuery) return false;
    const exactInOptions = options.some(
      (o) => o.value.toLowerCase() === trimmedQuery.toLowerCase(),
    );
    const exactSelected = values.some(
      (v) => v.toLowerCase() === trimmedQuery.toLowerCase(),
    );
    return !exactInOptions && !exactSelected;
  }, [creatable, trimmedQuery, options, values]);

  type ListEntry =
    | { kind: 'create'; value: string }
    | { kind: 'option'; option: ComboboxOption };

  const entries: ListEntry[] = useMemo(() => {
    const list: ListEntry[] = [];
    if (canCreate) {
      list.push({ kind: 'create', value: trimmedQuery });
    }
    for (const opt of filteredOptions) {
      list.push({ kind: 'option', option: opt });
    }
    return list;
  }, [canCreate, trimmedQuery, filteredOptions]);

  useEffect(() => {
    if (!open) return;
    const el = anchorRef.current;
    if (!el) return;
    const syncWidth = () => setAnchorWidth(el.offsetWidth);
    syncWidth();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(syncWidth);
    ro.observe(el);
    return () => ro.disconnect();
  }, [open]);

  useEffect(() => {
    setHighlightIdx(0);
  }, [query, open]);

  useEffect(() => {
    if (!open || !listRef.current) return;
    const activeEl = listRef.current.querySelector<HTMLElement>('[data-highlighted="true"]');
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [highlightIdx, open]);

  const addValues = (rawTokens: readonly string[]) => {
    const next = [...values];
    const seen = new Set(values);
    let changed = false;
    for (const raw of rawTokens) {
      const clean = raw.trim();
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        next.push(clean);
        changed = true;
      }
    }
    if (changed) onChange(next);
  };

  const toggleValue = (val: string) => {
    if (selectedSet.has(val)) {
      onChange(values.filter((v) => v !== val));
    } else {
      onChange([...values, val]);
    }
  };

  const removeValue = (val: string) => {
    onChange(values.filter((v) => v !== val));
  };

  const handleSelectEntry = (entry: ListEntry) => {
    if (entry.kind === 'create') {
      addValues(splitTokens(entry.value));
      setQuery('');
    } else {
      toggleValue(entry.option.value);
      setQuery('');
    }
    inputRef.current?.focus();
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (disabled) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      setHighlightIdx((prev) => (entries.length > 0 ? (prev + 1) % entries.length : 0));
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      setHighlightIdx((prev) =>
        entries.length > 0 ? (prev - 1 + entries.length) % entries.length : 0,
      );
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      if (!open) {
        if (creatable && trimmedQuery) {
          addValues(splitTokens(trimmedQuery));
          setQuery('');
        } else {
          setOpen(true);
        }
        return;
      }
      const target = entries[highlightIdx];
      if (target) {
        handleSelectEntry(target);
      } else if (creatable && trimmedQuery) {
        addValues(splitTokens(trimmedQuery));
        setQuery('');
      }
      return;
    }
    if (e.key === ',' && creatable && trimmedQuery) {
      e.preventDefault();
      addValues(splitTokens(trimmedQuery));
      setQuery('');
      return;
    }
    if (e.key === 'Backspace' && query === '' && values.length > 0) {
      const last = values[values.length - 1];
      if (last !== undefined) removeValue(last);
      return;
    }
    if (e.key === 'Escape' && open) {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
    }
  };

  const handlePaste = (e: ClipboardEvent<HTMLInputElement>) => {
    if (!creatable || disabled) return;
    const text = e.clipboardData.getData('text');
    if (/[,\n]/.test(text)) {
      e.preventDefault();
      addValues(splitTokens(text));
      setQuery('');
    }
  };

  const getTagLabel = (val: string): string => {
    if (resolveTagLabel) return resolveTagLabel(val);
    return optionMap.get(val)?.label ?? val;
  };

  return (
    <PopoverPrimitive.Root open={open && !disabled} onOpenChange={setOpen} modal={false}>
      <PopoverPrimitive.Anchor asChild>
        <div
          ref={anchorRef}
          onClick={() => {
            if (disabled) return;
            inputRef.current?.focus();
            setOpen(true);
          }}
          className={cn(
            'flex min-h-[34px] w-full flex-wrap items-center gap-1 rounded-md border border-input bg-card px-2 py-1 text-xs text-foreground shadow-sm transition-colors',
            disabled
              ? 'cursor-not-allowed bg-muted/60 text-muted-foreground opacity-70'
              : 'cursor-text hover:border-foreground/30 focus-within:ring-1 focus-within:ring-ring',
            className,
          )}
        >
          {values.map((val) => (
            <span
              key={val}
              className={cn(
                'inline-flex max-w-full items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] leading-tight',
                TAG_TONE_CLASS[tagTone],
                mono && 'font-mono',
              )}
            >
              <span className="truncate">{getTagLabel(val)}</span>
              {!disabled && (
                <button
                  type="button"
                  tabIndex={-1}
                  aria-label={`移除 ${getTagLabel(val)}`}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                  }}
                  onClick={(e) => {
                    e.stopPropagation();
                    removeValue(val);
                  }}
                  className="shrink-0 opacity-75 hover:opacity-100 hover:text-destructive transition-colors"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </span>
          ))}

          <input
            ref={inputRef}
            type="text"
            value={query}
            disabled={disabled}
            aria-label={ariaLabel}
            aria-expanded={open && !disabled}
            role="combobox"
            autoComplete="off"
            placeholder={values.length === 0 ? placeholder : creatable ? '继续搜索或输入...' : '继续搜索...'}
            onFocus={() => {
              if (!disabled) setOpen(true);
            }}
            onChange={(e) => {
              setQuery(e.target.value);
              if (!open) setOpen(true);
            }}
            onKeyDown={handleKeyDown}
            onPaste={handlePaste}
            className={cn(
              'min-w-[84px] flex-1 bg-transparent py-0.5 text-xs text-foreground outline-none placeholder:text-muted-foreground disabled:cursor-not-allowed',
              mono && 'font-mono',
            )}
          />

          <div className="ml-auto flex shrink-0 items-center gap-1 pl-1">
            {values.length > 0 && !disabled && (
              <button
                type="button"
                tabIndex={-1}
                title="清空已选"
                aria-label="清空已选"
                onMouseDown={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                }}
                onClick={(e) => {
                  e.stopPropagation();
                  onChange([]);
                  setQuery('');
                  inputRef.current?.focus();
                }}
                className="rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground transition-colors"
              >
                <X className="h-3 w-3" />
              </button>
            )}
            <button
              type="button"
              tabIndex={-1}
              disabled={disabled}
              aria-label="切换下拉列表"
              onMouseDown={(e) => {
                e.preventDefault();
                e.stopPropagation();
              }}
              onClick={(e) => {
                e.stopPropagation();
                if (disabled) return;
                setOpen((prev) => {
                  const next = !prev;
                  if (next) inputRef.current?.focus();
                  return next;
                });
              }}
              className="rounded p-0.5 text-muted-foreground hover:text-foreground transition-colors disabled:pointer-events-none"
            >
              <ChevronDown
                className={cn(
                  'h-3.5 w-3.5 transition-transform duration-150',
                  open && !disabled && 'rotate-180',
                )}
              />
            </button>
          </div>
        </div>
      </PopoverPrimitive.Anchor>

      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content
          align="start"
          sideOffset={4}
          onOpenAutoFocus={(e) => e.preventDefault()}
          onCloseAutoFocus={(e) => e.preventDefault()}
          onInteractOutside={(e) => {
            if (anchorRef.current?.contains(e.target as Node)) {
              e.preventDefault();
            }
          }}
          style={
            anchorWidth
              ? { width: anchorWidth, maxWidth: 'calc(100vw - 1.5rem)' }
              : { maxWidth: 'calc(100vw - 1.5rem)' }
          }
          className={cn(POPOVER_CONTENT_CLASS, 'min-w-[200px]')}
        >
          <div
            ref={listRef}
            role="listbox"
            aria-multiselectable="true"
            onWheel={(e) => e.stopPropagation()}
            className="max-h-60 overflow-y-auto p-1 scrollbar-thin"
          >
            {entries.length === 0 ? (
              <div className="px-2.5 py-4 text-center text-[11px] text-muted-foreground">
                {emptyText}
              </div>
            ) : (
              entries.map((entry, idx) => {
                const highlighted = idx === highlightIdx;
                if (entry.kind === 'create') {
                  return (
                    <button
                      key={`__create__:${entry.value}`}
                      type="button"
                      role="option"
                      aria-selected={false}
                      data-highlighted={highlighted ? 'true' : undefined}
                      onMouseEnter={() => setHighlightIdx(idx)}
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={() => handleSelectEntry(entry)}
                      className={cn(
                        'flex w-full items-center gap-2 rounded-sm px-2 py-1.5 text-left text-xs transition-colors',
                        highlighted
                          ? 'bg-accent text-accent-foreground'
                          : 'text-foreground hover:bg-accent/70',
                      )}
                    >
                      <Plus className="h-3.5 w-3.5 shrink-0 text-primary" />
                      <span className="truncate">
                        {createLabelPrefix}：
                        <span className={cn('font-medium text-primary', mono && 'font-mono')}>
                          {entry.value}
                        </span>
                      </span>
                    </button>
                  );
                }

                const opt = entry.option;
                const isSelected = selectedSet.has(opt.value);
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    data-highlighted={highlighted ? 'true' : undefined}
                    onMouseEnter={() => setHighlightIdx(idx)}
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => handleSelectEntry(entry)}
                    className={cn(
                      'flex w-full items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-left text-xs transition-colors',
                      highlighted
                        ? 'bg-accent text-accent-foreground'
                        : isSelected
                          ? 'bg-primary/5 text-foreground'
                          : 'text-foreground hover:bg-accent/70',
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className={cn('truncate font-medium', mono && 'font-mono')}>
                          {opt.label}
                        </span>
                        {opt.badge && (
                          <span className="shrink-0 rounded border border-border bg-muted/70 px-1 py-0 text-[10px] font-mono text-muted-foreground">
                            {opt.badge}
                          </span>
                        )}
                      </div>
                      {opt.description && (
                        <div className="truncate text-[11px] text-muted-foreground">
                          {opt.description}
                        </div>
                      )}
                    </div>
                    <span className="flex h-4 w-4 shrink-0 items-center justify-center">
                      {isSelected && <Check className="h-3.5 w-3.5 text-primary" />}
                    </span>
                  </button>
                );
              })
            )}
          </div>
          {(footerHint || creatable) && (
            <div className="border-t border-border bg-muted/30 px-2.5 py-1 text-[10px] text-muted-foreground">
              {footerHint ?? '输入关键词筛选预设，或直接输入自定义值按 Enter 添加'}
            </div>
          )}
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  );
}

export interface EditableComboboxProps {
  value: string;
  onChange: (next: string) => void;
  options: readonly ComboboxOption[];
  placeholder?: string;
  emptyText?: string;
  disabled?: boolean;
  mono?: boolean;
  className?: string;
  ariaLabel?: string;
  footerHint?: string;
}

/**
 * Editable single-value combobox: echoes the current value directly inside the
 * input box, lets the user either pick from preset dropdown options or type any
 * custom value directly.
 */
export function EditableCombobox({
  value,
  onChange,
  options,
  placeholder = '选择或直接输入...',
  emptyText = '按回车保留当前输入值',
  disabled = false,
  mono = false,
  className,
  ariaLabel,
  footerHint,
}: EditableComboboxProps) {
  const [open, setOpen] = useState(false);
  const [isFiltering, setIsFiltering] = useState(false);
  const [highlightIdx, setHighlightIdx] = useState(0);
  const [anchorWidth, setAnchorWidth] = useState<number | undefined>(undefined);

  const anchorRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  const filteredOptions = useMemo(() => {
    if (!isFiltering || !value.trim()) return options;
    return options.filter((o) => matchesOption(o, value));
  }, [options, value, isFiltering]);

  useEffect(() => {
    if (!open) return;
    const el = anchorRef.current;
    if (!el) return;
    const syncWidth = () => setAnchorWidth(el.offsetWidth);
    syncWidth();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(syncWidth);
    ro.observe(el);
    return () => ro.disconnect();
  }, [open]);

  useEffect(() => {
    setHighlightIdx(0);
  }, [value, open, isFiltering]);

  useEffect(() => {
    if (!open || !listRef.current) return;
    const activeEl = listRef.current.querySelector<HTMLElement>('[data-highlighted="true"]');
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [highlightIdx, open]);

  const handleSelect = (opt: ComboboxOption) => {
    onChange(opt.value);
    setIsFiltering(false);
    setOpen(false);
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (disabled) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      setHighlightIdx((prev) =>
        filteredOptions.length > 0 ? (prev + 1) % filteredOptions.length : 0,
      );
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      setHighlightIdx((prev) =>
        filteredOptions.length > 0
          ? (prev - 1 + filteredOptions.length) % filteredOptions.length
          : 0,
      );
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      if (open && filteredOptions[highlightIdx]) {
        handleSelect(filteredOptions[highlightIdx]);
      } else {
        setOpen(false);
      }
      return;
    }
    if (e.key === 'Escape' && open) {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
    }
  };

  return (
    <PopoverPrimitive.Root
      open={open && !disabled}
      onOpenChange={(next) => {
        setOpen(next);
        if (!next) setIsFiltering(false);
      }}
      modal={false}
    >
      <PopoverPrimitive.Anchor asChild>
        <div
          ref={anchorRef}
          onClick={() => {
            if (disabled) return;
            inputRef.current?.focus();
            setOpen(true);
          }}
          className={cn(
            'flex h-8 w-full items-center gap-1 rounded-md border border-input bg-card px-2.5 text-xs text-foreground shadow-sm transition-colors',
            disabled
              ? 'cursor-not-allowed bg-muted/60 text-muted-foreground opacity-70'
              : 'cursor-text hover:border-foreground/30 focus-within:ring-1 focus-within:ring-ring',
            className,
          )}
        >
          <input
            ref={inputRef}
            type="text"
            value={value}
            disabled={disabled}
            aria-label={ariaLabel}
            aria-expanded={open && !disabled}
            role="combobox"
            autoComplete="off"
            placeholder={placeholder}
            onFocus={() => {
              if (!disabled) {
                setIsFiltering(false);
                setOpen(true);
              }
            }}
            onChange={(e) => {
              onChange(e.target.value);
              setIsFiltering(true);
              if (!open) setOpen(true);
            }}
            onKeyDown={handleKeyDown}
            className={cn(
              'min-w-0 flex-1 bg-transparent py-1 text-xs text-foreground outline-none placeholder:text-muted-foreground disabled:cursor-not-allowed',
              mono && 'font-mono',
            )}
          />
          <div className="flex shrink-0 items-center gap-0.5">
            {value.trim() !== '' && !disabled && (
              <button
                type="button"
                tabIndex={-1}
                title="清空（恢复不限）"
                aria-label="清空"
                onMouseDown={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                }}
                onClick={(e) => {
                  e.stopPropagation();
                  onChange('');
                  setIsFiltering(false);
                  inputRef.current?.focus();
                }}
                className="rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground transition-colors"
              >
                <X className="h-3 w-3" />
              </button>
            )}
            <button
              type="button"
              tabIndex={-1}
              disabled={disabled}
              aria-label="切换预设下拉"
              onMouseDown={(e) => {
                e.preventDefault();
                e.stopPropagation();
              }}
              onClick={(e) => {
                e.stopPropagation();
                if (disabled) return;
                setOpen((prev) => {
                  const next = !prev;
                  if (next) {
                    setIsFiltering(false);
                    inputRef.current?.focus();
                  }
                  return next;
                });
              }}
              className="rounded p-0.5 text-muted-foreground hover:text-foreground transition-colors disabled:pointer-events-none"
            >
              <ChevronDown
                className={cn(
                  'h-3.5 w-3.5 transition-transform duration-150',
                  open && !disabled && 'rotate-180',
                )}
              />
            </button>
          </div>
        </div>
      </PopoverPrimitive.Anchor>

      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content
          align="start"
          sideOffset={4}
          onOpenAutoFocus={(e) => e.preventDefault()}
          onCloseAutoFocus={(e) => e.preventDefault()}
          onInteractOutside={(e) => {
            if (anchorRef.current?.contains(e.target as Node)) {
              e.preventDefault();
            }
          }}
          style={
            anchorWidth
              ? { width: anchorWidth, maxWidth: 'calc(100vw - 1.5rem)' }
              : { maxWidth: 'calc(100vw - 1.5rem)' }
          }
          className={cn(POPOVER_CONTENT_CLASS, 'min-w-[180px]')}
        >
          <div
            ref={listRef}
            role="listbox"
            onWheel={(e) => e.stopPropagation()}
            className="max-h-60 overflow-y-auto p-1 scrollbar-thin"
          >
            {filteredOptions.length === 0 ? (
              <div className="px-2.5 py-3 text-center text-[11px] text-muted-foreground">
                {emptyText}
              </div>
            ) : (
              filteredOptions.map((opt, idx) => {
                const highlighted = idx === highlightIdx;
                const isSelected = value.trim() === opt.value;
                return (
                  <button
                    key={opt.value === '' ? '__empty__' : opt.value}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    data-highlighted={highlighted ? 'true' : undefined}
                    onMouseEnter={() => setHighlightIdx(idx)}
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => handleSelect(opt)}
                    className={cn(
                      'flex w-full items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-left text-xs transition-colors',
                      highlighted
                        ? 'bg-accent text-accent-foreground'
                        : isSelected
                          ? 'bg-primary/5 text-foreground'
                          : 'text-foreground hover:bg-accent/70',
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className={cn('truncate font-medium', mono && opt.value && 'font-mono')}>
                        {opt.label}
                      </div>
                      {opt.description && (
                        <div className="truncate text-[11px] text-muted-foreground">
                          {opt.description}
                        </div>
                      )}
                    </div>
                    <span className="flex h-4 w-4 shrink-0 items-center justify-center">
                      {isSelected && <Check className="h-3.5 w-3.5 text-primary" />}
                    </span>
                  </button>
                );
              })
            )}
          </div>
          {footerHint && (
            <div className="border-t border-border bg-muted/30 px-2.5 py-1 text-[10px] text-muted-foreground">
              {footerHint}
            </div>
          )}
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  );
}

export interface SearchableSelectProps {
  value: string;
  onChange: (next: string) => void;
  options: readonly ComboboxOption[];
  placeholder?: string;
  searchPlaceholder?: string;
  emptyText?: string;
  disabled?: boolean;
  className?: string;
  ariaLabel?: string;
}

/**
 * Single-select dropdown with an inline search filter in the popover.
 */
export function SearchableSelect({
  value,
  onChange,
  options,
  placeholder = '请选择...',
  searchPlaceholder = '输入关键词筛选...',
  emptyText = '无匹配项',
  disabled = false,
  className,
  ariaLabel,
}: SearchableSelectProps) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [highlightIdx, setHighlightIdx] = useState(0);
  const [anchorWidth, setAnchorWidth] = useState<number | undefined>(undefined);

  const anchorRef = useRef<HTMLButtonElement | null>(null);
  const searchRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  const selectedOpt = useMemo(
    () => options.find((o) => o.value === value) ?? null,
    [options, value],
  );

  const filteredOptions = useMemo(
    () => options.filter((o) => matchesOption(o, query)),
    [options, query],
  );

  useEffect(() => {
    if (!open) return;
    const el = anchorRef.current;
    if (!el) return;
    const syncWidth = () => setAnchorWidth(el.offsetWidth);
    syncWidth();
    const raf = requestAnimationFrame(() => searchRef.current?.focus());
    if (typeof ResizeObserver === 'undefined') return () => cancelAnimationFrame(raf);
    const ro = new ResizeObserver(syncWidth);
    ro.observe(el);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, [open]);

  useEffect(() => {
    setHighlightIdx(0);
  }, [query, open]);

  useEffect(() => {
    if (!open || !listRef.current) return;
    const activeEl = listRef.current.querySelector<HTMLElement>('[data-highlighted="true"]');
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [highlightIdx, open]);

  const handleSelect = (opt: ComboboxOption) => {
    onChange(opt.value);
    setQuery('');
    setOpen(false);
  };

  return (
    <PopoverPrimitive.Root
      open={open && !disabled}
      onOpenChange={(next) => {
        setOpen(next);
        if (!next) setQuery('');
      }}
      modal={false}
    >
      <PopoverPrimitive.Trigger asChild>
        <button
          ref={anchorRef}
          type="button"
          disabled={disabled}
          aria-label={ariaLabel}
          className={cn(
            'flex h-8 w-full items-center justify-between gap-2 rounded-md border border-input bg-card px-2.5 py-1.5 text-xs text-foreground shadow-sm transition-colors hover:border-foreground/30 focus:outline-none focus:ring-1 focus:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70',
            className,
          )}
        >
          <span className="flex min-w-0 items-center gap-1.5 truncate">
            {selectedOpt ? (
              <>
                <span className="font-mono font-medium truncate">{selectedOpt.label}</span>
                {selectedOpt.description && (
                  <span className="truncate text-muted-foreground">· {selectedOpt.description}</span>
                )}
              </>
            ) : (
              <span className="text-muted-foreground">{placeholder}</span>
            )}
          </span>
          <ChevronDown
            className={cn(
              'h-3.5 w-3.5 shrink-0 text-muted-foreground transition-transform duration-150',
              open && !disabled && 'rotate-180',
            )}
          />
        </button>
      </PopoverPrimitive.Trigger>

      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content
          align="start"
          sideOffset={4}
          style={
            anchorWidth
              ? { width: Math.max(anchorWidth, 260), maxWidth: 'calc(100vw - 1.5rem)' }
              : { minWidth: 260, maxWidth: 'calc(100vw - 1.5rem)' }
          }
          className={POPOVER_CONTENT_CLASS}
        >
          <div className="border-b border-border p-1.5">
            <input
              ref={searchRef}
              type="text"
              autoComplete="off"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'ArrowDown') {
                  e.preventDefault();
                  setHighlightIdx((p) => (filteredOptions.length > 0 ? (p + 1) % filteredOptions.length : 0));
                } else if (e.key === 'ArrowUp') {
                  e.preventDefault();
                  setHighlightIdx((p) =>
                    filteredOptions.length > 0 ? (p - 1 + filteredOptions.length) % filteredOptions.length : 0,
                  );
                } else if (e.key === 'Enter') {
                  e.preventDefault();
                  const target = filteredOptions[highlightIdx];
                  if (target) handleSelect(target);
                } else if (e.key === 'Escape') {
                  e.preventDefault();
                  e.stopPropagation();
                  setOpen(false);
                }
              }}
              placeholder={searchPlaceholder}
              className="h-7 w-full rounded border border-input bg-card px-2 text-xs text-foreground outline-none placeholder:text-muted-foreground focus:ring-1 focus:ring-ring"
            />
          </div>
          <div
            ref={listRef}
            role="listbox"
            onWheel={(e) => e.stopPropagation()}
            className="max-h-64 overflow-y-auto p-1 scrollbar-thin"
          >
            {filteredOptions.length === 0 ? (
              <div className="px-2.5 py-4 text-center text-[11px] text-muted-foreground">
                {emptyText}
              </div>
            ) : (
              filteredOptions.map((opt, idx) => {
                const highlighted = idx === highlightIdx;
                const isSelected = opt.value === value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    data-highlighted={highlighted ? 'true' : undefined}
                    onMouseEnter={() => setHighlightIdx(idx)}
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => handleSelect(opt)}
                    className={cn(
                      'flex w-full items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-left text-xs transition-colors',
                      highlighted
                        ? 'bg-accent text-accent-foreground'
                        : isSelected
                          ? 'bg-primary/5 text-foreground'
                          : 'text-foreground hover:bg-accent/70',
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate font-mono font-medium">{opt.label}</span>
                        {opt.badge && (
                          <span className="shrink-0 rounded border border-border bg-muted/70 px-1 py-0 text-[10px] text-muted-foreground">
                            {opt.badge}
                          </span>
                        )}
                      </div>
                      {opt.description && (
                        <div className="truncate text-[11px] text-muted-foreground">
                          {opt.description}
                        </div>
                      )}
                    </div>
                    <span className="flex h-4 w-4 shrink-0 items-center justify-center">
                      {isSelected && <Check className="h-3.5 w-3.5 text-primary" />}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  );
}
