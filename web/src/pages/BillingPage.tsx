import {
  ArrowRight,
  CalendarClock,
  Check,
  ChevronLeft,
  ChevronRight,
  Plus,
  RefreshCw,
  RotateCw,
  Trash2,
  Wallet,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { confirmAction } from '@/components/ui/confirm-dialog';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { DatePicker } from '@/components/ui/date-picker';
import { Input, Label } from '@/components/ui/input';
import { NumberInput } from '@/components/ui/NumberInput';
import { AppSelect } from '@/components/ui/select';
import {
  useBillingRecords,
  useBillingRenewalPlan,
  useCreateBillingRecordMutation,
  useDeleteBillingRecordMutation,
  useFxRates,
  useRefreshFxRatesMutation,
  useRenewServerBillingMutation,
  useServers,
  useUpdateRenewalSelectionsMutation,
} from '../api/endpoints';
import type { BillingRecordItem, ServerItem } from '../api/types';
import { FeedbackBanner } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import {
  addMonthsClamped,
  billingCycleDaysToMonths,
  convertMicros,
  daysInMonth,
  formatMicros,
  formatYmd,
  MICROS_PER_UNIT,
  parseYmd,
  projectRenewalsForMonth,
  type DisplayCurrency,
} from '../lib/billing';

type CalMode = 'month' | 'day';
type RenewPeriod = 'monthly' | 'quarterly' | 'yearly';
type ExtraRecordType = Exclude<BillingRecordItem['type'], 'renewal'>;

interface LedgerDisplayRow {
  id: string;
  date: string;
  serverUuid: string | null;
  serverName: string;
  type: BillingRecordItem['type'];
  category: string;
  note: string;
  amountMicros: number;
  currency: string;
  displayAmountMicros?: number;
  displayCurrency?: string;
  status: 'paid' | 'upcoming';
  autoRenewal?: boolean;
  projected?: boolean;
  overdue?: boolean;
  pricePerTbCny?: number | null;
}

const DEFAULT_FALLBACK_FX_RATES: Record<string, number> = {
  USD: 1,
  CNY: 7.25,
  EUR: 0.92,
  GBP: 0.79,
  HKD: 7.8,
  CAD: 1.38,
};

const RENEW_PERIOD_OPTIONS: ReadonlyArray<{
  key: RenewPeriod;
  label: string;
  months: number;
  defaultDiscount: number;
  badge: string;
}> = [
  { key: 'monthly', label: '月付', months: 1, defaultDiscount: 0, badge: '默认无优惠' },
  { key: 'quarterly', label: '季付', months: 3, defaultDiscount: 10, badge: '默认 10% 优惠' },
  { key: 'yearly', label: '年付', months: 12, defaultDiscount: 20, badge: '默认 20% 优惠' },
];

const NUMBER_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs font-mono text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70';

function resolveLedgerDisplayMicros(
  row: LedgerDisplayRow,
  targetCurrency: DisplayCurrency,
  fxRates: Record<string, number>,
): number {
  if (
    row.status === 'paid' &&
    typeof row.displayAmountMicros === 'number' &&
    row.displayCurrency === targetCurrency
  ) {
    return row.displayAmountMicros;
  }
  return convertMicros(row.amountMicros, row.currency, targetCurrency, fxRates);
}

const RECORD_TYPE_LABEL: Record<BillingRecordItem['type'], string> = {
  renewal: '周期续费',
  ip_change: '更换 IP',
  traffic_reset: '流量重置',
  one_time: '一次性 / 其他',
};

const TYPE_BUCKET_META: ReadonlyArray<{
  key: BillingRecordItem['type'];
  label: string;
  shortLabel: string;
  color: string;
}> = [
  { key: 'renewal', label: '周期续费', shortLabel: '续费', color: 'var(--primary)' },
  { key: 'ip_change', label: '更换 IP', shortLabel: '换 IP', color: '#f59e0b' },
  { key: 'traffic_reset', label: '流量重置', shortLabel: '流量重置', color: '#10b981' },
  { key: 'one_time', label: '一次性 / 其他', shortLabel: '一次性', color: '#8b5cf6' },
];

function makeMonthKey(year: number, month1To12: number): string {
  return `${year}-${String(month1To12).padStart(2, '0')}`;
}

function formatMoneyCompact(amountMicros: number, currency: DisplayCurrency): string {
  const sym = currency === 'CNY' ? '¥' : '$';
  const val = amountMicros / MICROS_PER_UNIT;
  if (val >= 1000) return `${sym}${Math.round(val)}`;
  if (val >= 100) return `${sym}${Math.round(val)}`;
  return `${sym}${val.toFixed(1)}`;
}

function computeBaseRenewalMicros(server: ServerItem, months: number): number {
  if (server.billing_price_micros <= 0) return 0;
  const cycleMonths = billingCycleDaysToMonths(server.billing_cycle_days);
  if (cycleMonths > 0) {
    return Math.round((server.billing_price_micros * months) / cycleMonths);
  }
  if (server.billing_cycle_days > 0) {
    return Math.round((server.billing_price_micros * months * 30) / server.billing_cycle_days);
  }
  return server.billing_price_micros * months;
}

function previewNewExpiryYmd(
  currentExpiredAt: string | null,
  todayYmd: string,
  months: number,
): string {
  const today = parseYmd(todayYmd);
  if (!today) return todayYmd;
  let anchor = today;
  if (currentExpiredAt) {
    const expYmd = parseYmd(currentExpiredAt);
    if (expYmd) {
      const expTs = Date.UTC(expYmd.year, expYmd.month - 1, expYmd.day);
      const todayTs = Date.UTC(today.year, today.month - 1, today.day);
      if (todayTs - expTs <= 30 * 86_400_000) {
        anchor = expYmd;
      }
    }
  }
  const next = addMonthsClamped(anchor, months);
  if (formatYmd(next) <= todayYmd) {
    return formatYmd(addMonthsClamped(today, months));
  }
  return formatYmd(next);
}

export function BillingPage() {
  const [currency, setCurrency] = useState<DisplayCurrency>('CNY');
  const recordsQuery = useBillingRecords(currency);
  const serversQuery = useServers();
  const fxQuery = useFxRates();
  const refreshFxMutation = useRefreshFxRatesMutation();
  const createMutation = useCreateBillingRecordMutation();
  const deleteMutation = useDeleteBillingRecordMutation();
  const renewServerMutation = useRenewServerBillingMutation();
  const updateSelectionsMutation = useUpdateRenewalSelectionsMutation();

  const now = useMemo(() => new Date(), []);
  const todayYmd = formatYmd({
    year: now.getFullYear(),
    month: now.getMonth() + 1,
    day: now.getDate(),
  });
  const currentYm = makeMonthKey(now.getFullYear(), now.getMonth() + 1);
  const nextMonthTotal = now.getFullYear() * 12 + now.getMonth() + 1;
  const nextMonthYear = Math.floor(nextMonthTotal / 12);
  const nextMonthNum = (nextMonthTotal % 12) + 1;
  const nextMonthYm = makeMonthKey(nextMonthYear, nextMonthNum);
  const maxPlanTotal = now.getFullYear() * 12 + now.getMonth() + 12;
  const maxPlanMonthYm = makeMonthKey(Math.floor(maxPlanTotal / 12), (maxPlanTotal % 12) + 1);

  const [calMode, setCalMode] = useState<CalMode>('month');
  const [calYear, setCalYear] = useState(now.getFullYear());
  const [calMonth, setCalMonth] = useState(now.getMonth() + 1);
  const [selectedMonth, setSelectedMonth] = useState<number | null>(now.getMonth() + 1);
  const [selectedDay, setSelectedDay] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [serverFilter, setServerFilter] = useState<string>('all');

  // Local optimistic override map for upcoming renewal selection (`${ym}:${serverUuid}` -> boolean)
  const [selectionOverrides, setSelectionOverrides] = useState<Record<string, boolean>>({});

  // Sync persisted renewal plan selections ONLY when the focused month is within [currentYm, currentYm+12m].
  const focusedPlanMonth =
    calMode === 'day'
      ? makeMonthKey(calYear, calMonth)
      : selectedMonth !== null
        ? makeMonthKey(calYear, selectedMonth)
        : nextMonthYm;
  const validPlanMonth =
    focusedPlanMonth >= currentYm && focusedPlanMonth <= maxPlanMonthYm
      ? focusedPlanMonth
      : null;
  const renewalPlanQuery = useBillingRenewalPlan(validPlanMonth, currency);

  // Add non-renewal expense record modal (renewal is excluded)
  const [addOpen, setAddOpen] = useState(false);
  const [addServerUuid, setAddServerUuid] = useState('');
  const [addPaidDate, setAddPaidDate] = useState(todayYmd);
  const [addType, setAddType] = useState<ExtraRecordType>('ip_change');
  const [addAmount, setAddAmount] = useState('');
  const [addCurrency, setAddCurrency] = useState('USD');
  const [addNote, setAddNote] = useState('');

  // Server renewal modal
  const [renewServer, setRenewServer] = useState<ServerItem | null>(null);
  const [renewPeriod, setRenewPeriod] = useState<RenewPeriod>('monthly');
  const [renewDiscount, setRenewDiscount] = useState<number>(0);
  const [renewPaidDate, setRenewPaidDate] = useState<string>(todayYmd);
  const [renewCurrency, setRenewCurrency] = useState<string>('USD');
  const [renewCustomAmount, setRenewCustomAmount] = useState<string>('');
  const [renewNote, setRenewNote] = useState<string>('');

  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const records = useMemo(() => recordsQuery.data ?? [], [recordsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const serverMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s])), [servers]);
  const fxRates = useMemo(
    () => ({
      ...DEFAULT_FALLBACK_FX_RATES,
      ...(fxQuery.data?.rates ?? {}),
    }),
    [fxQuery.data],
  );
  const usdToCny = fxRates['CNY'] ?? 7.25;

  const persistedSelectionMap = useMemo(() => {
    const map = new Map<string, boolean>();
    if (!validPlanMonth) return map;
    for (const item of renewalPlanQuery.data?.items ?? []) {
      map.set(`${validPlanMonth}:${item.server_uuid}`, item.selected);
    }
    return map;
  }, [renewalPlanQuery.data, validPlanMonth]);

  const isUpcomingSelected = (row: LedgerDisplayRow): boolean => {
    if (!row.serverUuid) return true;
    const key = `${row.date.slice(0, 7)}:${row.serverUuid}`;
    if (key in selectionOverrides) {
      return Boolean(selectionOverrides[key]);
    }
    if (persistedSelectionMap.has(key)) {
      return Boolean(persistedSelectionMap.get(key));
    }
    return true;
  };

  const handleToggleUpcomingSelections = async (
    rows: LedgerDisplayRow[],
    selected: boolean,
  ) => {
    const byMonth = new Map<string, Array<{ server_uuid: string; selected: boolean }>>();
    const nextOverrides: Record<string, boolean> = {};
    for (const r of rows) {
      if (r.status !== 'upcoming' || !r.serverUuid) continue;
      const ym = r.date.slice(0, 7);
      nextOverrides[`${ym}:${r.serverUuid}`] = selected;
      const list = byMonth.get(ym) ?? [];
      if (!list.some((x) => x.server_uuid === r.serverUuid)) {
        list.push({ server_uuid: r.serverUuid, selected });
      }
      byMonth.set(ym, list);
    }
    if (byMonth.size === 0) return;

    setSelectionOverrides((prev) => ({ ...prev, ...nextOverrides }));
    const persistEntries = [...byMonth.entries()].filter(
      ([ym]) => ym >= currentYm && ym <= maxPlanMonthYm,
    );
    if (persistEntries.length === 0) return;
    setErrorState(null);
    try {
      await Promise.all(
        persistEntries.map(([target_month, selections]) =>
          updateSelectionsMutation.mutateAsync({ target_month, selections }),
        ),
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const openRenewModalByUuid = (serverUuid: string | null) => {
    if (!serverUuid) return;
    const srv = serverMap.get(serverUuid);
    if (!srv) return;
    setRenewServer(srv);
    setRenewPeriod('monthly');
    setRenewDiscount(0);
    setRenewPaidDate(todayYmd);
    setRenewCurrency((srv.billing_currency || 'USD').toUpperCase());
    setRenewCustomAmount('');
    setRenewNote('');
  };

  const handleSelectRenewPeriod = (nextPeriod: RenewPeriod) => {
    const opt = RENEW_PERIOD_OPTIONS.find((o) => o.key === nextPeriod);
    setRenewPeriod(nextPeriod);
    setRenewDiscount(opt?.defaultDiscount ?? 0);
    setRenewCustomAmount('');
  };

  const activeRenewPeriodMeta =
    RENEW_PERIOD_OPTIONS.find((o) => o.key === renewPeriod) ?? RENEW_PERIOD_OPTIONS[0]!;

  const renewCalc = useMemo(() => {
    if (!renewServer) {
      return {
        baseMicros: 0,
        discountMicros: 0,
        finalMicros: 0,
        finalDisplayMicros: 0,
        oldExpiryLabel: '永久 / 未设置',
        newExpiryYmd: todayYmd,
      };
    }
    const baseMicros = computeBaseRenewalMicros(renewServer, activeRenewPeriodMeta.months);
    const safeDisc = Math.min(100, Math.max(0, Number.isFinite(renewDiscount) ? renewDiscount : 0));
    const discountedMicros = Math.round(baseMicros * ((100 - safeDisc) / 100));
    const parsedCustom = renewCustomAmount.trim() !== '' ? Number(renewCustomAmount) : NaN;
    const finalMicros =
      Number.isFinite(parsedCustom) && parsedCustom >= 0
        ? Math.round(parsedCustom * MICROS_PER_UNIT)
        : discountedMicros;
    const discountMicros = Math.max(0, baseMicros - finalMicros);
    const finalDisplayMicros = convertMicros(finalMicros, renewCurrency, currency, fxRates);
    const oldYmd = renewServer.billing_expired_at ? parseYmd(renewServer.billing_expired_at) : null;
    const newExpiryYmd = previewNewExpiryYmd(
      renewServer.billing_expired_at,
      todayYmd,
      activeRenewPeriodMeta.months,
    );
    return {
      baseMicros,
      discountMicros,
      finalMicros,
      finalDisplayMicros,
      oldExpiryLabel: oldYmd ? formatYmd(oldYmd) : '永久 / 未设置',
      newExpiryYmd,
    };
  }, [
    renewServer,
    activeRenewPeriodMeta.months,
    renewDiscount,
    renewCustomAmount,
    renewCurrency,
    currency,
    fxRates,
    todayYmd,
  ]);

  // Build upcoming renewal ledger items for `calYear` from real server expiry/cycle data
  const upcomingYearRows = useMemo<LedgerDisplayRow[]>(() => {
    const candidates = servers.map((s) => ({
      uuid: s.uuid,
      name: s.name,
      price_micros: s.billing_price_micros,
      currency: s.billing_currency || 'USD',
      cycle_days: s.billing_cycle_days,
      expired_at: s.billing_expired_at,
      auto_renewal: s.auto_renewal,
      traffic_limit_bytes: s.traffic_limit_bytes,
    }));
    const rows: LedgerDisplayRow[] = [];
    for (let m = 1; m <= 12; m += 1) {
      const ym = makeMonthKey(calYear, m);
      if (ym < currentYm) continue;
      const projected = projectRenewalsForMonth(candidates, ym, todayYmd, fxRates);
      for (const item of projected) {
        for (const dueDate of item.due_dates) {
          if (dueDate < todayYmd) continue;
          rows.push({
            id: `up-${item.server_uuid}-${dueDate}`,
            date: dueDate,
            serverUuid: item.server_uuid,
            serverName: item.server_name,
            type: 'renewal',
            category: '计划续费',
            note: item.auto_renewal ? '自动续费计划' : '到期需手动续费',
            amountMicros: item.unit_price_micros,
            currency: item.currency,
            status: 'upcoming',
            autoRenewal: item.auto_renewal,
            projected: item.projected,
            overdue: item.overdue,
            pricePerTbCny: item.price_per_tb_cny,
          });
        }
      }
    }
    return rows;
  }, [servers, calYear, currentYm, todayYmd, fxRates]);

  const paidRows = useMemo<LedgerDisplayRow[]>(
    () =>
      records.map((r) => ({
        id: r.id,
        date: r.paid_date,
        serverUuid: r.server_uuid,
        serverName: r.server_name || '通用费用',
        type: r.type,
        category: RECORD_TYPE_LABEL[r.type],
        note: r.note,
        amountMicros: r.amount_micros,
        currency: r.currency,
        displayAmountMicros: r.display_amount_micros,
        displayCurrency: r.display_currency,
        status: 'paid',
      })),
    [records],
  );

  const combinedLedger = useMemo<LedgerDisplayRow[]>(
    () => [...paidRows, ...upcomingYearRows],
    [paidRows, upcomingYearRows],
  );

  // Calendar KPI scope prefix (Year in Month mode, Month in Day mode)
  const activeMonthKey = makeMonthKey(calYear, calMonth);
  const kpiScopePrefix = calMode === 'month' ? `${calYear}-` : `${activeMonthKey}-`;

  const kpiPaidRows = useMemo(
    () => paidRows.filter((r) => r.date.startsWith(kpiScopePrefix)),
    [paidRows, kpiScopePrefix],
  );
  const kpiUpcomingRows = useMemo(
    () => upcomingYearRows.filter((r) => r.date.startsWith(kpiScopePrefix)),
    [upcomingYearRows, kpiScopePrefix],
  );

  const kpiPaidDisplayMicros = useMemo(
    () =>
      kpiPaidRows.reduce(
        (sum, r) => sum + resolveLedgerDisplayMicros(r, currency, fxRates),
        0,
      ),
    [kpiPaidRows, currency, fxRates],
  );

  const kpiPaidUsdMicros = useMemo(
    () =>
      kpiPaidRows.reduce(
        (sum, r) => sum + convertMicros(r.amountMicros, r.currency, 'USD', fxRates),
        0,
      ),
    [kpiPaidRows, fxRates],
  );

  const kpiUpcomingDisplayMicros = useMemo(
    () =>
      kpiUpcomingRows.reduce(
        (sum, r) => sum + convertMicros(r.amountMicros, r.currency, currency, fxRates),
        0,
      ),
    [kpiUpcomingRows, currency, fxRates],
  );

  const kpiExtraCount = useMemo(
    () => kpiPaidRows.filter((r) => r.type !== 'renewal').length,
    [kpiPaidRows],
  );

  const activePaidMonthsCount = useMemo(
    () => new Set(kpiPaidRows.map((r) => r.date.slice(0, 7))).size,
    [kpiPaidRows],
  );

  const dayCountInCal = daysInMonth(calYear, calMonth);
  const avgDisplayMicros =
    calMode === 'month'
      ? activePaidMonthsCount > 0
        ? Math.round(kpiPaidDisplayMicros / activePaidMonthsCount)
        : 0
      : Math.round(kpiPaidDisplayMicros / Math.max(1, dayCountInCal));

  // Always show all 4 expense types in the left card
  const allTypeBreakdown = useMemo(() => {
    const totals: Record<BillingRecordItem['type'], { micros: number; count: number }> = {
      renewal: { micros: 0, count: 0 },
      ip_change: { micros: 0, count: 0 },
      traffic_reset: { micros: 0, count: 0 },
      one_time: { micros: 0, count: 0 },
    };
    for (const r of kpiPaidRows) {
      totals[r.type].micros += resolveLedgerDisplayMicros(r, currency, fxRates);
      totals[r.type].count += 1;
    }
    return TYPE_BUCKET_META.map((meta) => ({
      ...meta,
      micros: totals[meta.key].micros,
      count: totals[meta.key].count,
      pct:
        kpiPaidDisplayMicros > 0
          ? Math.round((totals[meta.key].micros / kpiPaidDisplayMicros) * 100)
          : 0,
    }));
  }, [kpiPaidRows, kpiPaidDisplayMicros, currency, fxRates]);

  const activeTypeSegments = useMemo(
    () => allTypeBreakdown.filter((b) => b.micros > 0),
    [allTypeBreakdown],
  );

  const topServersBreakdown = useMemo(() => {
    const map = new Map<string, number>();
    for (const r of kpiPaidRows) {
      const amt = resolveLedgerDisplayMicros(r, currency, fxRates);
      map.set(r.serverName, (map.get(r.serverName) ?? 0) + amt);
    }
    return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
  }, [kpiPaidRows, currency, fxRates]);

  const maxServerSpend = topServersBreakdown[0]?.[1] ?? 1;

  // Month-view 12-month totals for `calYear` (both paid amount AND upcoming amount!)
  const monthlyTotals = useMemo(() => {
    return Array.from({ length: 12 }, (_, idx) => {
      const m = idx + 1;
      const key = makeMonthKey(calYear, m);
      const prefix = `${key}-`;
      const mPaid = paidRows.filter((r) => r.date.startsWith(prefix));
      const mUp = upcomingYearRows.filter((r) => r.date.startsWith(prefix));
      const paidMicros = mPaid.reduce(
        (s, r) => s + resolveLedgerDisplayMicros(r, currency, fxRates),
        0,
      );
      const upMicros = mUp.reduce(
        (s, r) => s + convertMicros(r.amountMicros, r.currency, currency, fxRates),
        0,
      );
      return {
        month: m,
        key,
        paidCount: mPaid.length,
        upCount: mUp.length,
        paidMicros,
        upMicros,
        combinedMicros: paidMicros + upMicros,
      };
    });
  }, [paidRows, upcomingYearRows, calYear, currency, fxRates]);

  const maxMonthlyMicros = Math.max(1, ...monthlyTotals.map((m) => m.combinedMicros));

  // Day-view data for `calYear-calMonth` (both paid amount AND upcoming amount!)
  const firstMonOffset = (new Date(Date.UTC(calYear, calMonth - 1, 1)).getUTCDay() + 6) % 7;

  const dayTotals = useMemo(() => {
    const map = new Map<
      string,
      { paidMicros: number; paidCount: number; dueMicros: number; dueCount: number }
    >();
    for (const r of paidRows) {
      if (!r.date.startsWith(`${activeMonthKey}-`)) continue;
      const cur = map.get(r.date) ?? { paidMicros: 0, paidCount: 0, dueMicros: 0, dueCount: 0 };
      cur.paidMicros += resolveLedgerDisplayMicros(r, currency, fxRates);
      cur.paidCount += 1;
      map.set(r.date, cur);
    }
    for (const r of upcomingYearRows) {
      if (!r.date.startsWith(`${activeMonthKey}-`)) continue;
      const cur = map.get(r.date) ?? { paidMicros: 0, paidCount: 0, dueMicros: 0, dueCount: 0 };
      cur.dueMicros += convertMicros(r.amountMicros, r.currency, currency, fxRates);
      cur.dueCount += 1;
      map.set(r.date, cur);
    }
    return map;
  }, [paidRows, upcomingYearRows, activeMonthKey, currency, fxRates]);

  // Unified list scope & filtering
  const listScopeInfo = useMemo(() => {
    if (calMode === 'month') {
      if (selectedMonth !== null) {
        return {
          exactDate: false,
          prefix: `${makeMonthKey(calYear, selectedMonth)}-`,
          label: `${calYear}年${selectedMonth}月`,
          showReset: true,
          resetLabel: '查看全年',
          showDrill: true,
        };
      }
      return {
        exactDate: false,
        prefix: `${calYear}-`,
        label: `${calYear}全年`,
        showReset: false,
        resetLabel: '查看全年',
        showDrill: false,
      };
    }
    if (selectedDay) {
      return {
        exactDate: true,
        prefix: selectedDay,
        label: selectedDay,
        showReset: true,
        resetLabel: '查看整月',
        showDrill: false,
      };
    }
    return {
      exactDate: false,
      prefix: `${activeMonthKey}-`,
      label: `${calYear}年${calMonth}月`,
      showReset: false,
      resetLabel: '查看整月',
      showDrill: false,
    };
  }, [calMode, calYear, calMonth, activeMonthKey, selectedMonth, selectedDay]);

  const filteredListRows = useMemo(() => {
    return combinedLedger
      .filter((r) => {
        const matchesDate = listScopeInfo.exactDate
          ? r.date === listScopeInfo.prefix
          : r.date.startsWith(listScopeInfo.prefix);
        if (!matchesDate) return false;
        if (typeFilter === 'upcoming') {
          if (r.status !== 'upcoming') return false;
        } else if (typeFilter === 'renewal') {
          if (r.type !== 'renewal' || r.status !== 'paid') return false;
        } else if (typeFilter !== 'all') {
          if (r.type !== typeFilter) return false;
        }
        if (serverFilter !== 'all' && r.serverUuid !== serverFilter) return false;
        return true;
      })
      .sort((a, b) => {
        // Put upcoming due items in chronological order or keep newest-first?
        // When filtering only upcoming, sort ascending (soonest due first); otherwise newest date first.
        if (typeFilter === 'upcoming') {
          return a.date.localeCompare(b.date);
        }
        return b.date.localeCompare(a.date);
      });
  }, [combinedLedger, listScopeInfo, typeFilter, serverFilter]);

  const filteredPaidRows = useMemo(
    () => filteredListRows.filter((r) => r.status === 'paid'),
    [filteredListRows],
  );
  const filteredUpcomingRows = useMemo(
    () => filteredListRows.filter((r) => r.status === 'upcoming'),
    [filteredListRows],
  );

  const filteredPaidDisplayMicros = useMemo(
    () =>
      filteredPaidRows.reduce(
        (s, r) => s + resolveLedgerDisplayMicros(r, currency, fxRates),
        0,
      ),
    [filteredPaidRows, currency, fxRates],
  );
  const filteredPaidUsdMicros = useMemo(
    () =>
      filteredPaidRows.reduce(
        (s, r) => s + convertMicros(r.amountMicros, r.currency, 'USD', fxRates),
        0,
      ),
    [filteredPaidRows, fxRates],
  );

  // Live renewal budget totals for upcoming rows inside the unified list
  const upcomingTotals = useMemo(() => {
    let selectedDisplayMicros = 0;
    let fullDisplayMicros = 0;
    let selectedCount = 0;
    const byNative: Record<string, number> = {};
    for (const r of filteredUpcomingRows) {
      const disp = convertMicros(r.amountMicros, r.currency, currency, fxRates);
      fullDisplayMicros += disp;
      const checked = isUpcomingSelected(r);
      if (checked) {
        selectedDisplayMicros += disp;
        selectedCount += 1;
        byNative[r.currency] = (byNative[r.currency] ?? 0) + r.amountMicros;
      }
    }
    return {
      selectedDisplayMicros,
      fullDisplayMicros,
      savedDisplayMicros: fullDisplayMicros - selectedDisplayMicros,
      selectedCount,
      totalCount: filteredUpcomingRows.length,
      byNative,
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filteredUpcomingRows, currency, fxRates, selectionOverrides, persistedSelectionMap]);

  const handleJumpNextMonthRenewals = () => {
    setCalYear(nextMonthYear);
    setCalMonth(nextMonthNum);
    setCalMode('month');
    setSelectedMonth(nextMonthNum);
    setSelectedDay(null);
    setTypeFilter('upcoming');
  };

  const handleRefreshFx = async () => {
    setErrorState(null);
    setNotice(null);
    try {
      const snap = await refreshFxMutation.mutateAsync();
      const cny = snap.rates['CNY'];
      setNotice(
        cny ? `汇率已刷新：1 USD = ${cny.toFixed(2)} CNY` : '最新汇率已从 Frankfurter 刷新',
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleAddRecord = async () => {
    const amt = Number(addAmount);
    if (!Number.isFinite(amt) || amt <= 0) {
      setErrorState(new Error('请输入大于 0 的金额'));
      return;
    }
    const srv = servers.find((s) => s.uuid === addServerUuid);
    setErrorState(null);
    setNotice(null);
    try {
      await createMutation.mutateAsync({
        server_uuid: srv?.uuid ?? null,
        server_name: srv?.name ?? '',
        paid_date: addPaidDate,
        type: addType,
        amount_micros: Math.round(amt * MICROS_PER_UNIT),
        currency: addCurrency,
        note: addNote.trim(),
      });
      setAddOpen(false);
      setAddAmount('');
      setAddNote('');
      setNotice('附加消费已记入实付账本并同步更新汇总');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleConfirmRenew = async () => {
    if (!renewServer) return;
    setErrorState(null);
    setNotice(null);
    const safeDisc = Math.min(100, Math.max(0, Number.isFinite(renewDiscount) ? renewDiscount : 0));
    try {
      const res = await renewServerMutation.mutateAsync({
        server_uuid: renewServer.uuid,
        period: renewPeriod,
        discount_percent: safeDisc,
        paid_date: renewPaidDate,
        amount_micros: renewCalc.finalMicros,
        currency: renewCurrency,
        note: renewNote.trim(),
      });
      setRenewServer(null);
      const nextYmd = parseYmd(res.new_expired_at);
      setNotice(
        `服务器「${res.server_name}」${activeRenewPeriodMeta.label}续费成功（实付 ${formatMicros(
          res.record.amount_micros,
          res.record.currency,
        )}），到期时间已更新至 ${nextYmd ? formatYmd(nextYmd) : res.new_expired_at}`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-4 text-xs">
      {/* Unified Header Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold flex items-center gap-1.5 text-foreground">
            <Wallet className="h-4 w-4 text-muted-foreground shrink-0" />
            <span>成本中心 · 消费账本与续费计划</span>
          </h2>
          <p className="text-[11px] text-muted-foreground mt-0.5">
            实付消费与计划续费统一管理：在日历点选月份或日期查看明细，并可在下方列表直接勾选预算或一键续费
          </p>
        </div>

        <div className="flex flex-wrap items-center justify-between sm:justify-end gap-2">
          <div className="inline-flex items-center rounded-lg bg-muted p-0.5 border border-border/60">
            {(['CNY', 'USD'] as const).map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setCurrency(c)}
                className={`px-2.5 py-1 rounded-md text-xs transition ${
                  currency === c
                    ? 'bg-card text-foreground shadow-sm font-medium'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                {c === 'CNY' ? 'CNY ¥' : 'USD $'}
              </button>
            ))}
          </div>
          <Button
            variant="outline"
            size="sm"
            disabled={refreshFxMutation.isPending}
            onClick={() => void handleRefreshFx()}
            title="点击从 Frankfurter 立即刷新最新汇率"
            className="hidden sm:inline-flex text-muted-foreground hover:text-foreground tabular-nums"
          >
            <span>1 USD = {usdToCny.toFixed(2)} CNY</span>
            <RefreshCw
              className={`h-3.5 w-3.5 text-primary ${refreshFxMutation.isPending ? 'animate-spin' : ''}`}
            />
          </Button>
          <Button size="sm" onClick={() => setAddOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            <span>新增消费记录</span>
          </Button>
        </div>
      </div>

      <FeedbackBanner
        error={errorState || recordsQuery.error || renewalPlanQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TOP ROW: Balanced 6/6 Split — Left Actual Spend + Expense Type Breakdown | Right Interactive Calendar */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        {/* Left 6 Cols: Actual Spend Summary + Always-Visible Expense Type Breakdown */}
        <Card className="xl:col-span-6 p-4 flex flex-col justify-between gap-3.5">
          {/* Hero Spend Header */}
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="text-xs text-muted-foreground">
                {calMode === 'month'
                  ? `${calYear}年 实付消费总额`
                  : `${calYear}年${calMonth}月 实付消费`}
              </div>
              <div className="mt-1 text-2xl sm:text-3xl font-bold tracking-tight tabular-nums text-[var(--primary)] leading-none">
                {formatMicros(kpiPaidDisplayMicros, currency)}
              </div>
            </div>
            <span className="px-2.5 py-1 rounded-lg bg-muted/60 border border-border text-[11px] text-muted-foreground tabular-nums whitespace-nowrap">
              折合美元 {formatMicros(kpiPaidUsdMicros, 'USD')}
            </span>
          </div>

          {/* 3-Column Compact Metric Strip */}
          <div className="grid grid-cols-3 gap-2 p-2.5 rounded-xl bg-muted/45 border border-border">
            <div className="px-1 min-w-0">
              <div className="text-[11px] text-muted-foreground truncate">周期入账</div>
              <div className="mt-0.5 text-sm font-bold tabular-nums truncate">
                {kpiPaidRows.length} 笔
              </div>
              <div className="mt-0.5 text-[10px] text-muted-foreground truncate">
                续费 {kpiPaidRows.length - kpiExtraCount} · 附加 {kpiExtraCount}
              </div>
            </div>
            <div className="px-2 border-x border-border min-w-0">
              <div className="text-[11px] text-muted-foreground truncate">
                {calMode === 'month' ? '月均消费' : '当月日均'}
              </div>
              <div className="mt-0.5 text-sm font-bold tabular-nums truncate">
                {formatMicros(avgDisplayMicros, currency)}
              </div>
              <div className="mt-0.5 text-[10px] text-muted-foreground truncate">
                {calMode === 'month'
                  ? activePaidMonthsCount > 0
                    ? `${activePaidMonthsCount} 个消费月`
                    : '暂无消费'
                  : `按 ${dayCountInCal} 天折算`}
              </div>
            </div>
            <div className="px-1 min-w-0">
              <div className="text-[11px] text-muted-foreground truncate">周期待续</div>
              <div
                className={`mt-0.5 text-sm font-bold tabular-nums truncate ${
                  kpiUpcomingDisplayMicros > 0
                    ? 'text-[var(--warning)]'
                    : 'text-muted-foreground'
                }`}
              >
                {formatMicros(kpiUpcomingDisplayMicros, currency)}
              </div>
              <div className="mt-0.5 text-[10px] text-muted-foreground truncate">
                {kpiUpcomingRows.length > 0 ? `${kpiUpcomingRows.length} 笔待续费` : '无待续条目'}
              </div>
            </div>
          </div>

          {/* Expense Type Breakdown (4-Card Grid + Share Bar, Always Visible) */}
          <div className="space-y-2.5 pt-2 border-t border-border">
            <div className="flex items-center justify-between gap-2 text-[11px]">
              <span className="font-semibold text-foreground">消费类型分布</span>
              <span className="text-[10px] text-muted-foreground">点击类型卡片可快速筛选下方列表</span>
            </div>

            <div className="h-2 rounded-full bg-muted overflow-hidden flex gap-0.5">
              {activeTypeSegments.length === 0 ? (
                <div className="w-full h-full bg-muted-foreground/15" />
              ) : (
                activeTypeSegments.map((b) => (
                  <div
                    key={b.key}
                    style={{
                      width: `${Math.max(4, (b.micros / Math.max(1, kpiPaidDisplayMicros)) * 100)}%`,
                      background: b.color,
                    }}
                    title={`${b.label}: ${formatMicros(b.micros, currency)} (${b.pct}%)`}
                  />
                ))
              )}
            </div>

            <div className="grid grid-cols-2 gap-2">
              {allTypeBreakdown.map((b) => {
                const isSelectedType = typeFilter === b.key;
                return (
                  <button
                    key={b.key}
                    type="button"
                    onClick={() => setTypeFilter(isSelectedType ? 'all' : b.key)}
                    className={`text-left rounded-xl border px-3 py-2.5 transition flex flex-col gap-1 ${
                      isSelectedType
                        ? 'border-primary bg-primary/[0.05] ring-1 ring-primary/25'
                        : 'border-border bg-muted/20 hover:bg-muted/45 hover:border-foreground/20'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="inline-flex items-center gap-1.5 font-medium text-foreground truncate">
                        <span
                          className="w-2 h-2 rounded-full shrink-0"
                          style={{ background: b.color }}
                        />
                        <span className="truncate">{b.label}</span>
                      </span>
                      <span className="text-[10px] text-muted-foreground tabular-nums shrink-0">
                        {b.pct}%
                      </span>
                    </div>
                    <div className="flex items-baseline justify-between gap-1.5 tabular-nums">
                      <span
                        className={`text-sm font-bold ${
                          b.micros > 0 ? 'text-foreground' : 'text-muted-foreground font-normal'
                        }`}
                      >
                        {formatMicros(b.micros, currency)}
                      </span>
                      <span className="text-[10px] text-muted-foreground">{b.count} 笔</span>
                    </div>
                  </button>
                );
              })}
            </div>

            {topServersBreakdown.length > 0 && (
              <div className="pt-2 border-t border-border/70 space-y-1.5">
                <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                  <span className="font-medium">服务器支出 Top 3</span>
                  <span className="text-[10px]">按实付折算</span>
                </div>
                <div className="space-y-1.5">
                  {topServersBreakdown.map(([srvName, amt]) => {
                    const sharePct =
                      kpiPaidDisplayMicros > 0 ? Math.round((amt / kpiPaidDisplayMicros) * 100) : 0;
                    const relPct = Math.max(8, Math.round((amt / maxServerSpend) * 100));
                    return (
                      <div key={srvName} className="space-y-0.5">
                        <div className="flex items-center justify-between text-[11px] gap-2">
                          <span className="truncate font-medium">{srvName}</span>
                          <span className="tabular-nums font-medium shrink-0">
                            {formatMicros(amt, currency)}{' '}
                            <span className="text-[10px] font-normal text-muted-foreground">
                              ({sharePct}%)
                            </span>
                          </span>
                        </div>
                        <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                          <div
                            className="h-full rounded-full bg-primary/75"
                            style={{ width: `${relPct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </Card>

        {/* Right 6 Cols: Interactive Calendar Showing Paid & Upcoming Spend Amounts */}
        <Card className="xl:col-span-6 p-4 flex flex-col justify-between">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-border">
            <div className="flex items-center gap-1.5 text-xs">
              <Button
                variant="outline"
                size="icon"
                onClick={() => {
                  if (calMode === 'month') {
                    const nextYear = calYear - 1;
                    setCalYear(nextYear);
                    setSelectedMonth(nextYear === now.getFullYear() ? now.getMonth() + 1 : 1);
                  } else {
                    const t = calYear * 12 + (calMonth - 1) - 1;
                    setCalYear(Math.floor(t / 12));
                    setCalMonth((t % 12) + 1);
                    setSelectedDay(null);
                  }
                }}
                title="上一周期"
                aria-label="上一周期"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
              </Button>
              <span className="font-semibold tabular-nums min-w-[82px] text-center">
                {calMode === 'month' ? `${calYear}年` : `${calYear}年${calMonth}月`}
              </span>
              <Button
                variant="outline"
                size="icon"
                onClick={() => {
                  if (calMode === 'month') {
                    const nextYear = calYear + 1;
                    setCalYear(nextYear);
                    setSelectedMonth(nextYear === now.getFullYear() ? now.getMonth() + 1 : 1);
                  } else {
                    const t = calYear * 12 + (calMonth - 1) + 1;
                    setCalYear(Math.floor(t / 12));
                    setCalMonth((t % 12) + 1);
                    setSelectedDay(null);
                  }
                }}
                title="下一周期"
                aria-label="下一周期"
              >
                <ChevronRight className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setCalYear(now.getFullYear());
                  setCalMonth(now.getMonth() + 1);
                  setSelectedMonth(calMode === 'month' ? now.getMonth() + 1 : null);
                  setSelectedDay(null);
                }}
                className="ml-1 text-muted-foreground hover:text-foreground"
              >
                回到当前
              </Button>
            </div>

            <div className="inline-flex items-center rounded-lg bg-muted p-0.5 border border-border/60 text-[11px]">
              <button
                type="button"
                onClick={() => {
                  if (calMode !== 'month') {
                    setCalMode('month');
                    setCalYear(now.getFullYear());
                    setCalMonth(now.getMonth() + 1);
                    setSelectedMonth(now.getMonth() + 1);
                    setSelectedDay(null);
                  }
                }}
                className={`px-2.5 py-1 rounded-md transition ${
                  calMode === 'month'
                    ? 'bg-card text-foreground shadow-sm font-medium'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                月视图
              </button>
              <button
                type="button"
                onClick={() => {
                  if (selectedMonth !== null) {
                    setCalMonth(selectedMonth);
                  }
                  setCalMode('day');
                }}
                className={`px-2.5 py-1 rounded-md transition ${
                  calMode === 'day'
                    ? 'bg-card text-foreground shadow-sm font-medium'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                日视图
              </button>
            </div>
          </div>

          <div className="mt-3 flex-1 flex flex-col justify-center">
            {calMode === 'month' ? (
              <div className="grid grid-cols-3 sm:grid-cols-4 gap-2">
                {monthlyTotals.map((m) => {
                  const isSelected = selectedMonth === m.month;
                  const isCurrent = m.key === currentYm;
                  const barW =
                    m.combinedMicros > 0
                      ? Math.max(12, Math.round((m.combinedMicros / maxMonthlyMicros) * 100))
                      : 0;
                  const tooltipParts: string[] = [];
                  if (m.paidMicros > 0) {
                    tooltipParts.push(
                      `实付 ${formatMicros(m.paidMicros, currency)} (${m.paidCount}笔)`,
                    );
                  }
                  if (m.upMicros > 0) {
                    tooltipParts.push(
                      `待续 ${formatMicros(m.upMicros, currency)} (${m.upCount}笔)`,
                    );
                  }
                  return (
                    <button
                      key={m.key}
                      type="button"
                      title={tooltipParts.join(' · ') || `${m.month}月无消费`}
                      onClick={() => setSelectedMonth(isSelected ? null : m.month)}
                      onDoubleClick={() => {
                        setCalMonth(m.month);
                        setSelectedMonth(m.month);
                        setCalMode('day');
                        setSelectedDay(null);
                      }}
                      className={`text-left p-2.5 rounded-xl border transition flex flex-col justify-between min-h-[78px] min-w-0 ${
                        isSelected
                          ? 'border-[var(--primary)] bg-[var(--primary-soft)] ring-1 ring-[var(--primary)]/25'
                          : 'border-transparent bg-[var(--content)]/75 hover:bg-[var(--content)] hover:border-[var(--border)]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span
                          className={`text-xs font-semibold ${
                            isSelected ? 'text-[var(--primary)]' : ''
                          }`}
                        >
                          {m.month}月
                        </span>
                        {isCurrent && (
                          <span className="text-[9px] px-1.5 py-0.5 rounded-full bg-[var(--primary)] text-[var(--primary-foreground)] leading-none shrink-0">
                            本月
                          </span>
                        )}
                      </div>
                      <div className="mt-1.5 min-w-0 space-y-0.5">
                        {m.paidMicros > 0 ? (
                          <div className="text-xs font-bold tabular-nums truncate text-foreground">
                            {formatMicros(m.paidMicros, currency)}
                          </div>
                        ) : m.upMicros > 0 ? (
                          <div className="text-xs font-bold tabular-nums truncate text-[var(--warning)]">
                            {formatMicros(m.upMicros, currency)}
                          </div>
                        ) : (
                          <div className="text-xs tabular-nums text-[var(--muted-foreground)]">
                            —
                          </div>
                        )}
                        <div className="flex items-center justify-between gap-1 text-[10px] tabular-nums">
                          {m.paidMicros > 0 && m.upMicros > 0 ? (
                            <span className="text-[var(--warning)] truncate font-medium">
                              待续 {formatMoneyCompact(m.upMicros, currency)}
                            </span>
                          ) : m.upMicros > 0 ? (
                            <span className="text-[var(--warning)] truncate">
                              待续 {m.upCount} 笔
                            </span>
                          ) : m.paidCount > 0 ? (
                            <span className="text-[var(--muted-foreground)] truncate">
                              实付 {m.paidCount} 笔
                            </span>
                          ) : (
                            <span className="text-[var(--muted-foreground)] truncate">无消费</span>
                          )}
                        </div>
                        <div className="pt-1">
                          <div className="h-1 rounded-full bg-[var(--border)]/80 overflow-hidden">
                            <div
                              className={`h-full rounded-full ${
                                isSelected
                                  ? 'bg-[var(--primary)]'
                                  : m.paidMicros > 0
                                    ? 'bg-[var(--success)]'
                                    : 'bg-[var(--warning)]'
                              }`}
                              style={{ width: `${barW}%` }}
                            />
                          </div>
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            ) : (
              <div>
                <div className="grid grid-cols-7 text-center text-[11px] text-[var(--muted-foreground)] pb-1.5">
                  {['一', '二', '三', '四', '五', '六', '日'].map((w) => (
                    <span key={w}>{w}</span>
                  ))}
                </div>
                <div className="grid grid-cols-7 gap-1">
                  {Array.from({ length: firstMonOffset }).map((_, i) => (
                    <div key={`b-${i}`} className="min-h-[48px] sm:min-h-[54px]" />
                  ))}
                  {Array.from({ length: dayCountInCal }).map((_, i) => {
                    const d = i + 1;
                    const ymd = `${activeMonthKey}-${String(d).padStart(2, '0')}`;
                    const info = dayTotals.get(ymd);
                    const isSel = selectedDay === ymd;
                    const isToday = ymd === todayYmd;
                    const hasAny = Boolean(info && (info.paidCount > 0 || info.dueCount > 0));
                    const dayTipParts: string[] = [];
                    if (info && info.paidCount > 0) {
                      dayTipParts.push(
                        `实付 ${formatMicros(info.paidMicros, currency)} (${info.paidCount}笔)`,
                      );
                    }
                    if (info && info.dueCount > 0) {
                      dayTipParts.push(
                        `待续 ${formatMicros(info.dueMicros, currency)} (${info.dueCount}笔)`,
                      );
                    }
                    return (
                      <button
                        key={ymd}
                        type="button"
                        title={dayTipParts.join(' · ') || ymd}
                        onClick={() => setSelectedDay(isSel ? null : ymd)}
                        className={`min-h-[48px] sm:min-h-[54px] p-0.5 sm:p-1 rounded-lg border transition flex flex-col items-center justify-start gap-0.5 overflow-hidden ${
                          isSel
                            ? 'border-[var(--primary)] bg-[var(--primary-soft)]'
                            : 'border-transparent hover:border-[var(--border)] hover:bg-[var(--content)]'
                        }`}
                      >
                        <span
                          className={`w-5 h-5 rounded-full flex items-center justify-center text-[11px] tabular-nums shrink-0 ${
                            isToday
                              ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-bold'
                              : hasAny
                                ? 'font-semibold'
                                : 'text-[var(--foreground)]'
                          }`}
                        >
                          {d}
                        </span>
                        {info && info.paidCount > 0 && (
                          <span className="max-w-full truncate text-[9px] px-1 rounded bg-[var(--success)]/12 text-[var(--success)] font-medium tabular-nums leading-tight">
                            {formatMoneyCompact(info.paidMicros, currency)}
                          </span>
                        )}
                        {info && info.dueCount > 0 && (
                          <span className="max-w-full truncate text-[9px] px-1 rounded bg-[var(--warning)]/14 text-[var(--warning)] font-medium tabular-nums leading-tight">
                            {formatMoneyCompact(info.dueMicros, currency)}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          <div className="mt-3 pt-2.5 border-t border-border flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
            <div className="flex items-center gap-3">
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-[var(--success)]" />
                实付金额
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-[var(--warning)]" />
                待续金额
              </span>
            </div>
            <span>
              {calMode === 'month'
                ? '点月份筛选明细 · 双击进入该月日视图'
                : '点日期筛选当日明细 · 再点恢复整月'}
            </span>
          </div>
        </Card>
      </div>

      {/* UNIFIED SINGLE LIST: Historical Expense Details + Next-Month Renewal Planner */}
      <Card className="overflow-hidden flex flex-col">
        <div className="px-4 py-3 border-b border-border flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <CalendarClock className="h-4 w-4 text-primary shrink-0" />
            <span className="text-xs font-semibold">消费明细与续费计划</span>
            <Pill variant="primary">{listScopeInfo.label}</Pill>
            {listScopeInfo.showReset && (
              <Button
                variant="outline"
                size="xs"
                onClick={() => {
                  setSelectedMonth(null);
                  setSelectedDay(null);
                }}
                className="text-muted-foreground hover:text-foreground"
              >
                {listScopeInfo.resetLabel}
              </Button>
            )}
            {listScopeInfo.showDrill && selectedMonth !== null && (
              <Button
                variant="secondary"
                size="xs"
                onClick={() => {
                  setCalMonth(selectedMonth);
                  setCalMode('day');
                  setSelectedDay(null);
                }}
              >
                <span>切到该月日视图</span>
                <ArrowRight className="h-3 w-3" />
              </Button>
            )}
            <Button
              variant={
                typeFilter === 'upcoming' &&
                calYear === nextMonthYear &&
                selectedMonth === nextMonthNum
                  ? 'default'
                  : 'outline'
              }
              size="xs"
              onClick={handleJumpNextMonthRenewals}
            >
              下月待续 ({nextMonthYm})
            </Button>
          </div>

          <div className="grid grid-cols-2 sm:flex sm:flex-wrap sm:items-center gap-2 w-full sm:w-auto">
            <AppSelect
              value={typeFilter}
              onValueChange={setTypeFilter}
              ariaLabel="按费用类型筛选"
              className="w-full sm:w-32"
              options={[
                { value: 'all', label: '全部记录' },
                { value: 'upcoming', label: '仅待续费计划' },
                { value: 'renewal', label: '周期续费(已付)' },
                { value: 'ip_change', label: '更换 IP' },
                { value: 'traffic_reset', label: '流量重置' },
                { value: 'one_time', label: '一次性 / 其他' },
              ]}
            />
            <AppSelect
              value={serverFilter}
              onValueChange={setServerFilter}
              ariaLabel="按服务器筛选"
              className="w-full sm:w-40"
              options={[
                { value: 'all', label: '全部服务器' },
                ...servers.map((s) => ({ value: s.uuid, label: s.name })),
              ]}
            />
          </div>
        </div>

        {/* Integrated Compact Renewal Plan Strip (shown whenever current list has upcoming renewals) */}
        {upcomingTotals.totalCount > 0 && (
          <div className="px-4 py-2.5 border-b border-border bg-muted/25 flex flex-wrap items-center justify-between gap-2.5 text-[11px] tabular-nums">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span>
                <span className="text-muted-foreground">勾选待续应付：</span>
                <strong className="text-[var(--primary)] font-mono">
                  {formatMicros(upcomingTotals.selectedDisplayMicros, currency)}
                </strong>
                <span className="text-muted-foreground ml-1">
                  ({upcomingTotals.selectedCount}/{upcomingTotals.totalCount} 笔)
                </span>
              </span>
              {upcomingTotals.savedDisplayMicros > 0 && (
                <span>
                  <span className="text-muted-foreground">跳过已省：</span>
                  <strong className="text-[var(--success)] font-mono">
                    {formatMicros(upcomingTotals.savedDisplayMicros, currency)}
                  </strong>
                </span>
              )}
              <span className="hidden md:inline text-muted-foreground">
                原币种：
                <span className="font-mono text-foreground ml-1">
                  {Object.entries(upcomingTotals.byNative)
                    .filter(([, amt]) => amt > 0)
                    .map(([cur, amt]) => formatMicros(amt, cur))
                    .join(' + ') || '$0.00'}
                </span>
              </span>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <Button
                variant="outline"
                size="xs"
                disabled={updateSelectionsMutation.isPending}
                onClick={() => void handleToggleUpcomingSelections(filteredUpcomingRows, true)}
              >
                全选待续
              </Button>
              <Button
                variant="outline"
                size="xs"
                disabled={updateSelectionsMutation.isPending}
                onClick={() => void handleToggleUpcomingSelections(filteredUpcomingRows, false)}
              >
                全部跳过
              </Button>
            </div>
          </div>
        )}

        {/* Mobile Unified Cards */}
        <div className="md:hidden p-3 space-y-2.5">
          {filteredListRows.length === 0 ? (
            <div className="py-8 px-3 text-center text-muted-foreground">
              当前筛选范围内暂无消费或待续费记录 · 可点上方「新增消费记录」录入附加费用，或点击日历切换日期
            </div>
          ) : (
            filteredListRows.map((r) => {
              const isUp = r.status === 'upcoming';
              const checked = isUp ? isUpcomingSelected(r) : true;
              const converted = resolveLedgerDisplayMicros(r, currency, fxRates);
              const canRenew = Boolean(r.serverUuid && serverMap.has(r.serverUuid));
              return (
                <div
                  key={r.id}
                  className={`rounded-xl border border-border bg-card p-3 space-y-2 ${
                    isUp && !checked ? 'opacity-60' : ''
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-2 min-w-0">
                      {isUp && (
                        <div className="pt-0.5 shrink-0">
                          <Checkbox
                            checked={checked}
                            disabled={updateSelectionsMutation.isPending}
                            onCheckedChange={(v) =>
                              void handleToggleUpcomingSelections([r], v === true)
                            }
                            aria-label={`选择续费 ${r.serverName}`}
                          />
                        </div>
                      )}
                      <div className="min-w-0">
                        <div className="font-semibold text-xs text-foreground truncate">
                          {r.serverName}
                        </div>
                        <div className="text-[11px] font-mono tabular-nums text-muted-foreground mt-0.5">
                          {r.date}
                          {r.pricePerTbCny != null && (
                            <span className="ml-1.5">· ¥{r.pricePerTbCny.toFixed(2)}/TiB</span>
                          )}
                        </div>
                      </div>
                    </div>
                    <div className="text-right shrink-0 tabular-nums">
                      <div
                        className={`text-sm font-bold leading-tight ${
                          isUp
                            ? checked
                              ? 'text-[var(--warning)]'
                              : 'text-muted-foreground line-through'
                            : 'text-foreground'
                        }`}
                      >
                        {formatMicros(converted, currency)}
                      </div>
                      <div className="text-[10px] text-muted-foreground mt-0.5">
                        原币 {formatMicros(r.amountMicros, r.currency)}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <Pill variant={r.type === 'renewal' ? 'muted' : 'primary'}>{r.category}</Pill>
                    {isUp ? (
                      checked ? (
                        <Pill variant="warning">计划续费</Pill>
                      ) : (
                        <Pill variant="muted">已跳过</Pill>
                      )
                    ) : (
                      <Pill variant="success" className="gap-1">
                        <Check className="h-3 w-3" />
                        已入账
                      </Pill>
                    )}
                    {r.autoRenewal && <Pill variant="primary">自动续</Pill>}
                    {r.overdue && <Pill variant="error">已逾期</Pill>}
                    {r.note && (
                      <span className="text-[11px] text-muted-foreground break-words">
                        {r.note}
                      </span>
                    )}
                  </div>

                  {(canRenew || !isUp) && (
                    <div className="pt-2 border-t border-border/70 flex items-center justify-end gap-1.5">
                      {canRenew && (
                        <Button
                          variant={isUp ? 'default' : 'outline'}
                          size="xs"
                          onClick={() => openRenewModalByUuid(r.serverUuid)}
                        >
                          <RotateCw className="h-3 w-3" />
                          <span>续费</span>
                        </Button>
                      )}
                      {!isUp && (
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => {
                            void confirmAction({
                              title: '删除消费记录',
                              description: '确认直接删除该条实付流水？（删除后汇总即时重算）',
                              confirmText: '删除',
                            }).then((ok) => {
                              if (!ok) return;
                              deleteMutation.mutate(r.id, {
                                onSuccess: () => setNotice('消费记录已删除'),
                                onError: (err) => setErrorState(err),
                              });
                            });
                          }}
                          className="text-destructive hover:text-destructive hover:bg-destructive/10"
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>删除</span>
                        </Button>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        {/* Desktop Unified Table */}
        <div className="hidden md:block">
          <Table
            containerClassName="max-h-[480px] overflow-y-auto scrollbar-thin"
            className="text-left border-collapse min-w-[780px]"
          >
            <TableHeader className="sticky top-0 z-10 bg-card">
              <TableRow className="hover:bg-transparent">
                <TableHead className="px-3.5 w-10 text-center">计划</TableHead>
                <TableHead className="px-3">日期</TableHead>
                <TableHead>服务器</TableHead>
                <TableHead>类型与备注</TableHead>
                <TableHead className="text-right">原币种</TableHead>
                <TableHead className="text-right">折算金额</TableHead>
                <TableHead className="text-right">状态</TableHead>
                <TableHead className="px-3.5 text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredListRows.length === 0 ? (
                <TableRow className="hover:bg-transparent">
                  <TableCell colSpan={8} className="py-10 text-center text-muted-foreground">
                    当前筛选范围内暂无消费或待续费记录 · 可点右上角「新增消费记录」录入附加费用或点击日历切换周期
                  </TableCell>
                </TableRow>
              ) : (
                filteredListRows.map((r) => {
                  const isUp = r.status === 'upcoming';
                  const checked = isUp ? isUpcomingSelected(r) : true;
                  const converted = resolveLedgerDisplayMicros(r, currency, fxRates);
                  const canRenew = Boolean(r.serverUuid && serverMap.has(r.serverUuid));
                  return (
                    <TableRow key={r.id} className={isUp && !checked ? 'opacity-60' : ''}>
                      <TableCell className="px-3.5 text-center">
                        {isUp ? (
                          <div className="inline-flex items-center justify-center">
                            <Checkbox
                              checked={checked}
                              disabled={updateSelectionsMutation.isPending}
                              onCheckedChange={(v) =>
                                void handleToggleUpcomingSelections([r], v === true)
                              }
                              aria-label={`选择续费 ${r.serverName}`}
                            />
                          </div>
                        ) : (
                          <Check className="h-3.5 w-3.5 text-[var(--success)] inline-block" />
                        )}
                      </TableCell>
                      <TableCell className="px-3 font-mono tabular-nums whitespace-nowrap text-muted-foreground">
                        {r.date}
                      </TableCell>
                      <TableCell className="font-medium whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <span>{r.serverName}</span>
                          {r.pricePerTbCny != null && (
                            <span className="text-[10px] font-mono text-muted-foreground">
                              ¥{r.pricePerTbCny.toFixed(2)}/TiB
                            </span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <Pill variant={r.type === 'renewal' ? 'muted' : 'primary'}>
                            {r.category}
                          </Pill>
                          {r.autoRenewal && <Pill variant="primary">自动续</Pill>}
                          {r.projected && <Pill variant="muted">顺延</Pill>}
                          {r.overdue && <Pill variant="error">已逾期</Pill>}
                          {r.note && (
                            <span className="text-[11px] text-muted-foreground">{r.note}</span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-right tabular-nums whitespace-nowrap text-muted-foreground">
                        {formatMicros(r.amountMicros, r.currency)}
                      </TableCell>
                      <TableCell
                        className={`text-right tabular-nums font-semibold whitespace-nowrap ${
                          isUp
                            ? checked
                              ? 'text-[var(--warning)]'
                              : 'text-muted-foreground line-through'
                            : ''
                        }`}
                      >
                        {formatMicros(converted, currency)}
                      </TableCell>
                      <TableCell className="text-right whitespace-nowrap">
                        {isUp ? (
                          checked ? (
                            <Pill variant="warning">计划续费</Pill>
                          ) : (
                            <Pill variant="muted">已跳过</Pill>
                          )
                        ) : (
                          <Pill variant="success" className="gap-1">
                            <Check className="h-3 w-3" />
                            已入账
                          </Pill>
                        )}
                      </TableCell>
                      <TableCell className="px-3.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          {canRenew && (
                            <Button
                              variant={isUp ? 'default' : 'outline'}
                              size="xs"
                              onClick={() => openRenewModalByUuid(r.serverUuid)}
                              title={`为 ${r.serverName} 办理月付/季付/年付续费`}
                            >
                              <RotateCw className="h-3 w-3" />
                              <span>续费</span>
                            </Button>
                          )}
                          {!isUp && (
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => {
                                void confirmAction({
                                  title: '删除消费记录',
                                  description: '确认直接删除该条实付流水？（删除后汇总即时重算）',
                                  confirmText: '删除',
                                }).then((ok) => {
                                  if (!ok) return;
                                  deleteMutation.mutate(r.id, {
                                    onSuccess: () => setNotice('消费记录已删除'),
                                    onError: (err) => setErrorState(err),
                                  });
                                });
                              }}
                              className="text-destructive hover:text-destructive hover:bg-destructive/10"
                              title="退款或误录时直接删除该记账"
                            >
                              <Trash2 className="h-3 w-3" />
                              <span>删除</span>
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </div>

        <div className="px-4 py-2.5 border-t border-border bg-muted/40 flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="text-muted-foreground">
            共 <strong className="text-foreground">{filteredListRows.length}</strong> 条（实付{' '}
            {filteredPaidRows.length} · 待续 {filteredUpcomingRows.length}）
          </span>
          <div className="flex flex-wrap items-center gap-3 font-semibold tabular-nums">
            <span>
              筛选实付：
              <span className="text-[var(--primary)]">
                {formatMicros(filteredPaidDisplayMicros, currency)}
              </span>{' '}
              <span className="text-[11px] font-normal text-muted-foreground">
                ({formatMicros(filteredPaidUsdMicros, 'USD')})
              </span>
            </span>
            {upcomingTotals.selectedDisplayMicros > 0 && (
              <span>
                待续应付：
                <span className="text-[var(--warning)]">
                  {formatMicros(upcomingTotals.selectedDisplayMicros, currency)}
                </span>
              </span>
            )}
          </div>
        </div>
      </Card>

      {/* Compact No-Scroll Server Renewal Modal (.modal-lg) */}
      <Modal
        open={Boolean(renewServer)}
        size="lg"
        title={renewServer ? `服务器续费 · ${renewServer.name}` : '服务器续费'}
        subtitle="选择续费周期与优惠比例，确认后将自动记入周期续费流水并更新服务器到期时间"
        onClose={() => setRenewServer(null)}
        footer={
          <>
            <Button variant="outline" onClick={() => setRenewServer(null)}>
              取消
            </Button>
            <Button
              disabled={renewServerMutation.isPending || !renewServer}
              onClick={() => void handleConfirmRenew()}
            >
              <Check className="h-3.5 w-3.5" />
              <span>{renewServerMutation.isPending ? '续费处理中...' : '确认续费并更新到期日'}</span>
            </Button>
          </>
        }
      >
        {renewServer && (
          <div className="space-y-3">
            {/* Row 1: Compact 3-Column Period Picker */}
            <div className="grid grid-cols-3 gap-2">
              {RENEW_PERIOD_OPTIONS.map((opt) => {
                const active = renewPeriod === opt.key;
                return (
                  <button
                    key={opt.key}
                    type="button"
                    onClick={() => handleSelectRenewPeriod(opt.key)}
                    className={`px-3 py-2 rounded-xl border text-left transition flex items-center justify-between gap-2 ${
                      active
                        ? 'border-primary bg-primary/[0.06] ring-1 ring-primary/25'
                        : 'border-border bg-card hover:bg-muted/40'
                    }`}
                  >
                    <div>
                      <div className="font-semibold text-foreground text-xs">
                        {opt.label}{' '}
                        <span className="font-normal text-[11px] text-muted-foreground">
                          ({opt.months}月)
                        </span>
                      </div>
                      <div
                        className={`text-[10px] mt-0.5 ${
                          opt.defaultDiscount > 0
                            ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                            : 'text-muted-foreground'
                        }`}
                      >
                        {opt.badge}
                      </div>
                    </div>
                    {active && <Check className="h-3.5 w-3.5 text-primary shrink-0" />}
                  </button>
                );
              })}
            </div>

            {/* Row 2: 4-Column Compact Inputs (Discount, Amount, Currency, Paid Date) */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              <div className="space-y-1">
                <Label className="text-[11px] text-muted-foreground">优惠比例 (%)</Label>
                <NumberInput
                  min={0}
                  max={100}
                  allowDecimal
                  value={renewDiscount}
                  onChange={(v) => {
                    setRenewDiscount(Math.min(100, Math.max(0, v)));
                    setRenewCustomAmount('');
                  }}
                  className={NUMBER_INPUT_CLASS}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-muted-foreground">实付金额 (可微调)</Label>
                <Input
                  type="number"
                  step="0.01"
                  min={0}
                  value={
                    renewCustomAmount !== ''
                      ? renewCustomAmount
                      : (renewCalc.finalMicros / MICROS_PER_UNIT).toFixed(2)
                  }
                  onChange={(e) => setRenewCustomAmount(e.target.value)}
                  className="font-mono"
                />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-muted-foreground">结算币种</Label>
                <AppSelect
                  value={renewCurrency}
                  onValueChange={setRenewCurrency}
                  ariaLabel="续费结算币种"
                  options={[
                    { value: 'USD', label: 'USD ($)' },
                    { value: 'CNY', label: 'CNY (¥)' },
                    { value: 'EUR', label: 'EUR (€)' },
                    { value: 'GBP', label: 'GBP (£)' },
                    { value: 'HKD', label: 'HKD (HK$)' },
                  ]}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-muted-foreground">实付日期</Label>
                <DatePicker
                  value={renewPaidDate}
                  onChange={setRenewPaidDate}
                  clearable={false}
                  ariaLabel="续费实付日期"
                />
              </div>
            </div>

            {/* Row 3: Note */}
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">备注（选填）</Label>
              <Input
                value={renewNote}
                onChange={(e) => setRenewNote(e.target.value)}
                placeholder="例如：黑五优惠码 / 续费订单号"
              />
            </div>

            {/* Row 4: Compact Horizontal Settlement Summary Bar */}
            <div className="rounded-xl bg-muted/45 border border-border px-3.5 py-2.5 grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-[11px] tabular-nums items-center">
              <div>
                <div className="text-[10px] text-muted-foreground">到期时间更新</div>
                <div className="mt-0.5 font-mono font-semibold text-foreground inline-flex items-center gap-1">
                  <span className="text-muted-foreground font-normal">
                    {renewCalc.oldExpiryLabel}
                  </span>
                  <ArrowRight className="h-3 w-3 text-primary shrink-0" />
                  <span className="text-emerald-600 dark:text-emerald-400">
                    {renewCalc.newExpiryYmd}
                  </span>
                </div>
              </div>
              <div>
                <div className="text-[10px] text-muted-foreground">
                  原价 ({activeRenewPeriodMeta.months}个月) / 优惠
                </div>
                <div className="mt-0.5 font-mono">
                  <span className="text-muted-foreground">
                    {formatMicros(renewCalc.baseMicros, renewCurrency)}
                  </span>
                  {renewCalc.discountMicros > 0 ? (
                    <span className="ml-1.5 text-emerald-600 dark:text-emerald-400 font-medium">
                      -{formatMicros(renewCalc.discountMicros, renewCurrency)} ({renewDiscount}%)
                    </span>
                  ) : (
                    <span className="ml-1.5 text-muted-foreground">无优惠</span>
                  )}
                </div>
              </div>
              <div className="sm:text-right">
                <div className="text-[10px] text-muted-foreground">本次预计实付</div>
                <div className="mt-0.5">
                  <span className="text-sm font-bold text-primary font-mono">
                    {formatMicros(renewCalc.finalMicros, renewCurrency)}
                  </span>
                  {renewCurrency !== currency && (
                    <span className="ml-1.5 text-[10px] text-muted-foreground font-mono">
                      ≈ {formatMicros(renewCalc.finalDisplayMicros, currency)}
                    </span>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </Modal>

      {/* Add Non-Renewal Expense Record Modal (.modal-sm) */}
      <Modal
        open={addOpen}
        size="sm"
        title="新增附加消费记录"
        subtitle="仅录入换 IP、流量重置、一次性等附加消费；周期续费请直接在消费明细中点击「续费」"
        onClose={() => setAddOpen(false)}
        footer={
          <>
            <Button variant="outline" onClick={() => setAddOpen(false)}>
              取消
            </Button>
            <Button disabled={createMutation.isPending} onClick={() => void handleAddRecord()}>
              确认记账
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">关联服务器 (可选)</Label>
            <AppSelect
              value={addServerUuid}
              onValueChange={setAddServerUuid}
              ariaLabel="关联服务器"
              options={[
                { value: '', label: '不关联特定服务器' },
                ...servers.map((s) => ({ value: s.uuid, label: s.name })),
              ]}
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label className="text-muted-foreground">费用类型</Label>
              <AppSelect
                value={addType}
                onValueChange={(v) => setAddType(v as ExtraRecordType)}
                ariaLabel="费用类型"
                options={[
                  { value: 'ip_change', label: '更换 IP' },
                  { value: 'traffic_reset', label: '流量重置' },
                  { value: 'one_time', label: '一次性 / 其他' },
                ]}
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-muted-foreground">实付日期</Label>
              <DatePicker
                value={addPaidDate}
                onChange={setAddPaidDate}
                clearable={false}
                ariaLabel="实付日期"
              />
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label className="text-muted-foreground">实付金额 *</Label>
              <Input
                type="number"
                step="0.01"
                min={0}
                value={addAmount}
                onChange={(e) => setAddAmount(e.target.value)}
                placeholder="10.00"
                className="font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-muted-foreground">原币种</Label>
              <AppSelect
                value={addCurrency}
                onValueChange={setAddCurrency}
                ariaLabel="原币种"
                options={[
                  { value: 'USD', label: 'USD ($)' },
                  { value: 'CNY', label: 'CNY (¥)' },
                  { value: 'EUR', label: 'EUR (€)' },
                  { value: 'GBP', label: 'GBP (£)' },
                  { value: 'HKD', label: 'HKD (HK$)' },
                ]}
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">备注</Label>
            <Input
              value={addNote}
              onChange={(e) => setAddNote(e.target.value)}
              placeholder="例如：更换原生 IP / 重置 1TB 流量包"
            />
          </div>
        </div>
      </Modal>
    </section>
  );
}
