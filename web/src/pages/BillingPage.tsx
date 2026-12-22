import { useMemo, useState } from 'react';
import {
  useBillingRecords,
  useBillingRenewalPlan,
  useCreateBillingRecordMutation,
  useDeleteBillingRecordMutation,
  useFxRates,
  useRefreshFxRatesMutation,
  useServers,
  useUpdateRenewalSelectionsMutation,
} from '../api/endpoints';
import type { BillingRecordItem } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import {
  convertMicros,
  daysInMonth,
  formatMicros,
  formatYmd,
  MICROS_PER_UNIT,
  projectRenewalsForMonth,
  type DisplayCurrency,
} from '../lib/billing';

type BillTab = 'preview' | 'calc';
type CalMode = 'month' | 'day';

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
}

const DEFAULT_FALLBACK_FX_RATES: Record<string, number> = {
  USD: 1,
  CNY: 7.25,
  EUR: 0.92,
  GBP: 0.79,
  HKD: 7.8,
  CAD: 1.38,
};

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
  color: string;
}> = [
  { key: 'renewal', label: '续费', color: 'var(--primary)' },
  { key: 'ip_change', label: '换 IP', color: '#f59e0b' },
  { key: 'traffic_reset', label: '流量重置', color: '#10b981' },
  { key: 'one_time', label: '一次性', color: '#8b5cf6' },
];

function makeMonthKey(year: number, month1To12: number): string {
  return `${year}-${String(month1To12).padStart(2, '0')}`;
}

function formatMoneyCompact(amountMicros: number, currency: DisplayCurrency): string {
  const sym = currency === 'CNY' ? '¥' : '$';
  const val = amountMicros / MICROS_PER_UNIT;
  return val >= 100 ? `${sym}${Math.round(val)}` : `${sym}${val.toFixed(1)}`;
}

export function BillingPage() {
  const [tab, setTab] = useState<BillTab>('preview');
  const [currency, setCurrency] = useState<DisplayCurrency>('CNY');
  const recordsQuery = useBillingRecords(currency);
  const serversQuery = useServers();
  const fxQuery = useFxRates();
  const refreshFxMutation = useRefreshFxRatesMutation();
  const createMutation = useCreateBillingRecordMutation();
  const deleteMutation = useDeleteBillingRecordMutation();
  const updateSelectionsMutation = useUpdateRenewalSelectionsMutation();

  const now = useMemo(() => new Date(), []);
  const todayYmd = formatYmd({
    year: now.getFullYear(),
    month: now.getMonth() + 1,
    day: now.getDate(),
  });
  const currentYm = makeMonthKey(now.getFullYear(), now.getMonth() + 1);
  const nextMonthTotal = now.getFullYear() * 12 + now.getMonth() + 1;
  const defaultCalcMonth = makeMonthKey(Math.floor(nextMonthTotal / 12), (nextMonthTotal % 12) + 1);

  const [calMode, setCalMode] = useState<CalMode>('month');
  const [calYear, setCalYear] = useState(now.getFullYear());
  const [calMonth, setCalMonth] = useState(now.getMonth() + 1);
  const [selectedMonth, setSelectedMonth] = useState<number | null>(null);
  const [selectedDay, setSelectedDay] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [serverFilter, setServerFilter] = useState<string>('all');

  // Renewal calculator state (persisted via /api/v1/billing/renewal-plan)
  const [calcMonth, setCalcMonth] = useState(defaultCalcMonth);
  const renewalPlanQuery = useBillingRenewalPlan(calcMonth, currency);

  // Add Record modal
  const [addOpen, setAddOpen] = useState(false);
  const [addServerUuid, setAddServerUuid] = useState('');
  const [addPaidDate, setAddPaidDate] = useState(todayYmd);
  const [addType, setAddType] = useState<BillingRecordItem['type']>('renewal');
  const [addAmount, setAddAmount] = useState('');
  const [addCurrency, setAddCurrency] = useState('USD');
  const [addNote, setAddNote] = useState('');

  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const records = useMemo(() => recordsQuery.data ?? [], [recordsQuery.data]);
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const fxRates = useMemo(
    () => ({
      ...DEFAULT_FALLBACK_FX_RATES,
      ...(fxQuery.data?.rates ?? {}),
    }),
    [fxQuery.data],
  );
  const usdToCny = fxRates['CNY'] ?? 7.25;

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
            note: item.auto_renewal ? '自动续费计划' : '到期需手动确认',
            amountMicros: item.unit_price_micros,
            currency: item.currency,
            status: 'upcoming',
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

  // Breakdown (Expense Type + Top 4 Servers) for KPI scope
  const typeBreakdown = useMemo(() => {
    const totals: Record<BillingRecordItem['type'], number> = {
      renewal: 0,
      ip_change: 0,
      traffic_reset: 0,
      one_time: 0,
    };
    for (const r of kpiPaidRows) {
      totals[r.type] += resolveLedgerDisplayMicros(r, currency, fxRates);
    }
    return TYPE_BUCKET_META.map((meta) => ({
      ...meta,
      micros: totals[meta.key],
    })).filter((b) => b.micros > 0);
  }, [kpiPaidRows, currency, fxRates]);

  const topServersBreakdown = useMemo(() => {
    const map = new Map<string, number>();
    for (const r of kpiPaidRows) {
      const amt = resolveLedgerDisplayMicros(r, currency, fxRates);
      map.set(r.serverName, (map.get(r.serverName) ?? 0) + amt);
    }
    return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4);
  }, [kpiPaidRows, currency, fxRates]);

  const maxServerSpend = topServersBreakdown[0]?.[1] ?? 1;

  // Month-view 12-month totals for `calYear`
  const monthlyTotals = useMemo(() => {
    return Array.from({ length: 12 }, (_, idx) => {
      const m = idx + 1;
      const key = makeMonthKey(calYear, m);
      const prefix = `${key}-`;
      const mPaid = paidRows.filter((r) => r.date.startsWith(prefix));
      const mUp = upcomingYearRows.filter((r) => r.date.startsWith(prefix));
      const micros = mPaid.reduce(
        (s, r) => s + resolveLedgerDisplayMicros(r, currency, fxRates),
        0,
      );
      return { month: m, key, paidCount: mPaid.length, upCount: mUp.length, micros };
    });
  }, [paidRows, upcomingYearRows, calYear, currency, fxRates]);

  const maxMonthlyMicros = Math.max(1, ...monthlyTotals.map((m) => m.micros));

  // Day-view data for `calYear-calMonth`
  const firstMonOffset = (new Date(Date.UTC(calYear, calMonth - 1, 1)).getUTCDay() + 6) % 7;

  const dayTotals = useMemo(() => {
    const map = new Map<string, { paidMicros: number; paidCount: number; dueCount: number }>();
    for (const r of paidRows) {
      if (!r.date.startsWith(`${activeMonthKey}-`)) continue;
      const cur = map.get(r.date) ?? { paidMicros: 0, paidCount: 0, dueCount: 0 };
      cur.paidMicros += convertMicros(r.amountMicros, r.currency, currency, fxRates);
      cur.paidCount += 1;
      map.set(r.date, cur);
    }
    for (const r of upcomingYearRows) {
      if (!r.date.startsWith(`${activeMonthKey}-`)) continue;
      const cur = map.get(r.date) ?? { paidMicros: 0, paidCount: 0, dueCount: 0 };
      cur.dueCount += 1;
      map.set(r.date, cur);
    }
    return map;
  }, [paidRows, upcomingYearRows, activeMonthKey, currency, fxRates]);

  // Bottom list scope & filtering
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
      .sort((a, b) => b.date.localeCompare(a.date));
  }, [combinedLedger, listScopeInfo, typeFilter, serverFilter]);

  const filteredPaidDisplayMicros = useMemo(
    () =>
      filteredListRows
        .filter((r) => r.status === 'paid')
        .reduce((s, r) => s + convertMicros(r.amountMicros, r.currency, currency, fxRates), 0),
    [filteredListRows, currency, fxRates],
  );
  const filteredPaidUsdMicros = useMemo(
    () =>
      filteredListRows
        .filter((r) => r.status === 'paid')
        .reduce((s, r) => s + convertMicros(r.amountMicros, r.currency, 'USD', fxRates), 0),
    [filteredListRows, fxRates],
  );
  const filteredUpcomingDisplayMicros = useMemo(
    () =>
      filteredListRows
        .filter((r) => r.status === 'upcoming')
        .reduce((s, r) => s + convertMicros(r.amountMicros, r.currency, currency, fxRates), 0),
    [filteredListRows, currency, fxRates],
  );

  // Tab 2: Next-Month Renewal Calculator (backed by real /api/v1/billing/renewal-plan)
  const calcMonthOptions = useMemo(() => {
    if (renewalPlanQuery.data?.available_months?.length) {
      return renewalPlanQuery.data.available_months;
    }
    const base = now.getFullYear() * 12 + now.getMonth();
    return Array.from({ length: 13 }, (_, idx) => {
      const t = base + idx;
      return makeMonthKey(Math.floor(t / 12), (t % 12) + 1);
    });
  }, [renewalPlanQuery.data, now]);

  const renewalPlan = renewalPlanQuery.data;
  const renewalItems = useMemo(() => renewalPlan?.items ?? [], [renewalPlan]);

  const handlePersistSelections = async (
    selections: Array<{ server_uuid: string; selected: boolean }>,
  ) => {
    if (selections.length === 0) return;
    setErrorState(null);
    try {
      await updateSelectionsMutation.mutateAsync({
        target_month: calcMonth,
        selections,
      });
    } catch (err) {
      setErrorState(err);
    }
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
      setNotice('消费流水已记入实付账本并同步更新汇总');
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <section className="space-y-3.5 text-xs">
      {/* Single-Row Top Bar: 2 Tabs + CNY/USD Toggle + FX Rate + Add Record */}
      <PageTabs
        tabs={[
          { key: 'preview', label: '费用预览（历史消费）' },
          { key: 'calc', label: '下月续费计算器' },
        ]}
        active={tab}
        onChange={setTab}
        right={
          <>
            <div className="flex p-0.5 rounded-lg border border-[var(--border)] bg-[var(--card)]">
              {(['CNY', 'USD'] as const).map((c) => (
                <button
                  key={c}
                  type="button"
                  onClick={() => setCurrency(c)}
                  className={`px-2.5 py-1 rounded-md transition ${
                    currency === c
                      ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-medium'
                      : 'text-[var(--muted-foreground)]'
                  }`}
                >
                  {c === 'CNY' ? 'CNY ¥' : 'USD $'}
                </button>
              ))}
            </div>
            <button
              type="button"
              disabled={refreshFxMutation.isPending}
              onClick={() => void handleRefreshFx()}
              title="点击从 Frankfurter 立即刷新最新汇率"
              className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)] text-[var(--muted-foreground)] hover:text-[var(--foreground)] whitespace-nowrap tabular-nums disabled:opacity-50"
            >
              <span>1 USD = {usdToCny.toFixed(2)} CNY</span>
              <span className="text-[var(--primary)]">
                {refreshFxMutation.isPending ? '…' : '↻'}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setAddOpen(true)}
              className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition whitespace-nowrap"
            >
              + 新增消费记录
            </button>
          </>
        }
      />

      <FeedbackBanner
        error={errorState || recordsQuery.error || renewalPlanQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Expense Preview */}
      {tab === 'preview' && (
        <div className="space-y-3.5">
          {/* Top Row: Left 5-col Unified Summary Card | Right 7-col Interactive Calendar */}
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 items-stretch">
            <div className="md:col-span-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] p-4 flex flex-col justify-between gap-3.5">
              {/* Hero Spend Header */}
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-xs text-[var(--muted-foreground)]">
                    {calMode === 'month'
                      ? `${calYear}年 实付消费总额`
                      : `${calYear}年${calMonth}月 实付消费`}
                  </div>
                  <div className="mt-1 text-3xl font-bold tracking-tight tabular-nums text-[var(--primary)] leading-none">
                    {formatMicros(kpiPaidDisplayMicros, currency)}
                  </div>
                </div>
                <span className="px-2 py-1 rounded-lg bg-[var(--content)] border border-[var(--card-border)] text-[11px] text-[var(--muted-foreground)] tabular-nums whitespace-nowrap">
                  原币种 {formatMicros(kpiPaidUsdMicros, 'USD')}
                </span>
              </div>

              {/* 3-Column Compact Metric Strip */}
              <div className="grid grid-cols-3 gap-2 p-2.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)]">
                <div className="px-1">
                  <div className="text-[11px] text-[var(--muted-foreground)]">周期入账</div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums">{kpiPaidRows.length} 笔</div>
                  <div className="mt-0.5 text-[10px] text-[var(--muted-foreground)] truncate">
                    续费 {kpiPaidRows.length - kpiExtraCount} · 附加 {kpiExtraCount}
                  </div>
                </div>
                <div className="px-2 border-x border-[var(--card-border)]">
                  <div className="text-[11px] text-[var(--muted-foreground)]">
                    {calMode === 'month' ? '月均消费' : '当月日均'}
                  </div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums">
                    {formatMicros(avgDisplayMicros, currency)}
                  </div>
                  <div className="mt-0.5 text-[10px] text-[var(--muted-foreground)] truncate">
                    {calMode === 'month'
                      ? activePaidMonthsCount > 0
                        ? `${activePaidMonthsCount} 个消费月`
                        : '暂无消费'
                      : `按 ${dayCountInCal} 天折算`}
                  </div>
                </div>
                <div className="px-1">
                  <div className="text-[11px] text-[var(--muted-foreground)]">周期待续</div>
                  <div
                    className={`mt-0.5 text-sm font-bold tabular-nums ${
                      kpiUpcomingDisplayMicros > 0
                        ? 'text-[var(--warning)]'
                        : 'text-[var(--muted-foreground)]'
                    }`}
                  >
                    {formatMicros(kpiUpcomingDisplayMicros, currency)}
                  </div>
                  <div className="mt-0.5 text-[10px] text-[var(--muted-foreground)] truncate">
                    {kpiUpcomingRows.length > 0 ? `${kpiUpcomingRows.length} 笔待续费` : '无待续条目'}
                  </div>
                </div>
              </div>

              {/* Dynamic Expense Breakdown (By Type + Top Servers) */}
              <div className="space-y-3 pt-1 border-t border-[var(--card-border)]">
                {kpiPaidRows.length === 0 ? (
                  <div className="py-6 text-center text-[11px] text-[var(--muted-foreground)]">
                    当前周期暂无实付消费构成数据
                  </div>
                ) : (
                  <>
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="font-medium text-[var(--muted-foreground)]">费用类型构成</span>
                        <div className="flex flex-wrap items-center gap-2.5 text-[10px] text-[var(--muted-foreground)] tabular-nums">
                          {typeBreakdown.map((b) => (
                            <span key={b.key} className="inline-flex items-center gap-1">
                              <span
                                className="w-1.5 h-1.5 rounded-full"
                                style={{ background: b.color }}
                              />
                              {b.label}{' '}
                              {kpiPaidDisplayMicros > 0
                                ? Math.round((b.micros / kpiPaidDisplayMicros) * 100)
                                : 0}
                              %
                            </span>
                          ))}
                        </div>
                      </div>
                      <div className="h-2 rounded-full bg-[var(--content)] overflow-hidden flex gap-0.5">
                        {typeBreakdown.map((b) => (
                          <div
                            key={b.key}
                            style={{
                              width: `${Math.max(
                                4,
                                kpiPaidDisplayMicros > 0
                                  ? (b.micros / kpiPaidDisplayMicros) * 100
                                  : 0,
                              )}%`,
                              background: b.color,
                            }}
                            title={`${b.label}: ${formatMicros(b.micros, currency)}`}
                          />
                        ))}
                      </div>
                    </div>

                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-[11px] text-[var(--muted-foreground)]">
                        <span className="font-medium">服务器支出排行</span>
                        <span className="text-[10px]">按实付折算</span>
                      </div>
                      <div className="space-y-1.5">
                        {topServersBreakdown.map(([srvName, amt]) => {
                          const sharePct =
                            kpiPaidDisplayMicros > 0
                              ? Math.round((amt / kpiPaidDisplayMicros) * 100)
                              : 0;
                          const relPct = Math.max(8, Math.round((amt / maxServerSpend) * 100));
                          return (
                            <div key={srvName} className="space-y-0.5">
                              <div className="flex items-center justify-between text-[11px] gap-2">
                                <span className="truncate">{srvName}</span>
                                <span className="tabular-nums font-medium shrink-0">
                                  {formatMicros(amt, currency)}{' '}
                                  <span className="text-[10px] font-normal text-[var(--muted-foreground)]">
                                    ({sharePct}%)
                                  </span>
                                </span>
                              </div>
                              <div className="h-1.5 rounded-full bg-[var(--content)] overflow-hidden">
                                <div
                                  className="h-full rounded-full bg-[var(--primary)]/75"
                                  style={{ width: `${relPct}%` }}
                                />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </>
                )}
              </div>
            </div>

            {/* Right 7 Cols: Soft Light-Gray Interactive Calendar (Month / Day Switchable) */}
            <div className="md:col-span-7 rounded-xl bg-[var(--card)] border border-[var(--card-border)] p-4 flex flex-col justify-between">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[var(--border)]">
                <div className="flex items-center gap-1.5 text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      if (calMode === 'month') {
                        setCalYear((y) => y - 1);
                        setSelectedMonth(null);
                      } else {
                        const t = calYear * 12 + (calMonth - 1) - 1;
                        setCalYear(Math.floor(t / 12));
                        setCalMonth((t % 12) + 1);
                        setSelectedDay(null);
                      }
                    }}
                    className="w-7 h-7 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] flex items-center justify-center text-sm"
                    title="上一周期"
                  >
                    ‹
                  </button>
                  <span className="font-semibold tabular-nums min-w-[84px] text-center">
                    {calMode === 'month' ? `${calYear}年` : `${calYear}年${calMonth}月`}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      if (calMode === 'month') {
                        setCalYear((y) => y + 1);
                        setSelectedMonth(null);
                      } else {
                        const t = calYear * 12 + (calMonth - 1) + 1;
                        setCalYear(Math.floor(t / 12));
                        setCalMonth((t % 12) + 1);
                        setSelectedDay(null);
                      }
                    }}
                    className="w-7 h-7 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] flex items-center justify-center text-sm"
                    title="下一周期"
                  >
                    ›
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setCalYear(now.getFullYear());
                      setCalMonth(now.getMonth() + 1);
                      setSelectedMonth(null);
                      setSelectedDay(null);
                    }}
                    className="ml-1 px-2 py-1 rounded-md border border-[var(--border)] hover:border-[var(--primary)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
                  >
                    回到当前
                  </button>
                </div>

                <div className="flex p-0.5 rounded-lg border border-[var(--border)] bg-[var(--content)] text-[11px]">
                  <button
                    type="button"
                    onClick={() => {
                      setCalMode('month');
                      setSelectedDay(null);
                    }}
                    className={`px-2.5 py-1 rounded-md ${
                      calMode === 'month'
                        ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-medium'
                        : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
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
                    className={`px-2.5 py-1 rounded-md ${
                      calMode === 'day'
                        ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-medium'
                        : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                    }`}
                  >
                    日视图
                  </button>
                </div>
              </div>

              <div className="mt-3 flex-1">
                {calMode === 'month' ? (
                  <div className="grid grid-cols-3 sm:grid-cols-4 gap-2">
                    {monthlyTotals.map((m) => {
                      const isSelected = selectedMonth === m.month;
                      const isCurrent = m.key === currentYm;
                      const barW =
                        m.micros > 0
                          ? Math.max(12, Math.round((m.micros / maxMonthlyMicros) * 100))
                          : 0;
                      return (
                        <button
                          key={m.key}
                          type="button"
                          onClick={() => setSelectedMonth(isSelected ? null : m.month)}
                          onDoubleClick={() => {
                            setCalMonth(m.month);
                            setSelectedMonth(m.month);
                            setCalMode('day');
                            setSelectedDay(null);
                          }}
                          className={`text-left p-2.5 rounded-xl border transition flex flex-col justify-between min-h-[76px] ${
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
                              <span className="text-[9px] px-1.5 py-0.5 rounded-full bg-[var(--primary)] text-[var(--primary-foreground)] leading-none">
                                本月
                              </span>
                            )}
                          </div>
                          <div className="mt-1.5">
                            <div
                              className={`text-xs tabular-nums ${
                                m.micros > 0
                                  ? 'font-bold'
                                  : 'text-[var(--muted-foreground)] font-normal'
                              }`}
                            >
                              {m.micros > 0 ? formatMicros(m.micros, currency) : '—'}
                            </div>
                            <div className="mt-1 flex items-center justify-between text-[10px] text-[var(--muted-foreground)]">
                              <span>{m.paidCount > 0 ? `${m.paidCount} 笔` : '无消费'}</span>
                              <span className="inline-flex items-center gap-1">
                                {m.upCount > 0 && (
                                  <span
                                    className="w-1.5 h-1.5 rounded-full bg-[var(--warning)]"
                                    title={`待续费 ${m.upCount} 笔`}
                                  />
                                )}
                              </span>
                            </div>
                            <div className="mt-1.5 h-1 rounded-full bg-[var(--border)]/80 overflow-hidden">
                              <div
                                className={`h-full rounded-full ${
                                  isSelected ? 'bg-[var(--primary)]' : 'bg-[var(--success)]'
                                }`}
                                style={{ width: `${barW}%` }}
                              />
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
                        <div key={`b-${i}`} className="min-h-[54px]" />
                      ))}
                      {Array.from({ length: dayCountInCal }).map((_, i) => {
                        const d = i + 1;
                        const ymd = `${activeMonthKey}-${String(d).padStart(2, '0')}`;
                        const info = dayTotals.get(ymd);
                        const isSel = selectedDay === ymd;
                        const isToday = ymd === todayYmd;
                        const hasAny = Boolean(info && (info.paidCount > 0 || info.dueCount > 0));
                        return (
                          <button
                            key={ymd}
                            type="button"
                            onClick={() => setSelectedDay(isSel ? null : ymd)}
                            className={`min-h-[54px] p-1 rounded-lg border transition flex flex-col items-center justify-start gap-0.5 ${
                              isSel
                                ? 'border-[var(--primary)] bg-[var(--primary-soft)]'
                                : 'border-transparent hover:border-[var(--border)] hover:bg-[var(--content)]'
                            }`}
                          >
                            <span
                              className={`w-6 h-6 rounded-full flex items-center justify-center text-xs tabular-nums ${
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
                              <span className="text-[9px] px-1 rounded bg-[var(--success)]/12 text-[var(--success)] font-medium tabular-nums leading-tight">
                                {formatMoneyCompact(info.paidMicros, currency)}
                              </span>
                            )}
                            {info && info.dueCount > 0 && (
                              <span className="text-[9px] px-1 rounded bg-[var(--warning)]/12 text-[var(--warning)] font-medium leading-tight">
                                待续{info.dueCount > 1 ? info.dueCount : ''}
                              </span>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              <div className="mt-3 pt-2.5 border-t border-[var(--border)] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted-foreground)]">
                <div className="flex items-center gap-3">
                  <span className="inline-flex items-center gap-1">
                    <span className="w-2 h-2 rounded-full bg-[var(--success)]" />
                    历史实付
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="w-2 h-2 rounded-full bg-[var(--warning)]" />
                    待续费
                  </span>
                </div>
                <span>
                  {calMode === 'month'
                    ? '点月份筛选明细 · 双击进入该月日视图'
                    : '点日期筛选当日明细 · 再点恢复整月'}
                </span>
              </div>
            </div>
          </div>

          {/* Bottom Full-Width Row: Synchronized Historical Expense List */}
          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="text-xs font-semibold">消费明细列表</span>
                <span className="px-2 py-0.5 rounded-full text-[11px] pill-primary">
                  {listScopeInfo.label}
                </span>
                {listScopeInfo.showReset && (
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedMonth(null);
                      setSelectedDay(null);
                    }}
                    className="px-2 py-0.5 rounded-md border border-[var(--border)] hover:border-[var(--primary)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
                  >
                    {listScopeInfo.resetLabel}
                  </button>
                )}
                {listScopeInfo.showDrill && selectedMonth !== null && (
                  <button
                    type="button"
                    onClick={() => {
                      setCalMonth(selectedMonth);
                      setCalMode('day');
                      setSelectedDay(null);
                    }}
                    className="px-2 py-0.5 rounded-md border border-[var(--primary)]/40 text-[var(--primary)] text-[11px] hover:bg-[var(--primary-soft)]"
                  >
                    切到该月日视图 →
                  </button>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <select
                  value={typeFilter}
                  onChange={(e) => setTypeFilter(e.target.value)}
                  className="px-2 py-1 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)]"
                >
                  <option value="all">全部类型</option>
                  <option value="renewal">周期续费</option>
                  <option value="ip_change">更换 IP</option>
                  <option value="traffic_reset">流量重置</option>
                  <option value="one_time">一次性 / 其他</option>
                  <option value="upcoming">待续费</option>
                </select>
                <select
                  value={serverFilter}
                  onChange={(e) => setServerFilter(e.target.value)}
                  className="px-2 py-1 rounded-lg bg-[var(--content)] border border-[var(--border)] text-[var(--foreground)]"
                >
                  <option value="all">全部服务器</option>
                  {servers.map((s) => (
                    <option key={s.uuid} value={s.uuid}>
                      {s.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="overflow-x-auto max-h-[420px] overflow-y-auto scrollbar-thin">
              <table className="w-full text-xs text-left border-collapse min-w-[660px]">
                <thead className="sticky top-0 z-10">
                  <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                    <th className="py-2.5 px-3.5 font-medium">消费日期</th>
                    <th className="py-2.5 px-3 font-medium">服务器</th>
                    <th className="py-2.5 px-3 font-medium">类型与备注</th>
                    <th className="py-2.5 px-3 font-medium text-right">原币种</th>
                    <th className="py-2.5 px-3 font-medium text-right">折算金额</th>
                    <th className="py-2.5 px-3 font-medium text-right">状态</th>
                    <th className="py-2.5 px-3.5 font-medium text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--card-border)]">
                  {filteredListRows.length === 0 ? (
                    <tr>
                      <td
                        colSpan={7}
                        className="py-10 text-center text-[var(--muted-foreground)]"
                      >
                        当前筛选范围内暂无消费记录 · 可点右上角「+ 新增消费记录」录入或点击日历查看其他日期
                      </td>
                    </tr>
                  ) : (
                    filteredListRows.map((r) => {
                      const isUp = r.status === 'upcoming';
                      const typePillClass = r.type === 'renewal' ? 'pill-muted' : 'pill-primary';
                      const converted = resolveLedgerDisplayMicros(r, currency, fxRates);
                      return (
                        <tr key={r.id} className="hover:bg-[var(--content)]/60 transition">
                          <td className="py-2.5 px-3.5 font-mono tabular-nums whitespace-nowrap text-[var(--muted-foreground)]">
                            {r.date}
                          </td>
                          <td className="py-2.5 px-3 font-medium whitespace-nowrap">
                            {r.serverName}
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <span className={`px-1.5 py-0.5 rounded text-[10px] ${typePillClass}`}>
                                {r.category}
                              </span>
                              {r.note && (
                                <span className="text-[11px] text-[var(--muted-foreground)]">
                                  {r.note}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 text-right tabular-nums whitespace-nowrap text-[var(--muted-foreground)]">
                            {formatMicros(r.amountMicros, r.currency)}
                          </td>
                          <td
                            className={`py-2.5 px-3 text-right tabular-nums font-semibold whitespace-nowrap ${
                              isUp ? 'text-[var(--warning)]' : ''
                            }`}
                          >
                            {formatMicros(converted, currency)}
                          </td>
                          <td className="py-2.5 px-3 text-right whitespace-nowrap">
                            {isUp ? (
                              <span className="px-2 py-0.5 rounded-full text-[11px] pill-warning">
                                待续费
                              </span>
                            ) : (
                              <span className="px-2 py-0.5 rounded-full text-[11px] pill-success">
                                ✓ 已入账
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 px-3.5 text-right whitespace-nowrap">
                            {isUp ? (
                              <span className="text-[11px] text-[var(--muted-foreground)]">—</span>
                            ) : (
                              <button
                                type="button"
                                onClick={() => {
                                  if (
                                    window.confirm(
                                      '确认直接删除该条实付流水？（删除后汇总即时重算）',
                                    )
                                  ) {
                                    deleteMutation.mutate(r.id, {
                                      onSuccess: () => setNotice('消费记录已删除'),
                                      onError: (err) => setErrorState(err),
                                    });
                                  }
                                }}
                                className="px-2 py-0.5 rounded border border-[var(--border)] hover:border-[var(--error)] hover:text-[var(--error)] text-[11px] transition"
                                title="退款或误录时直接删除该记账"
                              >
                                删除
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            <div className="px-4 py-2.5 border-t border-[var(--border)] bg-[var(--content)]/60 flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-[var(--muted-foreground)]">
                共 <strong className="text-[var(--foreground)]">{filteredListRows.length}</strong>{' '}
                条记录
                {filteredUpcomingDisplayMicros > 0
                  ? ` · 含待续费 ${formatMicros(filteredUpcomingDisplayMicros, currency)}`
                  : ''}
              </span>
              <span className="font-semibold tabular-nums">
                筛选实付小计：
                <span className="text-[var(--primary)]">
                  {formatMicros(filteredPaidDisplayMicros, currency)}
                </span>{' '}
                <span className="text-[11px] font-normal text-[var(--muted-foreground)]">
                  ({formatMicros(filteredPaidUsdMicros, 'USD')})
                </span>
              </span>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Next-Month Renewal Calculator */}
      {tab === 'calc' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[var(--muted-foreground)]">目标续费月：</span>
              {calcMonthOptions.slice(0, 3).map((m, idx) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setCalcMonth(m)}
                  className={`px-2.5 py-1 rounded-lg border transition ${
                    calcMonth === m
                      ? 'bg-[var(--primary)] border-[var(--primary)] text-[var(--primary-foreground)] font-medium'
                      : 'border-[var(--border)] bg-[var(--card)]'
                  }`}
                >
                  {m} {idx === 0 ? '本月' : idx === 1 ? '下月' : '下下月'}
                </button>
              ))}
              <select
                value={calcMonth}
                onChange={(e) => setCalcMonth(e.target.value)}
                className="px-2.5 py-1 rounded-lg bg-[var(--card)] border border-[var(--border)] font-mono"
              >
                {calcMonthOptions.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={updateSelectionsMutation.isPending || renewalItems.length === 0}
                onClick={() =>
                  void handlePersistSelections(
                    renewalItems.map((i) => ({ server_uuid: i.server_uuid, selected: true })),
                  )
                }
                className="px-2.5 py-1 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50"
              >
                全选续费
              </button>
              <button
                type="button"
                disabled={updateSelectionsMutation.isPending || renewalItems.length === 0}
                onClick={() =>
                  void handlePersistSelections(
                    renewalItems.map((i) => ({ server_uuid: i.server_uuid, selected: false })),
                  )
                }
                className="px-2.5 py-1 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50"
              >
                全部跳过
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5 tabular-nums">
            <div className="p-4 rounded-xl soft-primary-box">
              <div className="text-xs text-[var(--muted-foreground)]">勾选后应付总额</div>
              <div className="mt-1.5 text-2xl font-bold text-[var(--primary)]">
                {formatMicros(renewalPlan?.payable_total_micros ?? 0, currency)}
              </div>
              <div className="mt-1 text-xs text-[var(--muted-foreground)]">
                {renewalPlan?.selected_count ?? 0} 台勾选续费
              </div>
            </div>
            <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="text-xs text-[var(--muted-foreground)]">当月全量续费总额</div>
              <div className="mt-1.5 text-2xl font-bold">
                {formatMicros(renewalPlan?.full_total_micros ?? 0, currency)}
              </div>
              <div className="mt-1 text-xs text-[var(--muted-foreground)]">
                共 {renewalPlan?.total_count ?? renewalItems.length} 台到期
              </div>
            </div>
            <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="text-xs text-[var(--muted-foreground)]">跳过不续费已节省</div>
              <div className="mt-1.5 text-2xl font-bold text-[var(--success)]">
                {formatMicros(renewalPlan?.saved_total_micros ?? 0, currency)}
              </div>
              <div className="mt-1 text-xs text-[var(--muted-foreground)]">
                已取消 {(renewalPlan?.total_count ?? renewalItems.length) - (renewalPlan?.selected_count ?? 0)} 台
              </div>
            </div>
            <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="text-xs text-[var(--muted-foreground)]">原币种实付汇总</div>
              <div className="mt-1.5 text-xl font-bold tabular-nums">
                {Object.entries(renewalPlan?.original_currency_totals ?? {})
                  .filter(([, amt]) => amt > 0)
                  .map(([cur, amt]) => formatMicros(amt, cur))
                  .join(' + ') || '$0.00'}
              </div>
              <div className="mt-1 text-xs text-[var(--muted-foreground)]">
                精确微元计算 · 勾选状态服务端持久化
              </div>
            </div>
          </div>

          {renewalPlanQuery.isLoading ? (
            <LoadingBar text="正在计算续费计划..." />
          ) : renewalItems.length === 0 ? (
            <EmptyState
              title={`${calcMonth} 暂无计划续费服务器`}
              description="可切换其他月份查看月末截断顺延结果"
            />
          ) : (
            <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[740px] tabular-nums">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-3 px-4 w-10">续费</th>
                      <th className="py-3 px-4 font-medium">服务器</th>
                      <th className="py-3 px-4 font-medium">周期原价</th>
                      <th className="py-3 px-4 font-medium">到期 / 顺延日</th>
                      <th className="py-3 px-4 font-medium">每 T 流量单价 (CNY)</th>
                      <th className="py-3 px-4 font-medium">折算实付</th>
                      <th className="py-3 px-4 font-medium">续费决策</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {renewalItems.map((item) => {
                      const checked = item.selected;
                      return (
                        <tr
                          key={item.server_uuid}
                          className={`hover:bg-[var(--content)] transition ${
                            checked ? '' : 'opacity-60'
                          }`}
                        >
                          <td className="py-3 px-4">
                            <input
                              type="checkbox"
                              checked={checked}
                              disabled={updateSelectionsMutation.isPending}
                              onChange={() =>
                                void handlePersistSelections([
                                  { server_uuid: item.server_uuid, selected: !checked },
                                ])
                              }
                              className="accent-[var(--primary)]"
                            />
                          </td>
                          <td className="py-3 px-4 font-semibold whitespace-nowrap">
                            {item.server_name}
                            {item.renewal_count > 1 && (
                              <Pill variant="primary" className="ml-1.5">
                                ×{item.renewal_count}
                              </Pill>
                            )}
                          </td>
                          <td className="py-3 px-4 font-mono whitespace-nowrap">
                            {formatMicros(item.total_native_micros, item.currency)}
                          </td>
                          <td className="py-3 px-4 font-mono whitespace-nowrap">
                            {(item.renewal_dates ?? []).join(', ')}
                          </td>
                          <td className="py-3 px-4 font-mono whitespace-nowrap">
                            {item.price_per_tb_cny_micros != null
                              ? `¥${(item.price_per_tb_cny_micros / MICROS_PER_UNIT).toFixed(2)}/TiB`
                              : '--'}
                          </td>
                          <td className="py-3 px-4 font-mono font-semibold whitespace-nowrap">
                            {formatMicros(item.total_display_micros, currency)}
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap space-x-1">
                            {checked ? (
                              <Pill variant="success">续费</Pill>
                            ) : (
                              <Pill variant="muted">跳过</Pill>
                            )}
                            {item.auto_renewal && <Pill variant="primary">自动续</Pill>}
                            {item.projected && <Pill variant="muted">顺延</Pill>}
                            {item.overdue && <Pill variant="error">已逾期</Pill>}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Add Cash-Basis Expense Record Modal (.modal-sm) */}
      <Modal
        open={addOpen}
        size="sm"
        title="新增实付消费记录"
        subtitle="收付实现制：按付款日直接记账（支持周期续费 / 换 IP / 流量重置 / 一次性）"
        onClose={() => setAddOpen(false)}
        footer={
          <>
            <button
              type="button"
              onClick={() => setAddOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={createMutation.isPending}
              onClick={() => void handleAddRecord()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              确认记账
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">关联服务器 (可选)</span>
            <select
              value={addServerUuid}
              onChange={(e) => setAddServerUuid(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            >
              <option value="">不关联特定服务器</option>
              {servers.map((s) => (
                <option key={s.uuid} value={s.uuid}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>
          <div className="grid grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">费用类型</span>
              <select
                value={addType}
                onChange={(e) => setAddType(e.target.value as BillingRecordItem['type'])}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="renewal">周期续费</option>
                <option value="ip_change">更换 IP</option>
                <option value="traffic_reset">流量重置</option>
                <option value="one_time">一次性 / 其他</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">实付日期</span>
              <input
                type="date"
                value={addPaidDate}
                onChange={(e) => setAddPaidDate(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">实付金额 *</span>
              <input
                type="number"
                step="0.01"
                min={0}
                value={addAmount}
                onChange={(e) => setAddAmount(e.target.value)}
                placeholder="10.00"
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted-foreground)]">原币种</span>
              <select
                value={addCurrency}
                onChange={(e) => setAddCurrency(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
              >
                <option value="USD">USD ($)</option>
                <option value="CNY">CNY (¥)</option>
                <option value="EUR">EUR (€)</option>
                <option value="GBP">GBP (£)</option>
                <option value="HKD">HKD</option>
                <option value="CAD">CAD ($)</option>
              </select>
            </label>
          </div>
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">备注</span>
            <input
              type="text"
              value={addNote}
              onChange={(e) => setAddNote(e.target.value)}
              placeholder="例如 更换原生 IPv4 附加费"
              className="w-full px-3 py-2 rounded-lg bg-[var(--content)] border border-[var(--border)]"
            />
          </label>
        </div>
      </Modal>
    </section>
  );
}
