import { useMemo, useState } from 'react';
import {
  useBillingRecords,
  useCreateBillingRecordMutation,
  useDeleteBillingRecordMutation,
  useFxRates,
  useServers,
} from '../api/endpoints';
import type { BillingRecordItem } from '../api/types';
import { EmptyState, FeedbackBanner, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import {
  calculateRenewalTotals,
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

const RECORD_TYPE_LABEL: Record<BillingRecordItem['type'], string> = {
  renewal: '周期续费',
  ip_change: '更换 IP',
  traffic_reset: '流量重置',
  one_time: '一次性 / 其他',
};

function makeMonthKey(year: number, month1To12: number): string {
  return `${year}-${String(month1To12).padStart(2, '0')}`;
}

export function BillingPage() {
  const recordsQuery = useBillingRecords();
  const serversQuery = useServers();
  const fxQuery = useFxRates();
  const createMutation = useCreateBillingRecordMutation();
  const deleteMutation = useDeleteBillingRecordMutation();

  const now = useMemo(() => new Date(), []);
  const todayYmd = formatYmd({
    year: now.getFullYear(),
    month: now.getMonth() + 1,
    day: now.getDate(),
  });
  const nextMonthTotal = now.getFullYear() * 12 + now.getMonth() + 1;
  const defaultCalcMonth = makeMonthKey(Math.floor(nextMonthTotal / 12), (nextMonthTotal % 12) + 1);

  const [tab, setTab] = useState<BillTab>('preview');
  const [currency, setCurrency] = useState<DisplayCurrency>('CNY');
  const [calMode, setCalMode] = useState<CalMode>('month');
  const [calYear, setCalYear] = useState(now.getFullYear());
  const [calMonth, setCalMonth] = useState(now.getMonth() + 1);
  const [selectedMonth, setSelectedMonth] = useState<number | null>(null);
  const [selectedDay, setSelectedDay] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [serverFilter, setServerFilter] = useState<string>('all');

  // Renewal calculator state
  const [calcMonth, setCalcMonth] = useState(defaultCalcMonth);
  const [unselectedSet, setUnselectedSet] = useState<Set<string>>(() => new Set());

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
    () => fxQuery.data?.rates ?? { USD: 1, CNY: 7.25, EUR: 0.92, GBP: 0.79, HKD: 7.78, CAD: 1.38 },
    [fxQuery.data],
  );
  const usdToCny = fxRates['CNY'] ?? 7.25;

  // Scope records for Tab 1
  const scopePrefix = useMemo(() => {
    if (calMode === 'day' && selectedDay) return selectedDay;
    if (calMode === 'day') return makeMonthKey(calYear, calMonth);
    if (selectedMonth !== null) return makeMonthKey(calYear, selectedMonth);
    return `${calYear}-`;
  }, [calMode, calYear, calMonth, selectedMonth, selectedDay]);

  const scopedRecords = useMemo(() => {
    return records.filter((r) => {
      if (!r.paid_date.startsWith(scopePrefix)) return false;
      if (typeFilter !== 'all' && r.type !== typeFilter) return false;
      if (serverFilter !== 'all' && r.server_uuid !== serverFilter) return false;
      return true;
    });
  }, [records, scopePrefix, typeFilter, serverFilter]);

  const totalDisplayMicros = useMemo(
    () =>
      scopedRecords.reduce(
        (acc, r) => acc + convertMicros(r.amount_micros, r.currency, currency, fxRates),
        0,
      ),
    [scopedRecords, currency, fxRates],
  );

  const byTypeBreakdown = useMemo(() => {
    const map: Record<BillingRecordItem['type'], number> = {
      renewal: 0,
      ip_change: 0,
      traffic_reset: 0,
      one_time: 0,
    };
    for (const r of scopedRecords) {
      map[r.type] += convertMicros(r.amount_micros, r.currency, currency, fxRates);
    }
    return map;
  }, [scopedRecords, currency, fxRates]);

  const serverRanking = useMemo(() => {
    const map = new Map<string, number>();
    for (const r of scopedRecords) {
      const label = r.server_name || '通用 / 未关联节点';
      const amt = convertMicros(r.amount_micros, r.currency, currency, fxRates);
      map.set(label, (map.get(label) ?? 0) + amt);
    }
    return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [scopedRecords, currency, fxRates]);

  // Month-view 12-month totals for `calYear`
  const monthlyTotals = useMemo(() => {
    return Array.from({ length: 12 }, (_, idx) => {
      const m = idx + 1;
      const key = makeMonthKey(calYear, m);
      const list = records.filter((r) => r.paid_date.startsWith(key));
      const micros = list.reduce(
        (s, r) => s + convertMicros(r.amount_micros, r.currency, currency, fxRates),
        0,
      );
      return { month: m, key, count: list.length, micros };
    });
  }, [records, calYear, currency, fxRates]);

  const maxMonthlyMicros = Math.max(1, ...monthlyTotals.map((m) => m.micros));

  // Day-view data for `calYear-calMonth`
  const activeMonthKey = makeMonthKey(calYear, calMonth);
  const dayCountInCal = daysInMonth(calYear, calMonth);
  const firstMonOffset = (new Date(Date.UTC(calYear, calMonth - 1, 1)).getUTCDay() + 6) % 7;

  const dayTotals = useMemo(() => {
    const map = new Map<string, { paidMicros: number; paidCount: number; dueCount: number }>();
    for (const r of records) {
      if (!r.paid_date.startsWith(activeMonthKey)) continue;
      const cur = map.get(r.paid_date) ?? { paidMicros: 0, paidCount: 0, dueCount: 0 };
      cur.paidMicros += convertMicros(r.amount_micros, r.currency, currency, fxRates);
      cur.paidCount += 1;
      map.set(r.paid_date, cur);
    }
    for (const s of servers) {
      if (!s.billing_expired_at) continue;
      const d = s.billing_expired_at.slice(0, 10);
      if (!d.startsWith(activeMonthKey)) continue;
      const cur = map.get(d) ?? { paidMicros: 0, paidCount: 0, dueCount: 0 };
      cur.dueCount += 1;
      map.set(d, cur);
    }
    return map;
  }, [records, servers, activeMonthKey, currency, fxRates]);

  // Tab 2: Next-Month Renewal Calculator (integer micros + end-of-month clamping)
  const calcMonthOptions = useMemo(() => {
    const base = now.getFullYear() * 12 + now.getMonth();
    return Array.from({ length: 12 }, (_, idx) => {
      const t = base + idx;
      return makeMonthKey(Math.floor(t / 12), (t % 12) + 1);
    });
  }, [now]);

  const projectedItems = useMemo(
    () =>
      projectRenewalsForMonth(
        servers.map((s) => ({
          uuid: s.uuid,
          name: s.name,
          price_micros: s.billing_price_micros,
          currency: s.billing_currency || 'USD',
          cycle_days: s.billing_cycle_days,
          expired_at: s.billing_expired_at,
          auto_renewal: s.auto_renewal,
          traffic_limit_bytes: s.traffic_limit_bytes,
        })),
        calcMonth,
        todayYmd,
        fxRates,
      ),
    [servers, calcMonth, todayYmd, fxRates],
  );

  const selectedUuids = useMemo(
    () =>
      new Set(
        projectedItems
          .map((i) => i.server_uuid)
          .filter((uuid) => !unselectedSet.has(uuid)),
      ),
    [projectedItems, unselectedSet],
  );

  const renewalTotals = useMemo(
    () => calculateRenewalTotals(projectedItems, selectedUuids, currency, fxRates),
    [projectedItems, selectedUuids, currency, fxRates],
  );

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
            <span className="hidden sm:inline-flex px-2.5 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] text-[var(--muted-foreground)] tabular-nums">
              1 USD = {usdToCny.toFixed(2)} CNY
            </span>
            <button
              type="button"
              onClick={() => setAddOpen(true)}
              className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              + 新增消费记录
            </button>
          </>
        }
      />

      <FeedbackBanner
        error={errorState || recordsQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Expense Preview */}
      {tab === 'preview' && (
        <div className="space-y-3.5">
          {/* Top Row: Left 5-col Unified Summary Card | Right 7-col Month/Day Calendar */}
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 items-stretch">
            <div className="md:col-span-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] p-4 flex flex-col justify-between gap-3.5">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-[var(--muted-foreground)]">{scopePrefix.replace(/-$/, '年')} 实付消费总额</div>
                  <div className="mt-1 text-3xl font-bold tracking-tight tabular-nums text-[var(--primary)] leading-none">
                    {formatMicros(totalDisplayMicros, currency)}
                  </div>
                </div>
                <Pill variant="muted">{scopedRecords.length} 笔实付</Pill>
              </div>

              <div className="grid grid-cols-3 gap-2 p-2.5 rounded-xl bg-[var(--content)] border border-[var(--card-border)] tabular-nums">
                <div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">周期入账</div>
                  <div className="mt-0.5 text-sm font-bold">{scopedRecords.length} 笔</div>
                </div>
                <div className="px-2 border-x border-[var(--card-border)]">
                  <div className="text-[11px] text-[var(--muted-foreground)]">周期续费</div>
                  <div className="mt-0.5 text-sm font-bold">
                    {formatMicros(byTypeBreakdown.renewal, currency)}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[var(--muted-foreground)]">附加费用</div>
                  <div className="mt-0.5 text-sm font-bold text-[var(--warning)]">
                    {formatMicros(
                      byTypeBreakdown.ip_change +
                        byTypeBreakdown.traffic_reset +
                        byTypeBreakdown.one_time,
                      currency,
                    )}
                  </div>
                </div>
              </div>

              {/* Type Breakdown + Server Ranking */}
              <div className="space-y-3 pt-1 border-t border-[var(--card-border)]">
                <div className="space-y-1.5">
                  <div className="text-[11px] font-semibold text-[var(--muted-foreground)]">
                    费用类型构成
                  </div>
                  {(['renewal', 'ip_change', 'traffic_reset', 'one_time'] as const).map((t) => {
                    const amt = byTypeBreakdown[t];
                    const pct = totalDisplayMicros > 0 ? Math.round((amt / totalDisplayMicros) * 100) : 0;
                    return (
                      <div key={t} className="space-y-0.5">
                        <div className="flex justify-between text-[11px] tabular-nums">
                          <span>{RECORD_TYPE_LABEL[t]}</span>
                          <span>
                            {formatMicros(amt, currency)} ({pct}%)
                          </span>
                        </div>
                        <div className="h-1.5 rounded-full bg-[var(--content)] overflow-hidden">
                          <div className="h-full bg-[var(--primary)]" style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>

                {serverRanking.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[11px] font-semibold text-[var(--muted-foreground)]">
                      服务器支出排行
                    </div>
                    {serverRanking.map(([name, amt]) => (
                      <div key={name} className="flex justify-between text-[11px] tabular-nums">
                        <span className="truncate">{name}</span>
                        <span className="font-mono font-semibold">{formatMicros(amt, currency)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* Right 7 Cols: Month / Day Switchable Calendar */}
            <div className="md:col-span-7 rounded-xl bg-[var(--card)] border border-[var(--card-border)] p-4 flex flex-col justify-between">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[var(--border)]">
                <div className="flex items-center gap-1.5">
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
                    className="w-7 h-7 rounded-lg border border-[var(--border)] flex items-center justify-center"
                  >
                    ‹
                  </button>
                  <span className="font-semibold tabular-nums min-w-[84px] text-center">
                    {calMode === 'month' ? `${calYear}年` : `${calYear}年${String(calMonth).padStart(2, '0')}月`}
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
                    className="w-7 h-7 rounded-lg border border-[var(--border)] flex items-center justify-center"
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
                    className="ml-1 px-2 py-1 rounded-md border border-[var(--border)] text-[11px]"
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
                        : 'text-[var(--muted-foreground)]'
                    }`}
                  >
                    月视图
                  </button>
                  <button
                    type="button"
                    onClick={() => setCalMode('day')}
                    className={`px-2.5 py-1 rounded-md ${
                      calMode === 'day'
                        ? 'bg-[var(--primary)] text-[var(--primary-foreground)] font-medium'
                        : 'text-[var(--muted-foreground)]'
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
                      const active = selectedMonth === m.month;
                      const pct = Math.round((m.micros / maxMonthlyMicros) * 100);
                      return (
                        <button
                          key={m.key}
                          type="button"
                          onClick={() => setSelectedMonth(active ? null : m.month)}
                          onDoubleClick={() => {
                            setCalMonth(m.month);
                            setCalMode('day');
                            setSelectedDay(null);
                          }}
                          className={`p-2.5 rounded-xl border text-left transition space-y-1.5 ${
                            active
                              ? 'border-[var(--primary)] bg-[var(--primary-soft)]'
                              : 'border-[var(--card-border)] bg-[var(--content)] hover:border-[var(--primary)]'
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-semibold">{m.month}月</span>
                            <span className="text-[10px] text-[var(--muted-foreground)]">{m.count}笔</span>
                          </div>
                          <div className="font-mono font-bold tabular-nums text-[12px]">
                            {formatMicros(m.micros, currency)}
                          </div>
                          <div className="h-1 rounded-full bg-[var(--border)] overflow-hidden">
                            <div className="h-full bg-[var(--success)]" style={{ width: `${pct}%` }} />
                          </div>
                        </button>
                      );
                    })}
                  </div>
                ) : (
                  <div className="space-y-1">
                    <div className="grid grid-cols-7 gap-1 text-center text-[10px] text-[var(--muted-foreground)]">
                      {['一', '二', '三', '四', '五', '六', '日'].map((w) => (
                        <div key={w}>{w}</div>
                      ))}
                    </div>
                    <div className="grid grid-cols-7 gap-1">
                      {Array.from({ length: firstMonOffset }).map((_, i) => (
                        <div key={`b-${i}`} className="h-12" />
                      ))}
                      {Array.from({ length: dayCountInCal }).map((_, i) => {
                        const d = i + 1;
                        const ymd = `${activeMonthKey}-${String(d).padStart(2, '0')}`;
                        const info = dayTotals.get(ymd);
                        const active = selectedDay === ymd;
                        return (
                          <button
                            key={ymd}
                            type="button"
                            onClick={() => setSelectedDay(active ? null : ymd)}
                            className={`h-12 p-1 rounded-lg border text-left flex flex-col justify-between transition ${
                              active
                                ? 'border-[var(--primary)] bg-[var(--primary-soft)]'
                                : 'border-[var(--card-border)] bg-[var(--content)] hover:border-[var(--primary)]'
                            }`}
                          >
                            <span className="text-[10px] tabular-nums">{d}</span>
                            <div className="flex flex-wrap gap-0.5">
                              {info && info.paidCount > 0 && (
                                <span className="px-1 rounded text-[9px] pill-success">
                                  {formatMicros(info.paidMicros, currency)}
                                </span>
                              )}
                              {info && info.dueCount > 0 && (
                                <span className="px-1 rounded text-[9px] pill-warning">
                                  {info.dueCount}待续
                                </span>
                              )}
                            </div>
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
                    ? '单击月份筛选列表 · 双击进入该月日视图'
                    : '单击日期筛选当日流水 · 再次点击恢复整月'}
                </span>
              </div>
            </div>
          </div>

          {/* Bottom Full-Width Records Table (Direct Delete, NO Red-Ink) */}
          <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-semibold">消费明细列表（实付账本 · 误录直接删除重算）</span>
                <Pill variant="primary">{scopePrefix}</Pill>
                {(selectedMonth !== null || selectedDay !== null) && (
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedMonth(null);
                      setSelectedDay(null);
                    }}
                    className="px-2 py-0.5 rounded border border-[var(--border)] text-[11px]"
                  >
                    查看全年
                  </button>
                )}
              </div>
              <div className="flex items-center gap-2">
                <select
                  value={typeFilter}
                  onChange={(e) => setTypeFilter(e.target.value)}
                  className="px-2 py-1 rounded-lg bg-[var(--content)] border border-[var(--border)]"
                >
                  <option value="all">全部类型</option>
                  <option value="renewal">周期续费</option>
                  <option value="ip_change">更换 IP</option>
                  <option value="traffic_reset">流量重置</option>
                  <option value="one_time">一次性 / 其他</option>
                </select>
                <select
                  value={serverFilter}
                  onChange={(e) => setServerFilter(e.target.value)}
                  className="px-2 py-1 rounded-lg bg-[var(--content)] border border-[var(--border)]"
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
            {scopedRecords.length === 0 ? (
              <div className="p-8 text-center text-[var(--muted-foreground)]">当前筛选范围内暂无消费流水</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[660px] tabular-nums">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-2.5 px-4 font-medium">付款日期</th>
                      <th className="py-2.5 px-3 font-medium">服务器</th>
                      <th className="py-2.5 px-3 font-medium">类型与备注</th>
                      <th className="py-2.5 px-3 font-medium text-right">原币种金额</th>
                      <th className="py-2.5 px-3 font-medium text-right">折算金额 ({currency})</th>
                      <th className="py-2.5 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {scopedRecords.map((r) => (
                      <tr key={r.id} className="hover:bg-[var(--content)]">
                        <td className="py-2.5 px-4 font-mono">{r.paid_date}</td>
                        <td className="py-2.5 px-3 font-medium">{r.server_name || '通用费用'}</td>
                        <td className="py-2.5 px-3">
                          <Pill variant={r.type === 'renewal' ? 'success' : 'warning'} className="mr-1.5">
                            {RECORD_TYPE_LABEL[r.type]}
                          </Pill>
                          <span className="text-[var(--muted-foreground)]">{r.note}</span>
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono">
                          {formatMicros(r.amount_micros, r.currency)}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono font-semibold">
                          {formatMicros(
                            convertMicros(r.amount_micros, r.currency, currency, fxRates),
                            currency,
                          )}
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => {
                              if (window.confirm('确认直接删除该条实付流水？（删除后汇总即时重算）')) {
                                deleteMutation.mutate(r.id);
                              }
                            }}
                            className="px-2 py-0.5 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
                          >
                            删除
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: Next-Month Renewal Calculator */}
      {tab === 'calc' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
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
                onClick={() => setUnselectedSet(new Set())}
                className="px-2.5 py-1 rounded-lg border border-[var(--border)] hover:border-[var(--primary)]"
              >
                全选续费
              </button>
              <button
                type="button"
                onClick={() =>
                  setUnselectedSet(new Set(projectedItems.map((i) => i.server_uuid)))
                }
                className="px-2.5 py-1 rounded-lg border border-[var(--border)] hover:border-[var(--primary)]"
              >
                全部跳过
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5 tabular-nums">
            <div className="p-4 rounded-xl soft-primary-box">
              <div className="text-[var(--muted-foreground)]">勾选后应付总额</div>
              <div className="mt-1.5 text-2xl font-bold text-[var(--primary)]">
                {formatMicros(renewalTotals.payableMicros, currency)}
              </div>
              <div className="mt-1 text-[11px] text-[var(--muted-foreground)]">
                {selectedUuids.size} 台勾选续费
              </div>
            </div>
            <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="text-[var(--muted-foreground)]">当月全量续费总额</div>
              <div className="mt-1.5 text-2xl font-bold">
                {formatMicros(renewalTotals.fullTotalMicros, currency)}
              </div>
              <div className="mt-1 text-[11px] text-[var(--muted-foreground)]">
                共 {projectedItems.length} 台到期
              </div>
            </div>
            <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="text-[var(--muted-foreground)]">跳过不续费已节省</div>
              <div className="mt-1.5 text-2xl font-bold text-[var(--success)]">
                {formatMicros(renewalTotals.savedMicros, currency)}
              </div>
              <div className="mt-1 text-[11px] text-[var(--muted-foreground)]">
                已取消 {projectedItems.length - selectedUuids.size} 台
              </div>
            </div>
            <div className="p-4 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
              <div className="text-[var(--muted-foreground)]">原币种实付汇总（整数微元）</div>
              <div className="mt-1.5 text-lg font-bold font-mono">
                {Object.entries(renewalTotals.byOriginalCurrency)
                  .map(([cur, amt]) => formatMicros(amt, cur))
                  .join(' + ') || '0.00'}
              </div>
              <div className="mt-1 text-[11px] text-[var(--muted-foreground)]">月末截断算法 · 零浮点漂移</div>
            </div>
          </div>

          {projectedItems.length === 0 ? (
            <EmptyState title={`${calcMonth} 暂无计划续费服务器`} description="可切换其他月份查看月末截断顺延结果" />
          ) : (
            <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[740px] tabular-nums">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-3 px-4 w-12">续费</th>
                      <th className="py-3 px-4 font-medium">服务器</th>
                      <th className="py-3 px-4 font-medium">周期原价</th>
                      <th className="py-3 px-4 font-medium">到期 / 顺延日 (月末截断)</th>
                      <th className="py-3 px-4 font-medium">每 T 流量单价 (CNY)</th>
                      <th className="py-3 px-4 font-medium">折算实付 ({currency})</th>
                      <th className="py-3 px-4 font-medium">标识</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {projectedItems.map((item) => {
                      const checked = selectedUuids.has(item.server_uuid);
                      const converted = convertMicros(
                        item.total_price_micros,
                        item.currency,
                        currency,
                        fxRates,
                      );
                      return (
                        <tr key={item.server_uuid} className="hover:bg-[var(--content)]">
                          <td className="py-3 px-4">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                setUnselectedSet((prev) => {
                                  const next = new Set(prev);
                                  if (next.has(item.server_uuid)) next.delete(item.server_uuid);
                                  else next.add(item.server_uuid);
                                  return next;
                                })
                              }
                              className="accent-[var(--primary)]"
                            />
                          </td>
                          <td className="py-3 px-4 font-semibold">
                            {item.server_name}
                            {item.renewal_count > 1 && (
                              <Pill variant="primary" className="ml-1.5">
                                ×{item.renewal_count}
                              </Pill>
                            )}
                          </td>
                          <td className="py-3 px-4 font-mono">
                            {formatMicros(item.total_price_micros, item.currency)}
                          </td>
                          <td className="py-3 px-4 font-mono">{item.due_dates.join(', ')}</td>
                          <td className="py-3 px-4 font-mono">
                            {item.price_per_tb_cny !== null ? `¥${item.price_per_tb_cny.toFixed(2)}/TiB` : '--'}
                          </td>
                          <td className="py-3 px-4 font-mono font-semibold">
                            {formatMicros(converted, currency)}
                          </td>
                          <td className="py-3 px-4 space-x-1">
                            {item.auto_renewal && <Pill variant="primary">自动续费</Pill>}
                            {item.projected && <Pill variant="muted">顺延推算</Pill>}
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
