import {
  Activity,
  BarChart3,
  Bell,
  Calendar,
  Check,
  ChevronLeft,
  ChevronRight,
  CreditCard,
  Database,
  Server,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Pill } from '@/components/ui/Pill';
import {
  useBillingRecords,
  useCreateBillingRecordMutation,
  useDashboardSummary,
  useFxRates,
  useServers,
  useUpsertServerMutation,
} from '../api/endpoints';
import { FeedbackBanner } from '../components/ui/Feedback';
import { BarChart30d, DualLineChart } from '../components/ui/SvgCharts';
import {
  addMonthsClamped,
  billingCycleDaysToMonths,
  convertMicros,
  daysInMonth,
  formatMicros,
  formatYmd,
  mergeFxRatesWithFallback,
  parseYmd,
} from '../lib/billing';
import { formatBytes } from '../lib/format';

const RECORD_TYPE_LABEL: Record<string, string> = {
  renewal: '周期续费',
  ip_change: '更换 IP',
  traffic_reset: '流量重置',
  one_time: '一次性 / 其他',
};

function recordCnyMicros(
  r: {
    amount_micros: number;
    currency: string;
    display_currency?: string;
    display_amount_micros?: number;
  },
  fxRates: Record<string, number>,
): number {
  if (
    r.display_currency?.toUpperCase() === 'CNY' &&
    typeof r.display_amount_micros === 'number'
  ) {
    return r.display_amount_micros;
  }
  return convertMicros(r.amount_micros, r.currency, 'CNY', fxRates);
}

export function DashboardPage() {
  const navigate = useNavigate();
  const serversQuery = useServers();
  const summaryQuery = useDashboardSummary();
  const billingQuery = useBillingRecords();
  const fxQuery = useFxRates();
  const createBillingMutation = useCreateBillingRecordMutation();
  const upsertServerMutation = useUpsertServerMutation();

  const now = useMemo(() => new Date(), []);
  const todayStr = formatYmd({
    year: now.getFullYear(),
    month: now.getMonth() + 1,
    day: now.getDate(),
  });

  const [calYear, setCalYear] = useState(now.getFullYear());
  const [calMonth, setCalMonth] = useState(now.getMonth() + 1);
  const [selectedDay, setSelectedDay] = useState<string>(todayStr);
  const [notice, setNotice] = useState<string | null>(null);
  const [errState, setErrState] = useState<unknown>(null);

  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const records = useMemo(() => billingQuery.data ?? [], [billingQuery.data]);
  const fxRates = useMemo(
    () => mergeFxRatesWithFallback(fxQuery.data?.rates),
    [fxQuery.data],
  );
  const summary = summaryQuery.data;

  const onlineCount = servers.filter((s) => s.online).length;
  const offlineCount = servers.length - onlineCount;

  const currentMonthKey = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
  const currentYearKey = `${now.getFullYear()}-`;

  const monthSpendCnyMicros = useMemo(() => {
    if (summary?.month_billing && summary.month_billing.currency.toUpperCase() === 'CNY') {
      return summary.month_billing.paid_micros;
    }
    return records
      .filter((r) => r.paid_date.startsWith(currentMonthKey))
      .reduce((acc, r) => acc + recordCnyMicros(r, fxRates), 0);
  }, [summary?.month_billing, records, currentMonthKey, fxRates]);

  const yearSpendCnyMicros = useMemo(() => {
    if (summary?.month_billing && summary.month_billing.currency.toUpperCase() === 'CNY') {
      return summary.month_billing.year_paid_micros;
    }
    return records
      .filter((r) => r.paid_date.startsWith(currentYearKey))
      .reduce((acc, r) => acc + recordCnyMicros(r, fxRates), 0);
  }, [summary?.month_billing, records, currentYearKey, fxRates]);

  const remainingPrepaidCnyMicros = summary?.month_billing?.remaining_prepaid_micros ?? 0;

  const calMonthKey = `${calYear}-${String(calMonth).padStart(2, '0')}`;
  const totalDays = daysInMonth(calYear, calMonth);
  const firstWeekdayMon0 = (new Date(Date.UTC(calYear, calMonth - 1, 1)).getUTCDay() + 6) % 7;

  const paidByDay = useMemo(() => {
    const map = new Map<string, typeof records>();
    for (const r of records) {
      if (!r.paid_date.startsWith(calMonthKey)) continue;
      const list = map.get(r.paid_date) ?? [];
      list.push(r);
      map.set(r.paid_date, list);
    }
    return map;
  }, [records, calMonthKey]);

  const upcomingByDay = useMemo(() => {
    const map = new Map<string, typeof servers>();
    for (const s of servers) {
      if (!s.billing_expired_at) continue;
      const ymd = parseYmd(s.billing_expired_at);
      if (!ymd) continue;
      const key = formatYmd(ymd);
      if (!key.startsWith(calMonthKey)) continue;
      const list = map.get(key) ?? [];
      list.push(s);
      map.set(key, list);
    }
    return map;
  }, [servers, calMonthKey]);

  const shiftMonth = (delta: number) => {
    const total = calYear * 12 + (calMonth - 1) + delta;
    const ny = Math.floor(total / 12);
    const nm = (total % 12) + 1;
    setCalYear(ny);
    setCalMonth(nm);
    setSelectedDay(`${ny}-${String(nm).padStart(2, '0')}-01`);
  };

  const resetToday = () => {
    setCalYear(now.getFullYear());
    setCalMonth(now.getMonth() + 1);
    setSelectedDay(todayStr);
  };

  const handleMarkRenewed = async (serverUuid: string) => {
    const srv = servers.find((s) => s.uuid === serverUuid);
    if (!srv) return;
    setErrState(null);
    setNotice(null);
    try {
      await createBillingMutation.mutateAsync({
        server_uuid: srv.uuid,
        server_name: srv.name,
        paid_date: todayStr,
        type: 'renewal',
        amount_micros: srv.billing_price_micros,
        currency: srv.billing_currency || 'USD',
        note: '仪表盘续费日历快捷标记已续费',
      });
      let nextExpireYmd: string | null = null;
      if (srv.billing_cycle_days > 0) {
        const baseYmd =
          (srv.billing_expired_at ? parseYmd(srv.billing_expired_at) : null) ?? {
            year: now.getFullYear(),
            month: now.getMonth() + 1,
            day: now.getDate(),
          };
        const months = billingCycleDaysToMonths(srv.billing_cycle_days);
        if (months > 0) {
          nextExpireYmd = formatYmd(addMonthsClamped(baseYmd, months));
        } else {
          const dt = new Date(Date.UTC(baseYmd.year, baseYmd.month - 1, baseYmd.day));
          dt.setUTCDate(dt.getUTCDate() + srv.billing_cycle_days);
          nextExpireYmd = formatYmd({
            year: dt.getUTCFullYear(),
            month: dt.getUTCMonth() + 1,
            day: dt.getUTCDate(),
          });
        }
        await upsertServerMutation.mutateAsync({
          uuid: srv.uuid,
          billing_expired_at: `${nextExpireYmd}T00:00:00Z`,
        });
      }
      setNotice(
        `已记录「${srv.name}」续费流水（${formatMicros(srv.billing_price_micros, srv.billing_currency)}）${
          nextExpireYmd ? `，到期日顺延至 ${nextExpireYmd}` : ''
        }`,
      );
    } catch (err) {
      setErrState(err);
    }
  };

  const calMonthSummary = useMemo(() => {
    let paidCount = 0;
    let paidCnyMicros = 0;
    for (const list of paidByDay.values()) {
      for (const r of list) {
        paidCount += 1;
        paidCnyMicros += recordCnyMicros(r, fxRates);
      }
    }
    let upCount = 0;
    let upCnyMicros = 0;
    for (const list of upcomingByDay.values()) {
      for (const s of list) {
        upCount += 1;
        upCnyMicros += convertMicros(
          s.billing_price_micros,
          s.billing_currency || 'USD',
          'CNY',
          fxRates,
        );
      }
    }
    return { paidCount, paidCnyMicros, upCount, upCnyMicros };
  }, [paidByDay, upcomingByDay, fxRates]);

  const selectedPaid = paidByDay.get(selectedDay) ?? [];
  const selectedUpcoming = upcomingByDay.get(selectedDay) ?? [];

  const todayUpload = summary?.today_upload_bytes ?? 0;
  const todayDownload = summary?.today_download_bytes ?? 0;
  const hourlyRaw = summary?.today_hourly ?? [];
  const hourly =
    hourlyRaw.length === 1 && hourlyRaw[0]
      ? [hourlyRaw[0], { ...hourlyRaw[0], hour: '当前' }]
      : hourlyRaw;
  const daily30 = summary?.daily_billed_30d ?? [];
  const latency6h = summary?.latency_trend_6h ?? [];

  const latencyLabels = useMemo(() => {
    const count = Math.max(latency6h.length, 6);
    const curHour = now.getHours();
    return Array.from({ length: count }, (_, idx) => {
      const h = (curHour - (count - 1 - idx) + 24) % 24;
      return `${String(h).padStart(2, '0')}:00`;
    });
  }, [latency6h.length, now]);

  const expiringSoonCount = useMemo(() => {
    if (summary?.alerts.expiring_soon !== undefined) return summary.alerts.expiring_soon;
    const cutoff = Date.now() + 7 * 86400 * 1000;
    return servers.filter((s) => {
      if (!s.billing_expired_at) return false;
      const t = Date.parse(s.billing_expired_at);
      return !Number.isNaN(t) && t >= Date.now() && t <= cutoff;
    }).length;
  }, [servers, summary]);

  const anyAlert =
    (summary?.alerts.offline ?? offlineCount) > 0 ||
    (summary?.alerts.load ?? 0) > 0 ||
    (summary?.alerts.latency ?? 0) > 0;

  return (
    <section className="space-y-3 text-xs">
      <FeedbackBanner
        error={errState || serversQuery.error || summaryQuery.error || billingQuery.error}
        success={notice}
        onDismiss={() => {
          setErrState(null);
          setNotice(null);
        }}
      />

      {/* ROW 1: 4 Compact KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5 sm:gap-3">
        <button
          type="button"
          onClick={() => navigate('/servers')}
          className="text-left p-3 sm:p-3.5 min-w-0 rounded-xl bg-card border border-border shadow-sm hover:border-foreground/30 transition-colors"
        >
          <div className="flex items-center justify-between gap-1 text-[11px] sm:text-xs text-muted-foreground min-w-0">
            <span className="font-medium truncate">服务器状态</span>
            <span
              className={`inline-flex items-center justify-center w-6 h-6 rounded-md shrink-0 ${
                offlineCount > 0 ? 'pill-warning' : 'pill-success'
              }`}
            >
              <Server className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-1.5 text-lg sm:text-xl font-bold tabular-nums leading-tight tracking-tight truncate">
            {onlineCount} / {servers.length}
          </div>
          <div className="mt-1.5 sm:mt-2 flex flex-col sm:flex-row sm:flex-wrap sm:items-center sm:justify-between gap-0.5 sm:gap-x-2 text-[10px] sm:text-[11px] tabular-nums">
            <span className="text-muted-foreground truncate">在线 {onlineCount} 台</span>
            <span
              className={`truncate ${
                offlineCount > 0
                  ? 'text-[var(--error)] font-medium'
                  : 'text-[var(--success)] font-medium'
              }`}
            >
              离线 {offlineCount} 台
            </span>
          </div>
        </button>

        <Card className="p-3 sm:p-3.5 min-w-0">
          <div className="flex items-center justify-between gap-1 text-[11px] sm:text-xs text-muted-foreground min-w-0">
            <span className="font-medium truncate">今日流量概览</span>
            <span className="inline-flex items-center justify-center w-6 h-6 rounded-md pill-primary shrink-0">
              <BarChart3 className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-1.5 text-lg sm:text-xl font-bold tabular-nums leading-tight tracking-tight truncate">
            {formatBytes(todayUpload + todayDownload)}
          </div>
          <div className="mt-1.5 sm:mt-2 flex flex-col sm:flex-row sm:flex-wrap sm:items-center sm:justify-between gap-0.5 sm:gap-x-2 text-[10px] sm:text-[11px] text-muted-foreground tabular-nums">
            <span className="truncate">↑ 上传 {formatBytes(todayUpload)}</span>
            <span className="truncate">↓ 下载 {formatBytes(todayDownload)}</span>
          </div>
        </Card>

        <Card className="p-3 sm:p-3.5 min-w-0">
          <div className="flex items-center justify-between gap-1 text-[11px] sm:text-xs text-muted-foreground min-w-0">
            <span className="font-medium truncate">数据库占用</span>
            <span className="inline-flex items-center justify-center w-6 h-6 rounded-md pill-muted shrink-0">
              <Database className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-1.5 text-lg sm:text-xl font-bold tabular-nums leading-tight tracking-tight truncate">
            {formatBytes(summary?.db_size_bytes ?? 0)}
          </div>
          <div className="mt-1.5 sm:mt-2 flex flex-col sm:flex-row sm:flex-wrap sm:items-center sm:justify-between gap-0.5 sm:gap-x-2 text-[10px] sm:text-[11px] text-muted-foreground tabular-nums">
            <span className="truncate">数据库文件 {formatBytes(summary?.db_file_bytes ?? 0)}</span>
            <span className="truncate">WAL + SHM {formatBytes(summary?.db_wal_shm_bytes ?? 0)}</span>
          </div>
        </Card>

        <button
          type="button"
          onClick={() => navigate('/billing')}
          className="text-left p-3 sm:p-3.5 min-w-0 rounded-xl bg-card border border-border shadow-sm hover:border-foreground/30 transition-colors"
        >
          <div className="flex items-center justify-between gap-1 text-[11px] sm:text-xs text-muted-foreground min-w-0">
            <span className="font-medium truncate">本月费用</span>
            <span className="inline-flex items-center justify-center w-6 h-6 rounded-md pill-primary shrink-0">
              <CreditCard className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-1.5 text-lg sm:text-xl font-bold tabular-nums leading-tight tracking-tight truncate">
            {formatMicros(monthSpendCnyMicros, 'CNY')}
          </div>
          <div className="mt-1.5 sm:mt-2 flex flex-col sm:flex-row sm:flex-wrap sm:items-center sm:justify-between gap-0.5 sm:gap-x-2 text-[10px] sm:text-[11px] text-muted-foreground tabular-nums">
            <span className="truncate">年度累计 {formatMicros(yearSpendCnyMicros, 'CNY')}</span>
            <span className="truncate">剩余价值 {formatMicros(remainingPrepaidCnyMicros, 'CNY')}</span>
          </div>
        </button>
      </div>

      {/* ROW 2: 6:6 Aligned Latency Overview | Alert Overview */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-stretch">
        <Card className="lg:col-span-6 p-3.5 flex flex-col justify-between gap-2.5 min-w-0">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="text-xs font-semibold flex items-center gap-1.5">
                <Activity className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                <span>时延监测概览</span>
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                监测目标与最近 6 小时时延趋势
              </div>
            </div>
            <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground shrink-0">
              <span className="w-2 h-2 rounded-full bg-primary" />
              平均时延
            </span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-center min-w-0">
            <div className="sm:col-span-5 grid grid-cols-3 gap-2 tabular-nums min-w-0">
              <div className="pr-2 border-r border-border min-w-0">
                <div className="text-sm font-bold leading-tight truncate">
                  {(summary?.avg_latency_ms ?? 0).toFixed(2)}
                  <span className="block text-[11px] font-semibold">ms</span>
                </div>
                <div className="text-[10px] text-muted-foreground mt-0.5 truncate">平均时延</div>
              </div>
              <div className="pr-2 border-r border-border min-w-0">
                <div className="text-sm font-bold text-foreground truncate">
                  {summary?.monitor_target_count ?? 0}
                </div>
                <div className="text-[10px] text-muted-foreground mt-0.5 truncate">监测目标</div>
              </div>
              <div className="min-w-0">
                <div className="text-sm font-bold text-[#ea580c] truncate">
                  {summary?.loss_alert_count ?? 0}
                </div>
                <div className="text-[10px] text-muted-foreground mt-0.5 truncate">丢包告警</div>
              </div>
            </div>
            <div className="sm:col-span-7 min-w-0 w-full">
              <DualLineChart
                compact
                labels={latencyLabels}
                seriesA={latency6h}
                seriesB={[]}
                colorA="var(--primary)"
                className="w-full h-14"
              />
            </div>
          </div>
        </Card>

        <button
          type="button"
          onClick={() => navigate('/notify')}
          className="text-left lg:col-span-6 p-3.5 min-w-0 w-full rounded-xl bg-card border border-border shadow-sm hover:border-foreground/30 transition-colors flex flex-col justify-between gap-2.5 text-xs"
        >
          <div className="flex items-center justify-between gap-2 min-w-0">
            <div className="flex items-center gap-2 min-w-0">
              <span
                className={`inline-flex items-center justify-center w-6 h-6 rounded-md shrink-0 ${
                  anyAlert ? 'pill-warning' : 'pill-success'
                }`}
              >
                <Bell className="h-3.5 w-3.5" />
              </span>
              <div className="min-w-0">
                <div className="font-semibold truncate">监测告警概览</div>
                <div className="text-[11px] text-muted-foreground truncate">
                  点击进入「通知管理」配置 Telegram 4 类推送
                </div>
              </div>
            </div>
            <Pill variant={anyAlert ? 'warning' : 'success'} className="text-[10px] shrink-0">
              {anyAlert ? '存在告警' : '运行正常'}
            </Pill>
          </div>
          <div className="grid grid-cols-2 gap-2 tabular-nums">
            <div className="px-2.5 py-1.5 rounded-lg bg-muted/50 border border-border flex items-center justify-between gap-1 min-w-0">
              <span className="text-muted-foreground truncate">离线</span>
              <strong
                className={`shrink-0 ${
                  (summary?.alerts.offline ?? offlineCount) > 0
                    ? 'text-[var(--error)]'
                    : 'text-[var(--success)]'
                }`}
              >
                {summary?.alerts.offline ?? offlineCount}
              </strong>
            </div>
            <div className="px-2.5 py-1.5 rounded-lg bg-muted/50 border border-border flex items-center justify-between gap-1 min-w-0">
              <span className="text-muted-foreground truncate">负载</span>
              <strong
                className={`shrink-0 ${
                  (summary?.alerts.load ?? 0) > 0
                    ? 'text-[var(--warning)]'
                    : 'text-[var(--success)]'
                }`}
              >
                {summary?.alerts.load ?? 0}
              </strong>
            </div>
            <div className="px-2.5 py-1.5 rounded-lg bg-muted/50 border border-border flex items-center justify-between gap-1 min-w-0">
              <span className="text-muted-foreground truncate">延迟 / 丢包</span>
              <strong
                className={`shrink-0 ${
                  (summary?.alerts.latency ?? 0) > 0
                    ? 'text-[var(--warning)]'
                    : 'text-[var(--success)]'
                }`}
              >
                {summary?.alerts.latency ?? 0}
              </strong>
            </div>
            <div className="px-2.5 py-1.5 rounded-lg bg-muted/50 border border-border flex items-center justify-between gap-1 min-w-0">
              <span className="text-muted-foreground truncate">即将到期</span>
              <strong
                className={`shrink-0 ${
                  expiringSoonCount > 0 ? 'text-[var(--warning)]' : 'text-[var(--success)]'
                }`}
              >
                {expiringSoonCount}
              </strong>
            </div>
          </div>
        </button>
      </div>

      {/* ROW 3 (2/1/1 LAYOUT): Left Full-Height Renewal Calendar | Right Stacked Two Traffic Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-stretch">
        <Card className="lg:col-span-6 p-3.5 flex flex-col justify-between gap-2.5 text-xs min-w-0 w-full">
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="text-xs font-semibold flex items-center gap-1.5">
                <Calendar className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                <span>续费日历</span>
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                按服务器到期与过往续费汇总（绿=已续费 · 橙=待续费）
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between sm:justify-end gap-1 shrink-0">
              <div className="flex items-center gap-1">
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => shiftMonth(-1)}
                  title="上一月（查过往续费）"
                  aria-label="上一月"
                  className="h-7 w-7 sm:h-6 sm:w-6"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </Button>
                <span className="min-w-[5.25rem] text-center font-semibold tabular-nums">
                  {calYear}年{calMonth}月
                </span>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => shiftMonth(1)}
                  title="下一月"
                  aria-label="下一月"
                  className="h-7 w-7 sm:h-6 sm:w-6"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
              <Button
                variant="outline"
                size="xs"
                onClick={resetToday}
                className="ml-0.5 h-7 sm:h-6 px-2.5 sm:px-2 text-[10px]"
              >
                本月
              </Button>
            </div>
          </div>

          <div className="flex-1 flex flex-col justify-center gap-1 min-w-0 w-full">
            <div className="grid grid-cols-7 gap-0.5 sm:gap-1 text-center">
              {['一', '二', '三', '四', '五', '六', '日'].map((d) => (
                <div key={d} className="py-0.5 text-[10px] text-muted-foreground">
                  {d}
                </div>
              ))}
            </div>
            <div className="grid grid-cols-7 gap-0.5 sm:gap-1">
              {Array.from({ length: firstWeekdayMon0 }).map((_, idx) => (
                <div key={`blank-${idx}`} className="h-11 sm:h-12" />
              ))}
              {Array.from({ length: totalDays }).map((_, idx) => {
                const dayNum = idx + 1;
                const ymd = `${calMonthKey}-${String(dayNum).padStart(2, '0')}`;
                const paidList = paidByDay.get(ymd) ?? [];
                const upList = upcomingByDay.get(ymd) ?? [];
                const isSelected = selectedDay === ymd;
                const isToday = ymd === todayStr;

                return (
                  <button
                    key={ymd}
                    type="button"
                    onClick={() => setSelectedDay(ymd)}
                    className={`h-11 sm:h-12 min-w-0 px-0.5 rounded-lg border flex flex-col items-center justify-center transition-colors ${
                      isSelected
                        ? 'border-primary bg-accent'
                        : 'border-transparent hover:bg-muted/60'
                    }`}
                  >
                    <span
                      className={`w-5 h-5 rounded-full inline-flex items-center justify-center text-[11px] tabular-nums ${
                        isToday
                          ? 'bg-primary text-primary-foreground font-bold'
                          : 'text-foreground'
                      }`}
                    >
                      {dayNum}
                    </span>
                    <span className="h-3 leading-none mt-0.5 tabular-nums max-w-full truncate">
                      {paidList.length > 0 && upList.length > 0 ? (
                        <span className="text-[9px] sm:text-[10px] text-foreground font-medium">
                          {paidList.length}已/{upList.length}待
                        </span>
                      ) : paidList.length > 0 ? (
                        <span className="text-[9px] sm:text-[10px] text-[var(--success)] font-medium">
                          {paidList.length}笔
                        </span>
                      ) : upList.length > 0 ? (
                        <span className="text-[9px] sm:text-[10px] text-[#ea580c] font-medium">
                          {upList.length}台
                        </span>
                      ) : null}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Selected Day + Month Summary Strip */}
          <div className="px-2.5 sm:px-3 py-2.5 rounded-lg bg-muted/50 border border-border space-y-1.5 text-[11px] min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 pb-1.5 border-b border-border tabular-nums">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
                <span className="text-[var(--success)] font-medium">
                  本月已付 {calMonthSummary.paidCount} 笔 (
                  {formatMicros(calMonthSummary.paidCnyMicros, 'CNY')})
                </span>
                <span className="text-[#ea580c] font-medium">
                  待续 {calMonthSummary.upCount} 台 (
                  {formatMicros(calMonthSummary.upCnyMicros, 'CNY')})
                </span>
              </div>
              <span className="text-muted-foreground">{selectedDay}</span>
            </div>

            {selectedPaid.length === 0 && selectedUpcoming.length === 0 ? (
              <div className="text-muted-foreground leading-relaxed">
                当日无消费或到期记录 · 与成本中心账本实时同源，点上方上一月可查过往月份
              </div>
            ) : (
              <div className="space-y-1.5">
                {selectedPaid.map((r) => (
                  <div
                    key={r.id}
                    className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1"
                  >
                    <div className="flex items-center gap-1.5 min-w-0 flex-1">
                      <Pill variant="success" className="text-[10px] px-1.5 py-0 gap-0.5 shrink-0">
                        <Check className="h-2.5 w-2.5" />
                        <span>已付</span>
                      </Pill>
                      <span className="font-medium truncate">{r.server_name || '通用费用'}</span>
                      <span className="text-muted-foreground truncate">
                        {RECORD_TYPE_LABEL[r.type] ?? r.type}
                        {r.note ? ` · ${r.note}` : ''}
                      </span>
                    </div>
                    <span className="font-semibold tabular-nums shrink-0">
                      {formatMicros(r.amount_micros, r.currency)}
                    </span>
                  </div>
                ))}
                {selectedUpcoming.map((s) => (
                  <div
                    key={s.uuid}
                    className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1"
                  >
                    <div className="flex items-center gap-1.5 min-w-0 flex-1">
                      <Pill variant="warning" className="text-[10px] px-1.5 py-0 shrink-0">
                        待续
                      </Pill>
                      <span className="font-medium truncate">{s.name}</span>
                      <span className="text-muted-foreground truncate">计划到期续费</span>
                    </div>
                    <div className="flex items-center gap-2 tabular-nums shrink-0 ml-auto">
                      <span className="font-semibold">
                        {formatMicros(s.billing_price_micros, s.billing_currency || 'USD')}
                      </span>
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={createBillingMutation.isPending || upsertServerMutation.isPending}
                        onClick={() => void handleMarkRenewed(s.uuid)}
                        className="h-6 sm:h-5 px-2 text-[10px]"
                      >
                        标记已续
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Card>

        {/* Right 6 Cols: Stacked Today Realtime Traffic | Daily Billable Traffic */}
        <div className="lg:col-span-6 flex flex-col gap-3 min-w-0 w-full">
          <Card className="flex-1 p-3.5 flex flex-col justify-between gap-2 min-w-0 w-full">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="text-xs font-semibold">今日实时流量</div>
                <div className="text-[11px] text-muted-foreground mt-0.5">
                  每小时累计上传与下载
                </div>
              </div>
              <div className="flex items-center gap-3 text-[11px] text-muted-foreground shrink-0">
                <span className="inline-flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full bg-primary" />
                  上传
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full" style={{ background: '#f97316' }} />
                  下载
                </span>
              </div>
            </div>
            <div className="w-full min-w-0">
              <DualLineChart
                labels={hourly.map((h) => h.hour)}
                seriesA={hourly.map((h) => h.up_gib)}
                seriesB={hourly.map((h) => h.down_gib)}
                colorA="var(--primary)"
                colorB="#f97316"
                className="w-full h-36"
              />
            </div>
          </Card>

          <Card className="flex-1 p-3.5 flex flex-col justify-between gap-2 min-w-0 w-full">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="text-xs font-semibold">每日计费流量</div>
                <div className="text-[11px] text-muted-foreground mt-0.5">
                  最近 30 天，按各服务器计费方式汇总
                </div>
              </div>
              <Pill variant="primary" className="text-[10px] shrink-0">
                最近一个月
              </Pill>
            </div>
            <div className="w-full min-w-0">
              <BarChart30d
                items={daily30.map((d, idx) => ({
                  label: d.date,
                  value: d.gib,
                  highlight: idx === daily30.length - 1,
                }))}
                className="w-full h-36"
              />
            </div>
          </Card>
        </div>
      </div>
    </section>
  );
}
