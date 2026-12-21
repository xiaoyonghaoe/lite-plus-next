import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  useBillingRecords,
  useCreateBillingRecordMutation,
  useDashboardSummary,
  useFxRates,
  useServers,
} from '../api/endpoints';
import { FeedbackBanner } from '../components/ui/Feedback';
import { Pill } from '../components/ui/Pill';
import { BarChart30d, DualLineChart } from '../components/ui/SvgCharts';
import {
  convertMicros,
  daysInMonth,
  formatMicros,
  formatYmd,
  parseYmd,
} from '../lib/billing';
import { formatBytes } from '../lib/format';

export function DashboardPage() {
  const navigate = useNavigate();
  const serversQuery = useServers();
  const summaryQuery = useDashboardSummary();
  const billingQuery = useBillingRecords();
  const fxQuery = useFxRates();
  const createBillingMutation = useCreateBillingRecordMutation();

  const now = new Date();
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
    () => fxQuery.data?.rates ?? { USD: 1, CNY: 7.25, EUR: 0.92 },
    [fxQuery.data],
  );
  const summary = summaryQuery.data;

  const onlineCount = servers.filter((s) => s.online).length;
  const offlineCount = servers.length - onlineCount;

  const currentMonthKey = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
  const currentYearKey = `${now.getFullYear()}-`;

  const monthSpendCnyMicros = useMemo(
    () =>
      records
        .filter((r) => r.paid_date.startsWith(currentMonthKey))
        .reduce((acc, r) => acc + convertMicros(r.amount_micros, r.currency, 'CNY', fxRates), 0),
    [records, currentMonthKey, fxRates],
  );

  const yearSpendCnyMicros = useMemo(
    () =>
      records
        .filter((r) => r.paid_date.startsWith(currentYearKey))
        .reduce((acc, r) => acc + convertMicros(r.amount_micros, r.currency, 'CNY', fxRates), 0),
    [records, currentYearKey, fxRates],
  );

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
      setNotice(`已记录「${srv.name}」续费流水（${formatMicros(srv.billing_price_micros, srv.billing_currency)}）`);
    } catch (err) {
      setErrState(err);
    }
  };

  const calMonthPaidTotalCny = useMemo(() => {
    let sum = 0;
    for (const list of paidByDay.values()) {
      for (const r of list) {
        sum += convertMicros(r.amount_micros, r.currency, 'CNY', fxRates);
      }
    }
    return sum;
  }, [paidByDay, fxRates]);

  const selectedPaid = paidByDay.get(selectedDay) ?? [];
  const selectedUpcoming = upcomingByDay.get(selectedDay) ?? [];

  const todayUpload = summary?.today_upload_bytes ?? 0;
  const todayDownload = summary?.today_download_bytes ?? 0;
  const hourly = summary?.today_hourly ?? [];
  const daily30 = summary?.daily_billed_30d ?? [];
  const latency6h = summary?.latency_trend_6h ?? [];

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
        error={errState}
        success={notice}
        onDismiss={() => {
          setErrState(null);
          setNotice(null);
        }}
      />

      {/* ROW 1: 4 Compact KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <button
          type="button"
          onClick={() => navigate('/servers')}
          className="text-left p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] hover:border-[var(--primary)] transition"
        >
          <div className="flex items-center justify-between text-[var(--muted-foreground)]">
            <span>服务器状态</span>
            <Pill variant={offlineCount > 0 ? 'warning' : 'success'}>🖥️ 节点</Pill>
          </div>
          <div className="mt-1.5 text-xl font-bold tabular-nums leading-tight">
            {onlineCount} / {servers.length}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px] tabular-nums">
            <span className="text-[var(--muted-foreground)]">在线 {onlineCount} 台</span>
            <span className={offlineCount > 0 ? 'text-[var(--error)] font-medium' : 'text-[var(--success)] font-medium'}>
              离线 {offlineCount} 台
            </span>
          </div>
        </button>

        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="flex items-center justify-between text-[var(--muted-foreground)]">
            <span>今日流量概览</span>
            <Pill variant="primary">📊 流量</Pill>
          </div>
          <div className="mt-1.5 text-xl font-bold tabular-nums leading-tight">
            {formatBytes(todayUpload + todayDownload)}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px] text-[var(--muted-foreground)] tabular-nums">
            <span>↑ 上传 {formatBytes(todayUpload)}</span>
            <span>↓ 下载 {formatBytes(todayDownload)}</span>
          </div>
        </div>

        <div className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)]">
          <div className="flex items-center justify-between text-[var(--muted-foreground)]">
            <span>数据库占用</span>
            <Pill variant="muted">🗄️ SQLite</Pill>
          </div>
          <div className="mt-1.5 text-xl font-bold tabular-nums leading-tight">
            {formatBytes(summary?.db_size_bytes ?? 0)}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px] text-[var(--muted-foreground)] tabular-nums">
            <span>WAL 模式</span>
            <span>UTC 规范存储</span>
          </div>
        </div>

        <button
          type="button"
          onClick={() => navigate('/billing')}
          className="text-left p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] hover:border-[var(--primary)] transition"
        >
          <div className="flex items-center justify-between text-[var(--muted-foreground)]">
            <span>本月费用</span>
            <Pill variant="primary">💳 成本</Pill>
          </div>
          <div className="mt-1.5 text-xl font-bold tabular-nums leading-tight">
            {formatMicros(monthSpendCnyMicros, 'CNY')}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px] text-[var(--muted-foreground)] tabular-nums">
            <span>年度累计 {formatMicros(yearSpendCnyMicros, 'CNY')}</span>
            <span>实付流水账本</span>
          </div>
        </button>
      </div>

      {/* ROW 2: 6+6 Strictly Aligned Latency Overview | Alert Overview (NO 3-carrier return-route card) */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-stretch">
        <div className="md:col-span-6 p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-col justify-between gap-2">
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="text-xs font-semibold">时延监测概览</div>
              <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                监测目标与最近 6 小时平均时延趋势
              </div>
            </div>
            <span className="inline-flex items-center gap-1 text-[11px] text-[var(--muted-foreground)]">
              <span className="w-2 h-2 rounded-full bg-[var(--primary)]" />
              平均时延
            </span>
          </div>
          <div className="grid grid-cols-12 gap-3 items-center">
            <div className="col-span-5 grid grid-cols-3 gap-2 tabular-nums">
              <div className="pr-2 border-r border-[var(--card-border)]">
                <div className="text-sm font-bold leading-tight">
                  {(summary?.avg_latency_ms ?? 0).toFixed(1)}
                  <span className="block text-[11px] font-semibold">ms</span>
                </div>
                <div className="text-[10px] text-[var(--muted-foreground)] mt-0.5">平均时延</div>
              </div>
              <div className="pr-2 border-r border-[var(--card-border)]">
                <div className="text-sm font-bold text-[var(--primary)]">
                  {summary?.monitor_target_count ?? 0}
                </div>
                <div className="text-[10px] text-[var(--muted-foreground)] mt-0.5">监测目标</div>
              </div>
              <div>
                <div className="text-sm font-bold text-[var(--warning)]">
                  {summary?.loss_alert_count ?? 0}
                </div>
                <div className="text-[10px] text-[var(--muted-foreground)] mt-0.5">丢包告警</div>
              </div>
            </div>
            <div className="col-span-7">
              <DualLineChart
                labels={latency6h.map((_, idx) => `${idx + 1}h`)}
                seriesA={latency6h}
                seriesB={[]}
                height={62}
              />
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => navigate('/notify')}
          className="text-left md:col-span-6 p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] hover:border-[var(--primary)] transition flex flex-col justify-between gap-2.5"
        >
          <div className="flex items-center justify-between gap-2">
            <div>
              <div className="font-semibold">监测告警概览</div>
              <div className="text-[11px] text-[var(--muted-foreground)]">
                点击进入「通知管理」配置 Telegram 4 类推送
              </div>
            </div>
            <Pill variant={anyAlert ? 'warning' : 'success'}>{anyAlert ? '存在告警' : '运行正常'}</Pill>
          </div>
          <div className="grid grid-cols-2 gap-2 tabular-nums">
            <div className="px-2.5 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between">
              <span className="text-[var(--muted-foreground)]">离线</span>
              <strong className={offlineCount > 0 ? 'text-[var(--error)]' : 'text-[var(--success)]'}>
                {summary?.alerts.offline ?? offlineCount}
              </strong>
            </div>
            <div className="px-2.5 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between">
              <span className="text-[var(--muted-foreground)]">负载</span>
              <strong className={(summary?.alerts.load ?? 0) > 0 ? 'text-[var(--warning)]' : 'text-[var(--success)]'}>
                {summary?.alerts.load ?? 0}
              </strong>
            </div>
            <div className="px-2.5 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between">
              <span className="text-[var(--muted-foreground)]">延迟 / 丢包</span>
              <strong className={(summary?.alerts.latency ?? 0) > 0 ? 'text-[var(--warning)]' : 'text-[var(--success)]'}>
                {summary?.alerts.latency ?? 0}
              </strong>
            </div>
            <div className="px-2.5 py-1.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-between">
              <span className="text-[var(--muted-foreground)]">即将到期 (7天)</span>
              <strong className={expiringSoonCount > 0 ? 'text-[var(--warning)]' : 'text-[var(--success)]'}>
                {expiringSoonCount}
              </strong>
            </div>
          </div>
        </button>
      </div>

      {/* ROW 3 (2/1/1 LAYOUT): Left 6-col Full-Height Renewal Calendar | Right 6-col Stacked Charts */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-stretch">
        <div className="md:col-span-6 p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-col justify-between gap-2.5">
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="text-xs font-semibold">续费日历</div>
              <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                绿 = 过往已续费实付 · 橙 = 即将到期 · 本月实付 {formatMicros(calMonthPaidTotalCny, 'CNY')}
              </div>
            </div>
            <div className="flex items-center gap-1 shrink-0">
              <button
                type="button"
                onClick={() => shiftMonth(-1)}
                className="w-6 h-6 rounded-md hover:bg-[var(--content)] border border-[var(--border)] inline-flex items-center justify-center"
                aria-label="上一月"
              >
                ‹
              </button>
              <span className="min-w-[5.25rem] text-center font-semibold tabular-nums">
                {calYear}年{String(calMonth).padStart(2, '0')}月
              </span>
              <button
                type="button"
                onClick={() => shiftMonth(1)}
                className="w-6 h-6 rounded-md hover:bg-[var(--content)] border border-[var(--border)] inline-flex items-center justify-center"
                aria-label="下一月"
              >
                ›
              </button>
              <button
                type="button"
                onClick={resetToday}
                className="ml-0.5 px-1.5 py-0.5 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[10px]"
              >
                本月
              </button>
            </div>
          </div>

          <div className="flex-1 flex flex-col justify-center gap-1">
            <div className="grid grid-cols-7 gap-1 text-center text-[10px] text-[var(--muted-foreground)]">
              {['一', '二', '三', '四', '五', '六', '日'].map((d) => (
                <div key={d} className="py-0.5">
                  {d}
                </div>
              ))}
            </div>
            <div className="grid grid-cols-7 gap-1">
              {Array.from({ length: firstWeekdayMon0 }).map((_, idx) => (
                <div key={`blank-${idx}`} className="h-11 rounded-lg" />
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
                    className={`h-11 p-1 rounded-lg border text-left flex flex-col justify-between transition ${
                      isSelected
                        ? 'border-[var(--primary)] bg-[var(--primary-soft)]'
                        : 'border-[var(--card-border)] bg-[var(--content)] hover:border-[var(--primary)]'
                    }`}
                  >
                    <span
                      className={`text-[10px] tabular-nums leading-none ${
                        isToday ? 'font-bold text-[var(--primary)]' : 'text-[var(--muted-foreground)]'
                      }`}
                    >
                      {dayNum}
                    </span>
                    <div className="flex items-center gap-1 flex-wrap">
                      {paidList.length > 0 && (
                        <span className="px-1 rounded text-[9px] pill-success">+{paidList.length}</span>
                      )}
                      {upList.length > 0 && (
                        <span className="px-1 rounded text-[9px] pill-warning">{upList.length}期</span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="px-3 py-2.5 rounded-lg bg-[var(--content)] border border-[var(--card-border)] space-y-1.5 text-[11px]">
            <div className="flex items-center justify-between">
              <span className="font-semibold tabular-nums">{selectedDay} 明细</span>
              <span className="text-[var(--muted-foreground)]">
                已付 {selectedPaid.length} 笔 · 到期 {selectedUpcoming.length} 台
              </span>
            </div>
            {selectedPaid.length === 0 && selectedUpcoming.length === 0 && (
              <div className="text-[var(--muted-foreground)]">当日无续费或消费记录</div>
            )}
            {selectedPaid.map((r) => (
              <div key={r.id} className="flex items-center justify-between gap-2">
                <span className="truncate">
                  <Pill variant="success" className="mr-1.5 text-[10px] px-1.5 py-0">
                    已付
                  </Pill>
                  {r.server_name || '通用费用'} · {r.note || r.type}
                </span>
                <span className="font-mono font-semibold tabular-nums shrink-0">
                  {formatMicros(r.amount_micros, r.currency)}
                </span>
              </div>
            ))}
            {selectedUpcoming.map((s) => (
              <div key={s.uuid} className="flex items-center justify-between gap-2">
                <span className="truncate">
                  <Pill variant="warning" className="mr-1.5 text-[10px] px-1.5 py-0">
                    到期
                  </Pill>
                  {s.name} ({formatMicros(s.billing_price_micros, s.billing_currency)})
                </span>
                <button
                  type="button"
                  disabled={createBillingMutation.isPending}
                  onClick={() => void handleMarkRenewed(s.uuid)}
                  className="shrink-0 px-2 py-0.5 rounded border border-[var(--primary)] text-[var(--primary)] hover:bg-[var(--primary-soft)]"
                >
                  标记已续费
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* Right 6 Cols: Stacked Today Live Traffic + Daily Billed Traffic 30d */}
        <div className="md:col-span-6 flex flex-col gap-3">
          <div className="flex-1 p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-col justify-between gap-2">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-xs font-semibold">今日实时流量</div>
                <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                  每小时累计上传与下载
                </div>
              </div>
              <div className="flex items-center gap-3 text-[11px] text-[var(--muted-foreground)]">
                <span className="inline-flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full bg-[var(--primary)]" />
                  下载
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full bg-[var(--success)]" />
                  上传
                </span>
              </div>
            </div>
            <DualLineChart
              labels={hourly.map((h) => h.hour)}
              seriesA={hourly.map((h) => h.down_gib)}
              seriesB={hourly.map((h) => h.up_gib)}
              height={128}
            />
          </div>

          <div className="flex-1 p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] flex flex-col justify-between gap-2">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-xs font-semibold">每日计费流量</div>
                <div className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                  最近 30 天，按各服务器计费方式汇总（含人工校准）
                </div>
              </div>
              <Pill variant="primary">最近 30 天</Pill>
            </div>
            <BarChart30d
              items={daily30.map((d, idx) => ({
                label: d.date,
                value: d.gib,
                highlight: idx === daily30.length - 1,
              }))}
              height={124}
            />
          </div>
        </div>
      </div>
    </section>
  );
}
