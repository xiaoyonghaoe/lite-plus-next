/**
 * Cash-basis billing domain logic (Spec Section 5).
 * - All amounts in integer micros (1_000_000 = 1.000000).
 * - Zero red-ink / daily accrual / BillingPriceVersion.
 * - End-of-month clamping for renewal date projection (never drifts permanently after Feb).
 */

export const MICROS_PER_UNIT = 1_000_000;
const TIB_BYTES = 1024 ** 4;

export type DisplayCurrency = 'CNY' | 'USD';

export const DEFAULT_FX_RATES: Record<string, number> = {
  USD: 1,
  CNY: 7.25,
  EUR: 0.92,
  GBP: 0.79,
  HKD: 7.8,
  CAD: 1.38,
};

export function mergeFxRatesWithFallback(
  rates?: Record<string, number> | null,
): Record<string, number> {
  const merged: Record<string, number> = { ...DEFAULT_FX_RATES };
  if (rates) {
    for (const [k, v] of Object.entries(rates)) {
      if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
        merged[k.toUpperCase()] = v;
      }
    }
  }
  return merged;
}

export function billingCycleDaysToMonths(cycleDays: number): number {
  if (cycleDays <= 0) return 0;
  if (cycleDays >= 27 && cycleDays <= 32) return 1;
  if (cycleDays >= 87 && cycleDays <= 95) return 3;
  if (cycleDays >= 175 && cycleDays <= 185) return 6;
  if (cycleDays >= 360 && cycleDays <= 370) return 12;
  if (cycleDays >= 720 && cycleDays <= 750) return 24;
  if (cycleDays >= 1080 && cycleDays <= 1150) return 36;
  if (cycleDays >= 1800 && cycleDays <= 1850) return 60;
  return 0;
}

export function daysInMonth(year: number, month1To12: number): number {
  return new Date(Date.UTC(year, month1To12, 0)).getUTCDate();
}

export interface YearMonthDay {
  year: number;
  month: number; // 1..12
  day: number; // 1..31
}

export function parseYmd(dateStr: string): YearMonthDay | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(dateStr.trim());
  if (!m || !m[1] || !m[2] || !m[3]) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  return { year, month, day };
}

export function formatYmd(ymd: YearMonthDay): string {
  return `${String(ymd.year).padStart(4, '0')}-${String(ymd.month).padStart(2, '0')}-${String(ymd.day).padStart(2, '0')}`;
}

/**
 * End-of-month clamping advance from original anchor date.
 * Example: anchor 2025-12-29 + 1m -> 2026-01-29; + 2m -> 2026-02-28; + 3m -> 2026-03-29 (never drifts!).
 */
export function addMonthsClamped(anchor: YearMonthDay, monthsToAdd: number): YearMonthDay {
  const totalMonths = anchor.year * 12 + (anchor.month - 1) + monthsToAdd;
  const year = Math.floor(totalMonths / 12);
  const month = (totalMonths % 12) + 1;
  const maxDay = daysInMonth(year, month);
  const day = Math.min(anchor.day, maxDay);
  return { year, month, day };
}

export interface RenewalCandidateServer {
  uuid: string;
  name: string;
  price_micros: number;
  currency: string;
  cycle_days: number;
  expired_at: string | null;
  auto_renewal: boolean;
  traffic_limit_bytes: number;
}

export interface ProjectedRenewalItem {
  server_uuid: string;
  server_name: string;
  currency: string;
  unit_price_micros: number;
  renewal_count: number;
  total_price_micros: number;
  due_dates: string[];
  auto_renewal: boolean;
  overdue: boolean;
  projected: boolean;
  price_per_tb_cny: number | null;
}

/**
 * Convert integer micros from `fromCurrency` to `toCurrency` using USD-base FX rates map
 * (e.g. `{ USD: 1, CNY: 7.24, EUR: 0.92 }`), returning rounded integer micros.
 */
export function convertMicros(
  amountMicros: number,
  fromCurrency: string,
  toCurrency: string,
  fxRatesUsd: Record<string, number>,
): number {
  const from = fromCurrency.toUpperCase();
  const to = toCurrency.toUpperCase();
  if (from === to) return Math.round(amountMicros);
  const safeRates = mergeFxRatesWithFallback(fxRatesUsd);
  const fromRate = safeRates[from];
  const toRate = safeRates[to];
  if (!fromRate || !toRate || fromRate <= 0 || toRate <= 0) {
    return Math.round(amountMicros);
  }
  // Scale ratios to integer arithmetic (1e6 precision) using BigInt to avoid float drift
  const scale = 1_000_000n;
  const amt = BigInt(Math.round(amountMicros));
  const num = amt * BigInt(Math.round(toRate * 1_000_000));
  const den = BigInt(Math.round(fromRate * 1_000_000));
  if (den === 0n) return Math.round(amountMicros);
  const half = den / 2n;
  const rounded = num >= 0n ? (num + half) / den : (num - half) / den;
  // Keep unused scale check clean
  void scale;
  return Number(rounded);
}

/**
 * PricePerTBCNY = (PriceMicros / 1e6) * (1024^4 / (cycleMonths * trafficLimitBytes)) * (rateCNY / rateCurrency)
 */
export function calculatePricePerTbCny(
  priceMicros: number,
  currency: string,
  cycleDays: number,
  trafficLimitBytes: number,
  fxRatesUsd: Record<string, number>,
): number | null {
  const months = billingCycleDaysToMonths(cycleDays);
  if (priceMicros <= 0 || months <= 0 || trafficLimitBytes <= 0) {
    return null;
  }
  const cnyRate = fxRatesUsd['CNY'];
  const curRate = fxRatesUsd[currency.toUpperCase()];
  if (!cnyRate || !curRate || curRate <= 0) {
    return null;
  }
  const cnyMicros = convertMicros(priceMicros, currency, 'CNY', fxRatesUsd);
  const cnyPerCycle = cnyMicros / MICROS_PER_UNIT;
  const tbPerCycle = (trafficLimitBytes / TIB_BYTES) * months;
  if (tbPerCycle <= 0) return null;
  return Math.round((cnyPerCycle / tbPerCycle) * 100) / 100;
}

/**
 * Projects all servers due for renewal in `targetMonth` ("YYYY-MM") using end-of-month clamping.
 * Servers already expired strictly before the current month (and before targetMonth) are excluded.
 */
export function projectRenewalsForMonth(
  servers: readonly RenewalCandidateServer[],
  targetMonth: string, // "YYYY-MM"
  todayYmd: string, // "YYYY-MM-DD"
  fxRatesUsd: Record<string, number>,
): ProjectedRenewalItem[] {
  const targetMatch = /^(\d{4})-(\d{2})$/.exec(targetMonth);
  const today = parseYmd(todayYmd);
  if (!targetMatch || !targetMatch[1] || !targetMatch[2] || !today) {
    return [];
  }
  const targetYear = Number(targetMatch[1]);
  const targetMon = Number(targetMatch[2]);
  const targetMonthIndex = targetYear * 12 + (targetMon - 1);
  const todayMonthIndex = today.year * 12 + (today.month - 1);

  const results: ProjectedRenewalItem[] = [];

  for (const s of servers) {
    if (!s.expired_at || s.price_micros <= 0 || s.cycle_days <= 0) continue;
    const anchor = parseYmd(s.expired_at);
    if (!anchor) continue;

    const anchorMonthIndex = anchor.year * 12 + (anchor.month - 1);
    const isAlreadyExpiredBeforeTarget =
      anchorMonthIndex < targetMonthIndex && anchorMonthIndex < todayMonthIndex;
    if (isAlreadyExpiredBeforeTarget) {
      continue;
    }

    const cycleMonths = billingCycleDaysToMonths(s.cycle_days);
    const dueDates: string[] = [];
    let projected = false;
    const overdue = formatYmd(anchor) < todayYmd;

    if (cycleMonths > 0) {
      let step = 0;
      while (step < 120) {
        const candidate = step === 0 ? anchor : addMonthsClamped(anchor, step * cycleMonths);
        const candIdx = candidate.year * 12 + (candidate.month - 1);
        if (candIdx === targetMonthIndex) {
          dueDates.push(formatYmd(candidate));
          if (step > 0) projected = true;
        } else if (candIdx > targetMonthIndex) {
          break;
        }
        step += 1;
      }
    }

    if (dueDates.length > 0) {
      results.push({
        server_uuid: s.uuid,
        server_name: s.name,
        currency: s.currency.toUpperCase(),
        unit_price_micros: s.price_micros,
        renewal_count: dueDates.length,
        total_price_micros: s.price_micros * dueDates.length,
        due_dates: dueDates,
        auto_renewal: s.auto_renewal,
        overdue,
        projected,
        price_per_tb_cny: calculatePricePerTbCny(
          s.price_micros,
          s.currency,
          s.cycle_days,
          s.traffic_limit_bytes,
          fxRatesUsd,
        ),
      });
    }
  }

  return results.sort((a, b) => (a.due_dates[0] ?? '').localeCompare(b.due_dates[0] ?? ''));
}

export interface RenewalSummaryTotals {
  payableMicros: number;
  fullTotalMicros: number;
  savedMicros: number;
  byOriginalCurrency: Record<string, number>;
}

export function calculateRenewalTotals(
  items: readonly ProjectedRenewalItem[],
  selectedUuids: ReadonlySet<string>,
  displayCurrency: DisplayCurrency,
  fxRatesUsd: Record<string, number>,
): RenewalSummaryTotals {
  let payableMicros = 0;
  let fullTotalMicros = 0;
  const byOriginalCurrency: Record<string, number> = {};

  for (const item of items) {
    const converted = convertMicros(
      item.total_price_micros,
      item.currency,
      displayCurrency,
      fxRatesUsd,
    );
    fullTotalMicros += converted;
    if (selectedUuids.has(item.server_uuid)) {
      payableMicros += converted;
      byOriginalCurrency[item.currency] =
        (byOriginalCurrency[item.currency] ?? 0) + item.total_price_micros;
    }
  }

  return {
    payableMicros,
    fullTotalMicros,
    savedMicros: fullTotalMicros - payableMicros,
    byOriginalCurrency,
  };
}

export function formatMicros(amountMicros: number, currency: string): string {
  const sym =
    currency.toUpperCase() === 'CNY'
      ? '¥'
      : currency.toUpperCase() === 'USD'
        ? '$'
        : currency.toUpperCase() === 'EUR'
          ? '€'
          : `${currency.toUpperCase()} `;
  const val = (amountMicros / MICROS_PER_UNIT).toFixed(2);
  return `${sym}${val}`;
}
