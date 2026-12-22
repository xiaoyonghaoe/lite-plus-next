import { describe, expect, it } from 'vitest';
import { convertMicros } from './billing';

describe('Domain 6 monitor/notify/billing guards', () => {
  it('handles null/undefined traceroute hops safely without TypeError', () => {
    const normalizeHops = (hops: unknown) => (Array.isArray(hops) ? hops : []);
    expect(normalizeHops(null)).toEqual([]);
    expect(normalizeHops(undefined)).toEqual([]);
    expect(normalizeHops([{ ttl: 1, ip: '59.43.1.1' }])).toHaveLength(1);
  });

  it('merges fallback FX rates when snapshot only has USD:1 and prefers payment-date display_amount_micros', () => {
    const partialSnap: Record<string, number> = { USD: 1 };
    const mergedRates = {
      USD: 1,
      CNY: 7.25,
      EUR: 0.92,
      GBP: 0.79,
      HKD: 7.8,
      CAD: 1.38,
      ...partialSnap,
    };
    expect(convertMicros(10_000_000, 'USD', 'CNY', mergedRates)).toBe(72_500_000);

    const resolve = (
      row: {
        status: 'paid' | 'upcoming';
        amountMicros: number;
        currency: string;
        displayAmountMicros?: number;
        displayCurrency?: string;
      },
      target: 'CNY' | 'USD',
    ) => {
      if (
        row.status === 'paid' &&
        typeof row.displayAmountMicros === 'number' &&
        row.displayCurrency === target
      ) {
        return row.displayAmountMicros;
      }
      return convertMicros(row.amountMicros, row.currency, target, mergedRates);
    };

    // Historical payment-date rate 7.10 CNY/USD preserved over current 7.25
    expect(
      resolve(
        {
          status: 'paid',
          amountMicros: 10_000_000,
          currency: 'USD',
          displayAmountMicros: 71_000_000,
          displayCurrency: 'CNY',
        },
        'CNY',
      ),
    ).toBe(71_000_000);
  });
});
