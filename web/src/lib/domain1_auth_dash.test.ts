import { afterEach, describe, expect, it, vi } from 'vitest';
import { apiRequest, setUnauthorizedHandler } from '../api/client';
import { billingCycleDaysToMonths, convertMicros, mergeFxRatesWithFallback, MICROS_PER_UNIT } from './billing';

describe('Domain 1 auth 401 redirect, offline FX fallback, and short billing cycles', () => {
  afterEach(() => {
    setUnauthorizedHandler(null);
    vi.restoreAllMocks();
  });

  it('invokes global unauthorized handler on 401 for authenticated endpoints but ignores /auth/login', async () => {
    const onUnauth = vi.fn();
    setUnauthorizedHandler(onUnauth);

    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(() =>
        Promise.resolve(
          new Response(JSON.stringify({ code: 'AUTH_REQUIRED', message: 'expired' }), {
            status: 401,
            headers: { 'Content-Type': 'application/json' },
          }),
        ),
      ),
    );

    await expect(apiRequest('/api/v1/auth/login', { method: 'POST', body: {} })).rejects.toThrow();
    expect(onUnauth).not.toHaveBeenCalled();

    await expect(apiRequest('/api/v1/auth/session/touch', { method: 'POST' })).rejects.toThrow();
    expect(onUnauth).toHaveBeenCalledTimes(1);
  });

  it('never renders $10 USD as ¥10.00 when offline FX snapshot only has USD:1', () => {
    const merged = mergeFxRatesWithFallback({ USD: 1 });
    expect(merged['CNY']).toBe(7.25);

    const cnyMicros = convertMicros(10 * MICROS_PER_UNIT, 'USD', 'CNY', { USD: 1 });
    expect(cnyMicros).toBe(72_500_000);
  });

  it('returns 0 months for non-monthly short billing cycles so day-based renewal runs', () => {
    expect(billingCycleDaysToMonths(7)).toBe(0);
    expect(billingCycleDaysToMonths(14)).toBe(0);
    expect(billingCycleDaysToMonths(45)).toBe(0);
    expect(billingCycleDaysToMonths(30)).toBe(1);
    expect(billingCycleDaysToMonths(90)).toBe(3);
    expect(billingCycleDaysToMonths(365)).toBe(12);
  });
});
