import { QueryClient } from '@tanstack/react-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { authKeys, clearAuthenticatedQueryCache } from '../api/auth';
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

  it('clears stale protected queries on 401/re-login while preserving public install/health/auth keys', () => {
    const qc = new QueryClient();
    qc.setQueryData(authKeys.installStatus, { installed: true });
    qc.setQueryData(authKeys.health, { status: 'ok' });
    qc.setQueryData(authKeys.me, null);
    qc.setQueryData(['servers'], [{ uuid: 's1' }]);
    qc.setQueryData(['dashboard', 'summary'], { total: 1 });

    clearAuthenticatedQueryCache(qc);

    expect(qc.getQueryData(authKeys.installStatus)).toEqual({ installed: true });
    expect(qc.getQueryData(authKeys.health)).toEqual({ status: 'ok' });
    expect(qc.getQueryData(['servers'])).toBeUndefined();
    expect(qc.getQueryData(['dashboard', 'summary'])).toBeUndefined();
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
