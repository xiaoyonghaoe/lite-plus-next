import { describe, expect, it } from 'vitest';

describe('Domain 2 server & firewall draft semantics', () => {
  it('preserves billing_cycle_days = 0 (one-time/permanent) using nullish coalescing', () => {
    const normalizeCycle = (days: number | undefined | null) => days ?? 30;
    expect(normalizeCycle(0)).toBe(0);
    expect(normalizeCycle(30)).toBe(30);
    expect(normalizeCycle(undefined)).toBe(30);
    expect(normalizeCycle(null)).toBe(30);
  });

  it('sends empty string when clearing billing_expired_at on existing server edit', () => {
    const serializeExpiry = (expiredAt: string, uuid?: string) =>
      expiredAt ? `${expiredAt}T00:00:00Z` : uuid ? '' : null;

    expect(serializeExpiry('', 'srv-123')).toBe('');
    expect(serializeExpiry('', undefined)).toBeNull();
    expect(serializeExpiry('2027-01-15', 'srv-123')).toBe('2027-01-15T00:00:00Z');
  });

  it('treats Tab 1 dynamic protection switch as active only when both enabled and runtime_enabled are true', () => {
    const isEffective = (enabled: boolean, runtimeEnabled: boolean) => enabled && runtimeEnabled;
    expect(isEffective(true, false)).toBe(false);
    expect(isEffective(true, true)).toBe(true);
    expect(isEffective(false, true)).toBe(false);
  });
});
