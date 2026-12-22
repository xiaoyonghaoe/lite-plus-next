import { describe, expect, it } from 'vitest';
import { formatStatsBucketLabel } from './statsFormat';

describe('formatStatsBucketLabel Domain 4 fixes', () => {
  it('formats 1d buckets stored as CST 00:00 (T16:00:00Z) into unique MM-DD dates instead of 16:00', () => {
    const days = [
      '2026-12-15T16:00:00Z',
      '2026-12-16T16:00:00Z',
      '2026-12-17T16:00:00Z',
      '2026-12-18T16:00:00Z',
      '2026-12-19T16:00:00Z',
      '2026-12-20T16:00:00Z',
      '2026-12-21T16:00:00Z',
    ];
    const labels = days.map((d) => formatStatsBucketLabel(d, '1d'));
    expect(labels).toEqual(['12-16', '12-17', '12-18', '12-19', '12-20', '12-21', '12-22']);
    expect(new Set(labels).size).toBe(7);
    expect(labels.every((l) => l !== '16:00')).toBe(true);
  });

  it('formats 5m and 30m buckets as local HH:MM strings', () => {
    const iso = '2026-12-22T04:30:00Z';
    const d = new Date(iso);
    const expected = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    expect(formatStatsBucketLabel(iso, '5m')).toBe(expected);
    expect(formatStatsBucketLabel(iso, '30m')).toBe(expected);
  });
});
