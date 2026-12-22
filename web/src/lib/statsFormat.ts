function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/**
 * Formats a UTC ISO bucket_start timestamp according to stats granularity:
 * - '1d': buckets are anchored to Beijing CST 00:00 (UTC T16:00:00Z), so shift +8h and format 'MM-DD'.
 * - '5m' | '30m': format in user's local timezone as 'HH:MM'.
 */
export function formatStatsBucketLabel(
  bucketStartIso: string,
  granularity: '5m' | '30m' | '1d',
): string {
  const ms = Date.parse(bucketStartIso);
  if (Number.isNaN(ms)) {
    return bucketStartIso;
  }
  if (granularity === '1d') {
    const cst = new Date(ms + 8 * 3600 * 1000);
    return `${pad2(cst.getUTCMonth() + 1)}-${pad2(cst.getUTCDate())}`;
  }
  const local = new Date(ms);
  return `${pad2(local.getHours())}:${pad2(local.getMinutes())}`;
}
