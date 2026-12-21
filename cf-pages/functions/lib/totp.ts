import type { TOTPGuardRecord } from '../types';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const RATE_LIMIT_WINDOW_MS = 3 * 60 * 1000; // 3 minutes
const RATE_LIMIT_MAX_FAILURES = 5;

export function decodeBase32(input: string): Uint8Array {
  const cleaned = input.toUpperCase().replace(/[\s=-]+/g, '');
  if (cleaned.length === 0) {
    throw new Error('Empty Base32 secret');
  }
  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned[i];
    if (ch === undefined) {
      continue;
    }
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(output);
}

export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function generateHotpCode(secretBytes: Uint8Array, counter: number): Promise<string> {
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const high = Math.floor(counter / 0x1_0000_0000);
  const low = counter >>> 0;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const keyCopy = new Uint8Array(secretBytes.byteLength);
  keyCopy.set(secretBytes);

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyCopy.buffer,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );

  const signature = await crypto.subtle.sign('HMAC', cryptoKey, counterBuf);
  const hmac = new Uint8Array(signature);
  const lastByte = hmac[hmac.length - 1];
  if (lastByte === undefined) {
    throw new Error('Unexpected empty HMAC output');
  }
  const offset = lastByte & 0x0f;
  const b0 = hmac[offset] ?? 0;
  const b1 = hmac[offset + 1] ?? 0;
  const b2 = hmac[offset + 2] ?? 0;
  const b3 = hmac[offset + 3] ?? 0;

  const binary =
    ((b0 & 0x7f) << 24) | ((b1 & 0xff) << 16) | ((b2 & 0xff) << 8) | (b3 & 0xff);
  const otp = binary % 10 ** TOTP_DIGITS;
  return otp.toString().padStart(TOTP_DIGITS, '0');
}

export async function generateTotpCode(secretBase32: string, nowMs = Date.now()): Promise<string> {
  const secretBytes = decodeBase32(secretBase32);
  const slot = Math.floor(nowMs / 1000 / TOTP_STEP_SECONDS);
  return generateHotpCode(secretBytes, slot);
}

export interface TOTPVerifyResult {
  valid: boolean;
  replayed: boolean;
  matchedSlot?: number;
}

/**
 * Verifies a 6-digit TOTP code across a ±1 step window (RFC 6238 HMAC-SHA1)
 * and enforces monotonic slot anti-replay against `lastUsedSlot`.
 */
export async function verifyTotpWithReplayGuard(
  secretBase32: string,
  code: string,
  lastUsedSlot: number,
  nowMs = Date.now(),
): Promise<TOTPVerifyResult> {
  const normalized = code.trim();
  if (!/^\d{6}$/.test(normalized)) {
    return { valid: false, replayed: false };
  }

  const secretBytes = decodeBase32(secretBase32);
  const currentSlot = Math.floor(nowMs / 1000 / TOTP_STEP_SECONDS);

  for (const offset of [-1, 0, 1]) {
    const slot = currentSlot + offset;
    if (slot < 0) {
      continue;
    }
    const expected = await generateHotpCode(secretBytes, slot);
    if (constantTimeEqual(expected, normalized)) {
      if (slot <= lastUsedSlot) {
        return { valid: false, replayed: true, matchedSlot: slot };
      }
      return { valid: true, replayed: false, matchedSlot: slot };
    }
  }

  return { valid: false, replayed: false };
}

export function createEmptyGuard(): TOTPGuardRecord {
  return {
    last_used_slot: 0,
    ip_failures: {},
  };
}

export function parseGuardRecord(raw: string | null): TOTPGuardRecord {
  if (!raw) {
    return createEmptyGuard();
  }
  try {
    const parsed = JSON.parse(raw) as Partial<TOTPGuardRecord>;
    return {
      last_used_slot: typeof parsed.last_used_slot === 'number' ? parsed.last_used_slot : 0,
      ip_failures:
        parsed.ip_failures && typeof parsed.ip_failures === 'object' ? parsed.ip_failures : {},
    };
  } catch {
    return createEmptyGuard();
  }
}

export function isIpRateLimited(guard: TOTPGuardRecord, clientIp: string, nowMs: number): boolean {
  const entry = guard.ip_failures[clientIp];
  if (!entry) {
    return false;
  }
  return entry.locked_until_ms > nowMs;
}

export function recordIpFailure(guard: TOTPGuardRecord, clientIp: string, nowMs: number): TOTPGuardRecord {
  const nextFailures: TOTPGuardRecord['ip_failures'] = {};
  for (const [ip, rec] of Object.entries(guard.ip_failures)) {
    if (nowMs - rec.window_start_ms < RATE_LIMIT_WINDOW_MS || rec.locked_until_ms > nowMs) {
      nextFailures[ip] = rec;
    }
  }

  const existing = nextFailures[clientIp];
  if (!existing || nowMs - existing.window_start_ms >= RATE_LIMIT_WINDOW_MS) {
    nextFailures[clientIp] = {
      count: 1,
      window_start_ms: nowMs,
      locked_until_ms: 0,
    };
  } else {
    const nextCount = existing.count + 1;
    nextFailures[clientIp] = {
      count: nextCount,
      window_start_ms: existing.window_start_ms,
      locked_until_ms: nextCount >= RATE_LIMIT_MAX_FAILURES ? nowMs + RATE_LIMIT_WINDOW_MS : 0,
    };
  }

  return {
    last_used_slot: guard.last_used_slot,
    ip_failures: nextFailures,
  };
}

export function clearIpFailure(guard: TOTPGuardRecord, clientIp: string, matchedSlot: number): TOTPGuardRecord {
  const nextFailures = { ...guard.ip_failures };
  delete nextFailures[clientIp];
  return {
    last_used_slot: Math.max(guard.last_used_slot, matchedSlot),
    ip_failures: nextFailures,
  };
}
