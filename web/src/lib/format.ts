import { ApiClientError } from '../api/client';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const digits = val >= 100 ? 0 : val >= 10 ? 1 : 2;
  return `${val.toFixed(digits)} ${units[idx] ?? 'B'}`;
}

export function formatSpeed(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatDateShort(iso: string | null | undefined): string {
  if (!iso) return '永久';
  return iso.slice(0, 10);
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '--';
  return iso.replace('T', ' ').slice(0, 19);
}

export function formatApiError(err: unknown, fallback = '操作失败'): string {
  if (err instanceof ApiClientError) {
    const parts = [err.message];
    if (err.field) parts.push(`字段: ${err.field}`);
    if (err.suggestion) parts.push(`建议: ${err.suggestion}`);
    return `[${err.code}] ${parts.join(' · ')}`;
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return fallback;
}

function fallbackCopyText(text: string): boolean {
  if (typeof document === 'undefined' || !document.body) {
    return false;
  }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.readOnly = true;
  textarea.setAttribute('readonly', '');
  textarea.setAttribute('aria-hidden', 'true');
  textarea.style.position = 'fixed';
  textarea.style.top = '-9999px';
  textarea.style.left = '-9999px';
  textarea.style.width = '1px';
  textarea.style.height = '1px';
  textarea.style.opacity = '0';
  textarea.style.pointerEvents = 'none';

  const prevFocus =
    typeof HTMLElement !== 'undefined' && document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;

  document.body.appendChild(textarea);
  try {
    textarea.focus();
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    document.body.removeChild(textarea);
    if (prevFocus && typeof prevFocus.focus === 'function') {
      prevFocus.focus();
    }
  }
}

export async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  if (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    typeof navigator !== 'undefined' &&
    typeof navigator.clipboard?.writeText === 'function'
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return fallbackCopyText(text);
    }
  }
  return fallbackCopyText(text);
}

export const copyToClipboard = copyText;

export function randomPort(min = 10000, max = 60000): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

export function generateUuidV4(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const hex = '0123456789abcdef';
  let out = '';
  for (let i = 0; i < 36; i += 1) {
    if (i === 8 || i === 13 || i === 18 || i === 23) {
      out += '-';
    } else if (i === 14) {
      out += '4';
    } else {
      const r = Math.floor(Math.random() * 16);
      out += hex[i === 19 ? (r & 0x3) | 0x8 : r] ?? '0';
    }
  }
  return out;
}
