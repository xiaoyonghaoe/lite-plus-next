import { useState, type InputHTMLAttributes } from 'react';

export interface NumberInputProps
  extends Omit<InputHTMLAttributes<HTMLInputElement>, 'type' | 'value' | 'onChange' | 'defaultValue'> {
  value: number;
  onChange: (value: number) => void;
  /** Value committed on blur when the field is left blank (default: 0). */
  emptyValue?: number;
  /** Allow decimal numbers (auto-enabled when step contains '.'). */
  allowDecimal?: boolean;
  /** Allow negative numbers (auto-enabled when numeric min < 0). */
  allowNegative?: boolean;
}

/**
 * Ergonomic numeric input that allows clearing the default "0" to empty while editing,
 * automatically strips leading zeros ("023" -> "23"), and commits/clamps cleanly on blur.
 */
export function NumberInput({
  value,
  onChange,
  emptyValue = 0,
  allowDecimal,
  allowNegative,
  min,
  max,
  step,
  onFocus,
  onBlur,
  ...rest
}: NumberInputProps) {
  const [focused, setFocused] = useState(false);
  const [text, setText] = useState('');

  const minNum = typeof min === 'number' ? min : min !== undefined ? Number(min) : undefined;
  const maxNum = typeof max === 'number' ? max : max !== undefined ? Number(max) : undefined;
  const decimalOK = allowDecimal ?? (typeof step === 'string' ? step.includes('.') : typeof step === 'number' ? step % 1 !== 0 : false);
  const negativeOK = allowNegative ?? (minNum !== undefined && Number.isFinite(minNum) && minNum < 0);

  const displayed = focused ? text : Number.isFinite(value) ? String(value) : '';

  const sanitize = (raw: string): string => {
    let s = raw.replace(/\s+/g, '');
    if (!negativeOK) {
      s = s.replace(/-/g, '');
    } else if (s.includes('-')) {
      const neg = s.startsWith('-');
      s = (neg ? '-' : '') + s.replace(/-/g, '');
    }
    if (!decimalOK) {
      s = s.replace(/[^\d-]/g, '');
    } else {
      s = s.replace(/[^\d.-]/g, '');
      const firstDot = s.indexOf('.');
      if (firstDot >= 0) {
        s = s.slice(0, firstDot + 1) + s.slice(firstDot + 1).replace(/\./g, '');
      }
    }
    // Strip redundant leading zeros (e.g. "023" -> "23", "-023" -> "-23"), preserving "0" and "0.x".
    if (s.startsWith('-')) {
      const body = s.slice(1);
      if (/^0\d+/.test(body)) {
        s = '-' + body.replace(/^0+(?=\d)/, '');
      }
    } else if (/^0\d+/.test(s)) {
      s = s.replace(/^0+(?=\d)/, '');
    }
    return s;
  };

  return (
    <input
      {...rest}
      type="text"
      autoComplete="off"
      inputMode={decimalOK ? 'decimal' : 'numeric'}
      value={displayed}
      onFocus={(e) => {
        setFocused(true);
        setText(Number.isFinite(value) ? String(value) : '');
        onFocus?.(e);
      }}
      onChange={(e) => {
        const next = sanitize(e.target.value);
        setText(next);
        if (next === '' || next === '-' || next === '.' || next === '-.') {
          return;
        }
        const parsed = Number(next);
        if (Number.isFinite(parsed)) {
          onChange(parsed);
        }
      }}
      onBlur={(e) => {
        setFocused(false);
        const trimmed = text.trim();
        let finalVal = emptyValue;
        if (trimmed !== '' && trimmed !== '-' && trimmed !== '.' && trimmed !== '-.') {
          const parsed = Number(trimmed);
          if (Number.isFinite(parsed)) {
            finalVal = parsed;
          }
        }
        if (minNum !== undefined && Number.isFinite(minNum) && finalVal < minNum) {
          finalVal = minNum;
        }
        if (maxNum !== undefined && Number.isFinite(maxNum) && finalVal > maxNum) {
          finalVal = maxNum;
        }
        onChange(finalVal);
        onBlur?.(e);
      }}
    />
  );
}
