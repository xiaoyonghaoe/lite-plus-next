import { useMemo } from 'react';
import { generateQrMatrix } from '../../lib/qrcode';

interface QrCodeSvgProps {
  value: string;
  size?: number;
  label?: string;
}

export function QrCodeSvg({ value, size = 168, label = 'QR Code' }: QrCodeSvgProps) {
  const matrix = useMemo(() => {
    try {
      return generateQrMatrix(value);
    } catch {
      return null;
    }
  }, [value]);

  if (!matrix) {
    return (
      <div
        className="flex items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--card)] text-[11px] text-[var(--muted-foreground)]"
        style={{ width: size, height: size }}
      >
        二维码生成失败
      </div>
    );
  }

  const quiet = 4;
  const dim = matrix.length + quiet * 2;
  const pathParts: string[] = [];
  for (let r = 0; r < matrix.length; r += 1) {
    const row = matrix[r]!;
    for (let c = 0; c < row.length; c += 1) {
      if (row[c]) {
        pathParts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }

  return (
    <svg
      role="img"
      aria-label={label}
      width={size}
      height={size}
      viewBox={`0 0 ${dim} ${dim}`}
      shapeRendering="crispEdges"
      className="rounded-lg border border-[var(--border)] bg-white p-1 shrink-0"
    >
      <rect width={dim} height={dim} fill="#ffffff" />
      <path d={pathParts.join('')} fill="#0f172a" />
    </svg>
  );
}
