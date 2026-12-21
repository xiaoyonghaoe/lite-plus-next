import { formatBytes } from '../../lib/format';

function buildSmoothBezierPath(points: ReadonlyArray<readonly [number, number]>): string {
  return points
    .map((pt, i) => {
      if (i === 0) return `M${pt[0].toFixed(1)},${pt[1].toFixed(1)}`;
      const prev = points[i - 1]!;
      const cx = ((prev[0] + pt[0]) / 2).toFixed(1);
      return `C${cx},${prev[1].toFixed(1)} ${cx},${pt[1].toFixed(1)} ${pt[0].toFixed(1)},${pt[1].toFixed(1)}`;
    })
    .join(' ');
}

function defaultFormatGib(v: number): string {
  if (v <= 0) return '0B';
  if (v >= 100) return `${v.toFixed(1)}GB`;
  return `${v.toFixed(2)}GB`;
}

function shortDateTick(label: string): string {
  const m = /^\d{4}-(\d{2})-(\d{2})$/.exec(label);
  if (m && m[1] && m[2]) {
    return `${Number(m[1])}/${Number(m[2])}`;
  }
  return label;
}

export function DualLineChart({
  labels,
  seriesA,
  seriesB,
  colorA = 'var(--primary)',
  colorB = '#f97316',
  height,
  compact = false,
  className,
  formatY = defaultFormatGib,
}: {
  labels: readonly string[];
  seriesA: readonly number[];
  seriesB: readonly number[];
  colorA?: string;
  colorB?: string;
  height?: number;
  compact?: boolean;
  className?: string;
  formatY?: (val: number) => string;
}) {
  const count = Math.max(seriesA.length, seriesB.length);
  const maxVal = Math.max(0.01, ...seriesA, ...seriesB);
  const svgHeightStyle = className ? undefined : height ? { height } : undefined;

  if (compact) {
    const W = 320;
    const H = 68;
    const padL = 4;
    const padR = 4;
    const padT = 8;
    const padB = 18;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const minVal = seriesA.length > 0 ? Math.min(...seriesA) : 0;
    const span = Math.max(1, maxVal - minVal * 0.7);
    const toPts = (arr: readonly number[]) =>
      arr.map((v, i) => {
        const x = padL + (arr.length > 1 ? (i / (arr.length - 1)) * plotW : plotW / 2);
        const norm = Math.max(0, Math.min(1, (v - minVal * 0.7) / span));
        const y = padT + plotH - norm * plotH;
        return [x, y] as const;
      });

    const tickIndices =
      labels.length <= 5
        ? labels.map((_, i) => i)
        : Array.from({ length: 5 }, (_, k) => Math.round((k * (labels.length - 1)) / 4));

    return (
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className={className ?? 'w-full h-14'}
        style={svgHeightStyle}
        preserveAspectRatio="none"
      >
        <line x1="0" y1="22" x2={W} y2="22" stroke="var(--border)" strokeDasharray="2 3" strokeWidth="1" />
        <line x1="0" y1="46" x2={W} y2="46" stroke="var(--border)" strokeDasharray="2 3" strokeWidth="1" />
        {seriesA.length >= 2 ? (
          <path
            d={buildSmoothBezierPath(toPts(seriesA))}
            fill="none"
            stroke={colorA}
            strokeWidth="2"
            strokeLinecap="round"
          />
        ) : (
          <line
            x1="4"
            y1="34"
            x2={W - 4}
            y2="34"
            stroke={colorA}
            strokeWidth="1.8"
            strokeOpacity="0.45"
            strokeDasharray="4 4"
          />
        )}
        {seriesB.length >= 2 && (
          <path
            d={buildSmoothBezierPath(toPts(seriesB))}
            fill="none"
            stroke={colorB}
            strokeWidth="1.8"
            strokeLinecap="round"
          />
        )}
        {tickIndices.map((idx) => {
          const x =
            labels.length > 1
              ? padL + (idx / (labels.length - 1)) * (plotW - 24) + 12
              : W / 2;
          return (
            <text
              key={`${idx}-${labels[idx] ?? ''}`}
              x={x.toFixed(1)}
              y={H - 4}
              textAnchor="middle"
              fill="var(--muted-foreground)"
              fontSize="9"
            >
              {labels[idx] ?? ''}
            </text>
          );
        })}
      </svg>
    );
  }

  const W = 560;
  const H = 155;
  const padL = 46;
  const padR = 14;
  const padT = 12;
  const padB = 22;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  if (count < 2) {
    return (
      <div
        className={`${className ?? 'w-full h-36'} flex items-center justify-center text-[11px] text-[var(--muted-foreground)]`}
        style={svgHeightStyle}
      >
        暂无足够采样点
      </div>
    );
  }

  const ceiling = maxVal * 1.15;
  const stepX = plotW / (count - 1);
  const toPts = (arr: readonly number[]) =>
    arr.map((v, i) => [padL + i * stepX, padT + plotH - (v / ceiling) * plotH] as const);

  const yFractions = [1, 0.75, 0.5, 0.25, 0];
  const xTickCount = Math.min(8, labels.length);
  const xIndices =
    xTickCount <= 1
      ? [0]
      : Array.from({ length: xTickCount }, (_, k) =>
          Math.round((k * (labels.length - 1)) / (xTickCount - 1)),
        );

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      className={className ?? 'w-full h-36'}
      style={svgHeightStyle}
    >
      {yFractions.map((frac) => {
        const val = ceiling * frac;
        const y = padT + plotH - frac * plotH;
        return (
          <g key={frac}>
            <line
              x1={padL}
              y1={y.toFixed(1)}
              x2={W - padR}
              y2={y.toFixed(1)}
              stroke="var(--border)"
              strokeDasharray="2 3"
              strokeWidth="1"
            />
            <text
              x={padL - 6}
              y={(y + 3).toFixed(1)}
              textAnchor="end"
              fill="var(--muted-foreground)"
              fontSize="9"
            >
              {frac === 0 ? '0B' : formatY(val)}
            </text>
          </g>
        );
      })}
      {seriesB.length >= 2 && (
        <path
          d={buildSmoothBezierPath(toPts(seriesB))}
          fill="none"
          stroke={colorB}
          strokeWidth="1.8"
          strokeLinecap="round"
        />
      )}
      {seriesA.length >= 2 && (
        <path
          d={buildSmoothBezierPath(toPts(seriesA))}
          fill="none"
          stroke={colorA}
          strokeWidth="1.8"
          strokeLinecap="round"
        />
      )}
      {xIndices.map((idx) => {
        const x = padL + idx * stepX;
        return (
          <text
            key={`${idx}-${labels[idx] ?? ''}`}
            x={x.toFixed(1)}
            y={H - 5}
            textAnchor="middle"
            fill="var(--muted-foreground)"
            fontSize="9"
          >
            {labels[idx] ?? ''}
          </text>
        );
      })}
    </svg>
  );
}

export function BarChart30d({
  items,
  height,
  className,
  formatY = defaultFormatGib,
}: {
  items: ReadonlyArray<{ label: string; value: number; highlight?: boolean }>;
  height?: number;
  className?: string;
  formatY?: (val: number) => string;
}) {
  const svgHeightStyle = className ? undefined : height ? { height } : undefined;
  if (items.length === 0) {
    return (
      <div
        className={`${className ?? 'w-full h-36'} flex items-center justify-center text-[11px] text-[var(--muted-foreground)]`}
        style={svgHeightStyle}
      >
        暂无 30 天计费流量数据
      </div>
    );
  }

  const W = 560;
  const H = 155;
  const padL = 50;
  const padR = 12;
  const padT = 12;
  const padB = 22;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const rawMax = Math.max(0.01, ...items.map((i) => i.value));
  const maxV = rawMax * 1.08;
  const slot = plotW / items.length;
  const bw = Math.max(6, slot * 0.66);
  const yFractions = [1, 0.75, 0.5, 0.25, 0];

  const xTickCount = Math.min(10, items.length);
  const xIndices =
    xTickCount <= 1
      ? [0]
      : Array.from({ length: xTickCount }, (_, k) =>
          Math.round((k * (items.length - 1)) / (xTickCount - 1)),
        );

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      className={className ?? 'w-full h-36'}
      style={svgHeightStyle}
    >
      {yFractions.map((frac) => {
        const val = maxV * frac;
        const y = padT + plotH - frac * plotH;
        return (
          <g key={frac}>
            <line
              x1={padL}
              y1={y.toFixed(1)}
              x2={W - padR}
              y2={y.toFixed(1)}
              stroke="var(--border)"
              strokeDasharray="2 3"
              strokeWidth="1"
            />
            <text
              x={padL - 6}
              y={(y + 3).toFixed(1)}
              textAnchor="end"
              fill="var(--muted-foreground)"
              fontSize="9"
            >
              {frac === 0 ? '0B' : formatY(val)}
            </text>
          </g>
        );
      })}
      {items.map((item, i) => {
        const bh = item.value > 0 ? Math.max(2, (item.value / maxV) * plotH) : 0;
        const x = padL + i * slot + (slot - bw) / 2;
        const y = padT + plotH - bh;
        if (bh <= 0) return null;
        return (
          <rect
            key={item.label}
            x={x.toFixed(1)}
            y={y.toFixed(1)}
            width={bw.toFixed(1)}
            height={bh.toFixed(1)}
            rx="2"
            fill="var(--primary)"
            fillOpacity={item.highlight === false ? 0.85 : 1}
          >
            <title>{`${item.label}: ${item.value.toFixed(2)} GiB`}</title>
          </rect>
        );
      })}
      {xIndices.map((idx) => {
        const x = padL + idx * slot + slot / 2;
        return (
          <text
            key={`${idx}-${items[idx]?.label ?? ''}`}
            x={x.toFixed(1)}
            y={H - 5}
            textAnchor="middle"
            fill="var(--muted-foreground)"
            fontSize="9"
          >
            {shortDateTick(items[idx]?.label ?? '')}
          </text>
        );
      })}
    </svg>
  );
}

export function StackedTrafficBarChart({
  buckets,
  height,
  className,
}: {
  buckets: ReadonlyArray<{ label: string; downBytes: number; upBytes: number }>;
  height?: number;
  className?: string;
}) {
  const svgHeightStyle = className ? undefined : height ? { height } : undefined;
  if (buckets.length === 0) {
    return (
      <div
        className={`${className ?? 'w-full h-48'} flex items-center justify-center text-[11px] text-[var(--muted-foreground)]`}
        style={svgHeightStyle}
      >
        所选时间窗口内暂无流量分桶数据
      </div>
    );
  }

  const W = 880;
  const H = 205;
  const padL = 62;
  const padR = 16;
  const padT = 22;
  const padB = 26;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxVal = Math.max(1, ...buckets.map((b) => b.downBytes + b.upBytes));
  const n = buckets.length;
  const slotW = plotW / Math.max(1, n);
  const barW = Math.min(44, Math.max(14, slotW * 0.52));
  const yFractions = [0, 0.25, 0.5, 0.75, 1];

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      className={className ?? 'w-full h-48'}
      style={svgHeightStyle}
    >
      {yFractions.map((f) => {
        const y = padT + plotH * (1 - f);
        return (
          <g key={f}>
            <line
              x1={padL}
              y1={y.toFixed(1)}
              x2={W - padR}
              y2={y.toFixed(1)}
              stroke="var(--border)"
              strokeDasharray={f === 0 ? undefined : '3 3'}
              strokeWidth="1"
            />
            <text
              x={padL - 8}
              y={(y + 3).toFixed(1)}
              textAnchor="end"
              fill="var(--muted-foreground)"
              fontSize="10"
            >
              {formatBytes(maxVal * f)}
            </text>
          </g>
        );
      })}
      {buckets.map((b, i) => {
        const total = b.downBytes + b.upBytes;
        const cx = padL + slotW * (i + 0.5);
        const x = cx - barW / 2;
        const downH = (b.downBytes / maxVal) * plotH;
        const upH = (b.upBytes / maxVal) * plotH;
        const downY = padT + plotH - downH;
        const upY = downY - upH;
        const showLabel = n <= 14 || i % Math.ceil(n / 12) === 0 || i === n - 1;
        return (
          <g key={`${b.label}-${i}`}>
            <title>
              {`${b.label} · 下载 ${formatBytes(b.downBytes)} · 上传 ${formatBytes(b.upBytes)} · 总计 ${formatBytes(total)}`}
            </title>
            {downH > 0 && (
              <rect
                x={x.toFixed(1)}
                y={downY.toFixed(1)}
                width={barW.toFixed(1)}
                height={downH.toFixed(1)}
                fill="#2563eb"
              />
            )}
            {upH > 0 && (
              <rect
                x={x.toFixed(1)}
                y={upY.toFixed(1)}
                width={barW.toFixed(1)}
                height={upH.toFixed(1)}
                rx="3"
                fill="#14b8a6"
              />
            )}
            {total > 0 && n <= 12 && (
              <text
                x={cx.toFixed(1)}
                y={Math.max(12, upY - 5).toFixed(1)}
                textAnchor="middle"
                fill="var(--foreground)"
                fontSize="10"
                fontWeight="600"
              >
                {formatBytes(total)}
              </text>
            )}
            {showLabel && (
              <text
                x={cx.toFixed(1)}
                y={H - 8}
                textAnchor="middle"
                fill="var(--muted-foreground)"
                fontSize="10"
              >
                {b.label}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}

export function DonutRing({
  percent,
  label,
  color = 'var(--success)',
}: {
  percent: number;
  label: string;
  color?: string;
}) {
  const clamped = Math.max(0, Math.min(100, percent));
  const circumference = 251.3;
  const offset = circumference * (1 - clamped / 100);
  return (
    <div className="relative w-24 h-24 shrink-0">
      <svg viewBox="0 0 100 100" className="w-full h-full -rotate-90">
        <circle cx="50" cy="50" r="40" fill="none" stroke="var(--border)" strokeWidth="10" />
        <circle
          cx="50"
          cy="50"
          r="40"
          fill="none"
          stroke={color}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-xl font-bold tabular-nums leading-none">{Math.round(clamped)}%</span>
        <span className="text-[10px] text-[var(--muted-foreground)] mt-1">{label}</span>
      </div>
    </div>
  );
}
