export function DualLineChart({
  labels,
  seriesA,
  seriesB,
  colorA = 'var(--primary)',
  colorB = 'var(--success)',
  height = 120,
}: {
  labels: readonly string[];
  seriesA: readonly number[];
  seriesB: readonly number[];
  colorA?: string;
  colorB?: string;
  height?: number;
}) {
  const width = 560;
  const padY = 12;
  const maxVal = Math.max(1, ...seriesA, ...seriesB);
  const count = Math.max(seriesA.length, seriesB.length);

  if (count < 2) {
    return (
      <div
        style={{ height }}
        className="w-full rounded-xl bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-center text-[11px] text-[var(--muted-foreground)]"
      >
        暂无足够采样点
      </div>
    );
  }

  const buildPath = (vals: readonly number[]) =>
    vals
      .map((v, i) => {
        const x = (i / (count - 1)) * width;
        const y = height - padY - (v / maxVal) * (height - padY * 2);
        return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');

  const pathA = buildPath(seriesA);
  const pathB = buildPath(seriesB);
  const firstLabel = labels[0] ?? '';
  const midLabel = labels[Math.floor(labels.length / 2)] ?? '';
  const lastLabel = labels[labels.length - 1] ?? '';

  return (
    <div className="space-y-1">
      <div className="w-full rounded-xl bg-[var(--content)] border border-[var(--card-border)] px-2 py-1 overflow-hidden">
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full" style={{ height }} preserveAspectRatio="none">
          <line x1="0" y1={height * 0.33} x2={width} y2={height * 0.33} stroke="var(--border)" strokeDasharray="3 4" />
          <line x1="0" y1={height * 0.66} x2={width} y2={height * 0.66} stroke="var(--border)" strokeDasharray="3 4" />
          <path d={`${pathA} L${width},${height} L0,${height} Z`} fill={colorA} fillOpacity="0.12" />
          <path d={pathA} fill="none" stroke={colorA} strokeWidth="2.2" />
          <path d={`${pathB} L${width},${height} L0,${height} Z`} fill={colorB} fillOpacity="0.1" />
          <path d={pathB} fill="none" stroke={colorB} strokeWidth="2" />
        </svg>
      </div>
      <div className="flex items-center justify-between text-[10px] text-[var(--muted-foreground)] tabular-nums px-1">
        <span>{firstLabel}</span>
        <span>{midLabel}</span>
        <span>{lastLabel}</span>
      </div>
    </div>
  );
}

export function BarChart30d({
  items,
  height = 115,
}: {
  items: ReadonlyArray<{ label: string; value: number; highlight?: boolean }>;
  height?: number;
}) {
  const maxVal = Math.max(1, ...items.map((i) => i.value));
  if (items.length === 0) {
    return (
      <div
        style={{ height }}
        className="w-full rounded-xl bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-center text-[11px] text-[var(--muted-foreground)]"
      >
        暂无 30 天计费流量数据
      </div>
    );
  }
  return (
    <div className="space-y-1">
      <div
        style={{ height }}
        className="w-full rounded-xl bg-[var(--content)] border border-[var(--card-border)] px-2.5 pt-3 pb-1.5 flex items-end gap-1"
      >
        {items.map((item) => {
          const pct = Math.max(4, Math.round((item.value / maxVal) * 100));
          return (
            <div key={item.label} className="flex-1 h-full flex items-end group relative">
              <div
                title={`${item.label}: ${item.value.toFixed(2)} GiB`}
                style={{
                  height: `${pct}%`,
                  background: item.highlight ? 'var(--primary)' : 'color-mix(in srgb, var(--primary) 65%, transparent)',
                }}
                className="w-full rounded-t-sm transition hover:opacity-90"
              />
            </div>
          );
        })}
      </div>
      <div className="flex items-center justify-between text-[10px] text-[var(--muted-foreground)] tabular-nums px-1">
        <span>{items[0]?.label ?? ''}</span>
        <span>{items[Math.floor(items.length / 2)]?.label ?? ''}</span>
        <span>{items[items.length - 1]?.label ?? ''}</span>
      </div>
    </div>
  );
}

export function StackedTrafficBarChart({
  buckets,
  height = 140,
}: {
  buckets: ReadonlyArray<{ label: string; downBytes: number; upBytes: number }>;
  height?: number;
}) {
  const maxTotal = Math.max(1, ...buckets.map((b) => b.downBytes + b.upBytes));
  if (buckets.length === 0) {
    return (
      <div
        style={{ height }}
        className="w-full rounded-xl bg-[var(--content)] border border-[var(--card-border)] flex items-center justify-center text-[11px] text-[var(--muted-foreground)]"
      >
        所选时间窗口内暂无流量分桶数据
      </div>
    );
  }
  return (
    <div className="space-y-1.5">
      <div
        style={{ height }}
        className="w-full rounded-xl bg-[var(--content)] border border-[var(--card-border)] px-3 pt-4 pb-2 flex items-end gap-1.5"
      >
        {buckets.map((b) => {
          const total = b.downBytes + b.upBytes;
          const totalPct = Math.max(3, Math.round((total / maxTotal) * 100));
          const upRatio = total > 0 ? Math.round((b.upBytes / total) * 100) : 0;
          return (
            <div key={b.label} className="flex-1 h-full flex flex-col justify-end" title={`${b.label}`}>
              <div
                style={{ height: `${totalPct}%` }}
                className="w-full flex flex-col rounded-t overflow-hidden"
              >
                <div style={{ height: `${upRatio}%`, background: 'var(--success)' }} />
                <div style={{ flex: 1, background: 'var(--primary)' }} />
              </div>
            </div>
          );
        })}
      </div>
      <div className="flex items-center justify-between text-[10px] text-[var(--muted-foreground)] tabular-nums px-1">
        <span>{buckets[0]?.label ?? ''}</span>
        <span>{buckets[Math.floor(buckets.length / 2)]?.label ?? ''}</span>
        <span>{buckets[buckets.length - 1]?.label ?? ''}</span>
      </div>
    </div>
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
