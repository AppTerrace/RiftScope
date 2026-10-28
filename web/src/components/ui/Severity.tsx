import { cn } from "@/lib/cn";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

const LEVEL: Record<Severity, { label: string; bars: number; color: string }> = {
  critical: { label: "Critical", bars: 4, color: "var(--sev-critical)" },
  high: { label: "High", bars: 3, color: "var(--sev-high)" },
  medium: { label: "Medium", bars: 2, color: "var(--sev-medium)" },
  low: { label: "Low", bars: 1, color: "var(--sev-low)" },
  info: { label: "Info", bars: 0, color: "var(--sev-info)" },
};

/** Four-step bar meter: severity reads by shape as well as hue. */
export function SeverityMeter({ severity, className }: { severity: Severity; className?: string }) {
  const { bars, color } = LEVEL[severity];
  return (
    <span aria-hidden className={cn("inline-flex h-3 items-end gap-[2px]", className)}>
      {[0, 1, 2, 3].map((i) => (
        <span
          key={i}
          className="w-[3px] rounded-[1px]"
          style={{
            height: `${5 + i * 2.33}px`,
            background: i < bars ? color : "var(--border-strong)",
            opacity: i < bars ? 1 : 0.35,
          }}
        />
      ))}
    </span>
  );
}

/** Severity is the only place semantic hues appear in the interface. */
export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const { label, color } = LEVEL[severity];
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center gap-1.5 rounded-[var(--radius-sm)] px-1.5 text-xs font-medium",
        className,
      )}
      style={{ color, background: `color-mix(in srgb, ${color} 12%, var(--surface))` }}
    >
      <SeverityMeter severity={severity} />
      {label}
    </span>
  );
}

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

/** Compact per-severity counts, e.g. [2 C] [5 H]; severities with none are left out. */
export function SeverityCounts({
  counts,
  empty = "None",
  className,
}: {
  counts: Record<Severity, number>;
  empty?: string;
  className?: string;
}) {
  const present = ORDER.filter((s) => counts[s] > 0);
  if (present.length === 0) return <span className={cn("text-xs text-fg-subtle", className)}>{empty}</span>;
  return (
    <span className={cn("inline-flex flex-wrap items-center gap-1", className)}>
      {present.map((s) => {
        const { label, color } = LEVEL[s];
        return (
          <span
            key={s}
            title={`${counts[s]} ${label.toLowerCase()}`}
            className="inline-flex h-5 items-center gap-1 rounded-[var(--radius-sm)] px-1.5 font-mono text-2xs font-medium tabular-nums"
            style={{ color, background: `color-mix(in srgb, ${color} 12%, var(--surface))` }}
          >
            {counts[s]}
            <span aria-hidden>{label[0]}</span>
            <span className="sr-only">{label}</span>
          </span>
        );
      })}
    </span>
  );
}
