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
