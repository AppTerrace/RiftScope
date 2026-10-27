import { cn } from "@/lib/cn";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

const map: Record<Severity, { label: string; color: string }> = {
  critical: { label: "Critical", color: "var(--sev-critical)" },
  high: { label: "High", color: "var(--sev-high)" },
  medium: { label: "Medium", color: "var(--sev-medium)" },
  low: { label: "Low", color: "var(--sev-low)" },
  info: { label: "Info", color: "var(--sev-info)" },
};

/** Severity is the ONLY place semantic reds/oranges are used in the UI. */
export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const { label, color } = map[severity];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-[var(--radius-sm)] px-1.5 py-0.5",
        "text-xs font-medium",
        className,
      )}
      style={{
        color,
        background: `color-mix(in srgb, ${color} 12%, transparent)`,
      }}
    >
      <span className="size-1.5 rounded-full" style={{ background: color }} aria-hidden />
      {label}
    </span>
  );
}
