import { cn } from "@/lib/cn";

/** How full a limit is, as a hairline bar and its percentage. The bar turns
 *  danger once the limit is reached. A max of 0 means no limit: nothing to draw. */
export function UsageBar({
  used,
  max,
  percent = true,
  className,
}: {
  used: number;
  max: number;
  percent?: boolean;
  className?: string;
}) {
  if (max <= 0) return null;
  const pct = Math.min(100, Math.round((used / max) * 100));
  return (
    <span className={cn("flex items-center gap-2", className)}>
      <span aria-hidden className="h-1 min-w-8 flex-1 overflow-hidden rounded-full bg-surface-active">
        <span
          className={cn("block h-full rounded-full", used >= max ? "bg-danger" : "bg-accent-line")}
          style={{ width: `${pct}%` }}
        />
      </span>
      {percent && <span className="font-mono text-2xs text-fg-subtle tabular-nums">{pct}%</span>}
    </span>
  );
}

/** A limit in use: its name, "3 / 5" and the bar. A max of 0 reads "3 / ∞"
 *  with no bar. `inline` puts it on one line, for a toolbar or a header. */
export function UsageMeter({
  label,
  used,
  max,
  inline,
  className,
}: {
  label: string;
  used: number;
  max: number;
  inline?: boolean;
  className?: string;
}) {
  const full = max > 0 && used >= max;
  const count = (
    <span className={cn("font-mono text-xs tabular-nums", full ? "text-danger" : "text-fg")}>
      {used}
      <span className="text-fg-subtle"> / {max > 0 ? max : "∞"}</span>
    </span>
  );
  if (inline) {
    return (
      <span className={cn("inline-flex items-center gap-2", className)}>
        <span className="label-mono">{label}</span>
        {count}
        <UsageBar used={used} max={max} percent={false} className="w-12" />
      </span>
    );
  }
  return (
    <div className={cn("min-w-0 space-y-1.5", className)}>
      <div className="flex items-baseline justify-between gap-3">
        <span className="label-mono truncate">{label}</span>
        {count}
      </div>
      {max > 0 ? (
        <UsageBar used={used} max={max} percent={false} />
      ) : (
        <div className="text-2xs text-fg-subtle">No limit</div>
      )}
    </div>
  );
}
