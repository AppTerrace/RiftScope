import { cn } from "@/lib/cn";
import type { Severity } from "@/lib/types";
import { SEVERITIES } from "./format";

/** Findings by severity as one bar, a segment each, in proportion. For the
 *  eye only: the words beside it carry the numbers. */
export function SeverityBar({
  counts,
  className,
}: {
  counts: Partial<Record<Severity, number>>;
  className?: string;
}) {
  const present = SEVERITIES.filter((s) => (counts[s] ?? 0) > 0);
  return (
    <span aria-hidden className={cn("flex h-1.5 w-full max-w-[180px] gap-0.5", className)}>
      {present.length === 0 ? (
        <span className="flex-1 rounded-[2px] bg-border" />
      ) : (
        present.map((s) => (
          <span
            key={s}
            className="rounded-[2px]"
            style={{ flex: `${counts[s]} 1 0`, background: `var(--sev-${s})` }}
          />
        ))
      )}
    </span>
  );
}
