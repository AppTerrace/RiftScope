import { Badge } from "@/components/ui";
import { cn } from "@/lib/cn";
import { calendarDate } from "@/lib/format";
import type { Finding } from "@/lib/types";
import { PATH, pathIndex } from "./lifecycle";

/** Where a finding is on its way from open to closed, the step it is at
 *  marked. A false positive or an accepted risk has left the path: it shows
 *  as that state instead, and a reopened finding says so before the path. */
export function StatusPath({ finding: f }: { finding: Pick<Finding, "status" | "risk_accepted_until"> }) {
  if (f.status === "false_positive" || f.status === "risk_accepted") {
    return (
      <p className="flex items-center gap-2 text-sm">
        <span className="sr-only">Status:</span>
        <Badge tone="inverse">{f.status === "false_positive" ? "False positive" : "Risk accepted"}</Badge>
        {f.status === "risk_accepted" && f.risk_accepted_until && (
          <span className="text-fg-muted">until {calendarDate(f.risk_accepted_until)}</span>
        )}
      </p>
    );
  }
  const at = pathIndex(f.status);
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {f.status === "reopened" && (
        <Badge tone="danger">
          <span className="sr-only">Status:</span> Reopened
        </Badge>
      )}
      <ol aria-label="Status" className="flex flex-wrap items-center gap-1.5">
        {PATH.map((s, i) => {
          const current = i === at;
          const done = i < at;
          return (
            <li
              key={s.status}
              aria-current={current ? "step" : undefined}
              className={cn(
                "inline-flex h-6 items-center gap-1.5 rounded-full px-2.5 text-xs whitespace-nowrap",
                current
                  ? "bg-inverse font-medium text-inverse-fg"
                  : done
                    ? "bg-accent-weak text-accent-text"
                    : "border border-border text-fg-muted",
              )}
            >
              <span
                aria-hidden
                className={cn(
                  "size-1.5 rounded-full",
                  current ? "bg-accent" : done ? "bg-accent-line" : "bg-border-strong opacity-40",
                )}
              />
              {s.label}
              {done && <span className="sr-only">, done</span>}
            </li>
          );
        })}
      </ol>
    </div>
  );
}
