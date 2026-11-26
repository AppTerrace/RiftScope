import { Badge } from "@/components/ui";
import { cn } from "@/lib/cn";
import { calendarDate } from "@/lib/format";
import type { Finding } from "@/lib/types";
import { PATH, pathIndex, pathPlace, statusName } from "./lifecycle";
import { useClientView } from "./useFindingActions";

/** Where a finding is on its way from open to closed: a flat row of steps,
 *  the one it is at marked, the ones behind it done. Nothing in it is a
 *  button. On a phone it is one line, "Open · step 1 of 7 · next: Confirm".
 *  A false positive or an accepted risk has left the path: it shows as that
 *  state instead, and a reopened finding says so before the path. `next`
 *  names the step this person would take from here, when there is one. */
export function StatusPath({
  finding: f,
  next,
}: {
  finding: Pick<Finding, "status" | "risk_accepted_until">;
  next?: string | null;
}) {
  // A client viewer reads an open finding as one awaiting the testers' review.
  const client = useClientView();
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
  const label = (s: (typeof PATH)[number]) => (s.status === "open" ? statusName("open", { client }) : s.label);
  const at = pathIndex(f.status);
  const place = pathPlace(f.status);
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
      {f.status === "reopened" && (
        <Badge tone="danger">
          <span className="sr-only">Status:</span> Reopened
        </Badge>
      )}
      <ol aria-label="Status" className="hidden flex-wrap items-center gap-y-1.5 sm:flex">
        {PATH.map((s, i) => {
          const current = i === at;
          const done = i < at;
          return (
            <li
              key={s.status}
              aria-current={current ? "step" : undefined}
              className="inline-flex items-center text-xs whitespace-nowrap"
            >
              {i > 0 && <span aria-hidden className={cn("mx-2 h-px w-5", done || current ? "bg-accent-line" : "bg-border")} />}
              <span
                aria-hidden
                className={cn(
                  "mr-1.5 size-2 shrink-0 rounded-full",
                  current ? "bg-fg" : done ? "bg-accent-line" : "border border-border-strong",
                )}
              />
              <span className={cn(current ? "font-medium text-fg" : done ? "text-fg-muted" : "text-fg-subtle")}>
                {label(s)}
              </span>
              {done && <span className="sr-only">, done</span>}
            </li>
          );
        })}
      </ol>
      {place && (
        <p className="text-xs text-fg-muted sm:hidden">
          <span className="font-medium text-fg">{label(PATH[place.index]!)}</span> · step {place.index + 1} of{" "}
          {place.total}
          {next && ` · next: ${next}`}
        </p>
      )}
    </div>
  );
}
