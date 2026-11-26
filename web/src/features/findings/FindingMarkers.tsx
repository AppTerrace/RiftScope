import { Badge, StatusDot, Tooltip } from "@/components/ui";
import { cn } from "@/lib/cn";
import { FINDING_STATUS, PRIORITY } from "@/lib/labels";
import type { FindingStatus, Priority } from "@/lib/types";
import { findingMarkers, type Marked } from "./lifecycle";

/** The markers as badges. Each names itself; why is in its tooltip, which
 *  the keyboard reaches too. A click on one does not open the row under it. */
export function FindingMarkers({
  finding,
  className,
}: {
  finding: Marked;
  className?: string;
}) {
  const markers = findingMarkers(finding);
  if (markers.length === 0) return null;
  return (
    <span className={cn("inline-flex flex-wrap items-center gap-1", className)}>
      {markers.map((m) => (
        <Tooltip key={m.key} content={m.reason}>
          <button
            type="button"
            aria-label={`${m.label}: ${m.reason}`}
            onClick={(e) => e.stopPropagation()}
            className="inline-flex shrink-0 cursor-default rounded-[var(--radius-sm)] focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--ring)]"
          >
            <Badge
              tone={m.key === "gone" ? "accent" : "outline"}
              // Nobody has decided about it: a dashed edge, not a colour.
              className={m.key === "lead" ? "border-dashed !border-fg-subtle" : undefined}
            >
              {m.label}
            </Badge>
          </button>
        </Tooltip>
      ))}
    </span>
  );
}

/** "P1", or with `due` "P1 · fix now". */
export function PriorityBadge({ priority, due = false }: { priority: Priority; due?: boolean }) {
  const p = PRIORITY[priority];
  return (
    <Badge tone={p.tone === "danger" ? "danger" : "outline"} mono title={p.hint}>
      {p.label}
      {due && <span className="normal-case">· {p.short}</span>}
    </Badge>
  );
}

/** A finding's status as a dot and its name. */
export function FindingStatusDot({ status, className }: { status: FindingStatus; className?: string }) {
  const s = FINDING_STATUS[status];
  return <StatusDot tone={s.tone} label={s.label} className={cn("whitespace-nowrap", className)} />;
}
