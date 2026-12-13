import { Badge, StatusDot, Tooltip } from "@/components/ui";
import { cn } from "@/lib/cn";
import { FINDING_STATUS, PRIORITY } from "@/lib/labels";
import type { FindingStatus, Priority } from "@/lib/types";
import { findingMarkers, statusName, type Marked } from "./lifecycle";
import { useClientView } from "./useFindingActions";

/** The markers as badges. Each names itself; why is in its tooltip, which
 *  the keyboard reaches too. A click on one does not open the row under it. */
export function FindingMarkers({
  finding,
  className,
}: {
  finding: Marked;
  className?: string;
}) {
  const markers = findingMarkers(finding, { client: useClientView() });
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
              tone={m.key === "gone" ? "accent" : m.key === "exploited" ? "danger" : "outline"}
              // Nobody has decided about it: a dashed edge, not a colour.
              // Nor has anything seen one the feed filed.
              className={
                ["lead", "feed", "unsigned", "bare"].includes(m.key) ? "border-dashed !border-fg-subtle" : undefined
              }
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

/** A finding's status as a dot and its name: to a client viewer, an open
 *  finding is "Awaiting review". */
export function FindingStatusDot({ status, className }: { status: FindingStatus; className?: string }) {
  const label = statusName(status, { client: useClientView() });
  return <StatusDot tone={FINDING_STATUS[status].tone} label={label} className={cn("whitespace-nowrap", className)} />;
}
