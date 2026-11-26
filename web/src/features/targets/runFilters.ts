/* What a target's run counts under in the strip above a targets table. */
import type { ScanRow, ScanStatus } from "@/lib/types";

/** What the strip counts a target's run under. */
export type RunFilter = "running" | "queued" | "approval" | "failed";

/** Which count a target's run is in: its run under way, or else how its
 *  newest run stands. Null for one that ended well, or none. */
export function runFilterOf(status: ScanStatus | null | undefined, live?: ScanRow): RunFilter | null {
  switch (live?.status ?? status) {
    case "running":
      return "running";
    case "queued":
    case "approved":
      return "queued";
    case "awaiting_approval":
      return "approval";
    case "failed":
    case "killed":
    case "blocked":
      return "failed";
    default:
      return null;
  }
}

/** How many of the targets each count holds. */
export function countRuns<T>(rows: readonly T[], filterOf: (row: T) => RunFilter | null): Record<RunFilter, number> {
  const counts: Record<RunFilter, number> = { running: 0, queued: 0, approval: 0, failed: 0 };
  for (const row of rows) {
    const f = filterOf(row);
    if (f) counts[f] += 1;
  }
  return counts;
}
