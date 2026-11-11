import type { Scan } from "@/lib/types";

export type Timed = Pick<Scan, "status" | "created_at" | "started_at" | "finished_at">;

/** How long a run has taken: start to finish, or start to now while it runs.
 *  Null for a run that has not started (awaiting approval, queued, rejected). */
export function scanDurationMs(scan: Timed, now: number): number | null {
  if (!scan.started_at) return null;
  const start = Date.parse(scan.started_at);
  if (scan.finished_at) return Math.max(0, Date.parse(scan.finished_at) - start);
  return scan.status === "running" ? Math.max(0, now - start) : null;
}
