import { formatDuration } from "@/lib/format";
import type { Scan } from "@/lib/types";

export type Timed = Pick<Scan, "status" | "created_at" | "started_at" | "finished_at">;

/** How long a run has taken: start to finish, or start to now while it runs.
 *  A missing or reversed interval is unknown. Equal timestamps are a real zero. */
export function scanDurationMs(scan: Timed, now: number): number | null {
  if (!scan.started_at) return null;
  const start = Date.parse(scan.started_at);
  const end = scan.finished_at != null ? Date.parse(scan.finished_at) : scan.status === "running" ? now : NaN;
  const duration = end - start;
  return Number.isFinite(duration) && duration >= 0 ? duration : null;
}

export function durationLabel(ms: number): string {
  return ms > 0 && ms < 1000 ? "<1 s" : formatDuration(ms);
}
