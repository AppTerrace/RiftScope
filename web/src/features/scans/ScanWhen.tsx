import { absoluteTime, clockTime, formatDuration, relativeTime } from "@/lib/format";
import { scanDurationMs, type Timed } from "./timing";

/** When a scan ran and how long it took, for a row of a scan list:
 *
 *      3 hr. ago
 *      9:58 AM · 2 min 14 s
 *
 *  The first line is when it started (when it was requested, if it has not
 *  started). The second gives the clock time and the duration; for a run in
 *  progress the duration counts up — pass a ticking `now`. */
export function ScanWhen({ scan, now }: { scan: Timed; now: number }) {
  const at = scan.started_at ?? scan.created_at;
  const took = scanDurationMs(scan, now);
  const running = scan.status === "running" && !scan.finished_at;
  const exact = scan.started_at
    ? `Started ${absoluteTime(scan.started_at)}` +
      (scan.finished_at ? ` · finished ${absoluteTime(scan.finished_at)}` : "")
    : `Requested ${absoluteTime(scan.created_at)} · not started`;
  return (
    <div title={exact}>
      <div>{relativeTime(at, now)}</div>
      <div className="text-2xs text-fg-subtle">
        {scan.started_at ? clockTime(scan.started_at, now) : "not started"}
        {took !== null && ` · ${running ? "running " : ""}${formatDuration(took)}`}
      </div>
    </div>
  );
}
