import { absoluteTime, dateTime, formatDuration } from "@/lib/format";
import { SCAN_STATUS } from "@/lib/labels";
import type { Scan } from "@/lib/types";
import { scanDurationMs, type Timed } from "./timing";

/** When a scan ran and how long it took, for a row of a scan list:
 *
 *      Nov 12, 2026, 09:58
 *      2 min 14 s
 *
 *  The first line is when it started (when it was requested, if it has not
 *  started). The second gives the duration; for a run in progress it counts
 *  up — pass a ticking `now`. */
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
      <div>{dateTime(at)}</div>
      <div className="text-2xs text-fg-subtle">
        {!scan.started_at
          ? "not started"
          : took !== null
            ? `${running ? "running " : ""}${formatDuration(took)}`
            : null}
      </div>
    </div>
  );
}

type Round = Timed & Pick<Scan, "round">;

/** When a pentest began, and how long its rounds took between them — the
 *  same two lines as {@link ScanWhen}, for a pentest's line. `rounds` are
 *  oldest first. */
export function RoundsWhen({ rounds, now }: { rounds: readonly Round[]; now: number }) {
  const first = rounds[0];
  const last = rounds[rounds.length - 1];
  if (!first || !last) return null;
  const took = rounds.reduce((n, r) => n + (scanDurationMs(r, now) ?? 0), 0);
  const running = rounds.some((r) => r.status === "running");
  const began = first.started_at
    ? `Round 1 started ${absoluteTime(first.started_at)}`
    : `Round 1 requested ${absoluteTime(first.created_at)}`;
  const ended =
    rounds.length > 1
      ? ` · round ${last.round} ${last.finished_at ? `finished ${absoluteTime(last.finished_at)}` : SCAN_STATUS[last.status].label.toLowerCase()}`
      : "";
  return (
    <div title={began + ended}>
      <div>{dateTime(first.started_at ?? first.created_at)}</div>
      <div className="text-2xs text-fg-subtle">
        {took > 0 ? `${running ? "running " : ""}${formatDuration(took)}` : "not started"}
      </div>
    </div>
  );
}
