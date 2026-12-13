import { SCAN_STATUS } from "@/lib/labels";
import type { Scan } from "@/lib/types";
import { fullDate } from "./scanWords";
import { durationLabel, scanDurationMs, type Timed } from "./timing";

const unstarted = (scan: Timed) => !scan.started_at &&
  ["awaiting_approval", "approved", "queued", "rejected", "blocked"].includes(scan.status);

/** When a scan ran and how long it took, for a row of a scan list:
 *
 *      12 Nov 2026, 09:58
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
    ? `Started ${fullDate(scan.started_at)}` +
      (scan.finished_at ? ` · finished ${fullDate(scan.finished_at)}` : "")
    : `Requested ${fullDate(scan.created_at)} · ${unstarted(scan) ? "not started" : "start time unavailable"}`;
  return (
    <div title={exact}>
      <div>{fullDate(at)}</div>
      <div className="text-2xs text-fg-subtle">
        {unstarted(scan)
          ? "not started"
          : took !== null
            ? `${running ? "running " : ""}${durationLabel(took)}`
            : "duration unavailable"}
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
  const durations = rounds.filter((r) => !unstarted(r)).map((r) => scanDurationMs(r, now));
  const took = durations.reduce<number | null>((sum, ms) => sum === null || ms === null ? null : sum + ms, 0);
  const running = rounds.some((r) => r.status === "running");
  const began = first.started_at
    ? `Round 1 started ${fullDate(first.started_at)}`
    : `Round 1 requested ${fullDate(first.created_at)}`;
  const ended =
    rounds.length > 1
      ? ` · round ${last.round} ${last.finished_at ? `finished ${fullDate(last.finished_at)}` : SCAN_STATUS[last.status].label.toLowerCase()}`
      : "";
  return (
    <div title={began + ended}>
      <div>{fullDate(first.started_at ?? first.created_at)}</div>
      <div className="text-2xs text-fg-subtle">
        {!durations.length ? "not started" : took === null
          ? "duration unavailable"
          : `${running ? "running " : ""}${durationLabel(took)}`}
      </div>
    </div>
  );
}
