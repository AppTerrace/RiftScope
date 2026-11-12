import { SCAN_STATUS } from "@/lib/labels";
import type { Scan, ScanStatus } from "@/lib/types";
import { progressBrief } from "./stages";

/** Approved and not finished: waiting for a slot, or running. */
export const IN_FLIGHT: ReadonlySet<ScanStatus> = new Set<ScanStatus>(["approved", "queued", "running"]);
/** Approved, not started yet. */
export const WAITING: ReadonlySet<ScanStatus> = new Set<ScanStatus>(["approved", "queued"]);

export const isInFlight = (s: Pick<Scan, "status"> | null | undefined) => !!s && IN_FLIGHT.has(s.status);

// A scan in flight changes by the second. One that only waits for an approver
// can wait for hours, and changes when somebody decides.
const POLL_IN_FLIGHT_MS = 2000;
const POLL_AWAITING_MS = 15_000;

/** How soon to read a list of scans again: quickly while one is in flight,
 *  slowly while one only awaits approval, and `idle` when nothing is pending. */
export function scanPollInterval(
  scans: readonly Pick<Scan, "status">[] | undefined,
  { inFlight = POLL_IN_FLIGHT_MS, idle = false }: { inFlight?: number; idle?: number | false } = {},
): number | false {
  if (scans?.some(isInFlight)) return inFlight;
  if (scans?.some((s) => s.status === "awaiting_approval")) {
    // Never slower than the list's own idle rate.
    return idle === false ? POLL_AWAITING_MS : Math.min(idle, POLL_AWAITING_MS);
  }
  return idle;
}

/** Older scan first, so a comparison reads "then → now". */
export function orderForCompare<T extends { created_at: string }>(pair: [T, T]): [T, T] {
  return Date.parse(pair[0].created_at) <= Date.parse(pair[1].created_at) ? pair : [pair[1], pair[0]];
}

/** What to tell the approver: the scan started, or where it stands in line. */
export function approvedToast(s: Pick<Scan, "status" | "queue_position">): { title: string; description?: string } {
  if (s.status !== "queued") return { title: "Scan approved — running" };
  return {
    title: "Scan approved — queued",
    description: s.queue_position
      ? `Number ${s.queue_position} in line; it starts when a slot is free.`
      : "It starts when a slot is free.",
  };
}

/** The status as the lists show it: a queued scan says where it stands in
 *  line, a running one which stage it is in. */
export function scanStatusLabel(scan: Pick<Scan, "status" | "queue_position" | "progress">): string {
  const label = SCAN_STATUS[scan.status].label;
  if (scan.status === "queued" && scan.queue_position) return `${label} · #${scan.queue_position} in line`;
  const at = scan.status === "running" ? progressBrief(scan.progress) : null;
  return at ? `${label} · ${at}` : label;
}
