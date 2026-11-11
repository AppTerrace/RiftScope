import { SCAN_STATUS } from "@/lib/labels";
import type { Scan, ScanStatus } from "@/lib/types";

/** Approved and not finished: waiting for a slot, or running. */
export const IN_FLIGHT: ReadonlySet<ScanStatus> = new Set<ScanStatus>(["approved", "queued", "running"]);
/** Approved, not started yet. */
export const WAITING: ReadonlySet<ScanStatus> = new Set<ScanStatus>(["approved", "queued"]);

export const isInFlight = (s: Pick<Scan, "status"> | null | undefined) => !!s && IN_FLIGHT.has(s.status);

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

/** The status as the lists show it: a queued scan says where it stands in line. */
export function scanStatusLabel(scan: Pick<Scan, "status" | "queue_position">): string {
  const label = SCAN_STATUS[scan.status].label;
  return scan.status === "queued" && scan.queue_position ? `${label} · #${scan.queue_position} in line` : label;
}
