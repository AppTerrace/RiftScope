/* The plans people decided lately, read off the scans themselves. */
import type { DecidedScan } from "./types";

const SHOWN = 5;

export interface Decision {
  scan: DecidedScan;
  verdict: "Approved" | "Rejected";
  /** Who decided: "you", a name, or "" when the server does not say. */
  by: string;
  at: string;
}

/** The plans people decided lately, newest first, from the scans themselves:
 *  approved (its approver and when), or rejected (who, when, and why). A run
 *  a schedule started under its standing approval is no decision of the day. */
export function recentDecisions(
  scans: readonly DecidedScan[],
  me: string | null | undefined,
  { shown = SHOWN }: { shown?: number } = {},
): Decision[] {
  const out: Decision[] = [];
  for (const s of scans) {
    if (s.schedule_id || s.plan.schedule) continue;
    const by = s.decided_by && s.decided_by === me ? "you" : (s.decided_by_name ?? "");
    if (s.status === "rejected" && s.finished_at) {
      out.push({ scan: s, verdict: "Rejected", by, at: s.finished_at });
    } else if (s.approved_at) {
      out.push({ scan: s, verdict: "Approved", by, at: s.approved_at });
    }
  }
  return out.sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).slice(0, shown);
}

/** "Plan again" for a rejected plan: the New scan flow, on its target. */
export const planAgainPath = (targetId: string) => `/scans?new=1&target=${encodeURIComponent(targetId)}`;

