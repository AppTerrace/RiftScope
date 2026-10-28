import { FINDING_STATUS, SEVERITY_ORDER } from "@/lib/labels";
import type { FindingRow } from "@/lib/types";

export type FindingSortKey = "prio" | "severity" | "finding" | "host" | "cvss" | "status" | "seen";

/** Sort accessors for useSort, one per sortable column. */
export const FINDING_SORT: Record<FindingSortKey, (f: FindingRow) => string | number | null> = {
  prio: (f) => f.priority,
  // Higher is more severe, so the first click (descending) puts Critical on top.
  severity: (f) => SEVERITY_ORDER.length - SEVERITY_ORDER.indexOf(f.severity),
  finding: (f) => f.title,
  host: (f) => f.target_hostname,
  cvss: (f) => (f.cvss4_score > 0 ? f.cvss4_score : null),
  status: (f) => FINDING_STATUS[f.status].label,
  seen: (f) => Date.parse(f.last_seen_at),
};
