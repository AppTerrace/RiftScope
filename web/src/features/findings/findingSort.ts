import { FINDING_STATUS, SEVERITY_ORDER } from "@/lib/labels";
import type { FindingRow } from "@/lib/types";

export type FindingSortKey = "prio" | "severity" | "finding" | "host" | "cvss" | "status" | "seen";

/** What GET /findings calls each column in its `sort` parameter. */
export const FINDING_SORT_PARAM: Record<FindingSortKey, string> = {
  prio: "priority",
  severity: "severity",
  finding: "title",
  host: "target",
  cvss: "cvss",
  status: "status",
  seen: "last_seen",
};

/** Columns whose first click sorts largest first (worst, highest, newest),
 *  as useSort does for numbers and dates. */
export const FINDING_SORT_DESC_FIRST: ReadonlySet<FindingSortKey> = new Set(["severity", "cvss", "seen"]);

/** Sort accessors for useSort, one per sortable column. */
export const FINDING_SORT: Record<FindingSortKey, (f: FindingRow) => string | number | null> = {
  prio: (f) => f.priority,
  // Higher is more severe, so the first click (descending) puts Critical on top.
  severity: (f) => SEVERITY_ORDER.length - SEVERITY_ORDER.indexOf(f.severity),
  finding: (f) => f.title,
  host: (f) => f.target_label || f.target_hostname,
  cvss: (f) => (f.cvss4_score > 0 ? f.cvss4_score : null),
  status: (f) => FINDING_STATUS[f.status].label,
  seen: (f) => Date.parse(f.last_seen_at),
};
