/* What the Approvals inbox reads beyond the shared types (lib/types*). Kept
   here, beside the one area that reads them, so lib/types.ts stays a small
   merge surface. */
import type { FindingRow, ScanRow, TargetType } from "@/lib/types";
import type { ScanSchedule } from "@/lib/types_scans";

/** A scan as `GET /scans` lists it, naming who decided its plan. */
export type DecidedScan = ScanRow & {
  /** Who approved it (also `approved_by`), or rejected it; null while it waits. */
  decided_by?: string | null;
  approved_by?: string | null;
  /** …by name ("" while it waits). */
  decided_by_name?: string;
};

/** One target a letter in review covers (`GET /letters`). */
export interface LetterTarget {
  id: string;
  type: TargetType;
  label: string;
  hostname: string;
  base_url: string;
  /** Who added it: they may not approve its letter. */
  registered_by_name: string;
}

/** A signed authorization letter waiting for a second reviewer, with every
 *  target of its project it covers (`GET /letters?state=in_review`). */
export interface LetterReview {
  document_id: string;
  filename: string;
  uploaded_at: string;
  uploaded_by_name: string;
  project_id: string;
  project_name: string;
  organization_name: string;
  window_end: string;
  targets: LetterTarget[];
  /** The reader may approve it: neither uploaded it nor added a target it covers. */
  can_approve: boolean;
  /** Why not, in a sentence ("" when they may). */
  cannot_approve_reason: string;
}

/** A schedule across targets (`GET /schedules`), with where it belongs. */
export interface ScheduleRow extends ScanSchedule {
  target_label: string;
  target_hostname: string;
  project_name: string;
  organization_name: string;
}

/** A finding row with its latest retest (`GET /findings`). */
export type RetestedFinding = FindingRow & {
  last_retest_at?: string | null;
  /** true: the retest still saw the issue; false: the fix held; null: no verdict. */
  retest_reproduced?: boolean | null;
};
