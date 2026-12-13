/* A finding's retests (api/app/routers/retests.py): who retests it, and its
   retests on record — the engine's, a plan's and a person's. */
import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { UNRESOLVED_STATUSES } from "@/lib/labels";
import type { FindingStatus, RetestKind } from "@/lib/types";
import { statusName } from "./lifecycle";
import type { FindingAttachment } from "./work";

export type RetestOutcome = "fixed" | "still_there" | "inconclusive";

/** How one finding is retested (GET /findings/{id}/retest-options). */
export interface RetestOptions {
  kind: RetestKind;
  /** Why the engine cannot, where it is a person's ("" otherwise). */
  reason: string;
  /** Its retest plan that has not ended, where it has one. */
  pending_scan_id: string | null;
  /** Whether a retest by hand may close it, and reopen it, from where it is. */
  can_close: boolean;
  can_reopen: boolean;
  /** An engine retest asked for that waits for its approval; nothing was sent. */
  requested_at?: string | null;
  requested_by_name?: string;
  requested_verify?: boolean;
  /** What it waits for ("" when nothing waits). */
  waits_for?: string;
}

/** One retest on record (GET /findings/{id}/retests). */
export interface RetestRecord {
  id: string;
  finding_id: string;
  kind: RetestKind;
  /** "" while a plan's scan has not ended. */
  outcome: RetestOutcome | "";
  /** A person's: what was done. The engine's and a plan's: why there was no
   *  verdict — a run's own words, not shown on the page. */
  note: string;
  /** Who retested, or started it; "" for a client viewer. */
  performed_by_name: string;
  round_id: string | null;
  scan_id: string | null;
  status_before: FindingStatus | "";
  status_after: FindingStatus | "";
  created_at: string;
  finished_at: string | null;
  attachments: FindingAttachment[];
}

export const OUTCOME: Record<RetestOutcome, { label: string; tone: "accent" | "danger" | "outline" }> = {
  fixed: { label: "Fixed", tone: "accent" },
  still_there: { label: "Still there", tone: "danger" },
  inconclusive: { label: "Could not tell", tone: "outline" },
};

export const RETEST_KIND: Record<RetestKind, string> = {
  engine: "Engine",
  plan: "Plan",
  person: "By hand",
};

/** What one retest by hand takes (api/app/retests.py). */
export const RETEST_FILES = 5;
export const RETEST_NOTE_MIN = 10;
export const RETEST_NOTE_MAX = 4000;

/** What an outcome does to a finding from where it is, in a few words, and
 *  whether a person may record it from there — the API's rules
 *  (api/app/retests.py `_goal`): fixed closes a finding whose fix is claimed,
 *  still there reopens one that is closed, and an open one stays open. */
export function outcomeEffect(
  status: FindingStatus,
  outcome: RetestOutcome,
  options: Pick<RetestOptions, "can_close" | "can_reopen"> | undefined,
): { hint: string; refused: boolean } {
  if (outcome === "inconclusive") return { hint: "Nothing moves.", refused: false };
  if (!options) return { hint: "", refused: false };
  if (outcome === "fixed") {
    if (options.can_close) return { hint: "Closes the finding.", refused: false };
    if (status === "closed") return { hint: "It stays closed.", refused: false };
    return { hint: `Not from ${statusName(status)}: a fix is claimed first.`, refused: true };
  }
  if (options.can_reopen) return { hint: "Reopens the finding.", refused: false };
  if (UNRESOLVED_STATUSES.includes(status)) {
    return { hint: `It stays ${statusName(status).toLowerCase()}.`, refused: false };
  }
  return { hint: `Not from ${statusName(status)}: move it back to Open first.`, refused: true };
}

export const retestOptionsKey = (id: string) => ["finding-retest-options", id];
export const findingRetestsKey = (id: string) => ["finding-retests", id];

/** How the finding is retested, and its plan waiting for approval. */
export function useRetestOptions(id: string, enabled = true) {
  return useQuery({
    queryKey: retestOptionsKey(id),
    queryFn: () => api.get<RetestOptions>(`/findings/${id}/retest-options`),
    enabled,
  });
}

/** Its retests on record, newest first. */
export function useFindingRetests(id: string) {
  return useQuery({
    queryKey: findingRetestsKey(id),
    queryFn: () => api.get<RetestRecord[]>(`/findings/${id}/retests`),
  });
}
