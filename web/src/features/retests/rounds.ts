/* Retest rounds (api/app/routers/retests.py): the findings a person chose to
   have looked at again together, and where each one's retest stands. */
import { useQuery } from "@tanstack/react-query";

import type { RetestRecord } from "@/features/findings/retests";
import { api } from "@/lib/api";
import type { FindingStatus, RetestKind, Severity } from "@/lib/types";

export type RoundState =
  | "waiting"
  | "running"
  | "fixed"
  | "still_there"
  | "inconclusive"
  | "needs_plan"
  | "needs_person";

/** How a round's findings were chosen. */
export type RoundScope = "project" | "target" | "report" | "findings";

/** A round as the project's list shows it (GET /projects/{id}/retest-rounds). */
export interface RetestRoundRow {
  id: string;
  project_id: string;
  target_id: string | null;
  target_label: string;
  report_id: string | null;
  report_title: string;
  report_created_at: string | null;
  name: string;
  scope: RoundScope;
  statuses: FindingStatus[];
  /** Who started it; "" for a client viewer. */
  started_by_name: string;
  created_at: string;
  counts: Partial<Record<RoundState, number>>;
  total: number;
  /** Nothing of it is left to do. */
  over: boolean;
  ended_at: string | null;
  /** The engine's part sends nothing yet: a person (a second one, where the
   * approval policy asks) takes the round up to approve it. */
  awaiting_approval?: boolean;
}

/** One finding of a round. */
export interface RetestRoundItem {
  finding_id: string;
  target_id: string;
  target_label: string;
  title: string;
  severity: Severity;
  cwe: string;
  endpoint: string;
  param: string;
  /** Who retests it. */
  kind: RetestKind;
  state: RoundState;
  /** Why it needs a person, or why its retest gave no verdict. */
  reason: string;
  status_before: FindingStatus | "";
  status_now: FindingStatus;
  /** The plan made for it, where it needs one. */
  scan_id: string | null;
  scan_status: string;
  retest: RetestRecord | null;
  updated_at: string | null;
}

/** A round with each of its findings (GET /retest-rounds/{id}). */
export interface RetestRound extends RetestRoundRow {
  project_name: string;
  items: RetestRoundItem[];
}

/** What the API takes to start a round. */
export interface RoundStart {
  name?: string;
  target_id?: string;
  report_id?: string;
  finding_ids?: string[];
  statuses?: FindingStatus[];
}

export const ROUND_STATE: Record<RoundState, { label: string; tone: "accent" | "danger" | "outline" | "neutral" }> = {
  waiting: { label: "Waiting", tone: "outline" },
  running: { label: "Running", tone: "neutral" },
  fixed: { label: "Fixed", tone: "accent" },
  still_there: { label: "Still there", tone: "danger" },
  inconclusive: { label: "Could not tell", tone: "outline" },
  needs_plan: { label: "Needs a plan", tone: "neutral" },
  needs_person: { label: "Needs a person", tone: "neutral" },
};

/** The states in the order a round's summary counts them. */
export const STATE_ORDER: RoundState[] = [
  "fixed",
  "still_there",
  "inconclusive",
  "running",
  "waiting",
  "needs_plan",
  "needs_person",
];

/** "Fix claimed · every target", "Report …", "3 chosen findings": how a
 *  round's findings were chosen, in a line. */
export function roundScope(r: RetestRoundRow): string {
  if (r.scope === "findings") return `${r.total.toLocaleString()} chosen finding${r.total === 1 ? "" : "s"}`;
  if (r.scope === "report") return `Report: ${r.report_title || "a report"}`;
  const states = r.statuses.map((s) => s.replace(/_/g, " ")).join(", ");
  const said = states.charAt(0).toUpperCase() + states.slice(1);
  return r.scope === "target" ? `${said} · ${r.target_label || "one target"}` : `${said} · every target`;
}

/** "5 findings · 3 done": how far a round has come. */
export function roundProgress(r: Pick<RetestRoundRow, "counts" | "total">): string {
  const done = (r.counts.fixed ?? 0) + (r.counts.still_there ?? 0) + (r.counts.inconclusive ?? 0);
  return `${r.total.toLocaleString()} finding${r.total === 1 ? "" : "s"} · ${done.toLocaleString()} done`;
}

export const projectRoundsKey = (projectId: string) => ["retest-rounds", projectId];
export const roundKey = (id: string) => ["retest-round", id];

/** The project's rounds, newest first: followed while one is under way. */
export function useProjectRounds(projectId: string) {
  return useQuery({
    queryKey: projectRoundsKey(projectId),
    queryFn: () => api.get<RetestRoundRow[]>(`/projects/${projectId}/retest-rounds`),
    refetchInterval: (q) => {
      const rows = q.state.data as RetestRoundRow[] | undefined;
      return rows?.some((r) => (r.counts.waiting ?? 0) + (r.counts.running ?? 0) > 0) ? 2000 : false;
    },
  });
}

/** One round: followed while the engine is at it. */
export function useRound(id: string) {
  return useQuery({
    queryKey: roundKey(id),
    queryFn: () => api.get<RetestRound>(`/retest-rounds/${id}`),
    refetchInterval: (q) => {
      const r = q.state.data as RetestRound | undefined;
      return r?.items.some((i) => i.state === "waiting" || i.state === "running") ? 1500 : false;
    },
  });
}
