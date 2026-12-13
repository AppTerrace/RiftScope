/* Figures and the oversight export of the AI agents page, apart from the
   components that show them. */
import { toCsv } from "@/lib/csv";
import type { AiOversightRow } from "@/lib/types_ext";

export const PERIODS = [7, 30, 90] as const;
export type Period = (typeof PERIODS)[number];

/** A span of working time, to the minute: "45 min", "3 hr 20 min", "6 hr". */
export function minutesLabel(minutes: number): string {
  const m = Math.round(minutes);
  if (m < 60) return `${m} min`;
  return m % 60 ? `${Math.floor(m / 60)} hr ${m % 60} min` : `${m / 60} hr`;
}

/** How long a decision waited. A median is not read to the second: seconds
 *  under a minute, then minutes, hours and days. */
export function waitLabel(minutes: number): string {
  if (minutes < 1) return `${Math.round(minutes * 60)} s`;
  if (minutes >= 48 * 60) return `${Math.round(minutes / (24 * 60))} days`;
  return minutesLabel(minutes);
}

export function percent(rate: number): string {
  return `${Math.round(rate * 100)}%`;
}

const OVERSIGHT_HEADER = [
  "Proposed at",
  "Agent",
  "Proposal",
  "Project",
  "Subject",
  "Requested by",
  "Answered by",
  "Model",
  "Left the installation",
  "Values masked before the model",
  "Masked, by kind",
  "Decision",
  "Decided by",
  "Decided at",
  "Minutes to decision",
  "Decision note",
  "Applied as",
  "Proposal ID",
  "API token",
];

const DECISION: Record<AiOversightRow["status"], string> = {
  pending: "Waiting",
  applied: "Approved and applied",
  approved: "Approved",
  rejected: "Rejected",
  // A tool call through agent access: a read leaves nothing to decide; what a
  // propose tool left is decided where it waits (a plan, a proposal, a draft).
  read: "Nothing to decide (read)",
  proposed: "Decided where it waits",
  // A question asked on a project's or a target's Ask tab: an answer changes
  // nothing, so there is nothing to decide. The row says how the asking ended.
  answered: "Nothing to decide (an answer)",
  stopped: "Nothing to decide (stopped at a limit)",
  failed: "Nothing to decide (no answer)",
};

const ANSWERED_BY: Record<string, string> = {
  heuristic: "built-in proposer",
  hosted: "hosted model",
  // The hosted mode's older name, on rows stored before it was renamed.
  anthropic: "hosted model",
  agent_access: "the model of whoever connected (agent access)",
};

/** What the Agent column says where the row is not an agent's proposal. */
const AGENT: Record<string, string> = { ask: "Ask (a question)" };

export function oversightCsv(rows: AiOversightRow[]): string {
  return toCsv(
    OVERSIGHT_HEADER,
    rows.map((r) => [
      r.created_at,
      AGENT[r.agent] ?? r.agent,
      r.title,
      r.project,
      `${r.subject_type} ${r.subject_id}`,
      r.requested_by,
      ANSWERED_BY[r.mode] ?? "self-hosted model",
      r.model,
      r.left_installation ? "yes" : "no",
      r.masked,
      r.masked_kinds,
      DECISION[r.status],
      r.decided_by,
      r.decided_at ?? "",
      r.minutes_to_decision ?? "",
      r.decision_note,
      r.applied_as,
      r.id,
      r.via_token ?? "",
    ]),
  );
}
