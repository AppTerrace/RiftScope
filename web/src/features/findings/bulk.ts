/* Changing many findings at once, and taking them out as a spreadsheet. A
   bulk change is the same PATCH /findings/{id} the finding's page sends, one
   per finding; what a finding's status does not allow is skipped and counted
   rather than sent. */
import { api, ApiError } from "@/lib/api";
import { downloadText, toCsv } from "@/lib/csv";
import { CONFIDENCE, FINDING_STATUS, PRIORITY, UNRESOLVED_STATUSES } from "@/lib/labels";
import type { Assignee, FindingRow, FindingStatus, Priority } from "@/lib/types";
import { foundByLabel, TRANSITIONS } from "./lifecycle";

export type BulkChange =
  | { kind: "assign"; who: Assignee | null }
  /** `note`: the reason or note the step is saved with (the triage note). */
  | { kind: "status"; to: FindingStatus; note?: string }
  | { kind: "priority"; priority: Priority };

const findings = (n: number) => `${n.toLocaleString()} finding${n === 1 ? "" : "s"}`;

/** A step many findings can take at once, named as a finding's page names it,
 *  with the question asked before it is taken and what it says once done. A
 *  risk is accepted one finding at a time (it takes an expiry), a retest is
 *  that finding's own, and Assigned comes with Assign…: none is here. */
export interface BulkStep {
  to: FindingStatus;
  /** The menu's name for it. */
  action: string;
  /** The confirmation's question, for the findings that can take it. */
  ask: (n: number) => string;
  /** The confirmation's button. */
  button: string;
  /** The toast's title, once taken. */
  done: (n: number) => string;
  /** A reason the step is saved with: needed, or welcome. */
  note?: { label: string; required: boolean };
}

export const BULK_STEPS: BulkStep[] = [
  {
    to: "confirmed",
    action: "Confirm",
    ask: (n) => `Confirm ${findings(n)}?`,
    button: "Confirm",
    done: (n) => `Confirmed ${findings(n)}`,
    note: { label: "Note for the team", required: false },
  },
  {
    to: "false_positive",
    action: "Mark false positive…",
    ask: (n) => `Mark ${findings(n)} false positive?`,
    button: "Mark false positive",
    done: (n) => `Marked ${findings(n)} false positive`,
    note: { label: "Why are they not real issues?", required: true },
  },
  {
    to: "in_progress",
    action: "Start fixing",
    ask: (n) => `Start fixing ${findings(n)}?`,
    button: "Start fixing",
    done: (n) => `Started fixing ${findings(n)}`,
  },
  {
    to: "fix_claimed",
    action: "Claim fix",
    ask: (n) => `Claim the fix of ${findings(n)}?`,
    button: "Claim fix",
    done: (n) => `Claimed the fix of ${findings(n)}`,
  },
  {
    to: "closed",
    action: "Close as fixed",
    ask: (n) => `Close ${findings(n)} as fixed?`,
    button: "Close as fixed",
    done: (n) => `Closed ${findings(n)} as fixed`,
  },
  {
    to: "reopened",
    action: "Reopen",
    ask: (n) => `Reopen ${findings(n)}?`,
    button: "Reopen",
    done: (n) => `Reopened ${findings(n)}`,
  },
  {
    to: "open",
    action: "Back to open",
    ask: (n) => `Move ${findings(n)} back to open?`,
    button: "Back to open",
    done: (n) => `Moved ${findings(n)} back to open`,
  },
];

const stepTo = (to: FindingStatus) => BULK_STEPS.find((s) => s.to === to);

/** Whether `row` can take `to` from where it is: a step its status allows,
 *  and for Assigned, someone to be assigned. */
export function canMove(row: Pick<FindingRow, "status" | "assignee_id">, to: FindingStatus): boolean {
  if (row.status === to || !TRANSITIONS[row.status].includes(to)) return false;
  return to !== "assigned" || !!row.assignee_id;
}

/** The PATCH body that makes `change` to `row`, or null to skip it. Giving a
 *  confirmed or reopened finding to someone also moves it to Assigned, as
 *  "Assign to a developer" on its page does. */
export function bulkBody(row: FindingRow, change: BulkChange): Record<string, unknown> | null {
  switch (change.kind) {
    case "assign": {
      const body: Record<string, unknown> = { assignee_id: change.who?.id ?? null };
      if (change.who && (row.status === "confirmed" || row.status === "reopened")) body.status = "assigned";
      return body;
    }
    case "status": {
      if (!canMove(row, change.to)) return null;
      const note = change.note?.trim();
      return note ? { status: change.to, triage_note: note } : { status: change.to };
    }
    case "priority":
      return { priority: change.priority };
  }
}

export interface BulkOutcome {
  changed: number;
  /** Not sent (its status does not allow it), or refused for the same reason. */
  skipped: number;
  failed: number;
  error?: string;
}

/** Sends the change for each row, a few at a time. */
export async function runBulk(rows: FindingRow[], change: BulkChange, parallel = 4): Promise<BulkOutcome> {
  const out: BulkOutcome = { changed: 0, skipped: 0, failed: 0 };
  const queue = [...rows];
  async function worker() {
    for (let row = queue.shift(); row; row = queue.shift()) {
      const body = bulkBody(row, change);
      if (!body) {
        out.skipped += 1;
        continue;
      }
      try {
        await api.patch(`/findings/${row.id}`, body);
        out.changed += 1;
      } catch (e) {
        // The status moved on since the list was loaded, or Assigned with no
        // one to assign: the same as a step its status does not allow.
        if (e instanceof ApiError && (e.status === 409 || e.status === 400)) out.skipped += 1;
        else {
          out.failed += 1;
          out.error ??= (e as Error).message;
        }
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(parallel, rows.length) }, worker));
  return out;
}

/** The one toast that says how a bulk change went. */
export function bulkMessage(change: BulkChange, o: BulkOutcome): { title: string; description?: string; tone: "success" | "error" | "default" } {
  const title =
    o.changed === 0
      ? "Nothing changed"
      : change.kind === "status"
        ? (stepTo(change.to)?.done(o.changed) ?? `Moved ${findings(o.changed)} to ${FINDING_STATUS[change.to].label}`)
        : change.kind === "assign"
          ? change.who
            ? `Assigned ${findings(o.changed)} to ${change.who.name}`
            : `Unassigned ${findings(o.changed)}`
          : `Set ${findings(o.changed)} to ${PRIORITY[change.priority].label}`;
  const notes: string[] = [];
  if (o.skipped > 0) {
    notes.push(
      change.kind === "status" && change.to === "assigned"
        ? `${o.skipped.toLocaleString()} skipped: not possible from their status, or nobody is assigned.`
        : `${o.skipped.toLocaleString()} skipped: not possible from their status.`,
    );
  }
  if (o.failed > 0) notes.push(`${o.failed.toLocaleString()} failed: ${o.error ?? "the server refused"}`);
  return {
    title,
    description: notes.join(" ") || undefined,
    tone: o.failed > 0 ? "error" : o.changed > 0 ? "success" : "default",
  };
}

/** Whether the triage agent can usefully be asked about `row`: still being
 *  worked, and its rating not confirmed by a person (a proposal would be
 *  refused on approval). */
export function triageable(row: Pick<FindingRow, "status" | "severity_confirmed">): boolean {
  return UNRESOLVED_STATUSES.includes(row.status) && !row.severity_confirmed;
}

/** Asks the triage agent about each row it can usefully propose for, a few at
 *  a time. Each proposal waits for its own decision; none changes a finding. */
export async function proposeTriage(rows: FindingRow[], parallel = 3): Promise<BulkOutcome> {
  const out: BulkOutcome = { changed: 0, skipped: 0, failed: 0 };
  const queue = rows.filter((r) => {
    if (triageable(r)) return true;
    out.skipped += 1;
    return false;
  });
  async function worker() {
    for (let row = queue.shift(); row; row = queue.shift()) {
      try {
        await api.post("/ai/proposals", { agent: "triage", subject_id: row.id });
        out.changed += 1;
      } catch (e) {
        out.failed += 1;
        out.error ??= (e as Error).message;
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(parallel, queue.length) }, worker));
  return out;
}

/** The rows as a CSV file the browser saves. */
export function exportFindingsCsv(rows: FindingRow[]): void {
  const csv = toCsv(
    [
      "Priority", "Severity", "CVSS 4.0", "Status", "Title", "CWE", "CVE", "OWASP", "Target", "Endpoint",
      "Parameter", "Confidence", "Severity confirmed", "Last seen", "Found by", "Owner",
    ],
    rows.map((f) => [
      f.priority ? PRIORITY[f.priority].label : "",
      f.severity,
      f.cvss4_score > 0 ? f.cvss4_score.toFixed(1) : "",
      FINDING_STATUS[f.status].label,
      f.title,
      f.cwe,
      f.cve,
      f.owasp_category,
      f.target_hostname,
      f.endpoint,
      f.param,
      CONFIDENCE[f.confidence],
      f.severity_confirmed ? "yes" : "no",
      f.last_seen_at,
      foundByLabel(f) ?? "",
      f.assignee_name ?? "",
    ]),
  );
  downloadText(`riftscope-findings-${new Date().toISOString().slice(0, 10)}.csv`, csv);
}
