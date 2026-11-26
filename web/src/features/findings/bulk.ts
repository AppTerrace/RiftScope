/* Changing many findings at once, and taking them out as a spreadsheet. A
   bulk change is the same PATCH /findings/{id} the finding's page sends, one
   per finding; what a finding's status does not allow is skipped and counted
   rather than sent. */
import { api, ApiError } from "@/lib/api";
import { downloadText, toCsv } from "@/lib/csv";
import { CONFIDENCE, FINDING_STATUS, PRIORITY } from "@/lib/labels";
import type { Assignee, FindingRow, FindingStatus, Priority } from "@/lib/types";
import { foundByLabel, TRANSITIONS } from "./lifecycle";

export type BulkChange =
  | { kind: "assign"; who: Assignee | null }
  | { kind: "status"; to: FindingStatus }
  | { kind: "priority"; priority: Priority };

/** The statuses a bulk change offers. A risk is accepted one finding at a
 *  time (it takes an expiry and a reason), and a retest is that finding's
 *  own: neither is offered here. */
export const BULK_STATUSES: FindingStatus[] = [
  "confirmed",
  "assigned",
  "in_progress",
  "fix_claimed",
  "closed",
  "reopened",
  "open",
  "false_positive",
];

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
    case "status":
      return canMove(row, change.to) ? { status: change.to } : null;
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

const findings = (n: number) => `${n.toLocaleString()} finding${n === 1 ? "" : "s"}`;

/** The one toast that says how a bulk change went. */
export function bulkMessage(change: BulkChange, o: BulkOutcome): { title: string; description?: string; tone: "success" | "error" | "default" } {
  const title =
    o.changed === 0
      ? "Nothing changed"
      : change.kind === "status"
        ? `Moved ${findings(o.changed)} to ${FINDING_STATUS[change.to].label}`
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
