/* A finding's history, as sentences: what each change did, in the words its
   page uses. Pure functions, no requests. */
import { calendarDate } from "@/lib/format";
import { auditActionLabel, FINDING_STATUS } from "@/lib/labels";
import type { FindingStatus } from "@/lib/types";
import { scoreRating, statusName as nameOf } from "./lifecycle";
import type { FindingHistoryEntry } from "./useFindingActions";

/** A finding's fields, as its history names them. */
const FIELD: Record<string, string> = {
  title: "title",
  title_override: "title",
  description: "description",
  evidence: "evidence",
  cwe: "CWE",
  cve: "CVE",
  owasp_category: "OWASP category",
  endpoint: "endpoint",
  param: "parameter",
  severity: "severity",
  steps_to_reproduce: "steps to reproduce",
  impact: "impact",
  tester_remediation: "remediation",
  tester_references: "references",
  test_case_id: "testing-guide case",
};

const said = (v: unknown) => (typeof v === "string" && v ? v : "");

export const statusName = (v: unknown) =>
  typeof v === "string" && v in FINDING_STATUS ? nameOf(v as FindingStatus) : String(v ?? "");

/** One change to a finding, as a sentence and a detail. */
export function describe(e: Pick<FindingHistoryEntry, "action" | "details">): { title: string; detail?: string } {
  const d = e.details;
  switch (e.action) {
    case "finding.update": {
      const changed = Array.isArray(d.changed) ? (d.changed as string[]) : [];
      const parts: string[] = [];
      if (d.from !== d.to) parts.push(`Moved from ${statusName(d.from)} to ${statusName(d.to)}`);
      if (typeof d.assignee === "string") parts.push(d.assignee ? `Assigned to ${d.assignee}` : "Unassigned");
      else if (changed.includes("assignee_id")) parts.push("Assignee changed");
      if (changed.includes("priority")) parts.push("Priority changed");
      if (changed.includes("fix_note")) parts.push("Fix note edited");
      if (changed.includes("triage_note")) parts.push("Note edited");
      return { title: parts[0] ?? "Updated", detail: parts.slice(1).join(" · ") || undefined };
    }
    case "finding.severity_confirm":
      return {
        title: "CVSS 4.0 rating saved",
        detail: typeof d.score === "number" ? `${d.score.toFixed(1)} ${scoreRating(d.score)}` : undefined,
      };
    case "finding.retest_start":
      return { title: d.verify ? "Check re-run, nothing decided" : "Retest started" };
    case "finding.retest_done":
    case "finding.retest_result": {
      const seen = e.action === "finding.retest_done" ? d.reproduced : d.verdict === "reproduced" ? true : d.verdict === "fixed" ? false : null;
      return {
        title: seen === true ? "Retest: still present" : seen === false ? "Retest: not reproduced" : "Retest: no result",
        detail: d.status ? `Now ${statusName(d.status)}` : undefined,
      };
    }
    case "finding.retest_by_hand": {
      const came = d.outcome === "fixed" ? "fixed" : d.outcome === "still_there" ? "still there" : "could not tell";
      return {
        title: `Retested by hand: ${came}`,
        detail: d.from !== d.to && d.to ? `Now ${statusName(d.to)}` : undefined,
      };
    }
    case "finding.retest_plan":
      return { title: "Retest planned", detail: "A scan aimed at where it was found, waiting for approval" };
    case "finding.risk_accept":
      return {
        title: "Risk accepted",
        detail: [typeof d.until === "string" ? `until ${calendarDate(d.until)}` : "", typeof d.reason === "string" ? d.reason : ""]
          .filter(Boolean)
          .join(" · ") || undefined,
      };
    case "finding.risk_acceptance_expired":
      return { title: "Risk acceptance expired: open again" };
    case "finding.risk_acceptance_ended":
      return { title: "Risk acceptance ended" };
    case "finding.manual_create":
      return { title: "Recorded by hand" };
    case "finding.suppressed_by_rule":
      return {
        title: "Marked false positive by a rule",
        detail: typeof d.rule_title === "string" ? d.rule_title : undefined,
      };
    case "finding.suppression_released":
      return { title: "No longer held by a false-positive rule" };
    case "finding.issue_create":
      return { title: "Issue created in the tracker" };
    case "finding.issue_unlink":
      return { title: "Issue unlinked" };
    case "finding.issue_close_comment":
      return { title: "Commented on the closed issue" };
    case "finding.fix_claimed_by_tracker":
      return { title: "Fix claimed: its issue was closed" };
    case "finding.reopened":
      return { title: "Reopened" };
    case "finding.compliance_map":
      return { title: "Compliance mapping applied" };
    case "finding.edit": {
      const changed = Array.isArray(d.changed) ? (d.changed as string[]) : [];
      const names = [...new Set(changed.map((c) => FIELD[c] ?? c))];
      const before = (d.before ?? {}) as Record<string, unknown>;
      const after = (d.after ?? {}) as Record<string, unknown>;
      // The severity is short enough to say; the rest is named.
      const severity =
        said(before.severity) && said(after.severity) ? `Severity ${said(before.severity)} to ${said(after.severity)}` : "";
      return {
        title: "Text edited",
        detail: [names.length ? `Changed: ${names.join(", ")}` : "", severity].filter(Boolean).join(" · ") || undefined,
      };
    }
    case "finding.attachment_add":
      return { title: "File attached", detail: said(d.filename) || undefined };
    case "finding.attachment_remove":
      return { title: "Attachment removed", detail: said(d.filename) || undefined };
    case "finding.cvss31":
      return said(d.vector)
        ? {
            title: "CVSS 3.1 rating saved",
            detail: typeof d.score === "number" ? `${d.score.toFixed(1)} ${scoreRating(d.score)}` : undefined,
          }
        : { title: "CVSS 3.1 rating removed" };
    default:
      return { title: auditActionLabel(e.action) };
  }
}
