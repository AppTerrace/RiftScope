import type { ReactNode } from "react";

import { EmptyState, ErrorState, Panel, PanelHeader, TableSkeleton } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { absoluteTime, calendarDate, dateTime } from "@/lib/format";
import { auditActionLabel, FINDING_STATUS } from "@/lib/labels";
import type { AuditEntry, Finding, FindingStatus } from "@/lib/types";
import { runLabel, scoreRating } from "./lifecycle";
import { useFindingHistory } from "./useFindingActions";

const statusName = (v: unknown) =>
  typeof v === "string" && v in FINDING_STATUS ? FINDING_STATUS[v as FindingStatus].label : String(v ?? "");

/** One audit entry about a finding, as a sentence and a detail. */
function describe(e: AuditEntry): { title: string; detail?: string } {
  const d = e.details;
  switch (e.action) {
    case "finding.update": {
      const changed = Array.isArray(d.changed) ? (d.changed as string[]) : [];
      const parts: string[] = [];
      if (d.from !== d.to) parts.push(`Moved from ${statusName(d.from)} to ${statusName(d.to)}`);
      if (changed.includes("assignee_id")) parts.push("Assignee changed");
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
      return { title: "Marked false positive by a rule" };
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
    default:
      return { title: auditActionLabel(e.action) };
  }
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-2">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 text-right text-fg">{children}</dd>
    </div>
  );
}

/** The finding's history: who changed what and when (from the audit log, for
 *  those who may read it), and the facts of its life that it carries itself. */
export function FindingHistory({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  const audit = can("audit:read");
  const history = useFindingHistory(f.id, audit);
  const entries = history.data?.items ?? [];

  return (
    <div className="space-y-4">
      {audit && (
        <Panel aria-label="Changes" className="overflow-hidden">
          <PanelHeader title="Changes" />
          {history.isPending ? (
            <TableSkeleton rows={3} cols={2} />
          ) : history.isError ? (
            <ErrorState message={(history.error as Error).message} onRetry={() => void history.refetch()} />
          ) : entries.length === 0 ? (
            <EmptyState title="No changes recorded" description="Nobody has changed this finding yet." />
          ) : (
            <ol className="divide-y divide-border">
              {entries.map((e) => {
                const { title, detail } = describe(e);
                return (
                  <li key={e.id} className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 px-3.5 py-2.5">
                    <span className="min-w-0">
                      <span className="text-sm text-fg">{title}</span>
                      {detail && <span className="block text-xs text-fg-muted">{detail}</span>}
                    </span>
                    <span className="text-xs text-fg-muted" title={absoluteTime(e.created_at)}>
                      {e.actor_email || "RiftScope"} · {dateTime(e.created_at)}
                    </span>
                  </li>
                );
              })}
            </ol>
          )}
        </Panel>
      )}
      <Panel aria-label="Lifecycle">
        <PanelHeader
          title="Lifecycle"
          info={audit ? undefined : "Who changed what is kept in the audit log, for those who can read it."}
        />
        <dl className="divide-y divide-border px-3.5 text-sm">
          {/* A scan's finding was added when its run reported it: First found says when. */}
          {(f.is_manual || !f.found_by) && (
            <Fact label={f.is_manual ? "Recorded by hand" : "Added"}>{dateTime(f.created_at)}</Fact>
          )}
          {f.found_by && (
            <Fact label="First found">
              {runLabel(f.found_by)}
              {f.found_by.finished_at && ` · ${dateTime(f.found_by.finished_at)}`}
            </Fact>
          )}
          {f.last_seen_by && f.last_seen_by.scan_id !== f.found_by?.scan_id && (
            <Fact label="Last reported by">
              {runLabel(f.last_seen_by)}
              {f.last_seen_by.finished_at && ` · ${dateTime(f.last_seen_by.finished_at)}`}
            </Fact>
          )}
          <Fact label="Seen">
            {f.times_seen.toLocaleString()} time{f.times_seen === 1 ? "" : "s"} · last {dateTime(f.last_seen_at)}
          </Fact>
          {f.last_retest_at && (
            <Fact label="Last retest">
              {dateTime(f.last_retest_at)}
              {f.retest_reproduced !== null && ` · ${f.retest_reproduced ? "still present" : "not reproduced"}`}
            </Fact>
          )}
          <Fact label="Status">{FINDING_STATUS[f.status].label}</Fact>
          {f.status === "risk_accepted" && f.risk_accepted_until && (
            <Fact label="Risk accepted until">{calendarDate(f.risk_accepted_until)}</Fact>
          )}
          {f.triage_note && (
            <Fact label="Note">
              <span className="break-words">{f.triage_note}</span>
            </Fact>
          )}
        </dl>
      </Panel>
    </div>
  );
}
