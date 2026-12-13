import { PROPOSAL_KIND } from "@/features/approvals/items";
import { FINDING_STATUS, REPORT_KIND, SCAN_PROFILE } from "@/lib/labels";
import { scanPath, targetPath } from "@/lib/nav";
import type { AuditEntry, FindingStatus, ReportKind, ScanProfile, ScanRow } from "@/lib/types";
import { actorLabel } from "@/features/audit/actor";
import type { AgentKind } from "@/lib/types_ext";
import { capitalize, fmt, plural, scanName } from "./format";

/** What an audit entry needs looked up to be told in words. */
export interface ActivityContext {
  /** A person's name from their address ("you" for the reader); the address when unknown. */
  person: (email: string) => string;
  /** A target's name, or null when it is not known. */
  target: (id: string | null) => string | null;
  project: (id: string | null) => string | null;
  scan: (id: string) => ScanRow | undefined;
}

const str = (v: unknown) => (typeof v === "string" ? v : "");
const num = (v: unknown) => (typeof v === "number" ? v : 0);

/** A note a person typed, cut to a line. */
const short = (s: string, max = 90) => (s.length > max ? `${s.slice(0, max - 1).trimEnd()}…` : s);

const status = (v: unknown) => FINDING_STATUS[str(v) as FindingStatus]?.label.toLowerCase() ?? str(v).replace(/_/g, " ");

/** The page an audit entry is about: the scan, the finding, the target, the
 *  project — what its line links to. */
export function auditLink(e: Pick<AuditEntry, "entity_type" | "entity_id" | "project_id" | "target_id" | "action">): string | null {
  switch (e.entity_type) {
    case "scan":
      return scanPath(e.entity_id);
    case "finding":
      return `/findings/${e.entity_id}`;
    case "target":
      return targetPath(e.project_id ?? "", e.entity_id);
    case "project":
      return `/projects/${e.entity_id}`;
    case "report":
      return "/reports";
    case "ai_proposal":
      return "/admin/ai";
    case "scan_schedule":
      return e.target_id ? `${targetPath(e.project_id ?? "", e.target_id)}?tab=runs` : null;
    default:
      if (e.action.startsWith("killswitch.")) return "/scans";
      if (e.target_id) return targetPath(e.project_id ?? "", e.target_id);
      return e.project_id ? `/projects/${e.project_id}` : null;
  }
}

/** An audit entry as a sentence ("Dana Lead approved the full scan of Shop
 *  web"; "You approved…" for the reader's own), or null for one Home does not
 *  show: sign-ins, settings, tokens and the like are in the audit log, not in
 *  what happened to the work. */
export function describeAudit(e: AuditEntry, ctx: ActivityContext): string | null {
  const said = sentence(e, ctx);
  return said ? capitalize(said) : null;
}

function sentence(e: AuditEntry, ctx: ActivityContext): string | null {
  // An account that is gone has no address any more: still a person's doing.
  const who = e.actor_email ? ctx.person(e.actor_email) : actorLabel(e) || "RiftScope";
  const where = ctx.target(e.target_id);
  const of = where ? ` of ${where}` : "";
  const on = where ? ` on ${where}` : "";
  const d = e.details;
  const scan = e.entity_type === "scan" ? ctx.scan(e.entity_id) : undefined;
  const profile = SCAN_PROFILE[str(d.profile) as ScanProfile]?.label.toLowerCase();
  const run = scan ? scanName(scan) : profile ? `${profile} scan` : "scan";
  // "pentest round 2" names one run: it takes no article.
  const named = !!scan?.round;
  const aRun = named ? run : `${article(run)} ${run}`;
  const theRun = named ? run : `the ${run}`;
  const project = ctx.project(e.project_id);

  switch (e.action) {
    case "scan.plan":
      return `${who} planned ${aRun}${of}`;
    case "scan.approve":
      return `${who} approved ${theRun}${of}`;
    case "scan.reject": {
      const note = str(d.note).trim();
      return `${who} rejected ${theRun}${of}${note ? `: ${short(note)}` : ""}`;
    }
    case "scan.stop":
      return `${who} stopped ${theRun}${of}`;
    case "scan.blocked":
      return `The gate refused a scan${of}`;
    case "scan.executed": {
      const name = capitalize(run) + of;
      const st = str(d.status);
      if (st === "completed") {
        const found = num(d.findings_total);
        const fresh = num(d.findings_new);
        return `${name} finished: ${plural(found, "finding")}${fresh > 0 ? `, ${fmt(fresh)} new` : ""}`;
      }
      if (st === "failed") return `${name} failed${str(d.error) ? `: ${short(str(d.error), 70)}` : ""}`;
      if (st === "killed") return `${name} was halted by the kill switch`;
      if (st === "cancelled") return `${name} was stopped`;
      return null;
    }
    case "finding.manual_create":
      return `${who} recorded “${short(str(d.title), 70)}”${on}`;
    case "finding.update":
      return d.from !== d.to && d.to ? `${who} moved a finding${on} from ${status(d.from)} to ${status(d.to)}` : null;
    case "finding.severity_confirm":
      return `${who} confirmed a finding's rating${on}`;
    case "finding.risk_accept":
      return `${who} accepted the risk of a finding${on}`;
    case "finding.retest_done":
      return d.reproduced ? `A retest${on} found the issue still there` : `A retest${on} found the fix holds`;
    case "ai.approve": {
      const kind = PROPOSAL_KIND[str(d.agent) as AgentKind];
      return kind ? `${who} approved ${article(kind)} ${kind.toLowerCase()} proposal` : `${who} approved an AI proposal`;
    }
    case "ai.reject": {
      const kind = PROPOSAL_KIND[str(d.agent) as AgentKind];
      return kind ? `${who} rejected ${article(kind)} ${kind.toLowerCase()} proposal` : `${who} rejected an AI proposal`;
    }
    case "report.generate": {
      const kind = REPORT_KIND[str(d.kind) as ReportKind]?.label.toLowerCase() ?? "report";
      return `${who} generated ${article(kind)} ${kind}${project ? ` of ${project}` : ""}`;
    }
    case "pentest.start":
      return `${who} started a pentest${of}`;
    case "pentest.close":
      return `${who} closed the pentest${of}`;
    case "project.create":
      return project ? `${who} created ${project}` : null;
    case "project.activate":
      return project ? `${who} activated ${project}` : null;
    case "project.close":
      return project ? `${who} closed ${project}` : null;
    case "project.halt":
      return project ? `${who} halted the testing of ${project}` : null;
    case "project.resume":
      return project ? `${who} lifted the halt on ${project}` : null;
    case "project.authorization_amend":
      return project ? `${who} amended the authorization of ${project}` : null;
    case "project.roe_upload":
      return project ? `${who} uploaded the Rules of Engagement of ${project}` : null;
    case "target.create":
      return where ? `${who} added ${where}` : null;
    case "target.verify.letter_upload":
      return where ? `${who} uploaded a signed letter for ${where}` : null;
    case "target.verify.letter_approve":
      return where ? `${who} approved the signed letter for ${where}` : null;
    case "schedule.approve": {
      const name = str(d.name);
      return `${who} approved the schedule${name ? ` “${short(name, 60)}”` : ""}${of}`;
    }
    case "killswitch.engage":
      return `${who} halted all scanning`;
    case "killswitch.resume":
      return `${who} resumed scanning`;
    default:
      return null;
  }
}

const article = (word: string) => (/^[aeiou]/i.test(word) ? "an" : "a");

/** A scan as a line of recent activity, for a reader of the scans who cannot
 *  read the audit log: what it did last, and when. `mine`: the reader asked
 *  for it ("Your full scan of…"). */
export function describeScan(s: ScanRow, target: string, mine = false): { text: string; at: string } {
  const name = `${mine ? `Your ${scanName(s)}` : capitalize(scanName(s))} of ${target}`;
  const at = s.finished_at ?? s.started_at ?? s.created_at;
  switch (s.status) {
    case "awaiting_approval":
      return { text: `${name} waits for approval`, at };
    case "approved":
    case "queued":
      return { text: `${name} is queued`, at };
    case "running":
      return { text: `${name} is running`, at };
    case "awaiting_triage":
      return { text: `${name} waits for triage`, at };
    case "completed":
      return {
        text: `${name} finished: ${plural(s.findings_total, "finding")}${s.findings_new > 0 ? `, ${fmt(s.findings_new)} new` : ""}`,
        at,
      };
    case "failed":
      return { text: `${name} failed${s.error ? `: ${short(s.error, 70)}` : ""}`, at };
    case "killed":
      return { text: `${name} was halted by the kill switch`, at };
    case "cancelled":
      return { text: `${name} was stopped`, at };
    case "blocked":
      return { text: `The gate refused ${mine ? "your" : "a"} ${scanName(s)} of ${target}`, at };
    case "rejected":
      return { text: `${name} was rejected`, at };
    default:
      return { text: name, at };
  }
}
