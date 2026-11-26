/* What an AI proposal is about and what it would change, in words, for the
   AI agents page: the object named and linked, and before → after. */
import { FINDING_STATUS, PRIORITY, SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import { scanPath, targetPath } from "@/lib/nav";
import type { FindingStatus, Priority, ScanIntensity, ScanProfile } from "@/lib/types";
import type { AgentKind, NamedProposal, ProposalSubjectNow } from "@/lib/types_ext";

/** The object a proposal is about, as a kind word and where its page is. */
export interface SubjectLink {
  name: string;
  /** "finding · Shipment tracking": the kind, and the target it belongs to. */
  context: string;
  to: string | null;
}

const KIND: Record<string, string> = {
  finding: "finding",
  target: "target",
  project: "project",
  scan: "scan",
  pentest: "pentest",
  spec_document: "function catalog",
  apk_analysis: "app build",
};

export function subjectLink(p: NamedProposal): SubjectLink {
  const name = p.subject_name || p.title;
  const kind = KIND[p.subject_type] ?? p.subject_type.replace(/_/g, " ");
  const target = p.subject_target_name ?? "";
  const onTarget = target ? `${kind} · ${target}` : kind;
  const toTarget = p.subject_target_id ? targetPath("", p.subject_target_id) : null;
  switch (p.subject_type) {
    case "finding":
      return { name, context: onTarget, to: `/findings/${p.subject_id}` };
    case "target":
      return { name, context: p.project_name ? `target · ${p.project_name}` : "target", to: targetPath("", p.subject_id) };
    case "project":
      return { name, context: "project", to: `/projects/${p.subject_id}` };
    case "scan":
      return { name, context: onTarget, to: scanPath(p.subject_id) };
    default:
      // A pentest, a catalog or an app build lives on its target's page.
      return { name, context: onTarget, to: toTarget };
  }
}

const str = (v: unknown): string => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");
/** A proposal's own text, cut to a line and quoted. */
export const quoted = (s: string, max = 80) => `“${s.length > max ? `${s.slice(0, max - 1).trimEnd()}…` : s}”`;
const priority = (v: unknown) => PRIORITY[str(v).toLowerCase() as Priority]?.label ?? (str(v) ? str(v).toUpperCase() : "");
const score = (v: unknown) => (typeof v === "number" && v > 0 ? v.toFixed(1) : typeof v === "string" && v ? Number(v).toFixed(1) : "");
const severity = (v: unknown) => (str(v) ? str(v).charAt(0).toUpperCase() + str(v).slice(1) : "");
const controls = (list: unknown) =>
  (Array.isArray(list) ? list : [])
    .map((c) => (c && typeof c === "object" ? `${str((c as { framework_label?: unknown; framework?: unknown }).framework_label) || str((c as { framework?: unknown }).framework)} ${str((c as { control?: unknown }).control)}`.trim() : ""))
    .filter(Boolean);

/** What the subject held before: now, for a proposal still waiting; when it
 *  was proposed, for one decided (approving changed it since). */
function before(p: NamedProposal): ProposalSubjectNow {
  if (p.status === "pending") return p.subject_now ?? {};
  const was = p.subject_before ?? {};
  return {
    priority: typeof was.priority === "string" ? was.priority : undefined,
    severity: typeof was.severity === "string" ? was.severity : undefined,
    status: typeof was.status === "string" ? was.status : undefined,
    compliance: Array.isArray(was.compliance) ? (was.compliance as ProposalSubjectNow["compliance"]) : undefined,
  };
}

/** What approving would change, as "before → after" where the before is
 *  known, or what it proposes where nothing is replaced. */
export function proposes(p: NamedProposal): string {
  const v = p.proposed;
  const was = before(p);
  switch (p.agent as AgentKind) {
    case "triage": {
      if (v.false_positive) {
        const from = FINDING_STATUS[was.status as FindingStatus]?.label;
        return `${from ? `${from} → ` : ""}False positive`;
      }
      const to = [priority(v.priority), score(v.cvss4_score), severity(v.severity)].filter(Boolean).join(" · ");
      if (p.no_change) return `No change: ${[priority(v.priority), score(v.cvss4_score)].filter(Boolean).join(" · ")}`;
      const from = [
        was.priority !== undefined ? priority(was.priority) || "no priority" : "",
        was.cvss4_score !== undefined ? score(was.cvss4_score) || "not rated" : "",
      ]
        .filter(Boolean)
        .join(" · ");
      return from ? `${from} → ${to}` : to;
    }
    case "remediation": {
      const text = str(v.permanent_fix) || str(v.short_term) || str(v.summary);
      if (p.no_change) return "No change: the fix note says this already";
      const from = p.status === "pending" ? (was.has_fix_note ? "kept, this added under it" : "none") : "";
      return `Fix note: ${from ? `${from} → ` : ""}${text ? quoted(text) : "—"}`;
    }
    case "compliance": {
      const to = controls(v.controls);
      if (to.length === 0) return "No control to map";
      if (p.no_change) return `No change: ${to.join(", ")}`;
      const n = was.compliance?.length ?? 0;
      const from = was.compliance ? (n ? `${n} control${n === 1 ? "" : "s"}` : "none") : "";
      return `Compliance: ${from ? `${from} → ` : ""}${to.join(", ")}`;
    }
    case "reporter": {
      const text = str(v.executive_summary);
      const paragraphs = text ? text.split(/\n\s*\n/).filter((x) => x.trim()).length : 0;
      return `Executive summary · ${paragraphs} paragraph${paragraphs === 1 ? "" : "s"}`;
    }
    case "planner": {
      const profile = SCAN_PROFILE[str(v.profile) as ScanProfile]?.label;
      const intensity = SCAN_INTENSITY[str(v.intensity) as ScanIntensity]?.label;
      return profile && intensity ? `${profile} · ${intensity} scan plan` : p.title;
    }
    case "apk_review": {
      const n = Array.isArray(v.findings) ? v.findings.length : 0;
      return `${n} finding${n === 1 ? "" : "s"} to file`;
    }
    case "input_tests":
      return p.title.replace(/^Input tests — /, "");
    default:
      return p.title;
  }
}

/** A decided proposal: who decided, and the reason a rejection gave. */
export function decision(p: NamedProposal): { who: string; reason: string } {
  const by = p.reviewed_by_name ? ` by ${p.reviewed_by_name}` : "";
  if (p.status === "rejected") {
    const note = p.decision_note.trim();
    return { who: `Rejected${by}`, reason: note ? quoted(note, 120) : "No reason given" };
  }
  return { who: `Approved${by}`, reason: "" };
}
