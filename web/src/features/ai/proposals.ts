/* What an AI proposal is about and what it would change, in words, for the
   AI agents page: the object named and linked, now → proposed, and what
   approving does. */
import { PRIORITY, SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import { scanPath, targetPath } from "@/lib/nav";
import type { Priority, ScanIntensity, ScanProfile } from "@/lib/types";
import type { AgentKind, NamedProposal, ProposalSubjectNow } from "@/lib/types_ext";

/** What a dismissal records: nothing would change, so there is nothing to approve. */
export const NO_CHANGE_NOTE = "No change";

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
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** A proposal's own text, cut to a line and quoted. */
export const quoted = (s: string, max = 80) => `“${s.length > max ? `${s.slice(0, max - 1).trimEnd()}…` : s}”`;
const priority = (v: unknown) => PRIORITY[str(v).toLowerCase() as Priority]?.label ?? (str(v) ? str(v).toUpperCase() : "");
const score = (v: unknown) => (typeof v === "number" && v > 0 ? v.toFixed(1) : typeof v === "string" && v ? Number(v).toFixed(1) : "");
const severity = (v: unknown) => (str(v) ? str(v).charAt(0).toUpperCase() + str(v).slice(1) : "");

/** A framework as a summary names it: the catalog's short name
 *  (api/app/compliance.py), else its label without the instruments. */
const FRAMEWORK_SHORT: Record<string, string> = {
  pci_dss: "PCI DSS",
  iso_27001: "ISO 27001",
  owasp_asvs: "ASVS",
  owasp_asvs_5: "ASVS 5.0",
  owasp_masvs: "MASVS",
  ojk_bank: "OJK",
  bi_payment: "BI",
  uu_pdp: "UU PDP",
  bssn_spbe: "BSSN",
  nist_csf: "NIST CSF",
};

/** A framework's label without the list of instruments a report cites in
 *  brackets: "OJK — commercial banks (POJK …)" reads "OJK — commercial banks". */
export const plainFramework = (label: string) => label.replace(/\s*\(.*\)\s*$/, "");

function frameworkShort(c: unknown): string {
  const o = (c && typeof c === "object" ? c : {}) as { framework?: unknown; framework_label?: unknown };
  return FRAMEWORK_SHORT[str(o.framework)] ?? (plainFramework(str(o.framework_label)) || str(o.framework));
}

/** What the subject held before: now, for a proposal still waiting; when it
 *  was proposed, for one decided (approving changed it since). */
function before(p: NamedProposal): ProposalSubjectNow {
  if (p.status === "pending") return p.subject_now ?? {};
  const was = p.subject_before ?? {};
  return {
    priority: typeof was.priority === "string" ? was.priority : undefined,
    cvss4_score: typeof was.cvss4_score === "number" ? was.cvss4_score : undefined,
    severity: typeof was.severity === "string" ? was.severity : undefined,
    status: typeof was.status === "string" ? was.status : undefined,
    compliance: Array.isArray(was.compliance) ? (was.compliance as ProposalSubjectNow["compliance"]) : undefined,
  };
}

/** What approving would change: the thing, what it holds now where that is
 *  known and replaced, and what it would hold. */
export interface Change {
  what: string;
  /** Now — for a decided proposal, when it was proposed. Null where nothing is replaced or it is not known. */
  from: string | null;
  to: string;
  /** Approving would leave it as it is. */
  same: boolean;
}

function changeOf(p: NamedProposal): Change {
  const v = p.proposed;
  const was = before(p);
  const pending = p.status === "pending";
  const plain = (what: string, to: string): Change => ({ what, from: null, to, same: false });
  switch (p.agent as AgentKind) {
    case "triage": {
      // A model's doubt asks for a second look; it never dismisses a finding.
      if (v.retest_suggested || v.false_positive) {
        return plain("Triage note", "Doubted: check it again");
      }
      if (p.no_change) {
        return { what: "Rating", from: null, to: [priority(v.priority), score(v.cvss4_score)].filter(Boolean).join(" · "), same: true };
      }
      const from = [
        was.priority !== undefined ? priority(was.priority) || "no priority" : "",
        was.cvss4_score !== undefined ? score(was.cvss4_score) || "not rated" : "",
      ]
        .filter(Boolean)
        .join(" · ");
      const to = [priority(v.priority), score(v.cvss4_score), severity(v.severity)].filter(Boolean).join(" · ");
      return { what: "Rating", from: from || null, to, same: false };
    }
    case "remediation": {
      if (p.no_change) return { what: "Fix note", from: null, to: "the fix note says this already", same: true };
      const text = str(v.permanent_fix) || str(v.short_term) || str(v.summary);
      // A note the finding has is kept, and this goes under it.
      const under = pending && !!was.has_fix_note;
      return {
        what: under ? "Added to the fix note" : "Fix note",
        from: pending && !under ? "none" : null,
        to: text ? quoted(text) : "—",
        same: false,
      };
    }
    case "compliance": {
      const controls = list(v.controls);
      if (controls.length === 0) return plain("Compliance mapping", "no control to map");
      const names = [...new Set(controls.map(frameworkShort))].filter(Boolean);
      const to = `${count(controls.length, "control")} · ${names.join(", ")}`;
      if (p.no_change) return { what: "Compliance mapping", from: null, to, same: true };
      const n = was.compliance?.length ?? 0;
      return { what: "Compliance mapping", from: was.compliance ? (n ? count(n, "control") : "none") : null, to, same: false };
    }
    case "reporter": {
      const text = str(v.executive_summary);
      const paragraphs = text ? text.split(/\n\s*\n/).filter((x) => x.trim()).length : 0;
      const risks = list(v.key_risks).length;
      const steps = list(v.recommended_next_steps).length;
      return plain(
        "Executive summary",
        [count(paragraphs, "paragraph"), risks ? count(risks, "key risk") : "", steps ? count(steps, "next step") : ""]
          .filter(Boolean)
          .join(" · "),
      );
    }
    case "planner": {
      const profile = SCAN_PROFILE[str(v.profile) as ScanProfile]?.label;
      const intensity = SCAN_INTENSITY[str(v.intensity) as ScanIntensity]?.label;
      return plain("Scan plan", profile && intensity ? `${profile} · ${intensity}` : p.title);
    }
    case "spec": {
      const rows = list(v.dispositions) as { disposition?: unknown }[];
      if (rows.length === 0) return plain("Function catalog", p.title);
      const approve = rows.filter((d) => d?.disposition === "approve").length;
      return plain(
        "Function catalog",
        [approve ? `${approve} to approve` : "", rows.length - approve ? `${rows.length - approve} to exclude` : ""]
          .filter(Boolean)
          .join(", "),
      );
    }
    case "apk_review": {
      const findings = list(v.findings) as { severity?: unknown }[];
      const by = new Map<string, number>();
      for (const f of findings) by.set(str(f?.severity), (by.get(str(f?.severity)) ?? 0) + 1);
      const order = ["critical", "high", "medium", "low", "info"].filter((s) => by.get(s));
      return plain(
        "Findings to file",
        [count(findings.length, "finding"), order.map((s) => `${by.get(s)} ${s}`).join(", ")].filter(Boolean).join(" · "),
      );
    }
    case "input_tests":
      return plain("Input tests", p.title.replace(/^Input tests — /, ""));
    case "round_designer": {
      const families = list(v.families).map((f) => str((f as { title?: unknown; family?: unknown })?.title) || str((f as { family?: unknown })?.family));
      const round = str(v.round);
      return plain(
        round ? `Pentest round ${round}` : "Pentest round",
        families.length ? families.slice(0, 4).join(", ") + (families.length > 4 ? ` and ${families.length - 4} more` : "") : p.title,
      );
    }
    case "design_brief": {
      const hypotheses = list(v.hypotheses);
      const first = hypotheses.filter((h) => (h as { priority?: unknown })?.priority === 1).length;
      return plain(
        "Design brief",
        [count(hypotheses.length, "hypothesis", "hypotheses"), first ? `${first} to try first` : ""].filter(Boolean).join(" · "),
      );
    }
    default:
      return plain("Proposes", p.title);
  }
}

/** What approving would change. A proposal whose fields say nothing this
 *  can read is named by its title. */
export function change(p: NamedProposal): Change {
  const c = changeOf(p);
  return c.to.trim() ? c : { ...c, from: null, to: p.title };
}

/** What approving would change, in one line: "Rating: P3 · 5.3 → P1 · 8.7 · High". */
export function proposes(p: NamedProposal): string {
  const c = change(p);
  if (c.same) return `No change: ${c.to}`;
  return `${c.what}: ${c.from ? `${c.from} → ` : ""}${c.to}`;
}

/** What approving a waiting proposal does, in a sentence (api/app/ai/agents,
 *  `apply`), and how it works where that needs saying. `nothing`: there is
 *  nothing it could apply, and the API refuses to approve it. */
export function consequence(p: NamedProposal): { text: string; tip?: string; nothing?: boolean } {
  const v = p.proposed;
  switch (p.agent as AgentKind) {
    case "triage":
      return {
        text:
          v.retest_suggested || v.false_positive
            ? "Approving notes the doubt on the finding. Its state and rating stay as they are."
            : "Approving sets the finding's rating.",
      };
    case "remediation":
      return {
        text: p.subject_now?.has_fix_note
          ? "Approving adds it under the finding's current fix note."
          : "Approving makes it the finding's fix note.",
      };
    case "compliance":
      return list(v.controls).length
        ? {
            text: "Approving replaces the finding's compliance mapping with these.",
            tip: "Whether a requirement applies depends on the system's scope. A mapping aids judgement; it is not legal advice.",
          }
        : { text: "Nothing to apply: reject it to close it.", nothing: true };
    case "reporter":
      return { text: "Approving keeps it as the project's approved draft; nothing else changes." };
    case "planner":
      return { text: "Approving plans the scan, which waits for a person's approval before anything is sent." };
    case "spec":
      return { text: "Approving approves or excludes each function as listed; one decided since is left as it is." };
    case "apk_review":
      return list(v.findings).length ? { text: "Approving files these findings on the app." } : { text: "There is nothing to file." };
    case "input_tests":
      return {
        text: "Approving plans a scan, which waits for a person's approval before anything is sent.",
        tip: "The engine makes the values it sends from the page's own rules; a proposal's own values are listed above, each checked against the rule it is for.",
      };
    case "round_designer":
      return {
        text: "Approving plans this round as a scan, which waits for a person's approval before anything is sent.",
        tip: "The designer chooses from a fixed list; every address, parameter and value is the engine's own.",
      };
    case "design_brief":
      return {
        text: "Approving makes this the target's brief. Nothing is started or sent.",
        tip: "The round designer is shown an approved brief, and a model that writes requests starts where it points. It names rules, tests and accounts from lists it was given; it writes no address and no value.",
      };
    default:
      return { text: "Approving applies it as proposed." };
  }
}

/** A decided proposal: who decided, and the reason a rejection gave. A
 *  dismissal (nothing would have changed) is said as one. */
export function decision(p: NamedProposal): { who: string; reason: string; dismissed: boolean } {
  const by = p.reviewed_by_name ? ` by ${p.reviewed_by_name}` : "";
  if (p.status === "rejected") {
    const note = p.decision_note.trim();
    if (note === NO_CHANGE_NOTE) return { who: `Dismissed${by}`, reason: "", dismissed: true };
    return { who: `Rejected${by}`, reason: note ? quoted(note, 120) : "No reason given", dismissed: false };
  }
  return { who: `Approved${by}`, reason: "", dismissed: false };
}
