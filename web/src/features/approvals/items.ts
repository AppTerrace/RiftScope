import { capitalize, fmt } from "@/features/home/format";
import { planFacts as factsOfPlan, type PlanChange, type PlanLike } from "@/features/scans/planFacts";
import { errorReasons } from "@/lib/api";
import { PRIORITY, SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import type { Finding, Priority, ScanIntensity, ScanProfile, ScanRow, TargetType } from "@/lib/types";
import type { AgentKind, AiProposal } from "@/lib/types_ext";
import type { LetterReview, ScheduleRow } from "./types";

/** The kinds of decision the inbox holds, in the order its tabs list them. */
export type ApprovalKind = "scan" | "round" | "letter" | "schedule" | "ai";
export const APPROVAL_KINDS: readonly ApprovalKind[] = ["scan", "round", "letter", "schedule", "ai"];

export const KIND_TAB: Record<ApprovalKind, string> = {
  scan: "Scan plans",
  round: "Pentest rounds",
  letter: "Letters",
  schedule: "Schedules",
  ai: "AI proposals",
};

interface ItemBase {
  key: string;
  at: string;
  /** It waits for someone else, and why: shown, never counted as needing this person. */
  waiting?: string;
}

/** One decision waiting for a person: a scan plan (a pentest's round is one
 *  too, once planned), an authorization letter, a schedule, or an AI
 *  proposal (the round designer's included). */
export type ApprovalItem =
  | (ItemBase & { kind: "scan" | "round"; scan: ScanRow })
  | (ItemBase & { kind: "round" | "ai"; proposal: AiProposal })
  | (ItemBase & { kind: "letter"; letter: LetterReview })
  | (ItemBase & { kind: "schedule"; schedule: ScheduleRow });

/** What approving a proposal applies needs, besides ai:approve: the same
 *  permission the change itself takes (api/app/ai/agents, `apply_permission`). */
export const APPLY_PERMISSION: Record<AgentKind, string> = {
  spec: "scans:run",
  planner: "scans:run",
  triage: "findings:triage",
  reporter: "reports:read",
  remediation: "findings:write",
  apk_review: "findings:write",
  compliance: "findings:triage",
  input_tests: "scans:run",
  round_designer: "scans:run",
  design_brief: "scans:run",
};

type Can = (permission: string) => boolean;

/** Whether this person can approve or reject the proposal. */
export function canDecideProposal(p: Pick<AiProposal, "agent">, can: Can): boolean {
  return can("ai:approve") && can("ai:propose") && can(APPLY_PERMISSION[p.agent] ?? "ai:approve");
}

/** The kinds this person decides: plans and schedules with scans:run,
 *  letters with targets:verify, proposals with ai:approve. */
export function decidedKinds(can: Can): ApprovalKind[] {
  const plans = can("scans:run");
  const ai = can("ai:approve") && can("ai:propose");
  return APPROVAL_KINDS.filter((k) =>
    k === "scan" || k === "schedule" ? plans : k === "round" ? plans || ai : k === "letter" ? can("targets:verify") : ai,
  );
}

export interface ApprovalSources {
  scans?: readonly ScanRow[];
  proposals?: readonly AiProposal[];
  letters?: readonly LetterReview[];
  schedules?: readonly ScheduleRow[];
}

export const SECOND_PERSON = "You asked for it: the approval policy needs someone else to approve it.";
export const SECOND_PERSON_SCHEDULE = "You last changed it: the approval policy needs someone else to approve it.";

/** A schedule that runs only once a person approves it: switched on, with no
 *  standing approval that holds. */
export const awaitsApproval = (s: Pick<ScheduleRow, "enabled" | "approval_problem">) => s.enabled && !!s.approval_problem;

/** Every decision this person may take, in the order of the tabs and newest
 *  first within a kind. What waits for someone else — their own plan, when
 *  the approval policy asks for a second person, or a letter they uploaded —
 *  is kept, marked `waiting`, after the rest. */
export function approvalItems(sources: ApprovalSources, can: Can, me: string | null | undefined): ApprovalItem[] {
  const out: ApprovalItem[] = [];
  if (can("scans:run")) {
    for (const s of sources.scans ?? []) {
      if (s.status !== "awaiting_approval") continue;
      const waiting = s.plan.second_approver_required && s.requested_by === me ? SECOND_PERSON : undefined;
      out.push({ kind: s.pentest_id ? "round" : "scan", key: `scan:${s.id}`, at: s.created_at, scan: s, waiting });
    }
    for (const s of sources.schedules ?? []) {
      if (!awaitsApproval(s)) continue;
      const waiting = s.second_approver_required && s.changed_by === me ? SECOND_PERSON_SCHEDULE : undefined;
      out.push({ kind: "schedule", key: `schedule:${s.id}`, at: s.updated_at, schedule: s, waiting });
    }
  }
  if (can("targets:verify")) {
    for (const l of sources.letters ?? []) {
      const waiting = l.can_approve ? undefined : l.cannot_approve_reason || "Another Lead or Admin approves it.";
      out.push({ kind: "letter", key: `letter:${l.project_id}:${l.document_id}`, at: l.uploaded_at, letter: l, waiting });
    }
  }
  for (const p of sources.proposals ?? []) {
    if (p.status !== "pending" || !canDecideProposal(p, can)) continue;
    out.push({
      kind: p.agent === "round_designer" ? "round" : "ai",
      key: `proposal:${p.id}`,
      at: p.created_at,
      proposal: p,
    });
  }
  const rank = (i: ApprovalItem) => (i.waiting ? 100 : 0) + APPROVAL_KINDS.indexOf(i.kind) * 2 + ("proposal" in i ? 1 : 0);
  return out.sort((a, b) => rank(a) - rank(b) || Date.parse(b.at) - Date.parse(a.at));
}

/** How many decisions wait for this person, by kind: what waits for someone else is not counted. */
export function countByKind(items: readonly ApprovalItem[]): Record<ApprovalKind | "all", number> {
  const out = { all: 0, scan: 0, round: 0, letter: 0, schedule: 0, ai: 0 };
  for (const i of items) {
    if (i.waiting) continue;
    out.all += 1;
    out[i.kind] += 1;
  }
  return out;
}

/** "Full · Active". */
export const planShape = (s: Pick<ScanRow, "profile" | "intensity">) =>
  `${SCAN_PROFILE[s.profile].label} · ${SCAN_INTENSITY[s.intensity].label}`;

/* ── What a plan does, in three facts ───────────────────────────────────── */

export interface Fact {
  label: string;
  value: string;
  /** safe: changes nothing; danger: changes the target. */
  tone?: "safe" | "danger";
}

const lowerFirst = (s: string) => s.charAt(0).toLowerCase() + s.slice(1);

function changesFact(changes: readonly PlanChange[]): Fact {
  if (changes.length === 0) return { label: "Changes to the target", value: "None", tone: "safe" };
  const titles = changes.map((c) => c.title);
  const value =
    titles.length <= 2 ? titles.join("; ") : `${titles.slice(0, 2).join("; ")} and ${fmt(titles.length - 2)} more`;
  return { label: "Changes to the target", value, tone: "danger" };
}

/** Sends, Changes to the target, Limits: what a reviewer asks of a plan
 *  before anything else, as its card says them. The facts are the plan's own
 *  summary's (scans/planFacts.ts): one rule for both. */
export function cardFacts(plan: PlanLike, destructive: boolean): Fact[] {
  const f = factsOfPlan(plan, destructive);
  const facts: Fact[] = [
    {
      label: "Sends",
      // Connection attempts mean little without what they go to.
      value: f.range ? `${f.methods} · ${lowerFirst(f.scope)}` : f.methods,
      tone: f.destructive ? "danger" : undefined,
    },
    changesFact(f.changes),
  ];
  if (f.limits.length > 0) facts.push({ label: "Limits", value: f.limits.join(" + ") });
  return facts;
}

/** What a schedule's runs would send: never state-changing (a schedule
 *  cannot be), with a port scan when it asks for one. */
export function scheduleSends(s: Pick<ScheduleRow, "checks" | "options">, type?: TargetType): string {
  const checks =
    type === "network_range"
      ? ["host_discovery", "network_services"]
      : [...(s.checks?.length ? s.checks : ["security_headers"]), ...(s.options?.port_scan ? ["network_services"] : [])];
  return factsOfPlan({ test_classes: checks }, false).methods;
}

/* ── AI proposals ───────────────────────────────────────────────────────── */

/** What a proposal is, as its card's kind line names it. */
export const PROPOSAL_KIND: Record<AgentKind, string> = {
  triage: "Rating",
  remediation: "Fix guidance",
  compliance: "Compliance mapping",
  planner: "Scan plan",
  spec: "Function catalog",
  reporter: "Executive summary",
  apk_review: "App code review",
  input_tests: "Input tests",
  round_designer: "Pentest round",
  design_brief: "Design brief",
};

/** The agent that made it, as people call it. */
export const AGENT_NAME: Record<AgentKind, string> = {
  triage: "Triage agent",
  remediation: "Remediation agent",
  compliance: "Compliance agent",
  planner: "Planner agent",
  spec: "Spec agent",
  reporter: "Reporter agent",
  apk_review: "Code review agent",
  input_tests: "Input-test agent",
  round_designer: "Round designer",
  design_brief: "Design brief",
};

/** Where an approved proposal goes: what approving it does (api/app/ai/agents, `apply`). */
export function whereItGoes(p: Pick<AiProposal, "agent" | "proposed">): string {
  switch (p.agent) {
    case "triage":
      return p.proposed.false_positive
        ? "Approved, the finding is marked a false positive."
        : "Approved, it becomes the finding's rating.";
    case "remediation":
      return "Approved, it becomes the finding's fix note.";
    case "compliance":
      return "Approved, the finding is mapped to these controls.";
    case "planner":
    case "input_tests":
      return "Approved, it becomes a scan plan that waits here for approval.";
    case "spec":
      return "Approved, the catalog's functions are approved or left out as proposed.";
    case "apk_review":
      return "Approved, its findings join the app's findings.";
    case "reporter":
      return "Approved, it is kept as an approved draft; nothing in the project changes.";
    default:
      return "Approved, it is applied as proposed.";
  }
}

/** Proposals about one finding: their card names the finding. */
export const FINDING_AGENTS: ReadonlySet<AgentKind> = new Set(["triage", "remediation", "compliance"]);

/** …and more than one of them. */
const PROPOSAL_KINDS: Record<AgentKind, string> = {
  triage: "ratings",
  remediation: "fix guidance",
  compliance: "compliance mappings",
  planner: "scan plans",
  spec: "function catalogs",
  reporter: "executive summaries",
  apk_review: "app code reviews",
  input_tests: "input tests",
  round_designer: "pentest rounds",
  design_brief: "design briefs",
};

/** "2 ratings, 1 fix guidance". */
export function proposalKinds(proposals: readonly Pick<AiProposal, "agent">[]): string {
  const counts = new Map<AgentKind, number>();
  for (const p of proposals) counts.set(p.agent, (counts.get(p.agent) ?? 0) + 1);
  return [...counts.entries()]
    .map(([agent, n]) => `${fmt(n)} ${n === 1 ? PROPOSAL_KIND[agent].toLowerCase() : PROPOSAL_KINDS[agent]}`)
    .join(", ");
}

/** The text of a proposed value, when it is one. */
export const text = (v: unknown): string => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.map(text).filter(Boolean) : []);

/** What a proposal says in words, for its card: paragraphs, then lists under
 *  a heading. Empty when its facts say all of it. */
export interface ProposalText {
  paragraphs: string[];
  lists: { title: string; items: string[] }[];
}

export function proposalText(p: Pick<AiProposal, "agent" | "proposed" | "summary" | "title">): ProposalText {
  const v = p.proposed;
  const split = (s: string) => s.split(/\n\s*\n/).map((x) => x.trim()).filter(Boolean);
  switch (p.agent) {
    case "reporter":
      return {
        paragraphs: split(text(v.executive_summary) || p.summary),
        lists: [
          { title: "Key risks", items: strings(v.key_risks) },
          { title: "Next steps", items: strings(v.recommended_next_steps) },
        ].filter((l) => l.items.length > 0),
      };
    case "remediation":
      return {
        paragraphs: [
          ...split(text(v.summary) || p.summary),
          ...(text(v.short_term) ? [`Short term: ${text(v.short_term)}`] : []),
          ...(text(v.permanent_fix) ? [`Permanent fix: ${text(v.permanent_fix)}`] : []),
        ],
        lists: [],
      };
    case "triage":
      return { paragraphs: [], lists: [] };
    default:
      return { paragraphs: p.summary && p.summary !== p.title ? split(p.summary) : [], lists: [] };
  }
}

/** A rating that would leave the finding as it is: the same priority, score
 *  and severity it has now. */
export function sameRating(
  p: Pick<AiProposal, "agent" | "proposed">,
  finding: Pick<Finding, "priority" | "cvss4_score" | "severity"> | null | undefined,
): boolean {
  if (p.agent !== "triage" || !finding || p.proposed.false_positive) return false;
  const score = Number(p.proposed.cvss4_score);
  const severity = text(p.proposed.severity);
  return (
    !!finding.priority &&
    finding.priority === text(p.proposed.priority) &&
    Number.isFinite(score) &&
    Math.abs((finding.cvss4_score ?? 0) - score) < 0.05 &&
    (!severity || severity === finding.severity)
  );
}

/** "P3 · CVSS 4.0 5.3": a rating in a line. */
export const ratingWords = (f: Pick<Finding, "priority" | "cvss4_score">) =>
  [f.priority ? PRIORITY[f.priority].label : null, f.cvss4_score ? `CVSS 4.0 ${f.cvss4_score.toFixed(1)}` : null]
    .filter(Boolean)
    .join(" · ");

/** What a proposal would change, as facts for its card. With the finding it
 *  is about, a rating says what it changes from. */
export function proposalFacts(
  p: Pick<AiProposal, "agent" | "proposed" | "title" | "summary">,
  finding?: Pick<Finding, "priority" | "cvss4_score"> | null,
): Fact[] {
  const v = p.proposed;
  switch (p.agent) {
    case "triage": {
      if (v.false_positive) return [{ label: "Proposes", value: "Mark it a false positive" }];
      const to = PRIORITY[text(v.priority) as Priority]?.label ?? text(v.priority).toUpperCase();
      const score = Number(v.cvss4_score);
      const from = (s: string) => (finding ? `${s} → ` : "");
      return [
        {
          label: "Priority",
          value: `${from(finding?.priority ? PRIORITY[finding.priority].label : "none")}${to}`,
        },
        {
          label: "CVSS 4.0",
          value: `${from(finding?.cvss4_score ? finding.cvss4_score.toFixed(1) : "not rated")}${
            Number.isFinite(score) ? score.toFixed(1) : "—"
          } ${capitalize(text(v.severity))}`.trim(),
        },
      ];
    }
    case "remediation":
    case "reporter":
      // Its text says it, on the card.
      return [];
    case "planner": {
      const profile = SCAN_PROFILE[text(v.profile) as ScanProfile]?.label;
      const intensity = SCAN_INTENSITY[text(v.intensity) as ScanIntensity]?.label;
      return [{ label: "Proposes", value: profile && intensity ? `${profile} · ${intensity} scan plan` : p.title }];
    }
    case "input_tests": {
      const posts = typeof v.post_forms === "number" ? v.post_forms : 0;
      return [
        { label: "Proposes", value: p.title.replace(/^Input tests — /, "") },
        ...(posts > 0 && v.post_forms_authorized
          ? [{ label: "Sends", value: `${fmt(posts)} form${posts === 1 ? "" : "s"} by POST`, tone: "danger" as const }]
          : []),
      ];
    }
    default:
      return [{ label: "Proposes", value: p.title }];
  }
}

/** What a refusal said, with the reasons the gate gave for it: "target is
 *  not actionable" alone does not say what to put right. */
export function failure(e: unknown): string {
  const message = e instanceof Error ? e.message : String(e);
  const reasons = errorReasons(e).filter((r) => r !== message);
  return reasons.length ? `${message}: ${reasons.join("; ")}.` : message;
}
