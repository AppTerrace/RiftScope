import { capitalize, fmt } from "@/features/home/format";
import { errorReasons } from "@/lib/api";
import { PRIORITY, SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import type { Finding, Priority, ScanIntensity, ScanPlan, ScanProfile, ScanRow } from "@/lib/types";
import type { AgentKind, AiProposal } from "@/lib/types_ext";

/** The kinds of decision the inbox holds, in the order its tabs list them. */
export type ApprovalKind = "scan" | "round" | "ai";
export const APPROVAL_KINDS: readonly ApprovalKind[] = ["scan", "round", "ai"];

export const KIND_TAB: Record<ApprovalKind, string> = {
  scan: "Scan plans",
  round: "Pentest rounds",
  ai: "AI proposals",
};

/** One decision waiting for a person: a scan plan (a pentest's round is one
 *  too, once planned), or an AI proposal (the round designer's included). */
export type ApprovalItem =
  | { kind: "scan" | "round"; key: string; at: string; scan: ScanRow; proposal?: undefined }
  | { kind: "round" | "ai"; key: string; at: string; proposal: AiProposal; scan?: undefined };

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
};

type Can = (permission: string) => boolean;

/** Whether this person can accept or reject the proposal. */
export function canDecideProposal(p: Pick<AiProposal, "agent">, can: Can): boolean {
  return can("ai:approve") && can("ai:propose") && can(APPLY_PERMISSION[p.agent] ?? "ai:approve");
}

/** Every decision this person may take, scan plans first, newest first within
 *  a kind. Plans take scans:run; proposals take ai:approve and the permission
 *  of the change they make. */
export function approvalItems(
  scans: readonly ScanRow[] | undefined,
  proposals: readonly AiProposal[] | undefined,
  can: Can,
): ApprovalItem[] {
  const out: ApprovalItem[] = [];
  if (can("scans:run")) {
    for (const s of scans ?? []) {
      if (s.status !== "awaiting_approval") continue;
      out.push({ kind: s.pentest_id ? "round" : "scan", key: `scan:${s.id}`, at: s.created_at, scan: s });
    }
  }
  for (const p of proposals ?? []) {
    if (p.status !== "pending" || !canDecideProposal(p, can)) continue;
    out.push({
      kind: p.agent === "round_designer" ? "round" : "ai",
      key: `proposal:${p.id}`,
      at: p.created_at,
      proposal: p,
    });
  }
  const rank = (i: ApprovalItem) => APPROVAL_KINDS.indexOf(i.kind) * 2 + (i.scan ? 0 : 1);
  return out.sort((a, b) => rank(a) - rank(b) || Date.parse(b.at) - Date.parse(a.at));
}

export function countByKind(items: readonly ApprovalItem[]): Record<ApprovalKind | "all", number> {
  const out = { all: items.length, scan: 0, round: 0, ai: 0 };
  for (const i of items) out[i.kind] += 1;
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

/** What each state-changing class leaves on the target, in a few words. The
 *  plan's own notes say it in full (Review). */
const CHANGES: Record<string, string> = {
  active_sql_injection: "forms sent again and again (SQL injection)",
  command_injection: "forms sent again and again (command injection)",
  brute_force: "wrong sign-ins: an account may lock",
  file_upload_abuse: "small test files left behind",
  api_access_control: "objects changed as other accounts, then restored",
  api_input_validation: "API writes with values it should refuse",
  business_flow: "what the flow makes is made and stays",
};

const NETWORK = new Set(["host_discovery", "network_services"]);

const minutes = (seconds: number | undefined) => Math.max(1, Math.round((seconds ?? 0) / 60));

/** Sends, Changes to the target, Limits: what a reviewer asks of a plan
 *  before anything else. */
export function planFacts(plan: Partial<ScanPlan>, destructive: boolean): Fact[] {
  const checks = plan.test_classes ?? [];
  const network = checks.some((c) => NETWORK.has(c));
  const rangeOnly = checks.length > 0 && checks.every((c) => NETWORK.has(c));

  const sends: Fact = destructive
    ? { label: "Sends", value: "State-changing requests too", tone: "danger" }
    : {
        label: "Sends",
        value: rangeOnly ? "TCP connections only" : network ? "GET, HEAD, OPTIONS + TCP connections" : "GET, HEAD, OPTIONS",
      };

  let changes: Fact = { label: "Changes to the target", value: "None", tone: "safe" };
  if (destructive) {
    const named = [
      ...(plan.destructive_classes ?? []).map((c) => CHANGES[c] ?? c.replace(/_/g, " ")),
      ...(plan.zap_active ? ["ZAP attacks"] : []),
      ...((plan.input_tests?.forms ?? []).some((f) => f.method === "POST") ? ["forms submitted by POST"] : []),
    ];
    const value =
      named.length === 0
        ? "Yes, see the plan"
        : named.length <= 2
          ? named.join("; ")
          : `${named.slice(0, 2).join("; ")} and ${named.length - 2} more`;
    changes = { label: "Changes to the target", value: value.charAt(0).toUpperCase() + value.slice(1), tone: "danger" };
  }

  const limits: string[] = [];
  const unit = rangeOnly ? "connection attempts" : "requests";
  if (plan.max_requests) limits.push(`${fmt(plan.max_requests)} ${unit}`);
  else if (plan.estimated_requests) limits.push(`Up to ${fmt(plan.estimated_requests)} ${unit}`);
  if (!rangeOnly) {
    if (checks.includes("nuclei")) limits.push(`Nuclei ${minutes(plan.nuclei_timeout_seconds ?? 3600)} min`);
    if (checks.includes("zap")) limits.push(`ZAP ${minutes(plan.zap_timeout_seconds ?? 900)} min`);
  }

  return limits.length > 0 ? [sends, changes, { label: "Limits", value: limits.join(" + ") }] : [sends, changes];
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
};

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
      return [{ label: "Proposes", value: text(v.summary) || text(v.permanent_fix) || p.summary || p.title }];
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
