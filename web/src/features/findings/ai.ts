/* The AI agents that propose about a finding, as its page shows them: what
   each proposes, in a line, and who may decide. Pure functions, no requests. */
import { PRIORITY } from "@/lib/labels";
import type { Finding, Priority } from "@/lib/types";
import type { AgentKind, AiProposal } from "@/lib/types_ext";
import { scoreRating } from "./lifecycle";

/** The agents whose proposals are about one finding. */
export const FINDING_AGENTS = ["triage", "remediation", "compliance"] as const;
export type FindingAgent = (typeof FINDING_AGENTS)[number];

export const AGENT_NAME: Record<FindingAgent, string> = {
  triage: "Triage agent",
  remediation: "Remediation agent",
  compliance: "Compliance agent",
};

/** What approving a proposal applies takes, besides ai:approve: the same
 *  permission as the change itself (api/app/ai/agents, `apply_permission`). */
const APPLY: Record<FindingAgent, string> = {
  triage: "findings:triage",
  remediation: "findings:write",
  compliance: "findings:triage",
};

export function isFindingAgent(agent: AgentKind): agent is FindingAgent {
  return (FINDING_AGENTS as readonly string[]).includes(agent);
}

/** Whether this person may approve or reject the proposal. */
export function canDecide(p: Pick<AiProposal, "agent">, can: (permission: string) => boolean): boolean {
  return can("ai:approve") && isFindingAgent(p.agent) && can(APPLY[p.agent]);
}

const text = (v: unknown): string => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");

/** "P3 → P1": a value and what the proposal makes it, or the value alone when
 *  it does not change. */
function change(from: string, to: string): string {
  return from && from !== to ? `${from} → ${to}` : to;
}

/** What the proposal would do to the finding, in a line. */
export function proposalLine(
  p: Pick<AiProposal, "agent" | "proposed" | "title" | "summary">,
  f: Pick<Finding, "priority" | "cvss4_score">,
): string {
  const v = p.proposed;
  switch (p.agent) {
    case "triage": {
      if (v.false_positive) return "Mark it a false positive";
      const to = PRIORITY[text(v.priority) as Priority]?.label ?? text(v.priority).toUpperCase();
      const score = Number(v.cvss4_score);
      const was = f.cvss4_score > 0 ? f.cvss4_score.toFixed(1) : "";
      const scored = Number.isFinite(score)
        ? `${change(was, score.toFixed(1))} ${scoreRating(score)}`
        : "";
      return [
        to && `Priority ${change(f.priority ? PRIORITY[f.priority].label : "", to)}`,
        scored && `CVSS 4.0 ${scored}`,
      ]
        .filter(Boolean)
        .join(" · ");
    }
    case "remediation":
      return text(v.summary) || text(v.permanent_fix) || p.summary || p.title;
    default:
      return p.title;
  }
}
