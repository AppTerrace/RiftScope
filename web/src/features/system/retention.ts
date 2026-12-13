import type { RetentionPeriods } from "@/lib/types";

export type Kind = keyof RetentionPeriods;

export const MAX_DAYS = 36_500;

/** The four classes, in the order they are shown, with what each holds. */
export const CLASSES: { key: Kind; label: string; from: string; tip: string }[] = [
  {
    key: "proof",
    label: "Proof of findings",
    from: "after the project is closed",
    tip: "The requests and answers kept as a finding's proof, its screenshots and the files attached to it. The finding itself stays, without them.",
  },
  {
    key: "report",
    label: "Reports",
    from: "after the project is closed",
    tip: "Every stored report of the project, in every version and format. A report that was downloaded or sent is a copy this does not reach.",
  },
  {
    key: "finding",
    label: "Findings",
    from: "after the project is closed",
    tip: "The project's findings with everything recorded under them: proof, notes, retests, links to an issue tracker. The project, its targets, its scans and its authorization record stay.",
  },
  {
    key: "ai_log",
    label: "AI logs",
    from: "after they were written",
    tip: "What the AI layer was asked and what it answered: its decisions and steps during scans, and the conversations people had with it. Counted from the day each was written, in open projects too.",
  },
];

const KIND_LABEL: Record<string, [string, string]> = {
  exchanges: ["kept request", "kept requests"],
  screenshots: ["screenshot", "screenshots"],
  attachments: ["attached file", "attached files"],
  reports: ["report", "reports"],
  findings: ["finding", "findings"],
  decisions: ["AI decision", "AI decisions"],
  steps: ["AI step", "AI steps"],
  conversations: ["AI conversation", "AI conversations"],
};

/** {exchanges: 2, screenshots: 0} as "2 kept requests", or "Nothing". */
export function dueText(counts: Record<string, number> | undefined): string {
  const parts = Object.entries(counts ?? {})
    .filter(([, n]) => n > 0)
    .map(([kind, n]) => {
      const [one, many] = KIND_LABEL[kind] ?? [kind, kind];
      return `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
    });
  return parts.length ? parts.join(", ") : "Nothing";
}
