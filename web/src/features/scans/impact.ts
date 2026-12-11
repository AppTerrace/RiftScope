/* Impact classes: what a request can do to a target. Every check declares
   one (api/app/scanning/impact.py), a plan lists the classes it carries
   (`plan.impact`), and each stage of a run says what was sent under each
   (`stage.sent`). This file has the words for them and the sums. */

import type { ScanStage } from "@/lib/types_scans";

/** Least first, as the server lists them. */
export const IMPACT_ORDER = ["reads", "signs_in", "probes", "changes_state", "destructive"] as const;
export type Impact = (typeof IMPACT_ORDER)[number];

export const IMPACT_LABEL: Record<Impact, string> = {
  reads: "Reads",
  signs_in: "Signs in",
  probes: "Probes with input",
  changes_state: "Changes state",
  destructive: "Destructive",
};

/** What a request of each class is, in a sentence: for the tips. */
export const IMPACT_MEANS: Record<Impact, string> = {
  reads: "Requests a visitor's browser could send: addresses the site links or publishes. Nothing made to break anything.",
  signs_in: "Signing the test accounts in and out. The one kind of request that changes state without the destructive authorization.",
  probes: "Requests that read, carrying input made to provoke: an injection string, a forged header, a guessed path.",
  changes_state: "The target's own functions that write, used as built: a form sent, an object changed. What they make stays.",
  destructive: "Requests made to break in or break: attack payloads, guessed passwords, uploaded files, commands.",
};

/** The classes that need both keys of the destructive authorization. */
export const WRITES: ReadonlySet<Impact> = new Set<Impact>(["changes_state", "destructive"]);

const isImpact = (name: string): name is Impact => (IMPACT_ORDER as readonly string[]).includes(name);

/** The classes a plan carries, least first; empty for a plan made before
 *  plans listed them. */
export function planImpact(plan: { impact?: readonly string[] } | null | undefined): Impact[] {
  const listed = new Set(plan?.impact ?? []);
  return IMPACT_ORDER.filter((name) => listed.has(name));
}

/** What a run sent under each class, summed over its stages, least first;
 *  empty for a run from before stages recorded it. */
export function sentByImpact(stages: readonly ScanStage[] | null | undefined): { impact: Impact; sent: number }[] {
  const sums = new Map<Impact, number>();
  for (const stage of stages ?? []) {
    for (const [name, n] of Object.entries(stage.sent ?? {})) {
      if (isImpact(name) && typeof n === "number") sums.set(name, (sums.get(name) ?? 0) + n);
    }
  }
  return IMPACT_ORDER.filter((name) => (sums.get(name) ?? 0) > 0).map((name) => ({ impact: name, sent: sums.get(name)! }));
}
