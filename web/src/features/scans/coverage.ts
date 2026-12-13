import type { Scan } from "@/lib/types";

/** Who may open what a run said of itself in its own words (an engine's
 *  error, a browser that did not start): whoever runs the installation. */
export const RUN_DETAILS_PERMISSION = "system:manage";

/** What a run recorded of one check (Scan.engines, by test class). */
export type CoverageEntry = Scan["engines"][string];

/** How a check ended, as the page says it: one word, beside its numbers. */
export type CheckState = "done" | "partial" | "incomplete" | "stopped" | "failed" | "unavailable" | "not_run";

export const CHECK_STATE: Record<CheckState, string> = {
  done: "Done",
  partial: "Partial",
  incomplete: "Incomplete",
  stopped: "Stopped",
  failed: "Failed",
  unavailable: "Not available",
  not_run: "Not run",
};

/** The checks a run's coverage lists, in the order they ran: the crawl (when
 *  the plan had one), the plan's checks, then the destructive classes that ran. */
export function coverageRows(scan: Pick<Scan, "engines" | "plan">): { tc: string; c: CoverageEntry | undefined }[] {
  return [
    ...(scan.engines.crawl ? ["crawl"] : []),
    ...(scan.plan.test_classes ?? []),
    ...(scan.plan.destructive_classes ?? []).filter((dc) => scan.engines[dc]),
  ].map((tc) => ({ tc, c: scan.engines[tc] }));
}

/** A check's state, from the flags the run set on it. Its own account of what
 *  happened (`detail`) is read only for how a check that did not finish
 *  stopped: the run opens it with "not run" or "stopped". */
export function checkState(c: CoverageEntry | undefined): CheckState {
  if (!c) return "not_run";
  if (!c.available) return "unavailable";
  if (c.failed) return "failed";
  // A time limit reached with findings kept is a partial result, not a failure.
  if (c.partial) return "partial";
  if (c.complete === false) {
    if (/^not run\b/i.test(c.detail)) return "not_run";
    if (/^stopped\b/i.test(c.detail)) return "stopped";
    return "incomplete";
  }
  return "done";
}

/** How many checks there were and how each kind ended: "17 checks · 15 done · 2 incomplete". */
export function summarizeCoverage(states: readonly CheckState[]) {
  const count = (s: CheckState) => states.filter((x) => x === s).length;
  const others = (Object.keys(CHECK_STATE) as CheckState[])
    .filter((s) => s !== "done")
    .map((s) => ({ state: s, n: count(s) }))
    .filter((x) => x.n > 0);
  return { total: states.length, done: count("done"), others };
}

/** Everything the run said of a check in its own words: an engine's error, a
 *  browser that did not start, what was left out or refused. Not shown on the
 *  page; see RunDetails for who may open it. */
export function coverageNotes(c: CoverageEntry | undefined): string[] {
  if (!c) return [];
  const notes: string[] = [];
  if (c.detail) notes.push(c.detail);
  else if (!c.available) notes.push("The engine was not available.");
  if ((c.refused ?? 0) > 0) {
    notes.push(
      `${c.refused!.toLocaleString()} out-of-scope connection${c.refused === 1 ? "" : "s"} blocked by the scope proxy` +
        (c.refused_example ? ` (${c.refused_example})` : ""),
    );
  }
  if (c.confined) {
    notes.push("Started in a network of its own: its only way out was the scope proxy.");
  }
  if (c.said) notes.push(c.said);
  if (c.held_back) notes.push(c.held_back);
  if (c.noted && c.noted.length > 0) notes.push(`Noted, not filed as findings: ${c.noted.join("; ")}`);
  return notes;
}
