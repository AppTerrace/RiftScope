import type { Scan } from "@/lib/types";

/** Who may open what a run said of itself in its own words (an engine's
 *  error, a browser that did not start): whoever runs the installation. */
export const RUN_DETAILS_PERMISSION = "system:manage";

/** What a run recorded of one check (Scan.engines, by test class). */
export type CoverageEntry = Scan["engines"][string];

/** How a check ended, as the page says it: one word, beside its numbers. */
export type CheckState = "done" | "partial" | "incomplete" | "stopped" | "failed" | "unavailable" | "not_run" | "unknown";

export const CHECK_STATE: Record<CheckState, string> = {
  done: "Done",
  partial: "Partial",
  incomplete: "Incomplete",
  stopped: "Stopped",
  failed: "Failed",
  unavailable: "Not available",
  not_run: "Not run",
  unknown: "Unknown",
};

/** Match the saved-result summary on the server. A planned check counts
 *  once, even when its result is absent. Include older result-only keys. */
export function coverageRows(scan: Pick<Scan, "engines" | "plan"> & Partial<Pick<Scan, "test_classes">>) {
  const entries = scan.engines && typeof scan.engines === "object" && !Array.isArray(scan.engines) ? scan.engines : {};
  const names = new Set<string>();
  if (scan.plan?.crawl === true || Object.hasOwn(entries, "crawl")) names.add("crawl");
  for (const source of [scan.plan?.test_classes, scan.plan?.destructive_classes, scan.test_classes, Object.keys(entries)]) {
    if (!Array.isArray(source)) continue;
    for (const name of source) {
      if (typeof name === "string" && name.trim()) names.add(name);
    }
  }
  if (scan.plan?.model_requests === true) names.add("model_requests");
  return Array.from(names, (tc) => ({ tc, c: Object.hasOwn(entries, tc) ? entries[tc] : undefined }));
}

/** Preserve explicit negative outcomes on older records. Availability alone
 *  tells us nothing about whether a check finished. */
export function checkState(c: CoverageEntry | undefined): CheckState {
  if (c === undefined) return "not_run";
  if (!c || typeof c !== "object" || Array.isArray(c)) return "unknown";
  for (const key of ["available", "failed", "partial", "complete"] as const) {
    if (Object.hasOwn(c, key) && typeof c[key] !== "boolean") return "unknown";
  }
  if (c.available === false) return "unavailable";
  if (c.failed) return "failed";
  if (c.partial) return "partial";
  if (c.complete === false) {
    const detail = typeof c.detail === "string" ? c.detail.trimStart() : "";
    if (/^not run\b/i.test(detail)) return "not_run";
    if (/^stopped\b/i.test(detail)) return "stopped";
    return "incomplete";
  }
  return c.available && c.complete ? "done" : "unknown";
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

/** Saved checks are evidence of completion only when each has an explicit
 *  successful result. A run still in progress has no final counts. */
export function savedCoverage(scan: Scan) {
  const terminal = ["completed", "failed", "cancelled", "killed", "blocked", "rejected"].includes(scan.status);
  const rows = terminal ? coverageRows(scan).map((row) => ({ ...row, state: checkState(row.c) })) : [];
  const counts = summarizeCoverage(rows.map((row) => row.state));
  const partial = scan.status === "completed"
    && (!!scan.partial_reason?.trim() || counts.total === 0 || counts.done !== counts.total);
  return { ...counts, rows, partial };
}

export type SavedCoverage = ReturnType<typeof savedCoverage>;

/** Lists only need the distinction between complete and partial results. */
export function partialResults(scan: Scan): boolean {
  return scan.status === "completed" && savedCoverage(scan).partial;
}

/** Everything the run said of a check in its own words: an engine's error, a
 *  browser that did not start, what was left out or refused. Not shown on the
 *  page; see RunDetails for who may open it. */
export function coverageNotes(c: CoverageEntry | undefined): string[] {
  if (!c) return [];
  const notes: string[] = [];
  if (typeof c.detail === "string" && c.detail) notes.push(c.detail);
  else if (c.available === false) notes.push("The engine was not available.");
  if ((c.refused ?? 0) > 0) {
    notes.push(
      `${c.refused!.toLocaleString()} out-of-scope connection${c.refused === 1 ? "" : "s"} blocked by the scope proxy` +
        (c.refused_example ? ` (${c.refused_example})` : ""),
    );
  }
  if (c.confined) {
    notes.push("Started in a network of its own: its only way out was the scope proxy.");
  }
  if (typeof c.said === "string" && c.said) notes.push(c.said);
  if (typeof c.held_back === "string" && c.held_back) notes.push(c.held_back);
  if (Array.isArray(c.noted) && c.noted.length > 0) notes.push(`Noted, not filed as findings: ${c.noted.join("; ")}`);
  return notes;
}
