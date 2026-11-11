import type { Report } from "@/lib/types";

/** What a narrowed report covers, in a few words: the one hostname, or how
 *  many targets. `null` for a whole-project report. */
export function reportScope(report: Pick<Report, "targets">): string | null {
  const targets = report.targets;
  if (targets.length === 0) return null;
  return targets.length === 1 ? targets[0]!.hostname : `${targets.length} targets`;
}

/** Whether a report can be the base of a delta for these targets (`null` = the
 *  whole project): it must have covered every one of them. */
export function coversTargets(report: Pick<Report, "targets">, targetIds: string[] | null): boolean {
  if (report.targets.length === 0) return true;
  if (targetIds === null) return false;
  return targetIds.every((id) => report.targets.some((t) => t.id === id));
}
