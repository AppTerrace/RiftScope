/* Open findings by severity, in words and in colour, for the bars and lists
   of the target and project pages (SeverityBar.tsx). */
import type { Severity } from "@/lib/types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export type SeverityCountMap = Record<Severity, number>;

/** The colour of a severity: its bar segment, and its word in a list of counts. */
export function severityColor(s: Severity): string {
  return `var(--sev-${s})`;
}

export const total = (counts: SeverityCountMap) => SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0);

/** "1 critical, 4 high, 7 medium": each severity that has any, worst first.
 *  `limit` keeps the worst few (a table cell); the rest are in the full words. */
export function severityWords(counts: SeverityCountMap, limit = SEVERITIES.length): string {
  return SEVERITIES.filter((s) => (counts[s] ?? 0) > 0)
    .slice(0, limit)
    .map((s) => `${counts[s].toLocaleString()} ${s}`)
    .join(", ");
}
