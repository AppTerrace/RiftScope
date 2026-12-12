import type { FindingEpss, FindingEpssNow } from "@/lib/types";

/** A probability as a percentage, never rounded up: 0.99999 is "99.9%", not
 *  "100.0%"; a small one keeps its digits ("0.043%"). As the reports write it. */
export function epssPercent(value: number): string {
  const pct = value * 100;
  const digits = pct >= 10 ? 1 : pct >= 1 ? 2 : 3;
  const factor = 10 ** digits;
  return `${(Math.floor(pct * factor + 1e-9) / factor).toFixed(digits)}%`;
}

/** The percentile on a scale of 100, one decimal, never rounded up. */
export function epssPercentile(value: number): string {
  return (Math.floor(value * 1000 + 1e-9) / 10).toFixed(1);
}

/** What the EPSS row says, in words: a score, or that none is known. */
export function epssSummary(epss: FindingEpss): string {
  if (!epss.known || epss.score === null) return "Not known";
  const pct = epss.percentile === null ? "" : ` · percentile ${epssPercentile(epss.percentile)}`;
  return `${epssPercent(epss.score)}${pct}`;
}

/** What the feed in use says today, in the same words. */
export function epssNowSummary(now: FindingEpssNow): string {
  return `${epssPercent(now.score)} · percentile ${epssPercentile(now.percentile)}`;
}
