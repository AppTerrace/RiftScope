/* A developer's Home in numbers: their findings by target, when each target
   is scanned next, and the fixes that were retested lately. */
import type { DecidedScan, RetestedFinding, ScheduleRow } from "@/features/approvals/types";
import type { Severity } from "@/lib/types";
import { weekdayDate } from "./format";

/** A fix is claimed, or its retest is under way: it waits for someone else. */
export const WAITING_FOR_RETEST: ReadonlySet<string> = new Set(["fix_claimed", "retest"]);

export interface TargetFindings {
  targetId: string;
  projectId: string;
  name: string;
  /** Open and assigned to them, by severity. */
  open: Partial<Record<Severity, number>>;
  total: number;
  /** Of those: a fix claimed (or its retest under way), and reopened. */
  claimed: number;
  reopened: number;
}

/** Their findings grouped by target, the target with the most severe first. */
export function findingsByTarget(rows: readonly RetestedFinding[]): TargetFindings[] {
  const out = new Map<string, TargetFindings>();
  for (const f of rows) {
    const t = out.get(f.target_id) ?? {
      targetId: f.target_id,
      projectId: f.project_id,
      name: f.target_label || f.target_hostname,
      open: {},
      total: 0,
      claimed: 0,
      reopened: 0,
    };
    t.open[f.severity] = (t.open[f.severity] ?? 0) + 1;
    t.total += 1;
    if (WAITING_FOR_RETEST.has(f.status)) t.claimed += 1;
    if (f.status === "reopened") t.reopened += 1;
    out.set(f.target_id, t);
  }
  const weight = (t: TargetFindings) =>
    (t.open.critical ?? 0) * 1e9 + (t.open.high ?? 0) * 1e6 + (t.open.medium ?? 0) * 1e3 + (t.open.low ?? 0);
  return [...out.values()].sort((a, b) => weight(b) - weight(a) || a.name.localeCompare(b.name));
}

/** When a target is scanned next, which would check a claimed fix again:
 *  a run under way or waiting its turn, or the next run of an approved
 *  schedule. Null when nothing is planned. */
export function nextRun(
  targetId: string,
  schedules: readonly ScheduleRow[],
  scans: readonly DecidedScan[],
  now: number,
): { label: string; at: string | null; schedule?: ScheduleRow } | null {
  const own = scans.filter((s) => s.target_id === targetId);
  if (own.some((s) => s.status === "running")) return { label: "Running now", at: null };
  if (own.some((s) => s.status === "queued" || s.status === "approved")) return { label: "Queued", at: null };
  const next = schedules
    .filter((s) => s.target_id === targetId && s.enabled && !s.approval_problem && s.next_run_at)
    .filter((s) => Date.parse(s.next_run_at!) > now)
    .sort((a, b) => Date.parse(a.next_run_at!) - Date.parse(b.next_run_at!))[0];
  return next ? { label: weekdayDate(next.next_run_at!, now), at: next.next_run_at, schedule: next } : null;
}

/** "The next scan of Shipment tracking is planned for Thu 28 Nov". */
export function nextRunWords(target: string, next: ReturnType<typeof nextRun>): string | null {
  if (!next) return null;
  if (next.label === "Running now") return `A scan of ${target} is running now`;
  if (next.label === "Queued") return `A scan of ${target} is queued`;
  return `The next scan of ${target} is planned for ${next.label}`;
}

/** How long a retest stays "recent". */
const RECENT_DAYS = 14;

/** The fixes retested lately, newest first: held (closed) or still there. */
export function recentlyRetested(rows: readonly RetestedFinding[], now: number, shown = 5): RetestedFinding[] {
  const seen = new Set<string>();
  return rows
    .filter((f) => {
      if (seen.has(f.id) || !f.last_retest_at || f.retest_reproduced == null) return false;
      seen.add(f.id);
      return now - Date.parse(f.last_retest_at) < RECENT_DAYS * 86400_000;
    })
    .sort((a, b) => Date.parse(b.last_retest_at!) - Date.parse(a.last_retest_at!))
    .slice(0, shown);
}
