/* What a target's Overview says, read off the rows the page already loads:
   its findings (GET /targets/{id}/findings), its scans (GET
   /targets/{id}/scans) and its pentests. Nothing here asks the API. */
import { formatDuration } from "@/lib/format";
import { FINDING_STATUS, SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS, UNRESOLVED_STATUSES } from "@/lib/labels";
import type { FindingRow, RunRef, ScanRow, Severity } from "@/lib/types";
import type { Pentest, PentestRound, TargetLastRun } from "@/lib/types_ext";

/** The tabs of a target's page. */
export type TargetTab = "overview" | "findings" | "runs" | "coverage" | "settings" | "activity";

/** Each tab's name, for the tabs and for the picker that stands in for them on a phone. */
export const TAB_LABEL: Record<TargetTab, string> = {
  overview: "Overview",
  findings: "Findings",
  runs: "Runs",
  coverage: "Coverage",
  settings: "Settings",
  activity: "Activity",
};

/** Still needs work: the statuses the project's "open findings" count too. */
export const isOpen = (f: Pick<FindingRow, "status">) => UNRESOLVED_STATUSES.includes(f.status);

export function severityCounts(rows: readonly Pick<FindingRow, "severity">[]): Record<Severity, number> {
  const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of rows) out[f.severity] += 1;
  return out;
}

/** "1 finding", "14 findings". */
export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const PRIORITY_RANK: Record<string, number> = { p1: 0, p2: 1, p3: 2, p4: 3 };

/** Most urgent first, as the API orders a target's findings: priority, then
 *  severity, then score. */
export function byUrgency(a: FindingRow, b: FindingRow): number {
  return (
    (PRIORITY_RANK[a.priority ?? ""] ?? 9) - (PRIORITY_RANK[b.priority ?? ""] ?? 9) ||
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    (b.cvss4_score || b.cvss_score) - (a.cvss4_score || a.cvss_score)
  );
}

/* ── Runs ─────────────────────────────────────────────────────────────── */

const ended = (s: Pick<ScanRow, "finished_at" | "created_at">) => Date.parse(s.finished_at ?? s.created_at);

/** The newest run that completed: what each finding's `latest_run` speaks of
 *  (the Findings panel reads it the same way). */
export function latestCompleted(scans: readonly ScanRow[]): ScanRow | null {
  return scans
    .filter((s) => s.status === "completed")
    .reduce<ScanRow | null>((a, s) => (a === null || ended(s) > ended(a) ? s : a), null);
}

/** The newest completed scan of the target as a whole — not a round of a
 *  pentest. */
export function latestScan(scans: readonly ScanRow[]): ScanRow | null {
  return latestCompleted(scans.filter((s) => !s.pentest_id));
}

/** "Full scan", "Quick scan": a scan by its profile. */
export const scanNoun = (s: Pick<ScanRow, "profile">) => (s.profile === "full" ? "full scan" : "scan");

/** "Pentest round 2", "Full scan": a run by its kind. */
export function runTitle(s: Pick<ScanRow, "pentest_id" | "round" | "profile">): string {
  return s.pentest_id ? `Pentest round ${s.round ?? "?"}` : `${SCAN_PROFILE[s.profile].label} scan`;
}

/** "Full · Active". */
export const recipe = (s: Pick<RunRef, "profile" | "intensity">) =>
  `${SCAN_PROFILE[s.profile].label} · ${SCAN_INTENSITY[s.intensity].label}`;

/** How long a run took, start to finish; null for one that never started. */
export function took(s: Pick<ScanRow, "started_at" | "finished_at">): number | null {
  if (!s.started_at || !s.finished_at) return null;
  return Math.max(0, Date.parse(s.finished_at) - Date.parse(s.started_at));
}

/** What a run was: "Pentest round 2 · Full · Active", with what it found once it completed. */
export function runWhat(s: ScanRow): string {
  const what = s.pentest_id ? `Pentest round ${s.round ?? "?"} · ${recipe(s)}` : recipe(s);
  return s.status === "completed" ? `${what} · ${plural(s.findings_total, "finding")}` : what;
}

/** One line on how a run went: for a failed run its error. */
export function runNote(s: ScanRow): string {
  switch (s.status) {
    case "awaiting_approval":
      return "Nothing sent yet";
    case "approved":
      return "Approved, starting";
    case "queued":
      return s.queue_position ? `Number ${s.queue_position} in line` : "Waiting for a free slot";
    case "running":
      return "Running now";
    case "awaiting_triage":
      return "Finished: its findings wait for triage";
    case "failed":
      return s.error || "It did not finish";
    case "killed":
      return s.error || "Halted by the kill switch";
    case "blocked":
      return s.blocked_reasons.filter(Boolean).join("; ") || "Refused by the authorization check";
    case "rejected":
      return s.decision_note || "Its plan was rejected; nothing was sent";
    case "cancelled": {
      const ms = took(s);
      return ms ? `Stopped after ${formatDuration(ms)}` : "Stopped before it started";
    }
    case "completed": {
      const parts = [];
      if (s.findings_new > 0) parts.push(`${s.findings_new.toLocaleString()} new`);
      if (s.findings_reopened > 0) parts.push(`${s.findings_reopened.toLocaleString()} reopened`);
      const gone = s.summary?.counts.no_longer_observed ?? 0;
      if (gone > 0) parts.push(`${gone.toLocaleString()} no longer seen`);
      if (s.partial_reason) parts.push(`incomplete: ${s.partial_reason}`);
      return parts.length > 0 ? parts.join(" · ") : "Nothing new";
    }
  }
}

/** The one action a run's line offers; each opens the run. A plan is
 *  reviewed by someone who may approve it (`canRun`); others open it. */
export function runAction(s: Pick<ScanRow, "status">, canRun = true): string {
  if (s.status === "awaiting_approval") return canRun ? "Review plan" : "Open";
  if (s.status === "failed" || s.status === "killed") return "Why it failed";
  if (s.status === "blocked") return "Why it was refused";
  return "Open";
}

/* ── Findings against the runs ────────────────────────────────────────── */

/** What the latest scan changed, as the findings stand now. `gone` is null
 *  when it cannot be told: a later run (a pentest round) is what each
 *  finding's `latest_run` speaks of, and the scan kept no summary. */
export interface SinceScan {
  scan: ScanRow;
  fresh: FindingRow[];
  reopened: FindingRow[];
  gone: number | null;
}

export function sinceLatestScan(rows: readonly FindingRow[], scans: readonly ScanRow[]): SinceScan | null {
  const scan = latestScan(scans);
  if (!scan) return null;
  const open = rows.filter(isOpen);
  const newest = latestCompleted(scans);
  return {
    scan,
    fresh: open.filter((f) => f.found_by?.scan_id === scan.id),
    reopened: open.filter((f) => f.status === "reopened" && f.last_seen_by?.scan_id === scan.id),
    gone:
      newest?.id === scan.id
        ? open.filter((f) => f.latest_run === "no_longer_observed").length
        : (scan.summary?.counts.no_longer_observed ?? null),
  };
}

/** Open findings that wait on a person: to be triaged, a claimed fix to be
 *  retested, a fix to be made by whoever they are assigned to. */
export function waitingOn(rows: readonly FindingRow[]) {
  const open = rows.filter(isOpen);
  const assigned = open.filter((f) => f.status === "assigned" || f.status === "in_progress");
  return {
    triage: open.filter((f) => f.status === "open" || f.status === "reopened"),
    retest: open.filter((f) => f.status === "fix_claimed"),
    assigned,
    assignees: [...new Set(assigned.map((f) => f.assignee_name ?? "").filter(Boolean))],
  };
}

/** How the open findings stand with the latest run: reported by it, not
 *  re-tested by it (its checks did not cover them), no longer seen by it — or
 *  added by hand. */
export function openByLatestRun(rows: readonly FindingRow[]) {
  const open = rows.filter(isOpen);
  return {
    // A finding added by hand counts as reported by every run; it is said apart.
    manual: open.filter((f) => f.is_manual).length,
    reported: open.filter((f) => f.latest_run === "reported" && !f.is_manual).length,
    notChecked: open.filter((f) => f.latest_run === "not_checked").length,
    gone: open.filter((f) => f.latest_run === "no_longer_observed").length,
  };
}

/** "Pentest round 2", "Full scan · Nov 24", "Manual": the run that first
 *  reported a finding. */
export function foundBy(f: FindingRow): string {
  if (f.is_manual) return "Manual";
  if (f.engine === "apk") return "App analysis";
  const ref = f.found_by;
  if (!ref) return "A scan";
  if (ref.pentest_id) return `Pentest round ${ref.round ?? "?"}`;
  const noun = `${SCAN_PROFILE[ref.profile].label} scan`;
  return ref.finished_at ? `${noun} · ${shortDate(ref.finished_at)}` : noun;
}

/** What has happened to a finding since: not re-tested, seen again, no longer seen. */
export function foundByNote(f: FindingRow, latest: Pick<ScanRow, "finished_at"> | null): string | null {
  if (f.is_manual || f.engine === "apk") return null;
  if (f.latest_run === "not_checked") return "Not re-tested since";
  if (f.latest_run === "no_longer_observed") {
    return latest?.finished_at ? `No longer seen ${shortDate(latest.finished_at)}` : "No longer seen";
  }
  const last = f.last_seen_by;
  if (last && f.found_by && last.scan_id !== f.found_by.scan_id && last.finished_at) {
    return `Seen again ${shortDate(last.finished_at)}`;
  }
  return null;
}

/** A finding's status in words, with who has it where it is assigned. */
export function statusWords(f: FindingRow): string {
  const label = FINDING_STATUS[f.status].label;
  return (f.status === "assigned" || f.status === "in_progress") && f.assignee_name
    ? `${label} · ${f.assignee_name}`
    : label;
}

/* ── A pentest ────────────────────────────────────────────────────────── */

const UNFINISHED = new Set(["awaiting_approval", "approved", "queued", "running"]);

export interface PentestFacts {
  pentest: Pentest;
  /** When its first round started and its last one finished. */
  from: string | null;
  to: string | null;
  /** What its rounds reported between them, each finding once. */
  found: number;
  /** Of its open findings, those the latest scan (after it) did not re-test;
   *  null when no scan has completed since its last round. */
  notRetested: number | null;
  laterScan: ScanRow | null;
  /** A round planned and not ended. */
  waiting: PentestRound | null;
  /** The round that can be planned now, if one can. */
  next: number | null;
  /** The families of tests the next round would hold. */
  suggested: string[];
}

/** The open pentest if there is one, else the newest. */
export function currentPentest(pentests: readonly Pentest[]): Pentest | null {
  return pentests.find((p) => p.status === "open") ?? pentests[0] ?? null;
}

export function pentestFacts(p: Pentest, rows: readonly FindingRow[], scans: readonly ScanRow[]): PentestFacts {
  const rounds = [...p.rounds].sort((a, b) => (a.round ?? 0) - (b.round ?? 0));
  const first = rounds[0];
  const last = rounds[rounds.length - 1];
  const mine = rows.filter((f) => f.found_by?.pentest_id === p.id || f.last_seen_by?.pentest_id === p.id);
  const counted = scans.find((s) => s.pentest_id === p.id && s.pentest_findings != null)?.pentest_findings;
  const newest = latestCompleted(scans);
  const lastEnd = last?.finished_at ? Date.parse(last.finished_at) : null;
  // The latest run is a scan after the pentest: what it did not look at again
  // is what each finding's latest_run says.
  const laterScan =
    newest && !newest.pentest_id && lastEnd !== null && ended(newest) > lastEnd ? newest : null;
  const waiting = rounds.find((r) => UNFINISHED.has(r.status)) ?? null;
  const suggested = (p.families ?? []).filter((f) => f.suggested).map((f) => f.title);
  const canPlan = p.status === "open" && !waiting && !p.blocked && !p.proposal && suggested.length > 0;
  return {
    pentest: p,
    from: first ? (first.started_at ?? first.created_at) : null,
    to: last?.finished_at ?? null,
    found: counted ?? mine.length,
    notRetested: laterScan ? mine.filter((f) => isOpen(f) && f.latest_run === "not_checked").length : null,
    laterScan,
    waiting,
    next: canPlan ? (p.next_round ?? rounds.length + 1) : null,
    suggested,
  };
}

/** "Not run yet: Directories and sensitive files" — the families a next
 *  round would hold, in a line. */
export function notRunYet(titles: readonly string[]): string {
  if (titles.length === 0) return "";
  const named =
    titles.length <= 2 ? titles.join(" and ") : `${titles[0]}, ${titles[1]} and ${(titles.length - 2).toLocaleString()} more`;
  return `Not run yet: ${named}`;
}

/* ── Dates ────────────────────────────────────────────────────────────── */

const thisYear = (d: Date) => d.getFullYear() === new Date().getFullYear();

// The glossary's order, "17 Nov 2026, 04:04", whatever the browser's language.
const DATES = "en-GB";

/** "24 Nov", with the year when it is not this year's. */
export function shortDate(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleDateString(DATES, { day: "numeric", month: "short", ...(thisYear(d) ? {} : { year: "numeric" }) });
}

/** "24 Nov, 16:19". */
export function shortDateTime(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleString(DATES, {
    day: "numeric",
    month: "short",
    ...(thisYear(d) ? {} : { year: "numeric" }),
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

/** "16:19": the time of a moment, for the end of a span on the same day. */
export function timeOfDay(iso: string): string {
  return new Date(iso).toLocaleTimeString(DATES, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
}

/** "23 Nov, 16:30 to 19:21", or "23 Nov, 16:30 to 24 Nov, 09:10". */
export function span(from: string, to: string | null): string {
  if (!to) return `from ${shortDateTime(from)}`;
  const sameDay = new Date(from).toDateString() === new Date(to).toDateString();
  return `${shortDateTime(from)} to ${sameDay ? timeOfDay(to) : shortDateTime(to)}`;
}

/* ── A target's newest run, as the lists give it ─────────────────────── */

/** "Pentest round 2", "Full scan", "Build 3.4.1 (341) analysed". */
export function lastRunName(r: TargetLastRun): string {
  if (r.kind === "build") return r.version ? `Build ${r.version} analysed` : "Build analysed";
  if (r.kind === "round") return `Pentest round ${r.round ?? "?"}`;
  return `${SCAN_PROFILE[r.profile ?? "full"].label} scan`;
}

/** "26 Nov · 21 findings", "26 Nov · plan waiting for approval". */
export function lastRunNote(r: TargetLastRun): string {
  const day = shortDate(r.finished_at ?? r.created_at);
  switch (r.status) {
    case "completed":
      return `${day} · ${plural(r.findings_total, "finding")}`;
    case "awaiting_approval":
      return `${day} · plan waiting for approval`;
    case "approved":
    case "queued":
      return `${day} · waiting to start`;
    case "running":
      return `${day} · running now`;
    case "awaiting_triage":
      return `${day} · its findings wait for triage`;
    default:
      return `${day} · ${SCAN_STATUS[r.status].label.toLowerCase()}`;
  }
}
