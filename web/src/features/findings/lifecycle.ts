/* What a finding is, where it stands and what can be done next, as the list,
   the finding's page and its dialog all say it. Pure functions, no requests. */
import { isNetworkFinding } from "@/lib/format";
import { FINDING_STATUS, RETESTABLE_TEST_CLASSES } from "@/lib/labels";
import type { Finding, FindingRow, FindingStatus, LatestRun, RunRef, ScanProfile } from "@/lib/types";

/** The lifecycle the API enforces (api/app/triage.py, ALLOWED_TRANSITIONS).
 *  A finding's page reads its own `allowed_transitions`; a list row carries
 *  none, so bulk changes look them up here (the server still decides). */
export const TRANSITIONS: Record<FindingStatus, readonly FindingStatus[]> = {
  open: ["confirmed", "false_positive", "risk_accepted"],
  confirmed: ["assigned", "open", "false_positive", "risk_accepted"],
  assigned: ["in_progress", "confirmed", "risk_accepted", "false_positive"],
  in_progress: ["fix_claimed", "assigned", "risk_accepted"],
  fix_claimed: ["retest", "in_progress"],
  retest: ["closed", "reopened", "in_progress"],
  reopened: ["assigned", "in_progress", "risk_accepted", "false_positive"],
  closed: ["reopened"],
  remediated: ["reopened"],
  risk_accepted: ["open", "reopened"],
  false_positive: ["open"],
};

/** The path a finding normally takes, start to end. */
export const PATH: { status: FindingStatus; label: string }[] = [
  { status: "open", label: "Open" },
  { status: "confirmed", label: "Confirmed" },
  { status: "assigned", label: "Assigned" },
  { status: "in_progress", label: "In progress" },
  { status: "fix_claimed", label: "Fix claimed" },
  { status: "retest", label: "Retest" },
  { status: "closed", label: "Closed" },
];

/** Where a status is on the path; -1 for one that is off it (reopened, a
 *  false positive, a risk accepted). An old "remediated" is closed. */
export function pathIndex(status: FindingStatus): number {
  return PATH.findIndex((s) => s.status === (status === "remediated" ? "closed" : status));
}

/** Whether the scanner can re-run the check behind this finding. Mirrors the
 *  API's `is_retestable`: a built-in check, or a Nuclei finding that names its
 *  template (which is run again, alone). Everything else — a manual finding,
 *  one of ZAP's — is retested by hand and closed manually. */
export function isAutoRetestable(f: Pick<Finding, "is_manual" | "test_class" | "param">): boolean {
  if (f.is_manual) return false;
  if (f.test_class === "nuclei") return !!f.param;
  return (RETESTABLE_TEST_CLASSES as string[]).includes(f.test_class);
}

/** The name of the action that moves a finding from `from` to `to`: one name
 *  per action, wherever it is offered. */
export function actionLabel(from: FindingStatus, to: FindingStatus): string {
  const back = pathIndex(from) >= 0 && pathIndex(to) >= 0 && pathIndex(to) < pathIndex(from);
  switch (to) {
    case "open":
      return "Back to open";
    case "confirmed":
      return back ? "Back to confirmed" : "Confirm";
    case "assigned":
      return back ? "Back to assigned" : "Assign to a developer";
    case "in_progress":
      return back ? "Back to in progress" : "Start fixing";
    case "fix_claimed":
      return "Claim fix";
    case "retest":
      return "Send to manual retest";
    case "closed":
      return "Close as fixed";
    case "reopened":
      return "Reopen";
    case "false_positive":
      return "Mark false positive";
    case "risk_accepted":
      return "Accept risk…";
    default:
      return FINDING_STATUS[to].label;
  }
}

/** The one step a finding's page offers as its main button. */
export type NextStep =
  /** A status change (PATCH). */
  | { kind: "status"; to: FindingStatus }
  /** Choose who fixes it, and move it to Assigned. */
  | { kind: "assign" }
  /** Re-run its check, which closes or reopens it. */
  | { kind: "retest" };

export interface Abilities {
  canTriage: boolean;
  canRun: boolean;
  /** The server refused to re-run the check (the target can no longer be
   *  scanned): the fix is verified by hand instead. */
  autoRefused?: boolean;
}

/** The suggested next step for where the finding is, among what it may do and
 *  what the person may do; null when there is none (closed, waiting for a
 *  retest that is running, or not this person's to take). */
export function nextStep(
  f: Pick<Finding, "status" | "allowed_transitions" | "is_manual" | "test_class" | "param">,
  { canTriage, canRun, autoRefused = false }: Abilities,
): NextStep | null {
  const may = (to: FindingStatus) => canTriage && f.allowed_transitions.includes(to);
  const auto = isAutoRetestable(f) && !autoRefused;
  switch (f.status) {
    case "open":
      return may("confirmed") ? { kind: "status", to: "confirmed" } : null;
    case "confirmed":
    case "reopened":
      return may("assigned") ? { kind: "assign" } : null;
    case "assigned":
      return may("in_progress") ? { kind: "status", to: "in_progress" } : null;
    case "in_progress":
      return may("fix_claimed") ? { kind: "status", to: "fix_claimed" } : null;
    case "fix_claimed":
      if (auto) return canRun ? { kind: "retest" } : null;
      return may("retest") ? { kind: "status", to: "retest" } : null;
    case "retest":
      // An automated retest is running: its result moves the finding.
      return !auto && may("closed") ? { kind: "status", to: "closed" } : null;
    default:
      return null;
  }
}

/** What "Retest this check" does for a finding where it can: on an open
 *  finding it only looks again ("verify": nothing is decided), otherwise the
 *  result closes or reopens it ("retest"). Null where the check cannot be
 *  re-run, or not by this person. */
export function checkRerun(
  f: Pick<Finding, "status" | "is_manual" | "test_class" | "param">,
  canRun: boolean,
): "retest" | "verify" | null {
  if (!canRun || !isAutoRetestable(f)) return null;
  if (f.status === "open") return "verify";
  return ["confirmed", "assigned", "in_progress", "fix_claimed", "reopened"].includes(f.status) ? "retest" : null;
}

/* ── Markers ──────────────────────────────────────────────────────────────── */

/** What the markers read: a list row or a finding. */
export type Marked = Pick<FindingRow, "lead" | "engine"> & { latest_run?: LatestRun | null };

export interface Marker {
  key: "lead" | "not_checked" | "gone";
  label: string;
  reason: string;
}

/** What sets a finding apart from one a person has decided about and the
 *  latest run reported: no one has confirmed it, the latest run did not look
 *  for it, or it looked and no longer saw it. */
export function findingMarkers(f: Marked): Marker[] {
  const app = f.engine === "apk";
  const out: Marker[] = [];
  if (f.lead) {
    out.push({
      key: "lead",
      label: "Unconfirmed",
      reason:
        "An engine reported it without being sure, and nobody has looked at it yet. Reports list it apart until someone confirms it.",
    });
  }
  if (f.latest_run === "not_checked") {
    out.push({
      key: "not_checked",
      label: "Not re-tested",
      reason: app
        ? "The latest analysed build did not check for it: its check did not run in full, or read only chosen code. Not taken as fixed."
        : "The latest scan of this target did not look for it: a narrower or partial run. Not taken as fixed.",
    });
  }
  if (f.latest_run === "no_longer_observed") {
    out.push({
      key: "gone",
      label: app ? "Not in latest build" : "No longer seen",
      reason: app
        ? "The latest analysed build of this app did not report it."
        : "The latest scan of this target looked for it and did not find it.",
    });
  }
  return out;
}

/* ── Runs ─────────────────────────────────────────────────────────────────── */

const PROFILE_RUN: Record<ScanProfile, string> = {
  quick: "Quick scan",
  full: "Full scan",
  focus: "Focus scan",
};

/** A run as a tester names it: "Pentest round 2", "Full scan". */
export function runLabel(run: RunRef): string {
  if (run.pentest_id) return run.round ? `Pentest round ${run.round}` : "Pentest";
  return PROFILE_RUN[run.profile] ?? "Scan";
}

/** What reported a finding first: its run, "Manual" for one written down by
 *  hand, "App analysis" for an app's build; null when its run is gone. */
export function foundByLabel(f: Pick<FindingRow, "is_manual" | "engine" | "found_by">): string | null {
  if (f.is_manual) return "Manual";
  if (f.found_by) return runLabel(f.found_by);
  if (f.engine === "apk") return "App analysis";
  return null;
}

/** A finding's own page. */
export function findingPath(id: string): string {
  return `/findings/${id}`;
}

/* ── Where ────────────────────────────────────────────────────────────────── */

/** Test classes whose `param` is a parameter of the request (a query or form
 *  field), not a header, a cookie or a rule the check keys a finding by. */
const INPUT_CHECKS = new Set([
  "input_reflection",
  "injection_probes",
  "open_redirect",
  "input_validation",
  "out_of_band",
  "graphql",
]);

/** The finding's `param` where it says something about where the finding is:
 *  not an app's rule, a port scan's key, a CVE repeated or ZAP's alert id. */
export function shownParam(f: Pick<FindingRow, "param" | "cve" | "engine" | "endpoint">): string {
  if (!f.param || f.param === f.cve || f.engine === "apk" || isNetworkFinding(f)) return "";
  if (f.engine === "zap" && f.param.startsWith("zap-")) return "";
  return f.param;
}

/** Whether the param shown is a parameter of the request: an input check's,
 *  ZAP's, or one the endpoint itself carries (`/search?q=`). */
export function isRequestParam(f: Pick<Finding, "param" | "cve" | "engine" | "endpoint" | "test_class">): boolean {
  const p = shownParam(f);
  if (!p) return false;
  if (f.engine === "zap" || INPUT_CHECKS.has(f.test_class)) return true;
  const query = f.endpoint.split("?")[1] ?? "";
  return query.split("&").some((pair) => pair.split("=")[0] === p);
}

/* ── Scores ───────────────────────────────────────────────────────────────── */

/** The qualitative rating of a CVSS score (the same bands in 3.1 and 4.0). */
export function scoreRating(score: number): string {
  if (score >= 9) return "Critical";
  if (score >= 7) return "High";
  if (score >= 4) return "Medium";
  if (score > 0) return "Low";
  return "None";
}

/* ── Dates ────────────────────────────────────────────────────────────────── */

const sameYear = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });
const otherYear = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", year: "numeric" });

/** A day, as a list shows it: "Nov 23", with the year when it is not this one. */
export function shortDate(iso: string | null | undefined, now = new Date()): string {
  if (!iso) return "";
  const d = new Date(iso);
  return (d.getFullYear() === now.getFullYear() ? sameYear : otherYear).format(d);
}
