/* What a finding is, where it stands and what can be done next, as the list,
   the finding's page and its dialog all say it. Pure functions, no requests. */
import { calendarDate, dayDate, isNetworkFinding } from "@/lib/format";
import { FINDING_STATUS, RETESTABLE_TEST_CLASSES } from "@/lib/labels";
import type {
  Awaiting,
  Finding,
  FindingRow,
  FindingStatus,
  LatestRun,
  RetestKind,
  RunRef,
  ScanProfile,
} from "@/lib/types";
import { toolName } from "./work";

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
  { status: "retest", label: "Fix to verify" },
  { status: "closed", label: "Closed" },
];

/** Where a finding waits for a triage decision: is it real (Confirm, Mark
 *  false positive), and who fixes it (Assign). A finding's page gathers
 *  those decisions in its Triage area. */
export const TRIAGE_STATES: readonly FindingStatus[] = ["open", "confirmed", "reopened"];

/** Whether a finding's page shows its Triage area to this person: a
 *  triager, on a finding that waits for a triage decision. */
export function showsTriage(a: { canTriage: boolean; finding: Pick<Finding, "status"> }): boolean {
  return a.canTriage && TRIAGE_STATES.includes(a.finding.status);
}

/** The moves the person fixing a finding may make without triage rights, on
 *  a finding assigned to them (api/app/routers/findings.py, _FIXER_MOVES):
 *  start fixing, claim the fix, take the claim back. */
const FIXER_MOVES: ReadonlySet<string> = new Set([
  "assigned>in_progress",
  "reopened>in_progress",
  "in_progress>fix_claimed",
  "fix_claimed>in_progress",
]);

export function isFixerMove(from: FindingStatus, to: FindingStatus): boolean {
  return FIXER_MOVES.has(`${from}>${to}`);
}

/** A status as its reader says it: to a client viewer an open finding is one
 *  the testers have not reviewed yet. */
export function statusName(status: FindingStatus, { client = false }: { client?: boolean } = {}): string {
  if (client && status === "open") return "Awaiting review";
  return status === "retest" ? "Fix to verify" : FINDING_STATUS[status].label;
}

/** Where a status is on the path; -1 for one that is off it (reopened, a
 *  false positive, a risk accepted). An old "remediated" is closed. */
export function pathIndex(status: FindingStatus): number {
  return PATH.findIndex((s) => s.status === (status === "remediated" ? "closed" : status));
}

type Retestable = Pick<Finding, "is_manual" | "test_class" | "param"> & { retest_kind?: RetestKind | "" };

/** Who retests this finding: the engine by itself, a plan a person approves,
 *  or a person by hand. The finding says so itself (`retest_kind`, from the
 *  API's `how`); a list row, which does not, is judged as the API judged
 *  before: a built-in check, or a Nuclei finding that names its template, is
 *  the engine's — everything else a person's. */
export function retestKind(f: Retestable): RetestKind {
  if (f.retest_kind) return f.retest_kind;
  if (f.is_manual) return "person";
  if (f.test_class === "nuclei") return f.param ? "engine" : "person";
  return (RETESTABLE_TEST_CLASSES as string[]).includes(f.test_class) ? "engine" : "person";
}

/** Whether the scanner re-runs the check behind this finding by itself. */
export function isAutoRetestable(f: Retestable): boolean {
  return retestKind(f) === "engine";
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
  | { kind: "retest" }
  /** Plan its retest: a scan a person approves, whose end closes or reopens it. */
  | { kind: "plan" }
  /** Record a retest done by hand, whose outcome closes or reopens it. */
  | { kind: "record" };

export interface Abilities {
  canTriage: boolean;
  canRun: boolean;
  /** The finding is assigned to this person, who may fix it (findings:fix,
   *  or triage rights): starting the fix and claiming it are theirs. */
  fixer?: boolean;
  /** The server refused to re-run the check (the target can no longer be
   *  scanned): the fix is verified by hand instead. */
  autoRefused?: boolean;
  /** A retest plan of it waits for approval or runs: nothing more to start. */
  pendingPlan?: boolean;
}

/** Whether this person may move `f` to `to`: a step its status allows, and
 *  theirs to take — any with triage rights, the fixing moves for the person
 *  it is assigned to. */
export function mayMove(
  f: Pick<Finding, "status" | "allowed_transitions">,
  to: FindingStatus,
  { canTriage, fixer = false }: Pick<Abilities, "canTriage" | "fixer">,
): boolean {
  if (!f.allowed_transitions.includes(to)) return false;
  return canTriage || (fixer && isFixerMove(f.status, to));
}

/** The suggested next step for where the finding is, among what it may do and
 *  what the person may do; null when there is none (closed, waiting for a
 *  retest that is running, or not this person's to take). The triage
 *  decisions (Confirm, Mark false positive, Assign) are not a next step: the
 *  finding's Triage area holds them. Starting the fix and claiming it are the
 *  next step of the person the finding is assigned to. A claimed fix is
 *  retested as the finding is: by the engine, by a plan, or by hand. */
export function nextStep(f: Retestable & Pick<Finding, "status" | "allowed_transitions">, abilities: Abilities): NextStep | null {
  const { canTriage, canRun, fixer = false, autoRefused = false, pendingPlan = false } = abilities;
  const may = (to: FindingStatus) => mayMove(f, to, abilities);
  const kind = retestKind(f);
  const auto = kind === "engine" && !autoRefused;
  switch (f.status) {
    case "reopened":
    case "assigned":
      return fixer && may("in_progress") ? { kind: "status", to: "in_progress" } : null;
    case "in_progress":
      return fixer && may("fix_claimed") ? { kind: "status", to: "fix_claimed" } : null;
    case "fix_claimed":
      if (auto) return canRun ? { kind: "retest" } : null;
      // Its plan waits for approval: the plan's end moves it.
      if (kind === "plan" && pendingPlan) return null;
      if (kind === "plan" && canRun) return { kind: "plan" };
      return canTriage ? { kind: "record" } : null;
    case "retest":
      // An automated retest is running: its result moves the finding. One
      // sent to a manual retest waits for that retest's record.
      return !auto && canTriage ? { kind: "record" } : null;
    default:
      return null;
  }
}

/** "Open · step 1 of 7": where a finding is on its path, in one line for a
 *  narrow screen; null for one that has left it. */
export function pathPlace(status: FindingStatus): { index: number; total: number } | null {
  const at = pathIndex(status);
  return at < 0 ? null : { index: at, total: PATH.length };
}

/** What "Retest this check" does for a finding where it can: on an open
 *  finding it only looks again ("verify": nothing is decided), otherwise the
 *  result closes or reopens it ("retest"). Null where the check cannot be
 *  re-run, or not by this person. */
export function checkRerun(f: Retestable & Pick<Finding, "status">, canRun: boolean): "retest" | "verify" | null {
  if (!canRun || !isAutoRetestable(f)) return null;
  if (f.status === "open") return "verify";
  return ["confirmed", "assigned", "in_progress", "fix_claimed", "reopened"].includes(f.status) ? "retest" : null;
}

/* ── Markers ──────────────────────────────────────────────────────────────── */

/** What the markers read: a list row or a finding. */
export type Marked = Pick<FindingRow, "lead" | "engine"> & {
  latest_run?: LatestRun | null;
  known_exploited?: boolean;
  /** Where the feed carried CISA's catalogue (a finding, not a list row). */
  kev_added_on?: string | null;
  kev_catalog_version?: string;
  feed_matched_at?: string | null;
  awaiting?: Awaiting;
  is_manual?: boolean;
  status?: FindingStatus;
};

export interface Marker {
  key: "lead" | "unsigned" | "bare" | "feed" | "exploited" | "not_checked" | "gone";
  label: string;
  reason: string;
}

/** When CISA added the CVE and which catalogue said so, as the finding keeps
 *  them: a sentence for the marker's tip, or nothing where neither is known. */
export function catalogueEntry(f: Pick<Marked, "kev_added_on" | "kev_catalog_version">): string {
  const added = f.kev_added_on ? ` CISA added it on ${calendarDate(f.kev_added_on)}` : "";
  const version = f.kev_catalog_version ? `catalogue version ${f.kev_catalog_version}` : "";
  if (added) return `${added}${version ? ` (${version})` : ""}.`;
  return version ? ` Read from ${version}.` : "";
}

/** What sets a finding apart from one a person has decided about and the
 *  latest run reported: no one has confirmed it, the latest run did not look
 *  for it, or it looked and no longer saw it. A client viewer reads "Awaiting
 *  review" as the status of a finding nobody confirmed, so is not told twice. */
export function findingMarkers(f: Marked, { client = false }: { client?: boolean } = {}): Marker[] {
  const app = f.engine === "apk";
  const out: Marker[] = [];
  if (f.lead && !client) {
    out.push({
      key: "lead",
      label: "Unconfirmed",
      reason: f.is_manual
        ? "It did not come from a scan of this product, and nobody has signed it off yet. Reports list it apart until someone confirms it."
        : "An engine reported it without being sure, and nobody has looked at it yet. Reports list it apart until someone confirms it.",
    });
  } else if (f.awaiting === "sign_off" && f.status !== "open" && !client) {
    // An open finding says by its status that nobody has decided about it.
    // Past open, one that nobody vouched for is the exception worth a mark.
    out.push({
      key: "unsigned",
      label: "Not signed off",
      reason:
        "It was taken further without anybody vouching for it. A draft report marks it, and a report with it in its body is not released until a person signs it off.",
    });
  }
  if (f.awaiting === "evidence" && !client) {
    out.push({
      key: "bare",
      label: "No evidence",
      reason:
        "Nothing is on record behind it. Attach a file or write the steps to reproduce it: a report with it in its body is not released.",
    });
  }
  if (f.feed_matched_at) {
    out.push({
      key: "feed",
      label: "From the feed, not re-observed",
      reason: app
        ? "A newer CVE feed matched a library of the latest build on record. The file was not read again; the next build that shows it makes it an ordinary finding."
        : "A newer CVE feed matched a version a scan had recorded. Nothing was sent to the target; the next scan that sees it makes it an ordinary finding.",
    });
  }
  if (f.known_exploited) {
    out.push({
      key: "exploited",
      label: "Known exploited",
      reason:
        "One of its CVEs is on CISA's list of vulnerabilities attackers are known to use. Its proposed priority is one step higher for that." +
        catalogueEntry(f),
    });
  }
  if (f.latest_run === "not_checked") {
    out.push({
      key: "not_checked",
      label: "Not checked by latest run",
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

/** How often a finding was seen and when last — or, for one a newer CVE
 *  feed filed and nothing has seen, that and when it was matched. */
export function sightings(
  f: Pick<Finding, "times_seen" | "last_seen_at" | "feed_matched_at">,
  when: (iso: string) => string,
): string {
  if (f.feed_matched_at) return `Not observed · matched by the CVE feed ${when(f.feed_matched_at)}`;
  return `${f.times_seen.toLocaleString()} time${f.times_seen === 1 ? "" : "s"} · last ${when(f.last_seen_at)}`;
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
export function foundByLabel(
  f: Pick<FindingRow, "is_manual" | "engine" | "found_by" | "source_tool">,
): string | null {
  // An imported finding names the tool it came from.
  if (f.source_tool) return toolName(f.source_tool);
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

/** A day, as a list shows it: "23 Nov", with the year when it is not this
 *  one ("23 Nov 2025"), in the order the app writes every date. */
export function shortDate(iso: string | null | undefined, now = new Date()): string {
  if (!iso) return "";
  const day = dayDate(iso, "");
  return new Date(iso).getFullYear() === now.getFullYear() ? day.replace(/ \d{4}$/, "") : day;
}
