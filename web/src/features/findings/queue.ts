/* The findings queue as an address: the view and the filters a list shows,
   as the Findings page keeps them in its URL, and the same as GET /findings
   and /findings/summary take them. A finding opened from the list carries
   them (`from`) with its place in it (`at`), so the finding's page can walk
   the list: Next, Previous, J and K. */
import { FINDING_STATUS, FINDING_VIEW, FINDING_VIEW_ORDER, SEVERITY_ORDER, UNRESOLVED_STATUSES } from "@/lib/labels";
import type { FindingStatus, FindingView, Priority, Severity } from "@/lib/types";
import { oneOf } from "@/lib/useQueryState";
import type { SortState } from "@/lib/useSort";
import { FINDING_SORT_PARAM, type FindingSortKey } from "./findingSort";
import { findingPath } from "./lifecycle";

export type SevFilter = Severity | "all";
export type PriorityFilter = Priority | "all";
/** A status a link narrows a view to (the addresses from before the saved
 *  views say `status=…`): one status, the leads ("leads") or everything but
 *  them ("established"), or what holds a report back from release — nobody
 *  signed it off, or nothing is on record behind it ("unsigned").
 *  "unresolved" was Open work itself. */
export type Narrow = FindingStatus | "leads" | "established" | "unsigned" | "unresolved" | "";

export const STATUSES: FindingStatus[] = [
  "open", "confirmed", "assigned", "in_progress", "fix_claimed",
  "retest", "reopened", "closed", "risk_accepted", "false_positive", "remediated",
];
export const PRIORITIES: Priority[] = ["p1", "p2", "p3", "p4"];

/** A client viewer's views (GET /findings?view=…): whether what was found is
 *  being fixed, not how the team works through it. */
export type ClientView = "open" | "being_fixed" | "fixed" | "accepted_risk";
export const CLIENT_VIEW_ORDER: ClientView[] = ["open", "being_fixed", "fixed", "accepted_risk"];
export const CLIENT_VIEW: Record<ClientView, { label: string; statuses: readonly FindingStatus[] }> = {
  open: { label: "Open", statuses: UNRESOLVED_STATUSES },
  being_fixed: { label: "Being fixed", statuses: ["assigned", "in_progress", "fix_claimed", "retest"] },
  fixed: { label: "Fixed", statuses: ["closed", "remediated"] },
  accepted_risk: { label: "Accepted risk", statuses: ["risk_accepted"] },
};

/** A view of either kind: the team's saved views, or a client viewer's. */
export type QueueView = FindingView | ClientView;
const ALL_VIEWS: QueueView[] = [...FINDING_VIEW_ORDER, ...CLIENT_VIEW_ORDER];

/** What a view is called: in the client's words for a client viewer. */
export function viewLabel(view: QueueView, { client = false }: { client?: boolean } = {}): string {
  if (client && view in CLIENT_VIEW) return CLIENT_VIEW[view as ClientView].label;
  return (FINDING_VIEW as Record<string, { label: string } | undefined>)[view]?.label ?? CLIENT_VIEW[view as ClientView].label;
}

/** The view an address that only names a status opens on: the one that holds it. */
export const STATUS_VIEW: Record<Exclude<Narrow, "">, FindingView> = {
  unresolved: "open",
  leads: "triage",
  established: "open",
  // In any state: a finding past open that nobody vouched for is one of them.
  unsigned: "all",
  open: "triage",
  reopened: "triage",
  confirmed: "open",
  assigned: "developers",
  in_progress: "developers",
  fix_claimed: "retest",
  retest: "retest",
  closed: "closed",
  remediated: "closed",
  risk_accepted: "closed",
  false_positive: "closed",
};

export function narrowLabel(n: Exclude<Narrow, "" | "unresolved">): string {
  if (n === "leads") return "Unconfirmed only";
  if (n === "established") return "Without unconfirmed";
  if (n === "unsigned") return "Holding a report back only";
  return `${FINDING_STATUS[n].label} only`;
}

export interface Filters {
  view: QueueView;
  q: string;
  sev: SevFilter;
  narrow: Narrow;
  priority: PriorityFilter;
  /** Only the findings one false-positive rule holds (its id), or "". */
  rule: string;
}

/** The filters as GET /findings and /findings/summary take them. */
export function filterParams({ view, q, sev, narrow, priority, rule }: Filters): URLSearchParams {
  const p = new URLSearchParams();
  if (view !== "all") p.set("view", view);
  if (q.trim()) p.set("q", q.trim());
  if (sev !== "all") p.set("severity", sev);
  if (narrow === "leads") p.set("lead", "true");
  else if (narrow === "established") p.set("lead", "false");
  else if (narrow === "unsigned") p.set("awaiting", "true");
  else if (narrow && narrow !== "unresolved") p.set("status", narrow);
  if (priority !== "all") p.set("priority", priority);
  if (rule) p.set("rule", rule);
  return p;
}

export function sortParams(p: URLSearchParams, sort: SortState<FindingSortKey>): URLSearchParams {
  p.set("sort", FINDING_SORT_PARAM[sort.key]);
  p.set("dir", sort.dir);
  return p;
}

const SORT_KEYS = Object.keys(FINDING_SORT_PARAM) as FindingSortKey[];
export const DEFAULT_SORT: SortState<FindingSortKey> = { key: "prio", dir: "asc" };

/** A list as its address says it (the Findings page's own query string): the
 *  view, filters and sort, with `defaultView` for an address that names none
 *  (Open work, or a developer's own findings). Values it does not know fall
 *  back to their defaults, so a stale link still shows a list. */
export function readQueue(
  params: URLSearchParams,
  defaultView: QueueView = "open",
  views: readonly QueueView[] = ALL_VIEWS,
): { filters: Filters; sort: SortState<FindingSortKey> } {
  const get = (k: string) => params.get(k) ?? "";
  const narrow = oneOf<Narrow>(get("status"), ["", "unresolved", "leads", "established", "unsigned", ...STATUSES], "");
  const fallback = narrow && views.includes(STATUS_VIEW[narrow]) ? STATUS_VIEW[narrow] : defaultView;
  return {
    filters: {
      view: oneOf<QueueView>(get("view"), views, fallback),
      q: get("q"),
      sev: oneOf<SevFilter>(get("sev"), ["all", ...SEVERITY_ORDER], "all"),
      narrow,
      priority: oneOf<PriorityFilter>(get("priority"), ["all", ...PRIORITIES], "all"),
      rule: /^[0-9a-f-]{36}$/i.test(get("rule")) ? get("rule") : "",
    },
    sort: {
      key: oneOf<FindingSortKey>(get("sort"), SORT_KEYS, DEFAULT_SORT.key),
      dir: get("dir") === "desc" ? "desc" : get("dir") === "asc" ? "asc" : DEFAULT_SORT.dir,
    },
  };
}

/** The list as the Findings page's address says it, every value spelled out:
 *  what a finding opened from it carries, and the way back to it. */
export function queueAddress({ view, q, sev, narrow, priority, rule }: Filters, sort: SortState<FindingSortKey>): string {
  const p = new URLSearchParams({ view });
  if (q.trim()) p.set("q", q.trim());
  if (sev !== "all") p.set("sev", sev);
  if (narrow) p.set("status", narrow);
  if (priority !== "all") p.set("priority", priority);
  if (rule) p.set("rule", rule);
  if (sort.key !== DEFAULT_SORT.key || sort.dir !== DEFAULT_SORT.dir) {
    p.set("sort", sort.key);
    p.set("dir", sort.dir);
  }
  return p.toString();
}

/** A finding's page, opened from a list: the list (`from`, its address) and
 *  the finding's place in it (`at`, counted from 0), so its page can walk on. */
export function walkPath(id: string, from: string, at: number): string {
  return `${findingPath(id)}?${new URLSearchParams({ from, at: String(at) })}`;
}

/** The findings a false-positive rule holds, in the Findings list. */
export function ruleFindingsPath(ruleId: string): string {
  return `/findings?${new URLSearchParams({ view: "closed", rule: ruleId })}`;
}
