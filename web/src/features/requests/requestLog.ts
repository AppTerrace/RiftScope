/* The request log read across scans: what GET /targets/{id}/requests and
   GET /pentests/{id}/requests answer (api/app/request_log_views.py), the
   filters of the Requests tab as the address holds them, and the words a
   row is shown in. Nothing here asks the API. */
import { SCAN_PROFILE } from "@/lib/labels";
import type { ScanProfile, Severity } from "@/lib/types";

/** Why a request was refused or got no answer: one of a fixed list the API
 *  keeps, never the run's own words. */
export interface RequestWhy {
  code: string;
  label: string;
}

/** A finding a request is the kept proof of. */
export interface RequestFinding {
  id: string;
  title: string;
  severity: Severity;
  role: string;
}

export interface RequestRow {
  scan_id: string;
  round: number | null;
  seq: number;
  check: string;
  method: string;
  /** Masked by the API: credentials, keys and tokens do not arrive. */
  url: string;
  allowed: boolean;
  status: number | null;
  why: RequestWhy[];
  elapsed_ms: number | null;
  created_at: string;
  findings: RequestFinding[];
}

/** `total` is the filtered set. Every other figure is counted without its
 *  own filter, so a filter can say what another choice would show. */
export interface RequestCounts {
  total: number;
  refused: number;
  bands: Record<string, number>;
  refused_why: (RequestWhy & { count: number })[];
  scans: Record<string, number>;
  checks: Record<string, number>;
  methods: Record<string, number>;
}

export interface RequestScan {
  id: string;
  pentest_id: string | null;
  round: number | null;
  profile: ScanProfile;
  intensity: string;
  status: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface RequestLogPage {
  rows: RequestRow[];
  next_cursor: string | null;
  /** Null when the read was asked not to count. */
  counts: RequestCounts | null;
  scans: RequestScan[];
  /** The most rows the CSV of a filtered list holds. */
  export_cap: number;
  /** Days a scan's requests are kept after it ended; 0: kept. */
  kept_days: number;
}

/** Rows a page of the tab holds. */
export const PAGE_ROWS = 100;

/** The tab's state, as the address holds it. `run` is one scan or one round
 *  (the page's own `scan` key says something else). */
export const REQUEST_DEFAULTS = {
  pentest: "",
  run: "",
  check: "",
  method: "",
  band: "",
  outcome: "all",
  path: "",
  order: "newest",
};
export type RequestState = typeof REQUEST_DEFAULTS;

export const OUTCOMES = ["all", "sent", "refused"] as const;
export type Outcome = (typeof OUTCOMES)[number];

/** The bands a sent request's answer falls in, in the order they are offered. */
export const BANDS = ["2xx", "3xx", "4xx", "5xx", "none", "other"] as const;
export type Band = (typeof BANDS)[number];
export const BAND_LABEL: Record<Band, string> = {
  "2xx": "2xx",
  "3xx": "3xx",
  "4xx": "4xx",
  "5xx": "5xx",
  none: "No status",
  other: "Other",
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** An id an address may hold: anything else is left out of what is asked. */
export const isId = (value: string) => UUID.test(value);

/** Whose log: a pentest's rounds when one is chosen, else every scan of the target. */
export function logPath(targetId: string, state: Pick<RequestState, "pentest">): string {
  return isId(state.pentest) ? `/pentests/${state.pentest}/requests` : `/targets/${targetId}/requests`;
}

/** The filters as the API takes them. A refused request has no status band,
 *  so the band is left out when only refused ones are asked for. */
export function filterParams(state: RequestState): URLSearchParams {
  const q = new URLSearchParams();
  if (isId(state.run)) q.set("scan", state.run);
  if (state.check) q.set("check", state.check);
  if (state.method) q.set("method", state.method);
  if (state.outcome === "sent") q.set("allowed", "true");
  if (state.outcome === "refused") q.set("allowed", "false");
  if (state.outcome !== "refused" && (BANDS as readonly string[]).includes(state.band)) q.set("band", state.band);
  if (state.path.trim()) q.set("path", state.path.trim());
  return q;
}

/** Whether anything narrows the list (the scope and the order do not). */
export const isFiltered = (state: RequestState) =>
  !!(state.run || state.check || state.method || state.band || state.path.trim() || state.outcome !== "all");

/** The filters at rest, for "Clear filters". */
export const CLEARED = { run: "", check: "", method: "", band: "", outcome: "all", path: "" } as const;

/** "Round 2", "Full scan": a scan of the scope by its kind. */
export function runName(scan: Pick<RequestScan, "pentest_id" | "round" | "profile">, inPentest = false): string {
  if (scan.pentest_id) return `${inPentest ? "Round" : "Pentest round"} ${scan.round ?? "?"}`;
  return `${SCAN_PROFILE[scan.profile]?.label ?? scan.profile} scan`;
}

/** What is shown of an address: the path and query for a request, the host
 *  and port for a connection attempt or an SSH server's algorithm lists. A row
 *  some engines write has no scheme. */
export function shownAddress(row: Pick<RequestRow, "url" | "method">): string {
  let parsed: URL;
  try {
    parsed = new URL(row.url);
  } catch {
    return row.url;
  }
  if (!parsed.host) return row.url;
  if (row.method === "TCP" || row.method === "SSH" || row.method.startsWith("TLS")) return parsed.host;
  const rest = parsed.pathname + parsed.search;
  try {
    return decodeURIComponent(rest);
  } catch {
    return rest;
  }
}

/** The status cell: the HTTP status, or what stands in for one. */
export function statusWords(row: Pick<RequestRow, "allowed" | "status" | "method">): string {
  if (!row.allowed) return "Refused";
  // An SSH server's algorithm lists, read for the cryptographic inventory, or not.
  if (row.method === "SSH") return row.status === null ? "not read" : "read";
  if (row.status === null) return "—";
  if (row.status === 0 && row.method === "TCP") return "open";
  if (row.status === 0 && row.method.startsWith("TLS")) return "ok";
  return String(row.status);
}

export function statusTone(row: Pick<RequestRow, "allowed" | "status" | "method">): string {
  if (!row.allowed) return "text-danger";
  // A closed port or a refused legacy handshake is an answer, not an error.
  if (row.method === "TCP" || row.method === "SSH" || row.method.startsWith("TLS"))
    return row.status === null ? "text-fg-muted" : "text-fg";
  if (row.status === null || row.status >= 500) return "text-danger";
  if (row.status >= 400) return "text-fg-subtle";
  if (row.status >= 300) return "text-fg-muted";
  return "text-fg";
}

/** How a kept request stands to its finding, in the words the finding's page uses. */
export const PROOF_ROLE: Record<string, string> = {
  proof: "Showed the finding",
  compared: "Compared with",
  observed: "The check's last request here",
  retest: "Retest",
};
