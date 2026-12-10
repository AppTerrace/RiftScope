/* What the two reads of app/assets answer with: a project's assets
   (GET /projects/{id}/assets) and a target's map (GET /targets/{id}/map). */
import type { Severity } from "@/lib/types";

export type AssetKind = "application" | "api" | "host" | "service" | "mobile_app" | "storage" | "network_range";
/** registered: a target of the project. within_target: inside one (a host of a
 *  registered range, the host or the port of a registered application).
 *  seen: a scan or an analysis saw it and no target covers it. */
export type AssetScope = "registered" | "within_target" | "seen";

/** The run that saw something: a scan, or an app's analysis (a build). */
export interface SeenBy {
  kind: "scan" | "build";
  id: string;
  at: string | null;
}

export interface Asset {
  key: string;
  kind: AssetKind;
  name: string;
  detail: string;
  host: string;
  port: number | null;
  scope: AssetScope;
  source: "target" | "discovery" | "port_scan" | "app" | "page" | "browser";
  /** The target it is, is inside of, or was seen by a run of. */
  target_id: string;
  target_name: string;
  first_seen: SeenBy | null;
  last_seen: SeenBy | null;
  technology: string[];
  open_findings: Partial<Record<Severity, number>>;
}

export interface AssetList {
  assets: Asset[];
  /** How many there are, whatever the cap left out. */
  total: number;
  by_kind: Record<string, number>;
  by_scope: Record<string, number>;
  left_out: number;
}

export type NodeKind =
  | "origin"
  | "page"
  | "form"
  | "function"
  | "address"
  | "place"
  | "range"
  | "host"
  | "service"
  | "app"
  | "named_host"
  | "named_path";

/** Of a place, the ledger's own words, and "unknown" where no run kept a
 *  ledger. Of what holds places: finding, clean, partly, untested, no_places,
 *  unknown. Of a host or a service: listed, finding. Of what an app names: named. */
export type NodeState =
  | "finding"
  | "clean"
  | "with_page"
  | "cut_short"
  | "not_sent"
  | "unknown"
  | "partly"
  | "untested"
  | "no_places"
  | "listed"
  | "named";

export interface MapFinding {
  id: string;
  title: string;
  severity: Severity;
  status: string;
  test_class: string;
  param: string;
  /** What an earlier test of the same scan had learned, where a follow-up
   *  reached this finding; "" otherwise. */
  led_by: string;
}

export interface MapCounts {
  places: number;
  tested: number;
  untested: number;
  unknown: number;
  findings: number;
}

export interface MapNode {
  id: string;
  kind: NodeKind;
  label: string;
  method: string;
  detail: string;
  state: NodeState;
  /** Why a place was not asked at: the ledger's reason. */
  why: string;
  counts: MapCounts;
  place_kind: string;
  source: string;
  changes_state: boolean;
  catalog_function_id: string | null;
  catalog_status: string;
  seen_called: boolean;
  http_status: number | null;
  port: number | null;
  findings: MapFinding[];
  children: MapNode[];
  /** Children the size bound left out. */
  children_left_out: number;
}

/** Which run the states are read from. */
export interface MapBasis {
  kind: "pentest" | "scan" | "build" | "none";
  pentest_id: string | null;
  scan_ids: string[];
  build_id: string | null;
  rounds: number;
  as_of: string | null;
  has_ledger: boolean;
}

export interface TargetMap {
  target_id: string;
  target_type: string;
  basis: MapBasis;
  root: MapNode;
  /** Why places were not asked at, by reason: counts. */
  why_not: Record<string, number>;
  /** What the bounds left out, by kind of thing. */
  left_out: Record<string, number>;
}
