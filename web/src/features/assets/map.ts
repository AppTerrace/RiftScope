/* Reading a target's map: the answer leaves out every field that stands at
   its default (a map is thousands of small nodes), so it is filled in here;
   and what the tree shows of it — the word for each state, and the part of
   the tree no test got through at. Nothing here asks the API. */
import { api } from "@/lib/api";
import type { MapBasis, MapCounts, MapFinding, MapNode, NodeKind, NodeState, TargetMap } from "./types";

type Sparse<T> = { [K in keyof T]?: T[K] | null };
type SparseNode = Omit<Sparse<MapNode>, "children" | "findings" | "counts"> & {
  id: string;
  kind: NodeKind;
  label: string;
  state: NodeState;
  counts?: Sparse<MapCounts>;
  findings?: Sparse<MapFinding>[];
  children?: SparseNode[];
};
export interface SparseMap {
  target_id: string;
  target_type: string;
  basis: Sparse<MapBasis> & { kind: MapBasis["kind"] };
  root: SparseNode;
  why_not?: Record<string, number>;
  left_out?: Record<string, number>;
}

function readFinding(f: Sparse<MapFinding>): MapFinding {
  return {
    id: f.id ?? "",
    title: f.title ?? "",
    severity: f.severity ?? "info",
    status: f.status ?? "",
    test_class: f.test_class ?? "",
    param: f.param ?? "",
    led_by: f.led_by ?? "",
  };
}

function readNode(n: SparseNode): MapNode {
  const c = n.counts ?? {};
  return {
    id: n.id,
    kind: n.kind,
    label: n.label,
    method: n.method ?? "",
    detail: n.detail ?? "",
    state: n.state,
    why: n.why ?? "",
    counts: {
      places: c.places ?? 0,
      tested: c.tested ?? 0,
      untested: c.untested ?? 0,
      unknown: c.unknown ?? 0,
      findings: c.findings ?? 0,
    },
    place_kind: n.place_kind ?? "",
    source: n.source ?? "",
    changes_state: n.changes_state ?? false,
    catalog_function_id: n.catalog_function_id ?? null,
    catalog_status: n.catalog_status ?? "",
    seen_called: n.seen_called ?? false,
    http_status: n.http_status ?? null,
    port: n.port ?? null,
    findings: (n.findings ?? []).map(readFinding),
    children: (n.children ?? []).map(readNode),
    children_left_out: n.children_left_out ?? 0,
  };
}

/** The map as the tree reads it: every field present. */
export function readMap(raw: SparseMap): TargetMap {
  return {
    target_id: raw.target_id,
    target_type: raw.target_type,
    basis: {
      kind: raw.basis.kind,
      pentest_id: raw.basis.pentest_id ?? null,
      scan_ids: raw.basis.scan_ids ?? [],
      build_id: raw.basis.build_id ?? null,
      rounds: raw.basis.rounds ?? 0,
      as_of: raw.basis.as_of ?? null,
      has_ledger: raw.basis.has_ledger ?? false,
    },
    root: readNode(raw.root),
    why_not: raw.why_not ?? {},
    left_out: raw.left_out ?? {},
  };
}

/** What the Map tab keeps in the URL: which part of the tree is shown. The
 *  target page clears it when another tab opens. */
export const MAP_URL = { show: "" };

/** A target's map, under one key. */
export function targetMapQuery(targetId: string) {
  return {
    queryKey: ["target", targetId, "map"],
    queryFn: async () => readMap(await api.get<SparseMap>(`/targets/${targetId}/map`)),
  };
}

/** How a node stands, in a word or two: what the tree prints. */
export const STATE_WORD: Record<NodeState, string> = {
  finding: "Finding",
  clean: "Tested, clean",
  with_page: "Tested with its page",
  cut_short: "Cut short",
  not_sent: "Not sent",
  unknown: "No record",
  partly: "Partly tested",
  untested: "Untested",
  no_places: "No places",
  listed: "Listed",
  named: "Named",
};

/** What a node is, where its label alone does not say. */
export const KIND_WORD: Record<NodeKind, string> = {
  origin: "Origin",
  page: "Page",
  form: "Form",
  function: "Function",
  address: "Address",
  place: "Place",
  range: "Range",
  host: "Host",
  service: "Service",
  app: "App",
  named_host: "Host",
  named_path: "Path",
};

const UNTESTED_PLACE: ReadonlySet<NodeState> = new Set(["cut_short", "not_sent"]);

/** No test got through here: a place cut short or not sent, or anything
 *  holding one. A place with no record is not counted either way. */
export function isUntested(node: MapNode): boolean {
  return node.kind === "place" ? UNTESTED_PLACE.has(node.state) : node.counts.untested > 0;
}

/** The part of the tree no test got through at: each node that holds an
 *  untested place, with only those children; its findings are left where
 *  they are, since they say what else is known of the same address. Null
 *  where nothing under the node is untested. */
export function untestedOnly(node: MapNode): MapNode | null {
  if (node.kind === "place") return isUntested(node) ? node : null;
  const children = node.children.map(untestedOnly).filter((c): c is MapNode => c !== null);
  if (children.length === 0) return null;
  return { ...node, children, children_left_out: 0 };
}

/** "3 of 5 places tested": how far the tests got under a node; "" where it
 *  holds no place. */
export function testedWords(counts: MapCounts): string {
  if (counts.places === 0) return "";
  return `${counts.tested.toLocaleString()} of ${counts.places.toLocaleString()} ${counts.places === 1 ? "place" : "places"} tested`;
}
