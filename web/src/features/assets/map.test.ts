import { describe, expect, it } from "vitest";

import { isUntested, readMap, testedWords, untestedOnly } from "./map";
import { SHOP_MAP } from "./map.fixtures";
import type { MapNode } from "./types";

const ids = (node: MapNode): string[] => [node.id, ...node.children.flatMap(ids)];

describe("a target's map, as it is read", () => {
  it("fills in every field the answer left at its default", () => {
    const map = readMap(SHOP_MAP);
    expect(map.basis).toEqual({
      kind: "pentest",
      pentest_id: "pt1",
      scan_ids: ["s1", "s2"],
      build_id: null,
      rounds: 2,
      as_of: "2026-12-04T10:00:00Z",
      has_ledger: true,
    });
    const gone = map.root.children[1]!;
    expect(gone).toEqual({
      id: "page:GET /gone",
      kind: "page",
      label: "/gone",
      method: "GET",
      detail: "",
      state: "no_places",
      why: "",
      counts: { places: 0, tested: 0, untested: 0, unknown: 0, findings: 0 },
      place_kind: "",
      source: "",
      changes_state: false,
      catalog_function_id: null,
      catalog_status: "",
      seen_called: false,
      http_status: 404,
      port: null,
      findings: [],
      children: [],
      children_left_out: 0,
    });
    expect(map.root.findings[0]).toEqual({
      id: "f3",
      title: "Certificate expires soon",
      severity: "low",
      status: "open",
      test_class: "",
      param: "",
      led_by: "",
    });
    // A target nothing ran against: an origin and nothing else.
    const bare = readMap({
      target_id: "t9",
      target_type: "web_app",
      basis: { kind: "none" },
      root: { id: "origin:x", kind: "origin", label: "x", state: "no_places" },
    });
    expect(bare.why_not).toEqual({});
    expect(bare.left_out).toEqual({});
    expect(bare.basis.scan_ids).toEqual([]);
    expect(bare.root.children).toEqual([]);
  });

  it("keeps, of the untested part, each node that holds an untested place and only those places", () => {
    const { root } = readMap(SHOP_MAP);
    const kept = untestedOnly(root)!;
    expect(ids(kept)).toEqual([
      "origin:https://shop.example.test",
      "page:GET /",
      "place:GET / cookie theme",
      "function:POST /api/orders",
      "place:POST /api/orders json note",
      "place:POST /api/orders json total",
    ]);
    // What else is known of a kept address stays with it.
    expect(kept.children[1]!.findings.map((f) => f.id)).toEqual(["f2"]);
    // A page whose places were all asked at has nothing untested under it.
    expect(untestedOnly(root.children[2]!)).toBeNull();
    expect(untestedOnly(root.children[1]!)).toBeNull();
  });

  it("counts a place cut short or not sent as untested, and one with no record as neither", () => {
    const { root } = readMap(SHOP_MAP);
    const place = (state: MapNode["state"]): MapNode => ({ ...root.children[0]!.children[0]!, state });
    expect(isUntested(place("cut_short"))).toBe(true);
    expect(isUntested(place("not_sent"))).toBe(true);
    expect(isUntested(place("clean"))).toBe(false);
    expect(isUntested(place("finding"))).toBe(false);
    expect(isUntested(place("unknown"))).toBe(false);
    expect(isUntested(root)).toBe(true);
    expect(isUntested(root.children[2]!)).toBe(false);
  });

  it("says how far the tests got under a node in words", () => {
    expect(testedWords({ places: 5, tested: 2, untested: 3, unknown: 0, findings: 0 })).toBe("2 of 5 places tested");
    expect(testedWords({ places: 1, tested: 1, untested: 0, unknown: 0, findings: 0 })).toBe("1 of 1 place tested");
    expect(testedWords({ places: 0, tested: 0, untested: 0, unknown: 0, findings: 4 })).toBe("");
  });
});
