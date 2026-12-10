/* A target's map: a tree that opens level by level, each node with how the
   newest run left it as a word and counts; the untested part on its own; a
   finding a follow-up reached with what led to it. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { apiError, renderApp, stubApi } from "@/test/harness";
import type { SparseMap } from "./map";
import { SHOP_MAP } from "./map.fixtures";
import { MapPanel } from "./MapPanel";

function Where() {
  const at = useLocation();
  return <div data-testid="where">{at.pathname + at.search}</div>;
}

function serve(answer: unknown = SHOP_MAP, url = "/targets/t1?tab=map") {
  const calls = stubApi((method, path) =>
    method === "GET" && path === "/targets/t1/map" ? (typeof answer === "function" ? answer() : answer) : undefined,
  );
  renderApp(
    <>
      <Where />
      <MapPanel targetId="t1" />
    </>,
    { permissions: ["targets:read", "findings:read"], url },
  );
  return calls;
}

const tree = () => screen.getByRole("list", { name: "Map of the target" });
/** The nodes on show, each as "Kind name: state". */
const nodes = () =>
  within(tree())
    .getAllByRole("group")
    .map((g) => g.getAttribute("aria-label"));
const open = (name: string) => userEvent.click(within(tree()).getByRole("button", { name }));

describe("a target's map", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens level by level, each node with how it stands in a word and counts", async () => {
    const calls = serve();
    await screen.findByRole("list", { name: "Map of the target" });
    // The origin, and which run the states are read from.
    expect(screen.getByText("https://shop.example.test")).toBeInTheDocument();
    expect(screen.getByText("Newest pentest · 2 rounds · 4 Dec 2026")).toBeInTheDocument();
    const standing = within(screen.getByLabelText("How the map stands"));
    expect(standing.getByText("places").previousSibling).toHaveTextContent("5");
    expect(standing.getByText("tested").previousSibling).toHaveTextContent("2");
    expect(standing.getByText("untested").previousSibling).toHaveTextContent("3");
    expect(standing.getByText("open findings").previousSibling).toHaveTextContent("3");
    expect(screen.getByText("Past the size of one map: 1 address of another origin.")).toBeInTheDocument();

    // The first level only: pages and functions, closed.
    expect(nodes()).toEqual([
      "Page GET /: Untested",
      "Page GET /gone: No places",
      "Page GET /list: Finding",
      "Function POST /api/orders: Untested",
    ]);
    expect(screen.queryByText("sort")).not.toBeInTheDocument();
    const list = within(tree()).getByRole("group", { name: "Page GET /list: Finding" });
    expect(within(list).getByText("2 of 2 places tested")).toBeInTheDocument();
    expect(within(list).getByText("1 finding")).toBeInTheDocument();
    // A page with nothing under it does not open; one the server refused says so.
    expect(within(tree()).queryByRole("button", { name: "Page GET /gone" })).not.toBeInTheDocument();
    expect(within(tree()).getByRole("group", { name: /GET \/gone/ })).toHaveTextContent("HTTP 404");

    // One level down: its places, each with the ledger's word.
    await open("Page GET /list");
    expect(within(tree()).getByRole("button", { name: "Page GET /list" })).toHaveAttribute("aria-expanded", "true");
    expect(nodes()).toEqual([
      "Page GET /: Untested",
      "Page GET /gone: No places",
      "Page GET /list: Finding",
      "Place page: Finding",
      "Place sort: Tested, clean",
      "Function POST /api/orders: Untested",
    ]);
    expect(within(tree()).getAllByText("query parameter")).toHaveLength(2);
    expect(screen.queryByRole("link", { name: "SQL injection" })).not.toBeInTheDocument();

    // And one more: the finding at the place, with what led to it.
    await open("Place page");
    expect(screen.getByRole("link", { name: "SQL injection" })).toHaveAttribute("href", "/findings/f1");
    expect(screen.getByText("Reached from")).toBeInTheDocument();
    expect(screen.getByText("database: MySQL")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About what led to this finding" }));
    expect(await screen.findByText(/one weakness led to the next/)).toBeInTheDocument();

    // Closing a node takes what is under it away again.
    await open("Page GET /list");
    expect(nodes()).toHaveLength(4);
    expect(calls).toEqual(["GET /targets/t1/map"]);
  });

  it("says what a function is in the catalog, that it was seen called, and what changes state", async () => {
    serve();
    await screen.findByRole("list", { name: "Map of the target" });
    const orders = within(tree()).getByRole("group", { name: "Function POST /api/orders: Untested" });
    expect(within(orders).getByText("Catalog: approved")).toBeInTheDocument();
    expect(within(orders).getByText("Seen called")).toBeInTheDocument();
    expect(within(orders).getByText("0 of 2 places tested")).toBeInTheDocument();
    await open("Function POST /api/orders");
    // A finding at the function itself, with no line: nothing led to it.
    expect(screen.getByRole("link", { name: "Another's order" })).toHaveAttribute("href", "/findings/f2");
    expect(screen.queryByText("Reached from")).not.toBeInTheDocument();
    const note = within(tree()).getByRole("group", { name: "Place note: Not sent" });
    expect(within(note).getByText("JSON field")).toBeInTheDocument();
    expect(within(note).getByText("Changes state")).toBeInTheDocument();
  });

  it("gives the reason a place was not tested behind its ⓘ, and the reasons counted behind the untested count", async () => {
    serve();
    await screen.findByRole("list", { name: "Map of the target" });
    await open("Function POST /api/orders");
    // A state word on the row; the engine's sentence a click away.
    expect(screen.queryByText("needs both keys")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Why note was not tested" }));
    expect(await screen.findByText("needs both keys")).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");

    await userEvent.click(screen.getByRole("button", { name: "About untested places" }));
    const reasons = within(await screen.findByRole("dialog", { name: "About untested places" }));
    expect(reasons.getByText("Not tested, by reason")).toBeInTheDocument();
    expect(reasons.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "needs both keys 1",
      "no test of this run is tried at a place of this kind 1",
      "no request went out: refused, out of budget, or an address a scan leaves alone 1",
    ]);
  });

  it("shows the untested part alone, opened to its places, and keeps the choice in the address", async () => {
    serve();
    await screen.findByRole("list", { name: "Map of the target" });
    const which = within(screen.getByRole("radiogroup", { name: "Which part of the map" }));
    expect(which.getAllByRole("radio").map((r) => r.textContent)).toEqual(["Everything", "Untested 3"]);
    await userEvent.click(which.getByRole("radio", { name: /Untested/ }));
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=map&show=untested");
    expect(nodes()).toEqual([
      "Page GET /: Untested",
      "Place theme: Cut short",
      "Function POST /api/orders: Untested",
      "Place note: Not sent",
      "Place total: Not sent",
    ]);
    // A node can still be closed.
    await open("Function POST /api/orders");
    expect(nodes()).toEqual(["Page GET /: Untested", "Place theme: Cut short", "Function POST /api/orders: Untested"]);
    await userEvent.click(which.getByRole("radio", { name: "Everything" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=map");
    expect(nodes()).toHaveLength(4);
  });

  it("opens on the untested part when the address says so", async () => {
    serve(SHOP_MAP, "/targets/t1?tab=map&show=untested");
    await screen.findByRole("list", { name: "Map of the target" });
    expect(screen.getByRole("radio", { name: /Untested/ })).toHaveAttribute("aria-checked", "true");
    expect(nodes()).toHaveLength(5);
  });

  it("keeps how it works behind its ⓘ", async () => {
    serve();
    await screen.findByRole("list", { name: "Map of the target" });
    expect(screen.queryByText(/Opening it sends nothing to the target/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About Map" }));
    expect(await screen.findByText(/Opening it sends nothing to the target/)).toBeInTheDocument();
  });

  it("opens a long level a step at a time", async () => {
    const many: SparseMap = {
      ...SHOP_MAP,
      root: {
        ...SHOP_MAP.root,
        children: Array.from({ length: 230 }, (_, i) => ({
          id: `page:GET /p${i}`,
          kind: "page" as const,
          label: `/p${i}`,
          method: "GET",
          state: "no_places" as const,
        })),
      },
    };
    serve(many);
    await screen.findByRole("list", { name: "Map of the target" });
    expect(nodes()).toHaveLength(100);
    await userEvent.click(screen.getByRole("button", { name: "Show 100 more of 130" }));
    expect(nodes()).toHaveLength(200);
    await userEvent.click(screen.getByRole("button", { name: "Show 30 more of 30" }));
    expect(nodes()).toHaveLength(230);
    expect(screen.queryByRole("button", { name: /^Show/ })).not.toBeInTheDocument();
  });

  it("draws a range as its hosts and their services, with no filter for places it does not have", async () => {
    const range: SparseMap = {
      target_id: "t1",
      target_type: "network_range",
      basis: { kind: "scan", scan_ids: ["s9"], as_of: "2026-12-01T08:00:00Z" },
      root: {
        id: "range:10.0.0.0/29",
        kind: "range",
        label: "10.0.0.0/29",
        detail: "2 hosts answered",
        state: "finding",
        counts: { findings: 3 },
        children: [
          { id: "host:10.0.0.1", kind: "host", label: "10.0.0.1", detail: "0 open ports", state: "listed" },
          {
            id: "host:10.0.0.2",
            kind: "host",
            label: "10.0.0.2",
            detail: "2 open ports",
            state: "finding",
            counts: { findings: 2 },
            children: [
              { id: "service:10.0.0.2:22/tcp", kind: "service", label: "22/tcp", detail: "SSH", state: "listed", port: 22 },
              {
                id: "service:10.0.0.2:23/tcp",
                kind: "service",
                label: "23/tcp",
                detail: "Telnet (by its port)",
                state: "finding",
                port: 23,
                counts: { findings: 1 },
                findings: [{ id: "f7", title: "Telnet is offered", severity: "high", status: "open" }],
              },
            ],
          },
        ],
      },
    };
    serve(range);
    await screen.findByRole("list", { name: "Map of the target" });
    expect(screen.getByRole("link", { name: "Newest completed scan · 1 Dec 2026" })).toHaveAttribute("href", "/scans/s9");
    expect(screen.queryByRole("radiogroup", { name: "Which part of the map" })).not.toBeInTheDocument();
    expect(nodes()).toEqual(["Host 10.0.0.1: Listed", "Host 10.0.0.2: Finding"]);
    // No place under a range: it counts findings, not places.
    expect(screen.queryByText("places")).not.toBeInTheDocument();
    await open("Host 10.0.0.2");
    expect(nodes()).toEqual([
      "Host 10.0.0.1: Listed",
      "Host 10.0.0.2: Finding",
      "Service 22/tcp: Listed",
      "Service 23/tcp: Finding",
    ]);
    await open("Service 23/tcp");
    expect(screen.getByRole("link", { name: "Telnet is offered" })).toHaveAttribute("href", "/findings/f7");
  });

  it("says what the places of a run with no ledger are: no record", async () => {
    const old: SparseMap = {
      ...SHOP_MAP,
      basis: { kind: "scan", scan_ids: ["s0"], as_of: "2026-06-01T08:00:00Z" },
      why_not: {},
      left_out: {},
      root: {
        ...SHOP_MAP.root,
        state: "unknown",
        counts: { places: 1, unknown: 1 },
        findings: [],
        children: [
          {
            id: "page:GET /",
            kind: "page",
            label: "/",
            method: "GET",
            state: "unknown",
            counts: { places: 1, unknown: 1 },
            children: [
              { id: "place:GET / cookie theme", kind: "place", label: "theme", method: "GET", state: "unknown", place_kind: "cookie" },
            ],
          },
        ],
      },
    };
    serve(old);
    await screen.findByRole("list", { name: "Map of the target" });
    expect(nodes()).toEqual(["Page GET /: No record"]);
    expect(within(screen.getByLabelText("How the map stands")).getByText("with no record")).toBeInTheDocument();
    // Nothing is known to be untested: no filter for it.
    expect(screen.queryByRole("radiogroup", { name: "Which part of the map" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About places with no record" }));
    expect(await screen.findByText(/kept no coverage ledger/)).toBeInTheDocument();
  });

  it("says so while it loads, and when nothing has run to the end yet", async () => {
    serve({
      target_id: "t1",
      target_type: "web_app",
      basis: { kind: "none" },
      root: { id: "origin:https://shop.example.test", kind: "origin", label: "https://shop.example.test", state: "no_places" },
    });
    expect(screen.getByRole("status", { name: "Loading the map" })).toBeInTheDocument();
    expect(await screen.findByText("Nothing has run to the end yet")).toBeInTheDocument();
    expect(screen.getByText(/newest pentest with a finished round or, without one, the newest completed scan/)).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Map of the target" })).not.toBeInTheDocument();
  });

  it("says what an app's map waits for", async () => {
    serve({
      target_id: "t1",
      target_type: "mobile_app",
      basis: { kind: "none" },
      root: { id: "app:com.example.shop", kind: "app", label: "com.example.shop", state: "named" },
    });
    expect(await screen.findByText("No build analysed yet")).toBeInTheDocument();
  });

  it("offers to try again when the map could not be read", async () => {
    let fail = true;
    serve(() => (fail ? apiError(500, "the database is away") : SHOP_MAP));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load the map");
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("list", { name: "Map of the target" })).toBeInTheDocument();
  });
});
