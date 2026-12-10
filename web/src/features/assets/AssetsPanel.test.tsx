/* A project's assets: one row per thing its runs found, with what it is,
   whether it is in scope, and when it was seen. Search, the filters and the
   sort are in the URL. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { apiError, renderApp, stubApi } from "@/test/harness";
import { AssetsPanel } from "./AssetsPanel";
import type { Asset, AssetList } from "./types";

class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const asset = (over: Partial<Asset> & Pick<Asset, "key" | "kind" | "name" | "scope">): Asset => ({
  detail: "",
  host: "",
  port: null,
  source: "target",
  target_id: "t1",
  target_name: "Shop",
  first_seen: { kind: "scan", id: "s1", at: "2026-11-02T09:00:00Z" },
  last_seen: { kind: "scan", id: "s2", at: "2026-11-09T09:00:00Z" },
  technology: [],
  open_findings: {},
  ...over,
});

const ASSETS: Asset[] = [
  asset({
    key: "target:t1",
    kind: "application",
    name: "https://shop.example.test",
    detail: "Shop",
    host: "shop.example.test",
    port: 443,
    scope: "registered",
    technology: ["MySQL", "server: nginx"],
    open_findings: { high: 2, medium: 1 },
  }),
  asset({
    key: "target:t2",
    kind: "mobile_app",
    name: "com.example.shop",
    detail: "Shop 1.1 · Android",
    scope: "registered",
    target_id: "t2",
    target_name: "Shop app",
    first_seen: { kind: "build", id: "b1", at: "2026-11-03T09:00:00Z" },
    last_seen: { kind: "build", id: "b2", at: "2026-11-05T09:00:00Z" },
  }),
  asset({
    key: "host:shop.example.test",
    kind: "host",
    name: "shop.example.test",
    host: "shop.example.test",
    scope: "within_target",
    source: "port_scan",
  }),
  asset({
    key: "port:shop.example.test:6379/tcp",
    kind: "service",
    name: "shop.example.test:6379/tcp",
    detail: "Redis (by its port)",
    host: "shop.example.test",
    port: 6379,
    scope: "seen",
    source: "port_scan",
    open_findings: { critical: 1 },
    last_seen: { kind: "scan", id: "s3", at: "2026-11-20T09:00:00Z" },
  }),
  asset({
    key: "storage:shop-img.s3.amazonaws.com",
    kind: "storage",
    name: "shop-img.s3.amazonaws.com",
    detail: "Amazon S3",
    scope: "seen",
    source: "page",
    first_seen: null,
    last_seen: null,
  }),
];

const list = (assets: Asset[], over: Partial<AssetList> = {}): AssetList => ({
  assets,
  total: assets.length,
  by_kind: {},
  by_scope: {},
  left_out: 0,
  ...over,
});

function Where() {
  const at = useLocation();
  return <div data-testid="where">{at.pathname + at.search}</div>;
}

function serve(answer: unknown = list(ASSETS), url = "/projects/p1?tab=assets") {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const calls = stubApi((method, path) =>
    method === "GET" && path === "/projects/p1/assets" ? (typeof answer === "function" ? answer() : answer) : undefined,
  );
  renderApp(
    <>
      <Where />
      <AssetsPanel projectId="p1" />
    </>,
    { permissions: ["targets:read", "findings:read"], url },
  );
  return calls;
}

const names = () =>
  within(screen.getByRole("table", { name: "Assets" }))
    .getAllByRole("row")
    .slice(1)
    .map((row) => within(row).getAllByRole("cell")[0]!.querySelector(".font-mono")!.textContent);

describe("a project's assets", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists each thing found with what it is, its scope, technology, findings and when it was seen", async () => {
    const calls = serve();
    const table = within(await screen.findByRole("table", { name: "Assets" }));
    expect(table.getAllByRole("columnheader").map((h) => h.textContent)).toEqual([
      "Asset",
      "Kind",
      "Scope",
      "Technology",
      "Open findings",
      "First seen",
      "Last seen",
    ]);
    // As the server orders them: the registered first, what was only seen last.
    expect(names()).toEqual([
      "https://shop.example.test",
      "com.example.shop",
      "shop.example.test",
      "shop.example.test:6379/tcp",
      "shop-img.s3.amazonaws.com",
    ]);

    const shop = within(table.getAllByRole("row")[1]!);
    // A registered target opens its page.
    expect(shop.getByRole("link", { name: "https://shop.example.test" })).toHaveAttribute("href", "/targets/t1");
    expect(shop.getByText("Registered target")).toBeInTheDocument();
    expect(shop.getByText("MySQL, server: nginx")).toBeInTheDocument();
    expect(shop.getByRole("img", { name: "3 open: 2 high, 1 medium" })).toBeInTheDocument();
    // The scan that saw it opens from the day it did.
    expect(shop.getByRole("link", { name: "2 Nov 2026" })).toHaveAttribute("href", "/scans/s1");
    expect(shop.getByRole("link", { name: "9 Nov 2026" })).toHaveAttribute("href", "/scans/s2");

    // What was only seen says so, and which target's run saw it.
    const redis = within(table.getAllByRole("row")[4]!);
    expect(redis.getByText("Seen, not in scope")).toBeInTheDocument();
    expect(redis.getByRole("link", { name: "Shop" })).toHaveAttribute("href", "/targets/t1");
    expect(redis.queryByRole("link", { name: "shop.example.test:6379/tcp" })).not.toBeInTheDocument();
    expect(within(table.getAllByRole("row")[3]!).getByText("Inside a target")).toBeInTheDocument();
    // An app's build is not a scan: its day is no link. Nothing seen: a dash.
    expect(within(table.getAllByRole("row")[2]!).queryByRole("link", { name: "3 Nov 2026" })).not.toBeInTheDocument();
    expect(within(table.getAllByRole("row")[5]!).getAllByText("—").length).toBeGreaterThanOrEqual(2);
    // One read, and nothing else asked for.
    expect(calls).toEqual(["GET /projects/p1/assets"]);
  });

  it("keeps how it works behind its ⓘ", async () => {
    serve();
    await screen.findByRole("table", { name: "Assets" });
    expect(screen.queryByText(/Nothing is sent to an asset that is not in scope/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About Assets" }));
    expect(await screen.findByText(/Nothing is sent to an asset that is not in scope/)).toBeInTheDocument();
    expect(screen.getByText(/ownership verification/)).toBeInTheDocument();
  });

  it("filters by scope and kind, and keeps both in the address", async () => {
    serve();
    await screen.findByRole("table", { name: "Assets" });
    const scopes = within(screen.getByRole("radiogroup", { name: "Filter by scope" }));
    expect(scopes.getAllByRole("radio").map((r) => r.textContent)).toEqual([
      "All 5",
      "Registered target 2",
      "Inside a target 1",
      "Seen, not in scope 2",
    ]);
    await userEvent.click(scopes.getByRole("radio", { name: /Seen, not in scope/ }));
    expect(names()).toEqual(["shop.example.test:6379/tcp", "shop-img.s3.amazonaws.com"]);
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=assets&scope=seen");

    await userEvent.click(screen.getByRole("combobox", { name: "Filter by kind" }));
    // Only the kinds there are.
    expect((await screen.findAllByRole("option")).map((o) => o.textContent)).toEqual([
      "Any kind",
      "Application",
      "Host",
      "Service",
      "Mobile app",
      "Storage",
    ]);
    await userEvent.click(screen.getByRole("option", { name: "Storage" }));
    expect(names()).toEqual(["shop-img.s3.amazonaws.com"]);
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=assets&scope=seen&kind=storage");
    // Each scope counts what it would show of that kind.
    expect(scopes.getByRole("radio", { name: /Registered target/ })).toHaveTextContent("Registered target 0");
  });

  it("opens filtered, searched and sorted as the address says", async () => {
    serve(list(ASSETS), "/projects/p1?tab=assets&q=shop.example&sort=findings&dir=desc");
    await screen.findByRole("table", { name: "Assets" });
    expect(screen.getByRole("searchbox", { name: "Search assets" })).toHaveValue("shop.example");
    // Most at risk first: the critical one, then two highs, then none.
    expect(names()).toEqual(["shop.example.test:6379/tcp", "https://shop.example.test", "shop.example.test"]);
    expect(screen.getByRole("columnheader", { name: "Open findings" })).toHaveAttribute("aria-sort", "descending");
  });

  it("sorts by a column, and says so in the address", async () => {
    serve();
    await screen.findByRole("table", { name: "Assets" });
    await userEvent.click(screen.getByRole("button", { name: "Last seen" }));
    // Newest first; what was never seen last.
    expect(names()[0]).toBe("shop.example.test:6379/tcp");
    expect(names().at(-1)).toBe("shop-img.s3.amazonaws.com");
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=assets&sort=last&dir=desc");
    await userEvent.click(screen.getByRole("button", { name: "Last seen" }));
    expect(names()[0]).toBe("com.example.shop");
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=assets&sort=last");
    await userEvent.click(screen.getByRole("button", { name: "Asset" }));
    expect(names()[0]).toBe("com.example.shop");
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=assets&sort=asset");
  });

  it("searches name, detail, technology and target, and puts the words in the address", async () => {
    serve();
    await screen.findByRole("table", { name: "Assets" });
    await userEvent.type(screen.getByRole("searchbox", { name: "Search assets" }), "nginx");
    expect(names()).toEqual(["https://shop.example.test"]);
    await vi.waitFor(() => expect(screen.getByTestId("where")).toHaveTextContent("q=nginx"));
    await userEvent.clear(screen.getByRole("searchbox", { name: "Search assets" }));
    await userEvent.type(screen.getByRole("searchbox", { name: "Search assets" }), "nothing like it");
    expect(await screen.findByText("No assets match")).toBeInTheDocument();
    expect(screen.getByText("Try a different search or filter.")).toBeInTheDocument();
  });

  it("ignores a value in the address it does not know", async () => {
    serve(list(ASSETS), "/projects/p1?tab=assets&scope=everything&kind=satellite&sort=colour");
    await screen.findByRole("table", { name: "Assets" });
    expect(names()).toHaveLength(5);
    expect(screen.getByRole("radio", { name: /^All/ })).toHaveAttribute("aria-checked", "true");
  });

  it("says so while it loads, when there is nothing, and when it could not be read", async () => {
    serve(list([]));
    expect(screen.getByRole("status", { name: "Loading" })).toBeInTheDocument();
    expect(await screen.findByText("No assets yet")).toBeInTheDocument();
    expect(screen.getByText(/what its scans find around them, are listed here/)).toBeInTheDocument();
    // Nothing to filter: no search, no filters.
    expect(screen.queryByRole("searchbox", { name: "Search assets" })).not.toBeInTheDocument();
  });

  it("offers to try again when the list could not be read", async () => {
    let fail = true;
    serve(() => (fail ? apiError(500, "the database is away") : list(ASSETS)));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load the assets");
    expect(screen.getByRole("alert")).toHaveTextContent("the database is away");
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("table", { name: "Assets" })).toBeInTheDocument();
  });

  it("says how many a long list left out", async () => {
    serve(list(ASSETS, { total: 7181, left_out: 7176 }));
    await screen.findByRole("table", { name: "Assets" });
    expect(screen.getByText(/The first 5 of 7,181 are listed; 7,176 more are past the size of one list\./)).toBeInTheDocument();
  });
});
