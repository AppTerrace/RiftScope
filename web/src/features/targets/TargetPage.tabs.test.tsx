/* A web target's page, in tabs: its results and what to do next (Overview),
   its findings, its runs (pentest, scans, schedules), what was tested
   (Coverage), how it is verified and scanned (Settings), and its audit trail
   (Activity). Only the open tab asks the API for anything of its own. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Project } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { TargetPage } from "./TargetPage";

class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const WEB = {
  id: "t1",
  project_id: "p1",
  project_name: "Q4 Assessment",
  project_status: "active",
  window_open: true,
  type: "web_app",
  label: "Shop",
  base_url: "https://shop.example",
  hostname: "shop.example",
  status: "ready",
  verification_status: "verified",
  verification_method: "dns_txt",
  verified_at: "2026-10-01T00:00:00Z",
  letter_document_id: null,
  created_at: "2026-10-01T00:00:00Z",
  auth_kind: "none",
  tech_stack: "generic",
  actionable: true,
  gate_reasons: [],
  scan_settings: {},
} as unknown as TargetRow;

const PROJECT = {
  id: "p1",
  name: "Q4 Assessment",
  organization_name: "Larkspur Health",
  status: "active",
  window_start: "2026-01-01T00:00:00Z",
  window_end: "2099-11-29T18:00:00Z",
  roe_document: { id: "d1", filename: "roe.pdf" },
  roe_signed_by: "J. Park",
  roe_signed_on: "2026-11-14",
  allow_destructive: true,
  allow_private_ips: false,
  allow_port_scan: false,
} as unknown as Project;

const PERMISSIONS = ["targets:read", "targets:manage", "scans:run", "findings:read", "audit:read", "projects:read"];

function Where() {
  const at = useLocation();
  return <div data-testid="where">{at.pathname + at.search}</div>;
}

function serve(
  url = "/targets/t1",
  over: (path: string, method: string) => unknown = () => undefined,
  permissions = PERMISSIONS,
) {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const calls = stubApi((method, path, body) => {
    const custom = over(path, method);
    if (custom !== undefined) return custom;
    if (method === "PATCH" && path === "/targets/t1") return { ...WEB, ...(body as object) };
    if (method !== "GET") return undefined;
    if (path === "/targets/t1") return WEB;
    if (path === "/projects/p1") return PROJECT;
    if (/^\/targets\/t1\/(scans|findings|schedules|pentests|attempts|specs|flows)/.test(path)) return [];
    return undefined;
  });
  renderApp(
    <>
      <Where />
      <Routes>
        <Route path="/targets/:targetId" element={<TargetPage />} />
      </Routes>
    </>,
    { permissions, url },
  );
  return calls;
}

/** The tabs as a screen reader names them: a count is said with its noun. */
const tabNames = () => screen.getAllByRole("tab").map((t) => t.getAttribute("aria-label") ?? t.textContent);

describe("a web target's page", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens on its results and whether it can be tested — the panels a tab away", async () => {
    const calls = serve();
    expect(await screen.findByRole("heading", { name: "Risk now" })).toBeInTheDocument();
    for (const present of ["Latest run", "Can it be tested now?", "Open findings, most urgent first", "Recent runs"]) {
      expect(screen.getByRole("heading", { name: present })).toBeInTheDocument();
    }
    for (const elsewhere of [
      "Scans",
      "Findings",
      "Schedules",
      "Gate",
      "Verification",
      "Activity",
      "Login",
      "This target",
      "Function catalog",
      "Flows",
      "Authorization",
    ]) {
      expect(screen.queryByRole("heading", { name: elsewhere })).not.toBeInTheDocument();
    }
    expect(await screen.findByRole("tab", { name: "Runs, 0" })).toBeInTheDocument();
    expect(tabNames()).toEqual([
      "Overview",
      "Findings, 0 open",
      "Runs, 0",
      "Requests",
      "Coverage",
      "Map",
      "Design",
      "Settings",
      "Activity",
    ]);
    // One state in the header, in place of the Verified, READY and Actionable badges.
    expect(screen.getByRole("button", { name: /^Ready to scan/ })).toBeInTheDocument();
    expect(screen.queryByText("Actionable")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /New scan/ })).toBeInTheDocument();
    // The settings' panels were not mounted, so they asked for nothing.
    expect(calls.some((c) => /\/specs|\/flows|\/attempts/.test(c))).toBe(false);
  });

  it("names its project, its client, its kind and address, and its window under its name", async () => {
    serve();
    expect(await screen.findByRole("heading", { level: 1, name: "Shop" })).toBeInTheDocument();
    const about = within(screen.getByRole("list", { name: "About this target" }));
    expect(about.getByRole("link", { name: "Project: Q4 Assessment" })).toHaveAttribute("href", "/projects/p1");
    expect(await about.findByRole("link", { name: "Client: Larkspur Health" })).toHaveAttribute(
      "href",
      "/projects?q=Larkspur%20Health",
    );
    expect(about.getByText("shop.example")).toBeInTheDocument();
    expect(about.getByText(/^Web app/)).toBeInTheDocument();
    expect(about.getByText("Window closes 29 Nov 2099")).toBeInTheDocument();
    // The shell's trail leads back to Targets: no link back of its own.
    expect(screen.queryByRole("link", { name: /Back|← / })).not.toBeInTheDocument();
  });

  it("says why it can be scanned when its state is opened, and offers the scan", async () => {
    serve();
    await userEvent.click(await screen.findByRole("button", { name: /^Ready to scan/ }));
    const why = within(screen.getByRole("dialog", { name: "Why this target can be scanned" }));
    expect(why.getByText("Every authorization check passes.")).toBeInTheDocument();
    expect(why.getByRole("link", { name: "New scan" })).toHaveAttribute("href", "/scans?new=1&target=t1");
  });

  it("is renamed and retyped from Edit… in More actions", async () => {
    const calls = serve();
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Edit…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Edit target" }));
    const name = dialog.getByLabelText("Name");
    await userEvent.clear(name);
    await userEvent.type(name, "Shop front");
    await userEvent.click(dialog.getByRole("combobox", { name: "Type" }));
    expect((await screen.findAllByRole("option")).map((o) => o.textContent)).toEqual(["Web app", "API", "Host"]);
    await userEvent.click(screen.getByRole("option", { name: "API" }));
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(calls).toContain("PATCH /targets/t1"));
    await vi.waitFor(() => expect(screen.queryByRole("dialog", { name: "Edit target" })).not.toBeInTheDocument());
  });

  it("keeps a network range a range: its type is not offered for a change", async () => {
    serve("/targets/t1", (path, method) =>
      method === "GET" && path === "/targets/t1"
        ? { ...WEB, type: "network_range", base_url: "10.0.0.0/24", hostname: "10.0.0.0/24", label: "Office" }
        : undefined,
    );
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Edit…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Edit target" }));
    expect(dialog.getByRole("combobox", { name: "Type" })).toBeDisabled();
  });

  it("puts its tabs in one picker as well, for a phone", async () => {
    serve();
    await screen.findByRole("heading", { name: "Risk now" });
    await userEvent.click(screen.getByRole("combobox", { name: "Section" }));
    expect((await screen.findAllByRole("option")).map((o) => o.textContent)).toEqual([
      "Overview",
      "Findings · 0",
      "Runs · 0",
      "Requests",
      "Coverage",
      "Map",
      "Design",
      "Settings",
      "Activity",
    ]);
    await userEvent.click(screen.getByRole("option", { name: "Settings" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=settings");
    expect(await screen.findByRole("heading", { name: "Verification" })).toBeInTheDocument();
  });

  it("keeps the findings, and the pentest, scans and schedules, a tab each", async () => {
    serve();
    await userEvent.click(await screen.findByRole("tab", { name: /^Findings/ }));
    expect(await screen.findByRole("heading", { name: "Findings" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Risk now" })).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("tab", { name: /^Runs/ }));
    for (const present of ["Pentest", "Scans", "Schedules"]) {
      expect(await screen.findByRole("heading", { name: present })).toBeInTheDocument();
    }
  });

  it("keeps what its scans sent and held back a tab of its own, asked for only when opened", async () => {
    const log = {
      rows: [],
      next_cursor: null,
      counts: { total: 0, refused: 0, bands: {}, refused_why: [], scans: {}, checks: {}, methods: {} },
      scans: [],
      export_cap: 50000,
      kept_days: 180,
    };
    const calls = serve("/targets/t1", (path) => (path.startsWith("/targets/t1/requests?") ? log : undefined));
    await screen.findByRole("heading", { name: "Risk now" });
    expect(calls.some((c) => c.includes("/requests"))).toBe(false);
    await userEvent.click(screen.getByRole("tab", { name: "Requests" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=requests");
    expect(await screen.findByRole("heading", { name: "Requests" })).toBeInTheDocument();
    expect(await screen.findByText("No requests on record")).toBeInTheDocument();
    expect(calls).toContain("GET /targets/t1/requests?order=newest&limit=100");
  });

  it("has no Requests tab for someone who may not read targets", async () => {
    serve("/targets/t1", undefined, ["findings:read", "projects:read"]);
    await screen.findByRole("heading", { level: 1, name: "Shop" });
    expect(screen.queryByRole("tab", { name: "Requests" })).not.toBeInTheDocument();
  });

  it("draws the target place by place under Map, asked for only when the tab opens", async () => {
    const map = {
      target_id: "t1",
      target_type: "web_app",
      basis: { kind: "scan", scan_ids: ["s1"], as_of: "2026-12-04T10:00:00Z", has_ledger: true },
      root: {
        id: "origin:https://shop.example",
        kind: "origin",
        label: "https://shop.example",
        state: "untested",
        counts: { places: 1, untested: 1 },
        children: [
          {
            id: "page:GET /",
            kind: "page",
            label: "/",
            method: "GET",
            state: "untested",
            counts: { places: 1, untested: 1 },
            children: [
              { id: "place:GET / cookie theme", kind: "place", label: "theme", state: "not_sent", place_kind: "cookie" },
            ],
          },
        ],
      },
      why_not: { "needs both keys": 1 },
    };
    const calls = serve("/targets/t1", (path) => (path === "/targets/t1/map" ? map : undefined));
    await screen.findByRole("heading", { name: "Risk now" });
    expect(calls).not.toContain("GET /targets/t1/map");
    await userEvent.click(screen.getByRole("tab", { name: "Map" }));
    expect(await screen.findByRole("heading", { name: "Map" })).toBeInTheDocument();
    expect(await screen.findByRole("list", { name: "Map of the target" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("radio", { name: /Untested/ }));
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=map&show=untested");
    // Another tab does not carry the map's filter along.
    await userEvent.click(screen.getByRole("tab", { name: "Coverage" }));
    expect(screen.getByTestId("where")).toHaveTextContent(/^\/targets\/t1\?tab=coverage$/);
  });

  it("has no Map tab for someone who may not read findings, and never asks for it", async () => {
    const calls = serve("/targets/t1?tab=map", undefined, ["targets:read", "projects:read"]);
    expect(await screen.findByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByRole("tab", { name: "Map" })).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /targets/t1/map");
  });

  it("has an Ask tab after Design for someone who may ask the agents, asking about this target", async () => {
    const ready = { state: "ready", says: "", setting: "", model: "local-model", leaves_installation: false };
    const calls = serve(
      "/targets/t1",
      (path, method) => {
        if (method !== "GET") return undefined;
        if (path === "/ai/ask/status?project_id=p1") return ready;
        if (path === "/ai/ask/conversations?project_id=p1&target_id=t1") return [];
        return undefined;
      },
      [...PERMISSIONS, "ai:propose"],
    );
    await screen.findByRole("heading", { name: "Risk now" });
    // Beside Requests and Map, which stay where they were.
    expect(tabNames().slice(3)).toEqual(["Requests", "Coverage", "Map", "Design", "Ask", "Settings", "Activity"]);
    expect(calls.some((c) => c.includes("/ai/ask"))).toBe(false);
    await userEvent.click(screen.getByRole("tab", { name: "Ask" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=ask");
    expect(await screen.findByText("Ask about this target")).toBeInTheDocument();
    expect(calls).toContain("GET /ai/ask/status?project_id=p1");
    expect(calls).toContain("GET /ai/ask/conversations?project_id=p1&target_id=t1");
  });

  it("has no Ask tab for someone who may not ask the agents, and never asks for it", async () => {
    const calls = serve("/targets/t1?tab=ask");
    expect(await screen.findByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByRole("tab", { name: "Ask" })).not.toBeInTheDocument();
    expect(calls.some((c) => c.includes("/ai/ask"))).toBe(false);
  });

  it("keeps ownership, the login, scan settings, catalog and flows under Settings", async () => {
    serve();
    await userEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    for (const present of ["Verification", "Login", "This target", "Function catalog", "Flows"]) {
      expect(await screen.findByRole("heading", { name: present })).toBeInTheDocument();
    }
    expect(screen.queryByRole("heading", { name: "Risk now" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Delete target" })).not.toBeInTheDocument();
  });

  it("puts one line in place of each setting the edition lacks", async () => {
    serve("/targets/t1?tab=settings", (path) =>
      path === "/system/entitlements" ? entitlements("community") : undefined,
    );
    const panel = async (name: string) =>
      within((await screen.findByRole("heading", { name })).closest("section")!);
    expect(await (await panel("Login")).findByText("Authenticated scanning needs Standard.")).toBeInTheDocument();
    expect(await (await panel("Function catalog")).findByText("Function catalogs need Professional.")).toBeInTheDocument();
    expect(await (await panel("Flows")).findByText("Flows need Standard.")).toBeInTheDocument();
    for (const gone of ["Build catalog", "Upload recording"]) {
      expect(screen.queryByRole("button", { name: new RegExp(gone) })).not.toBeInTheDocument();
    }
    expect(screen.queryByLabelText("Name of the flow")).not.toBeInTheDocument();
    // Each points to where the edition is changed.
    for (const link of screen.getAllByRole("link", { name: "Licensing" })) {
      expect(link).toHaveAttribute("href", "/admin/licensing");
    }
  });

  it("keeps a flow recorded before, readable, whatever the edition", async () => {
    serve("/targets/t1?tab=settings", (path) =>
      path === "/system/entitlements"
        ? entitlements("community")
        : path === "/targets/t1/flows"
          ? [{ id: "fl1", name: "Checkout", status: "recorded", recording: { steps: 4 }, chain: [], tests: [], marks: {} }]
          : undefined,
    );
    expect(await screen.findByText("Checkout")).toBeInTheDocument();
    expect(screen.queryByText("Flows need Standard.")).not.toBeInTheDocument();
  });

  it("asks the Spec agent to review a catalog nobody has reviewed yet, once", async () => {
    const SPEC = {
      id: "sp1",
      project_id: "p1",
      target_id: "t1",
      filename: "orders.md",
      source_format: "markdown",
      size: 120,
      sha256: "ab",
      function_count: 4,
      approved_count: 0,
      approved_at: null,
      created_at: "2026-11-20T00:00:00Z",
    };
    const sent: unknown[] = [];
    let proposed = false;
    const calls = stubApi((method, path, body) => {
      if (method === "GET" && path === "/targets/t1") return WEB;
      if (method === "GET" && path === "/projects/p1") return PROJECT;
      if (method === "GET" && path === "/targets/t1/specs") return [SPEC];
      if (method === "GET" && path.startsWith("/ai/proposals?")) {
        return proposed ? [{ id: "ap1", agent: "spec", subject_id: "sp1", status: "pending" }] : [];
      }
      if (method === "POST" && path === "/ai/proposals") {
        sent.push(body);
        proposed = true;
        return { id: "ap1", agent: "spec", subject_id: "sp1", status: "pending", title: "Catalog review" };
      }
      if (method === "GET" && /^\/targets\/t1\/(scans|findings|schedules|pentests|attempts|flows)/.test(path)) return [];
      return undefined;
    });
    vi.stubGlobal("ResizeObserver", NoopResizeObserver);
    renderApp(
      <Routes>
        <Route path="/targets/:targetId" element={<TargetPage />} />
      </Routes>,
      { permissions: [...PERMISSIONS, "ai:propose"], url: "/targets/t1?tab=settings" },
    );
    const panel = within((await screen.findByRole("heading", { name: "Function catalog" })).closest("section")!);
    await userEvent.click(await panel.findByRole("button", { name: "Propose a catalog review" }));
    await vi.waitFor(() => expect(sent).toEqual([{ agent: "spec", subject_id: "sp1" }]));
    // Proposed: it waits for a decision, and is not offered again.
    expect(await panel.findByText("Review proposed · waiting for approval")).toBeInTheDocument();
    expect(panel.queryByRole("button", { name: "Propose a catalog review" })).not.toBeInTheDocument();
    expect(calls.filter((c) => c === "POST /ai/proposals")).toHaveLength(1);
  });

  it("offers no catalog review to someone who may not ask the agents", async () => {
    serve("/targets/t1?tab=settings", (path, method) =>
      method === "GET" && path === "/targets/t1/specs"
        ? [{ id: "sp1", function_count: 4, approved_count: 0, approved_at: null }]
        : undefined,
    );
    expect(await screen.findByRole("button", { name: /Manage catalog/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Propose a catalog review" })).not.toBeInTheDocument();
  });

  it("deletes the target from More actions, after asking", async () => {
    const calls = serve();
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Delete target…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Delete this target?" }));
    expect(dialog.getByRole("button", { name: "Delete target" })).toBeInTheDocument();
    expect(calls).not.toContain("DELETE /targets/t1");
  });

  it("opens the tab the address names", async () => {
    serve("/targets/t1?tab=activity");
    expect(await screen.findByRole("heading", { name: "Activity" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Activity" })).toHaveAttribute("aria-selected", "true");
  });
});
