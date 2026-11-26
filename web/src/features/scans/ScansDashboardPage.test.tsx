/* The Scans page: a pentest's rounds as one line, each target by its name,
   tabs that count what the monitor counts, and "New scan" — a target that is
   ready, then the plan. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ScanRow } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { ScansDashboardPage } from "./ScansDashboardPage";

const scan = (over: Partial<ScanRow>): ScanRow => ({
  id: "s",
  project_id: "p1",
  target_id: "t1",
  target_hostname: "shop.example",
  requested_by: "u1",
  status: "completed",
  profile: "full",
  intensity: "active",
  severity_floor: "info",
  test_classes: [],
  destructive: false,
  plan: {},
  engines: {},
  requests_made: 0,
  requests_blocked: 0,
  findings_new: 0,
  findings_total: 0,
  findings_reopened: 0,
  blocked_reasons: [],
  error: "",
  partial_reason: "",
  approved_at: null,
  decision_note: "",
  started_at: null,
  finished_at: null,
  created_at: "2026-11-23T07:00:00Z",
  ...over,
});

// Newest first, as the list is served.
const SCANS: ScanRow[] = [
  scan({ id: "q", target_id: "t2", target_hostname: "api.example", status: "queued", queue_position: 1, created_at: "2026-11-25T10:00:00Z" }),
  scan({ id: "r2", pentest_id: "pt1", round: 2, status: "awaiting_approval", created_at: "2026-11-24T10:00:00Z" }),
  scan({
    id: "alone",
    target_id: "t2",
    target_hostname: "api.example",
    findings_total: 1234,
    requests_made: 40,
    started_at: "2026-11-23T09:00:00Z",
    finished_at: "2026-11-23T09:01:00Z",
    created_at: "2026-11-23T09:00:00Z",
  }),
  scan({
    id: "r1",
    pentest_id: "pt1",
    round: 1,
    findings_total: 4,
    pentest_findings: 4,
    started_at: "2026-11-23T07:00:00Z",
    finished_at: "2026-11-23T07:05:00Z",
  }),
];

const target = (over: Partial<TargetRow>): TargetRow =>
  ({
    id: "t1",
    project_id: "p1",
    project_name: "Q4 assessment",
    project_status: "active",
    type: "web_app",
    label: "Shop web",
    hostname: "shop.example",
    base_url: "https://shop.example",
    status: "ready",
    verification_status: "verified",
    window_open: true,
    actionable: true,
    gate_reasons: [],
    auth_kind: "none",
    ...over,
  }) as TargetRow;

const TARGETS: TargetRow[] = [
  target({}),
  target({ id: "t2", label: "Public API", hostname: "api.example", type: "api" }),
  target({ id: "t3", label: "Old site", hostname: "old.example", actionable: false, verification_status: "pending" }),
  // An app is analysed, not scanned: neither offered nor counted as waiting.
  target({ id: "t4", label: "Shop app", hostname: "com.acme.shop", type: "mobile_app", actionable: false }),
];

function serve() {
  return stubApi((_method, path) => {
    const at = path.split("?")[0];
    if (at === "/scans") return SCANS;
    if (at === "/targets") return TARGETS;
    if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
    const one = /^\/scans\/([^/]+)$/.exec(path);
    if (one) return SCANS.find((s) => s.id === one[1]);
    if (/^\/scans\/[^/]+\/(findings|requests)/.test(path)) return [];
    return undefined;
  });
}

afterEach(() => vi.unstubAllGlobals());

describe("the Scans page · a pentest's rounds", () => {
  it("are one line, under the target's name, with the round that waits and its actions", async () => {
    serve();
    renderApp(<ScansDashboardPage />, { permissions: ["targets:read", "scans:run"], url: "/scans" });
    const toggle = await screen.findByRole("button", { name: "Show the 2 rounds of the pentest on Shop web" });
    // The pentest, and the two scans of the other target: three lines, not four.
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(3);
    const line = toggle.closest("tr")!;
    expect(within(line).getByText("Shop web")).toBeInTheDocument();
    expect(within(line).getByText("shop.example")).toBeInTheDocument();
    expect(within(line).getAllByText(/Pentest/).length).toBeGreaterThan(0);
    expect(within(line).getAllByText("Round 2: Awaiting approval").length).toBeGreaterThan(0);
    expect(within(line).getByRole("button", { name: /Approve/ })).toBeInTheDocument();

    // Open, it lists each round, newest first; each opens its own details.
    await userEvent.click(toggle);
    const rounds = screen.getAllByRole("button", { name: /^Open scan details: round/ });
    expect(rounds.map((b) => b.textContent)).toEqual(["Round 2", "Round 1"]);
    await userEvent.click(rounds[1]!);
    expect(await screen.findByRole("dialog", { name: "Scan detail" })).toBeInTheDocument();
  });

  it("names a scan by its target, opens it from the name or the line, and links the target from its details", async () => {
    serve();
    renderApp(<ScansDashboardPage />, { permissions: ["targets:read"], url: "/scans" });
    const open = await screen.findByRole("button", { name: "Open scan details: Public API, Full, Completed" });
    const line = open.closest("tr")!;
    expect(within(line).getByText("api.example")).toBeInTheDocument();
    expect(within(line).getByText("1,234")).toBeInTheDocument();
    // One way in: no "Scan details" text on every line.
    expect(screen.queryByText("Scan details")).not.toBeInTheDocument();
    await userEvent.click(within(line).getByText("api.example"));
    const dialog = await screen.findByRole("dialog", { name: "Scan detail" });
    expect(within(dialog).getByRole("link", { name: "Public API" })).toHaveAttribute("href", "/projects/p1/targets/t2");
  });

  it("counts in each tab what the tab shows: queued or running apart from what needs approval", async () => {
    serve();
    renderApp(<ScansDashboardPage />, { permissions: ["targets:read"], url: "/scans" });
    await screen.findByRole("button", { name: /Show the 2 rounds/ });
    expect(screen.getByRole("radio", { name: /^All/ })).toHaveTextContent("3");
    // The queued scan; not the plan that waits for an approver.
    expect(screen.getByRole("radio", { name: /^Queued or running/ })).toHaveTextContent("1");
    expect(screen.getByRole("radio", { name: /^Needs approval/ })).toHaveTextContent("1");
    expect(screen.queryByRole("radio", { name: /In progress/ })).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("radio", { name: /^Needs approval/ }));
    // The pentest whose round waits, with all its rounds.
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Show the 2 rounds of the pentest on Shop web" })).toBeInTheDocument();
  });

  it("finds a pentest by its target's name", async () => {
    serve();
    renderApp(<ScansDashboardPage />, { permissions: ["targets:read"], url: "/scans" });
    await screen.findByRole("button", { name: /Show the 2 rounds/ });
    await userEvent.type(screen.getByRole("searchbox", { name: "Search scans" }), "shop web");
    await vi.waitFor(() => expect(screen.getAllByRole("row").slice(1)).toHaveLength(1));
    expect(screen.getByRole("button", { name: /Show the 2 rounds/ })).toBeInTheDocument();
  });
});

describe("the Scans page · New scan", () => {
  it("offers the targets that are ready, to search, and plans the scan of the one picked", async () => {
    serve();
    renderApp(<ScansDashboardPage />, { permissions: ["targets:read", "scans:run"], url: "/scans" });
    await userEvent.click(await screen.findByRole("button", { name: "New scan" }));
    const picker = await screen.findByRole("dialog", { name: "New scan" });
    const list = await within(picker).findByRole("list", { name: "Targets ready to scan" });
    // Ready targets only, by name, host and project; the one that is not is counted, the app is not.
    expect(within(list).getAllByRole("button").map((b) => b.textContent)).toEqual([
      "Public APIapi.exampleQ4 assessment",
      "Shop webshop.exampleQ4 assessment",
    ]);
    expect(within(picker).getByText(/1 more target is not ready to scan/)).toBeInTheDocument();

    await userEvent.type(within(picker).getByRole("searchbox", { name: "Search targets" }), "api.ex");
    expect(within(list).getAllByRole("button")).toHaveLength(1);
    await userEvent.click(within(list).getByRole("button", { name: /Public API/ }));

    // The picker gives way to the plan of a scan of that target.
    const form = await screen.findByRole("dialog", { name: "New scan" });
    expect(within(form).getByText("api.example")).toBeInTheDocument();
    expect(within(form).getByRole("button", { name: "Create plan" })).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Targets ready to scan" })).not.toBeInTheDocument();
  });

  it("is not offered to someone who cannot run scans", async () => {
    serve();
    renderApp(<ScansDashboardPage />, { permissions: ["targets:read"], url: "/scans" });
    await screen.findByRole("button", { name: /Show the 2 rounds/ });
    expect(screen.queryByRole("button", { name: "New scan" })).not.toBeInTheDocument();
  });

  it("says when no target is ready", async () => {
    stubApi((_method, path) => {
      const at = path.split("?")[0];
      if (at === "/scans") return [];
      if (at === "/targets") return [TARGETS[2]];
      return undefined;
    });
    renderApp(<ScansDashboardPage />, { permissions: ["targets:read", "scans:run"], url: "/scans" });
    await userEvent.click(await screen.findByRole("button", { name: "New scan" }));
    const picker = await screen.findByRole("dialog", { name: "New scan" });
    expect(await within(picker).findByText("No target is ready to scan")).toBeInTheDocument();
    expect(within(picker).getByRole("link", { name: "Open Targets" })).toHaveAttribute("href", "/targets");
  });
});
