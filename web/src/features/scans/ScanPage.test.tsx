/* A scan's own page (/scans/:id): named by its target, what changed first,
   its numbers once, the findings it reported as links, how it ran and what
   it tested; the requests and the plan behind tabs; a plan that waits leads
   with its facts and the decision. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { FindingRow, Me } from "@/lib/types";
import type { ScanPageData } from "@/lib/types_scans";
import { renderApp, stubApi } from "@/test/harness";
import { ScanPage } from "./ScanPage";

const brief = (id: string, title: string) => ({ id, title, severity: "high", status: "open", endpoint: "/", cwe: "CWE-1" });

const DONE = {
  id: "s2",
  project_id: "p1",
  target_id: "t1",
  target_hostname: "127.0.0.1",
  target_label: "Shipment tracking",
  target_base_url: "http://127.0.0.1:8103",
  project_name: "Shipment Tracking & Partner API",
  organization_name: "Brightwater Logistics",
  requested_by: "u1",
  requested_by_name: "Priya Raman",
  approved_by: "u2",
  approved_by_name: "Daniel Reyes",
  decided_by_name: "",
  status: "completed",
  profile: "full",
  intensity: "active",
  severity_floor: "low",
  test_classes: ["security_headers", "input_reflection"],
  destructive: false,
  plan: {
    test_classes: ["security_headers", "input_reflection"],
    max_requests: 6000,
    estimated_requests: 5400,
    rate_per_second: 4,
    notes: [],
    destructive_classes: [],
    scoped_endpoints: [],
  },
  engines: {
    security_headers: { available: true, findings: 1, detail: "", requests: 1, complete: true },
    input_reflection: { available: true, findings: 2, detail: "", requests: 212, complete: true },
  },
  requests_made: 5213,
  requests_blocked: 0,
  findings_new: 1,
  findings_total: 3,
  findings_reopened: 1,
  blocked_reasons: [],
  error: "",
  partial_reason: "",
  approved_at: "2026-11-26T04:05:00Z",
  decision_note: "",
  started_at: "2026-11-26T04:05:00Z",
  finished_at: "2026-11-26T04:43:00Z",
  created_at: "2026-11-26T04:04:00Z",
  timeline: [
    { key: "security_headers", kind: "check", state: "done", started_at: "2026-11-26T04:05:01Z", seconds: 0.4, requests: 1, detail: "" },
  ],
  summary: {
    previous_scan_id: "s1",
    previous_finished_at: "2026-11-19T04:00:00Z",
    counts: { new: 1, reopened: 1, no_longer_observed: 4, unchanged: 1, not_checked: 0 },
    new: [brief("f-new", "Admin panel reachable without login")],
    reopened: [brief("f-again", "Open redirect via parameter next")],
    no_longer_observed: [],
  },
} as unknown as ScanPageData;

const PREVIOUS = { ...DONE, id: "s1", summary: null, created_at: "2026-11-19T03:00:00Z", finished_at: "2026-11-19T04:00:00Z" };

const finding = (id: string, title: string, over: Partial<FindingRow> = {}): FindingRow =>
  ({
    id,
    project_id: "p1",
    target_id: "t1",
    title,
    severity: "medium",
    status: "open",
    cwe: "CWE-79",
    cve: "",
    endpoint: "/search",
    param: "q",
    engine: "builtin",
    assignee_name: "",
    ...over,
  }) as unknown as FindingRow;

const FINDINGS = [
  finding("f-new", "Admin panel reachable without login", { found_by: { scan_id: "s2" } as FindingRow["found_by"] }),
  finding("f-again", "Open redirect via parameter next", { status: "reopened" }),
  finding("f-old", "Site served over cleartext HTTP", { status: "in_progress", assignee_name: "Tom Lindqvist" }),
];

function serve(scan: ScanPageData, extra: (method: string, path: string, body: unknown) => unknown = () => undefined) {
  const bodies: Record<string, unknown> = {};
  const calls = stubApi((method, path, body) => {
    const own = extra(method, path, body);
    if (own !== undefined) return own;
    if (method === "POST") bodies[path] = body;
    if (path === `/scans/${scan.id}`) return scan;
    if (path === "/scans/s1") return PREVIOUS;
    if (path === `/scans/${scan.id}/findings`) return FINDINGS;
    if (path.startsWith(`/scans/${scan.id}/requests`)) return [];
    if (path === "/scans/s1/compare/s2") return { a: PREVIOUS, b: scan, only_a: [], only_b: [brief("f-new", "Admin panel")], both: [] };
    if (path === "/projects/p1") return { id: "p1", window_end: "2099-12-13T18:00:00Z" };
    if (method === "POST" && path === `/scans/${scan.id}/approve`) return { ...scan, status: "running" };
    return undefined;
  });
  return { calls, bodies };
}

function open(scan: ScanPageData, permissions = ["targets:read", "scans:run"], user = { id: "u3" } as Me) {
  renderApp(
    <Routes>
      <Route path="/scans/:scanId" element={<ScanPage />} />
    </Routes>,
    { permissions, url: `/scans/${scan.id}`, user },
  );
}

afterEach(() => vi.unstubAllGlobals());

describe("a scan's page · a finished run", () => {
  it("is named by its target, says how it ended, and carries its target, project, people and budget", async () => {
    serve(DONE);
    open(DONE);
    expect(await screen.findByRole("heading", { level: 1, name: "Full scan · Shipment tracking · 26 Nov" })).toBeInTheDocument();
    expect(screen.getByText(/^Finished 26 Nov 2026, \d\d:43 · ran 38 min/)).toBeInTheDocument();
    const target = screen.getByRole("link", { name: /Shipment tracking/ });
    expect(target).toHaveAttribute("href", "/targets/t1");
    // By its name and port, never only its address.
    expect(target).toHaveTextContent("127.0.0.1:8103");
    expect(screen.getByRole("link", { name: /Shipment Tracking & Partner API/ })).toHaveAttribute("href", "/projects/p1");
    expect(screen.getByText("Asked by Priya Raman · approved by Daniel Reyes")).toBeInTheDocument();
    expect(screen.getByText("Request budget 6,000")).toBeInTheDocument();
  });

  it("names no request budget for a port scan, which sends connections, not requests", async () => {
    const ports = {
      ...DONE,
      test_classes: ["network_services"],
      plan: { ...DONE.plan, test_classes: ["network_services"], ports: [22, 80, 443] },
    } as ScanPageData;
    serve(ports);
    open(ports);
    expect(await screen.findByRole("heading", { level: 1 })).toBeInTheDocument();
    expect(screen.queryByText(/Request budget/)).not.toBeInTheDocument();
  });

  it("puts what changed since the last run first, with the comparison a click away", async () => {
    serve(DONE);
    open(DONE);
    const changed = await screen.findByRole("region", { name: "What changed" });
    // The run it is compared with is named once it has been read.
    expect(await within(changed).findByText("Since the full scan of 19 Nov")).toBeInTheDocument();
    expect(within(changed).getByText("1 new")).toBeInTheDocument();
    expect(within(changed).getByText("1 reopened")).toBeInTheDocument();
    expect(within(changed).getByText("4 no longer seen")).toBeInTheDocument();
    await userEvent.click(within(changed).getByRole("button", { name: "See what changed" }));
    expect(await screen.findByRole("dialog", { name: "Compare scans" })).toBeInTheDocument();
  });

  it("says its numbers once, then the findings it reported, each a link to its page", async () => {
    serve(DONE);
    open(DONE);
    const numbers = await screen.findByLabelText("This run in numbers");
    expect(numbers).toHaveTextContent(/Findings\s*3/);
    expect(numbers).toHaveTextContent(/Requests\s*5,213\s*of 6,000/);
    expect(screen.getAllByLabelText("This run in numbers")).toHaveLength(1);

    const list = await screen.findByRole("region", { name: "Findings from this scan" });
    const first = await within(list).findByRole("link", { name: /Admin panel reachable without login/ });
    expect(first).toHaveAttribute("href", "/findings/f-new");
    expect(first).toHaveTextContent("New");
    expect(within(list).getByRole("link", { name: /Open redirect/ })).toHaveTextContent("Reopened");
    expect(within(list).getByText("In progress · Tom Lindqvist")).toBeInTheDocument();

    // Filtered to what this run reported first, or saw again after a fix.
    await userEvent.click(within(list).getByRole("radio", { name: /^New/ }));
    expect(within(list).getAllByRole("link")).toHaveLength(1);
    await userEvent.click(within(list).getByRole("radio", { name: /^Reopened/ }));
    expect(within(list).getByRole("link", { name: /Open redirect/ })).toBeInTheDocument();
    expect(within(list).queryByRole("link", { name: /Admin panel/ })).not.toBeInTheDocument();
  });

  it("says how it ran and what it tested beside them", async () => {
    serve(DONE);
    open(DONE);
    expect(await screen.findByRole("heading", { name: "How it ran" })).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Stages of this run" })).toBeInTheDocument();
    const tested = within(screen.getByRole("heading", { name: "What it tested" }).closest("section")!);
    expect(tested.getByText("Security headers")).toBeInTheDocument();
    expect(tested.getByText(/Severity floor:/)).toHaveTextContent("Not in this plan: destructive tests, port scan, crawl.");
  });

  it("keeps the requests and the plan behind tabs, and plans it again (never runs it again)", async () => {
    const planned: unknown[] = [];
    serve(DONE, (method, path, body) => {
      if (method !== "POST" || path !== "/targets/t1/scans") return undefined;
      planned.push(body);
      return { ...DONE, id: "s3", status: "awaiting_approval" };
    });
    open(DONE);
    await screen.findByRole("region", { name: "Findings from this scan" });
    expect(screen.queryByText("Coverage")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: /Requests/ }));
    expect(await screen.findByText(/^Coverage · /)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: "Plan" }));
    expect(await screen.findByRole("region", { name: "What it sends" })).toBeInTheDocument();
    expect(screen.getByText(/Approved 26 Nov 2026, \d\d:05 by Daniel Reyes/)).toBeInTheDocument();

    expect(screen.queryByRole("button", { name: /Run again/ })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Plan again" }));
    await vi.waitFor(() => expect(planned[0]).toMatchObject({ profile: "full", intensity: "active" }));
  });
});

describe("a scan's page · a plan that waits", () => {
  const WAITING = {
    ...DONE,
    id: "s4",
    status: "awaiting_approval",
    approved_by: null,
    approved_by_name: "",
    approved_at: null,
    started_at: null,
    finished_at: null,
    summary: null,
    timeline: [],
    findings_total: 0,
    plan: { ...DONE.plan, request_note: "Before the release" },
  } as unknown as ScanPageData;

  it("leads with the plan's facts, the note of who asked, and the decision", async () => {
    const { calls } = serve(WAITING);
    open(WAITING);
    expect(await screen.findByText(/^Waits for approval · asked 26 Nov 2026/)).toBeInTheDocument();
    expect(screen.getByText("Nothing has been sent yet")).toBeInTheDocument();
    expect(screen.getByText("Note from Priya Raman")).toBeInTheDocument();
    expect(screen.getByText("Before the release")).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "What it sends" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Approve and run" }));
    await vi.waitFor(() => expect(calls).toContain("POST /scans/s4/approve"));
  });

  it("offers no decision to someone who may only read it", async () => {
    serve(WAITING);
    open(WAITING, ["targets:read"]);
    expect(await screen.findByRole("region", { name: "What it sends" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve and run" })).not.toBeInTheDocument();
  });
});

describe("a scan's page · a rejected plan", () => {
  it("says who rejected it and why, and offers to plan it again", async () => {
    const REJECTED = {
      ...DONE,
      id: "s5",
      status: "rejected",
      approved_by: null,
      approved_by_name: "",
      decided_by_name: "Daniel Reyes",
      decision_note: "Wait for the client's go-ahead",
      summary: null,
      started_at: null,
      timeline: [],
    } as unknown as ScanPageData;
    serve(REJECTED);
    open(REJECTED);
    expect(await screen.findByText("Rejected by Daniel Reyes; nothing was sent")).toBeInTheDocument();
    expect(screen.getByText("“Wait for the client's go-ahead”")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Plan again" })).toHaveAttribute("href", "/scans?new=1&target=t1");
  });
});

describe("a scan's page · one that cannot be read", () => {
  it("says so and leads back to Scans", async () => {
    stubApi(() => undefined);
    open(DONE);
    expect(await screen.findByText("Scan not found")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to Scans" })).toHaveAttribute("href", "/scans");
  });
});
