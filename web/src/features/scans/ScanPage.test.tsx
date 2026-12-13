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

  it("says what is new on the target under what changed, the names behind a count", async () => {
    const seen = {
      ...DONE,
      summary: {
        ...DONE.summary!,
        appeared: {
          compared_scans: 4,
          counts: { hosts: 1, ports: 0, functions: 2 },
          hosts: ["10.20.30.6"],
          ports: [],
          functions: ["GET /api/orders/{n}", "DELETE /api/orders/{n}"],
          not_compared: [],
        },
      },
    } as ScanPageData;
    serve(seen);
    open(seen);
    const changed = await screen.findByRole("region", { name: "What changed" });
    expect(within(changed).getByText("New on the target")).toBeInTheDocument();
    expect(within(changed).getByRole("button", { name: "0 open ports" })).toBeDisabled();
    expect(within(changed).queryByText("DELETE /api/orders/{n}")).not.toBeInTheDocument();
    await userEvent.click(within(changed).getByRole("button", { name: "2 API functions" }));
    expect(within(changed).getByText("DELETE /api/orders/{n}")).toBeInTheDocument();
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

  it.each(["completed", "failed", "cancelled", "rejected", "blocked"] as const)(
    "keeps planned checks visible when a %s record has no results", async (status) => {
      const saved = { ...DONE, status, engines: {} };
      serve(saved);
      open(saved);
      const tab = await screen.findByRole("tab", { name: /^Coverage.*0 of 2 checks done$/ });
      await userEvent.click(tab);
      expect(await screen.findByText(/^Coverage · /)).toHaveTextContent("2 checks · 0 done · 2 not run");
    },
  );

  it("labels the summary partial when planned checks have no saved results", async () => {
    const saved = { ...DONE, partial_reason: "", engines: {} };
    serve(saved);
    open(saved);
    await screen.findByRole("tab", { name: /^Coverage.*0 of 2 checks done$/ });
    expect(screen.getByText("Partial results")).toBeVisible();
    expect(screen.getByText(/0 of 2 checks finished/)).toBeVisible();
    expect(screen.queryByText(/^Finished /)).not.toBeInTheDocument();
  });

  it("treats missing flags and missing check records as limitations", async () => {
    const saved = { ...DONE, engines: { ...DONE.engines, security_headers: { available: true, findings: 0, detail: "" } } };
    serve(saved);
    open(saved);
    const tab = await screen.findByRole("tab", { name: /^Coverage.*1 of 2 checks done$/ });
    expect(screen.getByText("Partial results")).toBeVisible();
    await userEvent.click(tab);
    expect(await screen.findByText(/^Coverage · /)).toHaveTextContent("1 unknown");
  });

  it("does not present an empty historical record as complete", async () => {
    const saved = { ...DONE, test_classes: [], plan: {}, engines: {} };
    serve(saved);
    open(saved);
    expect(await screen.findByText("Partial results")).toBeVisible();
    expect(screen.getByText(/No check results were recorded/)).toBeVisible();
  });

  it("keeps the explicit failed-check notice when there is no partial reason", async () => {
    const saved = {
      ...DONE,
      engines: { ...DONE.engines, security_headers: { available: true, failed: true, findings: 0, detail: "" } },
    };
    serve(saved);
    open(saved);
    expect(await screen.findByText(/1 check did not finish/)).toBeVisible();
  });

  it.each([
    { finished_at: DONE.started_at, expected: "ran 0 s" },
    { finished_at: "2026-11-26T04:04:00Z", expected: "duration unavailable" },
    { finished_at: "broken", expected: "duration unavailable" },
  ])("shows $expected for a finish time of $finished_at", async ({ finished_at, expected }) => {
    const saved = { ...DONE, finished_at };
    serve(saved);
    open(saved);
    expect(await screen.findByText(/^Finished /)).toHaveTextContent(expected);
    expect(screen.queryByText(/NaN|Invalid Date/)).not.toBeInTheDocument();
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
    // Coverage is a tab, named with how many of the plan's checks ran to their end.
    expect(screen.queryByText(/^Coverage · /)).not.toBeInTheDocument();
    const coverage = screen.getByRole("tab", { name: /^Coverage/ });
    expect(coverage).toHaveAccessibleName(/\d+ of \d+ checks done$/);
    await userEvent.click(coverage);
    expect(await screen.findByText(/^Coverage · /)).toBeInTheDocument();
    // A check's requests are on the Requests tab: choosing one goes there, filtered to it.
    await userEvent.click(screen.getAllByRole("button", { name: /./, description: "Show this check's requests" })[0]!);
    expect(screen.getByRole("tab", { name: /Requests/ })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByRole("button", { name: /only · show all$/ })).toBeInTheDocument();
    expect(screen.queryByText(/^Coverage · /)).not.toBeInTheDocument();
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

describe("a scan's page · a run under way", () => {
  const at = (key: string, kind: string, state: string, over: Record<string, unknown> = {}) => ({
    key,
    kind,
    state,
    started_at: state === "pending" ? null : "2026-11-26T04:05:01Z",
    seconds: state === "pending" || state === "running" ? null : 0.5,
    requests: state === "pending" ? 0 : 3,
    detail: "",
    ...over,
  });
  const RUNNING = {
    ...DONE,
    id: "s6",
    status: "running",
    finished_at: null,
    summary: null,
    timeline: undefined,
    findings_total: 0,
    findings_new: 0,
    findings_reopened: 0,
    engines: {},
    requests_made: 0,
    plan: { ...DONE.plan, test_classes: ["security_headers", "cors_misconfig", "input_reflection", "nuclei", "zap"], crawl: true },
    progress: {
      phase: "nuclei",
      started_at: "2026-11-26T04:09:00Z",
      requests: 454,
      total: 17454,
      percent: 2,
      templates: 10551,
      step: 6,
      steps: 8,
      sent: 308,
      budget: 6000,
      stages: [
        at("auth.login", "auth", "done"),
        at("crawl", "crawl", "done"),
        at("security_headers", "check", "done"),
        at("cors_misconfig", "check", "partial", { detail: "Incomplete — 2 of 6 request(s) got no answer" }),
        at("input_reflection", "check", "done"),
        at("nuclei", "engine", "running"),
        at("zap", "engine", "pending"),
        at("store", "store", "pending"),
      ],
    },
  } as unknown as ScanPageData;

  it("leads, across the page, with the stage at work and how far the whole run has come", async () => {
    serve(RUNNING);
    open(RUNNING);
    const run = within(await screen.findByRole("region", { name: "Run progress" }));
    expect(run.getByText("Now · Stage 6 of 8")).toBeInTheDocument();
    expect(run.getByText("Nuclei")).toBeInTheDocument();
    expect(run.getByText("ZAP baseline")).toBeInTheDocument();
    // The engine's own count, beside its own bar: never mistaken for the whole run's.
    expect(run.getByText(/^454 of about 17,454 requests · 10,551 templates/)).toBeInTheDocument();
    expect(run.getByRole("progressbar", { name: "Nuclei progress" })).toHaveAttribute("aria-valuenow", "2");
    expect(run.getByText("4 done").parentElement).toHaveTextContent("4 done · 1 incomplete · 1 running · 2 waiting");
    // The run's own requests are the built-in checks', as its finished numbers count them.
    const so = within(run.getByRole("group", { name: "This run so far" }));
    expect(so.getByText("308")).toBeInTheDocument();
    expect(so.getByText("of 6,000 budget")).toBeInTheDocument();
    expect(so.getByText("Listed when the run ends")).toBeInTheDocument();
    // Nothing is waiting to be read beside it: no findings column, no rail.
    expect(screen.queryByRole("region", { name: "Findings from this scan" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "How it ran" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "What it tested" })).not.toBeInTheDocument();
  });

  it("lists every stage by the part of the run it belongs to, each with its state in a word", async () => {
    serve(RUNNING);
    open(RUNNING);
    const stages = within(await screen.findByRole("region", { name: "Stages" }));
    expect(stages.getByText("4 of 8 done")).toBeInTheDocument();
    const items = (name: string) => within(stages.getByRole("list", { name })).getAllByRole("listitem");
    expect(items("Prepare").map((li) => li.textContent)).toEqual(["Login", "Crawl"]);
    expect(items("Built-in checks").map((li) => li.textContent)).toEqual([
      "Security headers",
      "CORS policy· Incomplete",
      "Input reflection",
    ]);
    expect(items("Engines").map((li) => li.textContent)).toEqual(["Nuclei· Running", "ZAP baseline· Next"]);
    expect(items("Finish").map((li) => li.textContent)).toEqual(["Store findings"]);
    // Why a stage did not finish is not on the page.
    expect(screen.queryByText(/got no answer/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Details of/ })).not.toBeInTheDocument();
    expect(stages.getByText(/^Severity floor:/)).toHaveTextContent("Severity floor: low · Not in this plan: destructive tests, port scan");
  });

  it("opens what a stage said of itself for whoever runs the installation", async () => {
    serve(RUNNING);
    open(RUNNING, ["targets:read", "scans:run", "system:manage"]);
    await userEvent.click(await screen.findByRole("button", { name: "Details of CORS policy" }));
    expect(await screen.findByText("Incomplete — 2 of 6 request(s) got no answer")).toBeInTheDocument();
  });

  it("stops claiming a share once an engine has sent more than it estimated", async () => {
    const past = { ...RUNNING, progress: { ...RUNNING.progress!, requests: 17602, percent: 100 } } as ScanPageData;
    serve(past);
    open(past);
    const run = within(await screen.findByRole("region", { name: "Run progress" }));
    expect(run.getByText(/^17,602 requests · 10,551 templates/)).not.toHaveTextContent("17,454");
    expect(run.getByRole("progressbar", { name: "Nuclei progress" })).not.toHaveAttribute("aria-valuenow");
    expect(run.queryByText(/%$/)).not.toBeInTheDocument();
    expect(run.getByText(/Sent more than the 17,454 requests it estimated/)).toHaveTextContent("Still running.");
  });

  it("says a run is stopping, and names no stage after it", async () => {
    const stopping = { ...RUNNING, stop_requested: true } as ScanPageData;
    serve(stopping);
    open(stopping);
    const run = within(await screen.findByRole("region", { name: "Run progress" }));
    expect(run.getByText("Stopping · Stage 6 of 8")).toBeInTheDocument();
    expect(run.queryByText("Next")).not.toBeInTheDocument();
    expect(screen.queryByText(/· Next/)).not.toBeInTheDocument();
  });

  it("shows a queued scan the stages its plan will go through", async () => {
    const queued = { ...RUNNING, status: "queued", queue_position: 2, progress: null, started_at: null } as ScanPageData;
    serve(queued);
    open(queued);
    expect(await screen.findByText(/Waiting in the queue — number 2 in line/)).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Run progress" })).not.toBeInTheDocument();
    const stages = within(screen.getByRole("region", { name: "Stages" }));
    // Crawl, three checks, two engines and storing: a login comes with the target, once it runs.
    expect(stages.getByText("7 planned")).toBeInTheDocument();
    expect(within(stages.getByRole("list", { name: "Engines" })).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Nuclei",
      "ZAP baseline",
    ]);
    expect(stages.getAllByText("Waiting")).toHaveLength(4);
  });
});

describe("a scan's page · a run that broke off", () => {
  const BROKE_OFF = {
    ...DONE,
    id: "s5",
    status: "failed",
    error: "Interrupted: the scan executor 'worker' stopped responding. Plan the scan again.",
    timeline: [
      { key: "crawl", kind: "crawl", state: "done", started_at: null, seconds: 30, requests: 40, detail: "" },
      { key: "security_headers", kind: "check", state: "done", started_at: null, seconds: 3, requests: 12, detail: "" },
      { key: "injection_probes", kind: "check", state: "failed", started_at: null, seconds: 9, requests: 50, detail: "" },
      { key: "open_redirect", kind: "check", state: "skipped", started_at: null, seconds: null, requests: 0, detail: "" },
      { key: "store", kind: "store", state: "skipped", started_at: null, seconds: null, requests: 0, detail: "" },
    ],
  } as unknown as ScanPageData;

  it("offers to plan the checks it did not finish, and opens the new plan", async () => {
    const asked: string[] = [];
    serve(BROKE_OFF, (method, path) => {
      if (method !== "POST" || path !== "/scans/s5/resume") return undefined;
      asked.push(path);
      return { ...BROKE_OFF, id: "s6", status: "awaiting_approval" };
    });
    open(BROKE_OFF);
    const resume = await screen.findByRole("button", { name: "Resume (2 checks left)" });
    expect(screen.getByRole("button", { name: "About resuming a scan" })).toBeInTheDocument();
    await userEvent.click(resume);
    await vi.waitFor(() => expect(asked).toEqual(["/scans/s5/resume"]));
  });

  it("offers nothing to someone who may not run scans, nor for a run that finished", async () => {
    serve(BROKE_OFF);
    open(BROKE_OFF, ["targets:read"]);
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByRole("button", { name: /Resume/ })).not.toBeInTheDocument();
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
