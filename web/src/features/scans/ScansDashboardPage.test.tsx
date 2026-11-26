/* The Scans page: a pentest's rounds as one line, each target by its name
   with its project and who asked, filters that count what they show, a
   Schedules tab, and the New scan flow — what to test, its settings, then
   the plan to review and send. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { ScanRow } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import type { ScanScheduleRow } from "@/lib/types_scans";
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
  scan({
    id: "r2",
    pentest_id: "pt1",
    round: 2,
    status: "awaiting_approval",
    requested_by_name: "Priya Raman",
    created_at: "2026-11-24T10:00:00Z",
  }),
  scan({
    id: "alone",
    target_id: "t2",
    target_hostname: "api.example",
    findings_total: 1234,
    requests_made: 40,
    requested_by_name: "Priya Raman",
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
  target({ id: "t2", label: "Public API", hostname: "api.example", base_url: "https://api.example", type: "api" }),
  target({ id: "t3", label: "Old site", hostname: "old.example", actionable: false, verification_status: "pending" }),
  // An app is analysed, not scanned: neither offered nor counted as waiting.
  target({ id: "t4", label: "Shop app", hostname: "com.acme.shop", type: "mobile_app", actionable: false }),
];

const SCHEDULES = [
  {
    id: "sc1",
    project_id: "p1",
    target_id: "t1",
    name: "Nightly passive",
    profile: "full",
    intensity: "passive",
    cadence: "daily",
    cadence_label: "daily at 02:30 UTC",
    enabled: true,
    next_run_at: "2026-11-27T02:30:00Z",
    last_result: "",
    last_scan: null,
    approved_by: null,
    approved_by_name: null,
    approval_problem: "The schedule has no standing approval",
    target_label: "Shop web",
    target_hostname: "shop.example",
    project_name: "Q4 assessment",
    organization_name: "Acme",
  },
  {
    id: "sc2",
    project_id: "p1",
    target_id: "t2",
    name: "Weekly full",
    profile: "full",
    intensity: "active",
    cadence: "weekly",
    cadence_label: "weekly on Mon at 02:00 UTC",
    enabled: true,
    next_run_at: "2026-11-30T02:00:00Z",
    last_result: "",
    last_scan: null,
    approved_by: "u9",
    approved_by_name: "Daniel Reyes",
    approval_problem: "",
    target_label: "Public API",
    target_hostname: "api.example",
    project_name: "Q4 assessment",
    organization_name: "Acme",
  },
] as unknown as ScanScheduleRow[];

const PLAN = {
  test_classes: ["security_headers", "banner_disclosure"],
  estimated_requests: 4200,
  max_requests: 6000,
  rate_per_second: 4,
  notes: [],
  destructive_classes: [],
  scoped_endpoints: [],
};

function serve(extra: (method: string, path: string, body: unknown) => unknown = () => undefined) {
  const bodies: Record<string, unknown[]> = {};
  const calls = stubApi((method, path, body) => {
    const own = extra(method, path, body);
    if (own !== undefined) return own;
    const at = path.split("?")[0];
    if (method === "POST") (bodies[at!] ??= []).push(body);
    if (at === "/scans" && method === "GET") return SCANS;
    if (at === "/targets") return TARGETS;
    if (at === "/projects") return [{ id: "p1", name: "Q4 assessment", pic: "Daniel Reyes" }];
    if (at === "/assignees")
      return [
        { id: "u9", name: "Daniel Reyes", email: "d@x", role: "Lead" },
        { id: "u8", name: "Maya Okafor", email: "m@x", role: "Admin" },
      ];
    if (at === "/schedules") return SCHEDULES;
    if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
    if (path === "/system/scan-settings")
      return { settings: { second_approver: "off", disabled_checks: [], rate_active: 4, crawl_max_pages: 30, crawl_max_depth: 2 } };
    if (path === "/system/scan-engines") return { nuclei: { available: false, templates: false } };
    if (path === "/system/scan-presets") return [];
    if (path === "/projects/p1") return { id: "p1", pic: "Daniel Reyes", allow_destructive: false, allow_port_scan: false };
    if (method === "POST" && path === "/targets/t2/scans/preview") return { plan: PLAN, destructive: false };
    if (method === "POST" && path === "/targets/t2/scans") return { ...SCANS[2], id: "new", status: "awaiting_approval" };
    if (method === "POST" && path === "/targets/t2/schedules") return { ...SCHEDULES[1], id: "sc3" };
    const one = /^\/scans\/([^/]+)$/.exec(path);
    if (one) return SCANS.find((s) => s.id === one[1]);
    if (/^\/scans\/[^/]+\/(findings|requests)/.test(path)) return [];
    return undefined;
  });
  return { calls, bodies };
}

/** Where the app is: the address bar, as a test reads it. */
function Address() {
  const { pathname, search } = useLocation();
  return <output aria-label="Address">{pathname + search}</output>;
}

function open(permissions = ["targets:read", "scans:run", "findings:triage"], url = "/scans") {
  renderApp(
    <>
      <Routes>
        <Route path="/scans" element={<ScansDashboardPage />} />
        <Route path="/scans/:scanId" element={<p>The scan's page</p>} />
      </Routes>
      <Address />
    </>,
    { permissions, url },
  );
}

// Hidden from the accessibility tree while a dialog is open, so asked for as such.
const address = () => screen.getByRole("status", { name: "Address", hidden: true }).textContent;

afterEach(() => vi.unstubAllGlobals());

describe("the Scans page · its list", () => {
  it("lists a pentest's rounds as one line, under the target's name, with the round to review", async () => {
    serve();
    open();
    const toggle = await screen.findByRole("button", { name: "Show the 2 rounds of the pentest on Shop web" });
    // The pentest, and the two scans of the other target: three lines, not four.
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(3);
    const line = toggle.closest("tr")!;
    expect(within(line).getByText("Shop web")).toBeInTheDocument();
    expect(within(line).getByText("Q4 assessment")).toBeInTheDocument();
    expect(within(line).getAllByText(/Pentest/).length).toBeGreaterThan(0);
    expect(within(line).getAllByText("Round 2: Awaiting approval").length).toBeGreaterThan(0);
    // No approving from a row: its plan opens to be read first.
    expect(within(line).queryByRole("button", { name: /Approve|Reject/ })).not.toBeInTheDocument();
    await userEvent.click(within(line).getByRole("button", { name: "Review plan" }));
    expect(await screen.findByRole("dialog", { name: "Review scan plan" })).toBeInTheDocument();
    expect(address()).toBe("/scans");
  });

  it("opens each round, and each scan, on its own page", async () => {
    serve();
    open();
    await userEvent.click(await screen.findByRole("button", { name: /Show the 2 rounds/ }));
    const rounds = screen.getAllByRole("link", { name: /^Open the scan: round/ });
    expect(rounds.map((b) => b.textContent)).toEqual(["Round 2", "Round 1"]);
    expect(rounds[1]).toHaveAttribute("href", "/scans/r1");
    // The line opens it too.
    await userEvent.click(within(screen.getByRole("link", { name: /^Open the scan: Public API, Full, Completed/ }).closest("tr")!).getByText("1,234"));
    expect(await screen.findByText("The scan's page")).toBeInTheDocument();
    expect(address()).toBe("/scans/alone");
  });

  it("names each scan's target, project and who asked", async () => {
    serve();
    open(["targets:read"]);
    const link = await screen.findByRole("link", { name: "Open the scan: Public API, Full, Completed" });
    expect(link).toHaveAttribute("href", "/scans/alone");
    const line = link.closest("tr")!;
    expect(within(line).getByText("Q4 assessment")).toBeInTheDocument();
    expect(within(line).getByText("Priya Raman")).toBeInTheDocument();
    expect(within(line).getByText("1,234")).toBeInTheDocument();
  });

  it("filters by how runs stand and ended, each counting what it shows", async () => {
    serve();
    open();
    await screen.findByRole("button", { name: /Show the 2 rounds/ });
    const radio = (name: RegExp) => screen.getByRole("radio", { name });
    expect(radio(/^All/)).toHaveTextContent("3");
    // The queued scan; not the plan that waits for an approver.
    expect(radio(/^Queued or running/)).toHaveTextContent("1");
    expect(radio(/^Needs approval/)).toHaveTextContent("1");
    expect(radio(/^Completed/)).toHaveTextContent("1");
    expect(radio(/^Failed/)).toHaveTextContent("0");
    expect(radio(/^Partial/)).toHaveTextContent("0");

    await userEvent.click(radio(/^Needs approval/));
    // The pentest whose round waits, with all its rounds.
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Show the 2 rounds of the pentest on Shop web" })).toBeInTheDocument();
    await userEvent.click(radio(/^Completed/));
    expect(screen.getByRole("link", { name: /^Open the scan: Public API/ })).toBeInTheDocument();
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(1);
  });

  it("says how scanning stands under its title, with no eyebrow", async () => {
    serve();
    open();
    expect(await screen.findByText("1 queued · 1 waiting for approval")).toBeInTheDocument();
    expect(screen.queryByText("Assess")).not.toBeInTheDocument();
    // What the page is for is behind its ⓘ.
    expect(screen.queryByText(/pauses for human approval/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "About Scans" })).toBeInTheDocument();
  });

  it("gives someone who may only read no Action column, no Needs approval and no New scan", async () => {
    serve();
    open(["targets:read"]);
    await screen.findByRole("button", { name: /Show the 2 rounds/ });
    expect(screen.queryByRole("columnheader", { name: "Action" })).not.toBeInTheDocument();
    expect(screen.queryByRole("radio", { name: /^Needs approval/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Review plan" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New scan" })).not.toBeInTheDocument();
    expect(screen.getByText("1 queued")).toBeInTheDocument();
  });

  it("finds a pentest by its target's name", async () => {
    serve();
    open(["targets:read"]);
    await screen.findByRole("button", { name: /Show the 2 rounds/ });
    await userEvent.type(screen.getByRole("searchbox", { name: "Search scans" }), "shop web");
    await vi.waitFor(() => expect(screen.getAllByRole("row").slice(1)).toHaveLength(1));
    expect(screen.getByRole("button", { name: /Show the 2 rounds/ })).toBeInTheDocument();
  });
});

describe("the Scans page · schedules", () => {
  it("lists every schedule with its cadence, next run, approval, target and project", async () => {
    serve();
    open(["targets:read", "scans:run"]);
    await userEvent.click(await screen.findByRole("tab", { name: "Schedules" }));
    const waiting = (await screen.findByText("Nightly passive")).closest("tr")!;
    expect(within(waiting).getByText(/daily at 02:30 UTC/)).toBeInTheDocument();
    expect(within(waiting).getByRole("link", { name: "Shop web" })).toHaveAttribute("href", "/targets/t1?tab=runs");
    expect(within(waiting).getByText("Q4 assessment · Acme")).toBeInTheDocument();
    expect(within(waiting).getByText("Waiting for approval")).toBeInTheDocument();
    expect(within(waiting).getByText("Not until approved")).toBeInTheDocument();
    expect(within(waiting).getByRole("link", { name: "Review in Approvals" })).toHaveAttribute(
      "href",
      "/approvals?kind=schedule",
    );
    const approved = screen.getByText("Weekly full").closest("tr")!;
    expect(within(approved).getByText("Approved by Daniel Reyes")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("radio", { name: /^Waiting for approval/ }));
    expect(screen.queryByText("Weekly full")).not.toBeInTheDocument();
  });
});

describe("the Scans page · New scan", () => {
  it("opens the flow from its address, lists every target, and greys those that cannot be scanned with who can lift it", async () => {
    serve();
    open();
    await userEvent.click(await screen.findByRole("button", { name: "New scan" }));
    expect(address()).toBe("/scans?new=1");
    const flow = within(await screen.findByRole("dialog", { name: "New scan" }));
    const targets = await flow.findByRole("radiogroup", { name: "Targets" });
    // Ready targets first; the app is analysed, not scanned, and is not listed.
    const choices = within(targets).getAllByRole("radio");
    expect(choices).toHaveLength(3);
    expect(within(targets).getByRole("radio", { name: /Old site/ })).toBeDisabled();
    expect(await within(targets).findByText(/Ask Daniel Reyes \(Lead\) to verify its ownership/)).toBeInTheDocument();
    expect(within(targets).getByText(/Needs verification/)).toBeInTheDocument();
    expect(flow.getByRole("button", { name: "Next" })).toBeDisabled();

    await userEvent.type(flow.getByRole("searchbox", { name: "Search targets" }), "api.ex");
    expect(within(targets).getAllByRole("radio")).toHaveLength(1);
    await userEvent.click(within(targets).getByRole("radio", { name: /Public API/ }));
    await userEvent.click(flow.getByRole("button", { name: "Next" }));

    // The settings name the target and its port.
    const settings = within(await screen.findByRole("dialog", { name: "Public API · api.example" }));
    // A setting the project does not allow says who may allow it, never "switch it on".
    expect(await settings.findByText(/A port scan is not allowed in this project\. Ask Daniel Reyes \(Lead\)\./)).toBeInTheDocument();
    expect(settings.queryByText(/switch on/i)).not.toBeInTheDocument();
    await userEvent.click(settings.getByRole("button", { name: "Review the plan" }));

    // The same facts the approver reads; the policy as it stands; nothing sent yet.
    const review = within(await screen.findByRole("dialog", { name: "Review and send" }));
    expect(review.getByRole("region", { name: "What it sends" })).toBeInTheDocument();
    expect(review.getByText("One approver, who may be you")).toBeInTheDocument();
    await userEvent.type(review.getByRole("textbox", { name: "Note for the approver" }), "Before the release");
    await userEvent.click(review.getByRole("button", { name: "Send for approval" }));
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(toastStore.getSnapshot()).toContainEqual(expect.objectContaining({ title: "Sent for approval" }));
    // The address no longer opens the flow.
    expect(address()).toBe("/scans");
  });

  it("sends the settings it previewed, with the note", async () => {
    const { bodies } = serve();
    open(undefined, "/scans?new=1&target=t2");
    const flow = within(await screen.findByRole("dialog", { name: "New scan" }));
    // Opened with its target: the first step is already answered.
    expect(await flow.findByRole("radio", { name: /Public API/ })).toBeChecked();
    await userEvent.click(flow.getByRole("button", { name: "Next" }));
    const settings = within(await screen.findByRole("dialog", { name: "Public API · api.example" }));
    await userEvent.click(settings.getByRole("radio", { name: "Passive" }));
    await userEvent.click(settings.getByRole("button", { name: "Review the plan" }));
    const review = within(await screen.findByRole("dialog", { name: "Review and send" }));
    await userEvent.type(review.getByRole("textbox", { name: "Note for the approver" }), "Passive first");
    await userEvent.click(review.getByRole("button", { name: "Send for approval" }));
    await vi.waitFor(() => expect(bodies["/targets/t2/scans"]).toHaveLength(1));
    const preview = bodies["/targets/t2/scans/preview"]![0] as Record<string, unknown>;
    const sent = bodies["/targets/t2/scans"]![0] as Record<string, unknown>;
    expect(preview).toMatchObject({ profile: "full", intensity: "passive" });
    expect(sent).toEqual({ ...preview, note: "Passive first" });
  });

  it("makes a schedule instead when asked to repeat", async () => {
    const { bodies } = serve();
    open(undefined, "/scans?new=1&target=t2");
    await userEvent.click(await within(await screen.findByRole("dialog", { name: "New scan" })).findByRole("button", { name: "Next" }));
    const settings = within(await screen.findByRole("dialog", { name: "Public API · api.example" }));
    await userEvent.click(settings.getByRole("button", { name: "Review the plan" }));
    const review = within(await screen.findByRole("dialog", { name: "Review and send" }));
    await userEvent.click(review.getByRole("radio", { name: "Every week" }));
    // A schedule has a name; it has no note for one plan.
    expect(review.queryByRole("textbox", { name: "Note for the approver" })).not.toBeInTheDocument();
    await userEvent.click(review.getByRole("checkbox", { name: "Thu" }));
    await userEvent.click(review.getByRole("button", { name: "Send for approval" }));
    await vi.waitFor(() => expect(bodies["/targets/t2/schedules"]).toHaveLength(1));
    expect(bodies["/targets/t2/schedules"]![0]).toMatchObject({
      name: "Full scan of Public API",
      profile: "full",
      intensity: "active",
      cadence: "weekly",
      time_of_day: "02:00",
      weekdays: [0, 3],
      enabled: true,
    });
    expect(bodies["/targets/t2/scans"]).toBeUndefined();
    expect(toastStore.getSnapshot()).toContainEqual(expect.objectContaining({ title: "Schedule sent for approval" }));
  });

  it("is not offered to someone who cannot run scans, not even from its address", async () => {
    serve();
    open(["targets:read"], "/scans?new=1");
    await screen.findByRole("button", { name: /Show the 2 rounds/ });
    expect(screen.queryByRole("button", { name: "New scan" })).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
