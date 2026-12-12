import { fireEvent, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { dayDate, daySpan, dayTime } from "@/lib/format";
import { toastStore } from "@/lib/toast";
import type { Authorization, FindingRow, Me, Project, Report, ScanRow } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { RELEASED } from "@/test/reports";
import { ProjectDetailPage } from "./ProjectDetailPage";

const project = (over: Partial<Project> = {}): Project => ({
  id: "p1",
  organization_id: "o1",
  organization_name: "Acme",
  name: "Q4 Assessment",
  description: "",
  pic: "",
  status: "active",
  criticality: "medium",
  window_start: "2026-01-01T00:00:00Z",
  window_end: "2027-01-01T00:00:00Z",
  roe_document: { id: "d1", filename: "roe.pdf", size: 1200, sha256: "ab".repeat(32) } as Project["roe_document"],
  roe_signed_by: "A. Signer",
  roe_signed_on: "2026-01-01",
  allow_destructive: false,
  destructive_authorized_by: null,
  destructive_authorized_at: null,
  allow_private_ips: false,
  allow_port_scan: false,
  keep_screenshots: false,
  compliance_frameworks: ["pci_dss", "iso_27001", "owasp_asvs", "owasp_masvs"],
  window_open: true,
  created_at: "2026-01-01T00:00:00Z",
  ...over,
});

/** A draft with nothing of its Rules of Engagement recorded yet. */
const draft = (over: Partial<Project> = {}) =>
  project({ status: "draft", roe_document: null, roe_signed_by: "", roe_signed_on: null, ...over });

const FRAMEWORKS = [
  { key: "pci_dss", label: "PCI DSS v4.0.1", short: "PCI DSS", default: true, controls: 17, instruments: [] },
  { key: "iso_27001", label: "ISO/IEC 27001:2022 Annex A", short: "ISO 27001", default: true, controls: 14, instruments: [] },
  {
    key: "ojk_bank",
    label: "OJK — commercial banks (POJK 11/POJK.03/2022)",
    short: "OJK",
    default: false,
    controls: 13,
    instruments: [{ title: "POJK 11/POJK.03/2022", url: "https://ojk.go.id/x.pdf" }],
  },
];

/** A target as the project's targets list returns it. */
const summary = (id: string, hostname: string, over: Partial<TargetSummary> = {}): TargetSummary => ({
  id,
  project_id: "p1",
  type: "web_app",
  label: "",
  base_url: `https://${hostname}`,
  hostname,
  status: "ready",
  verification_status: "verified",
  verification_method: "dns_txt",
  verified_at: "2026-01-02T00:00:00Z",
  letter_document_id: null,
  created_at: "2026-01-01T00:00:00Z",
  auth_kind: "none",
  tech_stack: "generic",
  project_name: "Q4 Assessment",
  project_status: "active",
  window_open: true,
  actionable: true,
  gate_reasons: [],
  open_findings: { critical: 0, high: 1, medium: 2, low: 0, info: 0 },
  last_scan_at: "2026-02-01T00:00:00Z",
  last_scan_status: "completed",
  ...over,
});

const REPORT: Report = {
  id: "r1",
  project_id: "p1",
  kind: "technical",
  format: "pdf",
  lang: "en",
  title: "Technical report",
  filename: "technical.pdf",
  content_type: "application/pdf",
  size: 2048,
  finding_count: 3,
  targets: [],
  base_report_id: null,
  generated_by_name: "Admin",
  created_at: "2026-01-03T00:00:00Z",
  up_to_date: true,
  ...RELEASED,
};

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

const finding = (over: Partial<FindingRow>): FindingRow =>
  ({
    id: "f",
    project_id: "p1",
    target_id: "t1",
    title: "Finding",
    severity: "high",
    confidence: "medium",
    cvss_score: 0,
    cvss4_score: 0,
    severity_confirmed: false,
    priority: "p2",
    cwe: "",
    cve: "",
    owasp_category: "",
    endpoint: "/",
    param: "",
    engine: "baseline",
    status: "open",
    is_manual: false,
    last_seen_at: "2026-11-12T00:00:00Z",
    target_hostname: "shop.example",
    in_latest_scan: true,
    latest_run: "reported",
    ...over,
  }) as FindingRow;

interface Served {
  calls: string[];
  sent: { method: string; path: string; body: unknown }[];
}

/** The project's page with an API that applies what is sent to it. `extra`
 *  answers first; `targets`, `scans` and `findings` are its lists. */
function serve(
  initial: Project,
  {
    extra = () => undefined,
    targets = [],
    scans = [],
    findings = [],
    reports = [],
  }: {
    extra?: (method: string, path: string, body: unknown) => unknown;
    targets?: TargetSummary[];
    scans?: ScanRow[];
    findings?: FindingRow[];
    reports?: Report[];
  } = {},
): Served {
  let current = initial;
  const sent: Served["sent"] = [];
  const calls = stubApi((method, path, body) => {
    if (method !== "GET") sent.push({ method, path, body });
    const custom = extra(method, path, body);
    if (custom !== undefined) return custom;
    if (path === "/projects/p1" && method === "GET") return current;
    if (path === "/projects/p1" && method === "PATCH") return (current = { ...current, ...(body as Partial<Project>) });
    if (path === "/projects/p1/roe" && method === "PUT") {
      const doc = { id: "d2", filename: "signed.pdf", size: 10, sha256: "cd".repeat(32) };
      current = { ...current, roe_document: doc as Project["roe_document"] };
      return doc;
    }
    if (path === "/projects/p1/activate" && method === "POST") return (current = { ...current, status: "active" });
    if (path === "/projects/p1/targets") return targets;
    if (path === "/projects/p1/scans") return scans;
    if (path === "/projects/p1/findings") return findings;
    if (path === "/projects/p1/reports") return reports;
    if (path === "/system/compliance-frameworks") return FRAMEWORKS;
    return undefined;
  });
  return { calls, sent };
}

const ALL_READ = ["projects:read", "targets:read", "findings:read", "reports:read"];
const LEAD = [...ALL_READ, "projects:manage", "targets:manage", "targets:verify", "reports:generate"];

const renderPage = (permissions: string[], tab = "") =>
  renderApp(
    <Routes>
      <Route path="/projects/:id" element={<ProjectDetailPage />} />
      <Route path="/targets/:targetId" element={<p>A target page</p>} />
      <Route path="/scans/:scanId" element={<p>A scan page</p>} />
    </Routes>,
    { permissions, url: tab ? `/projects/p1?tab=${tab}` : "/projects/p1" },
  );

function Where() {
  const at = useLocation();
  return <div data-testid="where">{at.pathname + at.search}</div>;
}

const count = (calls: string[], call: string) => calls.filter((c) => c === call).length;

/** Puts `text` in a field at once, as a paste: quicker than typing it key by key. */
async function fill(field: HTMLElement, text: string) {
  await userEvent.click(field);
  await userEvent.paste(text);
}
const panel = async (title: string) =>
  within((await screen.findByRole("heading", { name: title })).closest("section")!);

afterEach(() => vi.unstubAllGlobals());

describe("ProjectDetailPage", () => {
  it("leaves the targets and runs out for someone without targets:read, and never asks for them", async () => {
    const { calls } = serve(project());
    renderPage(["projects:read", "findings:read", "reports:read"]);
    expect(await screen.findByRole("heading", { name: "Reports" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Targets" })).not.toBeInTheDocument();
    expect(screen.getAllByRole("tab").map((t) => t.textContent)).toEqual([
      "Overview",
      "Findings",
      "Retests",
      "Reports 0",
      "Settings",
    ]);
    expect(calls).not.toContain("GET /projects/p1/targets");
    expect(calls).not.toContain("GET /projects/p1/scans");
  });

  it("says in its header where the project belongs, when it runs and who is in charge", async () => {
    serve(project({ pic: "Daniel Reyes", window_start: "2026-11-26T09:00:00Z", window_end: "2026-12-14T18:00:00Z" }));
    renderPage(["projects:read"]);
    expect(await screen.findByRole("heading", { name: "Q4 Assessment" })).toBeInTheDocument();
    expect(screen.getByText("Acme")).toBeInTheDocument();
    // The days on the reader's clock, then how the window stands.
    const span = daySpan("2026-11-26T09:00:00Z", "2026-12-14T18:00:00Z");
    expect(span).toMatch(/^2[67] Nov – 1[45] Dec 2026$/);
    expect(screen.getByText((text) => text.startsWith(`${span} · `))).toBeInTheDocument();
    expect(screen.getByText("Person in charge: Daniel Reyes")).toBeInTheDocument();
    // The trail above the page leads back to the list: no second way back in the header.
    expect(screen.queryByRole("link", { name: "Projects" })).not.toBeInTheDocument();
  });

  it("writes the window on the project's own clock, the zone named, with UTC under it", async () => {
    serve(project({ window_start: "2026-01-01T09:30:00Z", timezone: "Asia/Jakarta" }));
    renderPage(["projects:read"]);
    const opens = (await screen.findByText("Window opens")).parentElement!;
    // 09:30 UTC is 16:30 in Jakarta, for a reader anywhere.
    expect(within(opens).getByText(/^1 Jan 2026, 16:30 (WIB|GMT\+7)$/)).toBeInTheDocument();
    expect(within(opens).getByText("2026-01-01 09:30 UTC")).toBeInTheDocument();
  });

  it("writes a window kept in UTC once", async () => {
    serve(project({ window_start: "2026-01-01T09:30:00Z" }));
    renderPage(["projects:read"]);
    const opens = (await screen.findByText("Window opens")).parentElement!;
    expect(within(opens).getByText("1 Jan 2026, 09:30 UTC")).toBeInTheDocument();
    expect(within(opens).queryByText("2026-01-01 09:30 UTC")).not.toBeInTheDocument();
  });

  it("shows the sample project as what it is: marked, fixed, with no RoE, no report and one way out", async () => {
    const { calls } = serve(project({ name: "Sample project", is_sample: true, roe_document: null }), {
      targets: [summary("t1", "practice")],
    });
    renderPage([...ALL_READ, "projects:manage", "projects:delete", "targets:manage"]);
    await screen.findByRole("heading", { name: "Sample project" });
    expect(screen.getByText("Sample")).toBeInTheDocument();
    // Nothing of it is edited, and nothing is reported from it.
    const tabs = screen.getAllByRole("tab").map((t) => t.textContent);
    expect(tabs.some((t) => t?.startsWith("Reports"))).toBe(false);
    expect(tabs).not.toContain("Settings");
    expect(screen.queryByRole("button", { name: "Edit details" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "More actions" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Rules of Engagement" })).not.toBeInTheDocument();
    expect(screen.getByText(/No Rules of Engagement are needed/)).toBeInTheDocument();

    // One click removes it: no second question.
    await userEvent.click(screen.getByRole("button", { name: "Remove the sample" }));
    await vi.waitFor(() => expect(calls).toContain("DELETE /sample"));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("does not offer Remove the sample to someone who could not have made it", async () => {
    serve(project({ name: "Sample project", is_sample: true, roe_document: null }));
    renderPage(ALL_READ);
    await screen.findByRole("heading", { name: "Sample project" });
    expect(screen.getByText("Sample")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove the sample" })).not.toBeInTheDocument();
  });

  it("has a tab for each of the project's own lists, counted", async () => {
    serve(project(), {
      targets: [summary("t1", "shop.example"), summary("t2", "api.example")],
      scans: [scan({ id: "s1" }), scan({ id: "s2" }), scan({ id: "s3" })],
      reports: [REPORT],
    });
    renderPage(ALL_READ);
    await vi.waitFor(() =>
      expect(screen.getAllByRole("tab").map((t) => t.textContent)).toEqual([
        "Overview",
        "Targets 2",
        "Assets",
        "Findings 6",
        "Retests",
        "Runs 3",
        "Reports 1",
        "Settings",
      ]),
    );
    expect(screen.getByRole("tab", { name: "Findings, 6 open" })).toBeInTheDocument();
  });

  it("lists what the project's runs found under Assets, asked for only when the tab opens", async () => {
    const found = {
      assets: [
        {
          key: "port:shop.example:6379/tcp",
          kind: "service",
          name: "shop.example:6379/tcp",
          detail: "Redis (by its port)",
          host: "shop.example",
          port: 6379,
          scope: "seen",
          source: "port_scan",
          target_id: "t1",
          target_name: "Shop",
          first_seen: null,
          last_seen: null,
          technology: [],
          open_findings: {},
        },
      ],
      total: 1,
      by_kind: { service: 1 },
      by_scope: { seen: 1 },
      left_out: 0,
    };
    const { calls } = serve(project(), {
      extra: (method, path) => (method === "GET" && path === "/projects/p1/assets" ? found : undefined),
    });
    renderApp(
      <>
        <Where />
        <Routes>
          <Route path="/projects/:id" element={<ProjectDetailPage />} />
        </Routes>
      </>,
      { permissions: ALL_READ, url: "/projects/p1" },
    );
    await userEvent.click(await screen.findByRole("tab", { name: "Assets" }));
    expect(calls).toContain("GET /projects/p1/assets");
    expect(await screen.findByRole("table", { name: "Assets" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Scope" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=assets&sort=scope");
    // Another tab does not carry the list's sort and filters along.
    await userEvent.click(screen.getByRole("tab", { name: /^Targets/ }));
    expect(screen.getByTestId("where")).toHaveTextContent(/^\/projects\/p1\?tab=targets$/);
  });

  it("has no Assets tab for someone who may not read targets, and never asks for them", async () => {
    const { calls } = serve(project());
    renderPage(["projects:read", "findings:read", "reports:read"], "assets");
    // The address names a tab this person does not have: the overview opens.
    expect(await screen.findByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByRole("tab", { name: "Assets" })).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /projects/p1/assets");
  });

  it("marks the targets that are watched, and how each watch stands", async () => {
    serve(project(), {
      targets: [
        summary("t1", "shop.example", { watch: "active" }),
        summary("t2", "api.example", { watch: "awaiting_approval" }),
        summary("t3", "www.example"),
      ],
    });
    renderPage(ALL_READ, "targets");
    const row = async (name: string) => within((await screen.findByRole("link", { name })).closest("tr")!);
    expect((await row("shop.example")).getByRole("img", { name: "Watched" })).toBeInTheDocument();
    expect((await row("api.example")).getByRole("img", { name: "Watch awaiting approval" })).toBeInTheDocument();
    expect((await row("www.example")).queryByRole("img", { name: /Watch/ })).not.toBeInTheDocument();
  });

  it("has an Ask tab before Settings for someone who may ask the agents, asked for only when it opens", async () => {
    const ready = { state: "ready", says: "", setting: "", model: "local-model", leaves_installation: false };
    const { calls } = serve(project(), {
      extra: (method, path) => {
        if (method !== "GET") return undefined;
        if (path === "/ai/ask/status?project_id=p1") return ready;
        if (path === "/ai/ask/conversations?project_id=p1") return [];
        return undefined;
      },
    });
    renderApp(
      <>
        <Where />
        <Routes>
          <Route path="/projects/:id" element={<ProjectDetailPage />} />
        </Routes>
      </>,
      { permissions: [...ALL_READ, "ai:propose"], url: "/projects/p1" },
    );
    await screen.findByRole("tab", { name: "Ask" });
    expect(screen.getAllByRole("tab").map((t) => t.textContent).slice(-3)).toEqual(["Reports 0", "Ask", "Settings"]);
    expect(calls.some((c) => c.includes("/ai/ask"))).toBe(false);
    await userEvent.click(screen.getByRole("tab", { name: "Ask" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=ask");
    expect(await screen.findByText("Ask about this project")).toBeInTheDocument();
    expect(calls).toContain("GET /ai/ask/status?project_id=p1");
  });

  it("has no Ask tab for someone who may not ask the agents, and never asks for it", async () => {
    const { calls } = serve(project());
    renderPage(ALL_READ, "ask");
    expect(await screen.findByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByRole("tab", { name: "Ask" })).not.toBeInTheDocument();
    expect(calls.some((c) => c.includes("/ai/ask"))).toBe(false);
  });

  it("opens on the overview, sums up the settings there, and shows them under a tab of their own", async () => {
    serve(project({ allow_port_scan: true, allow_private_ips: true }));
    renderPage(["projects:read", "projects:manage"]);
    const allowed = (await screen.findByText("Allowed")).parentElement!;
    expect(allowed).toHaveTextContent("Private addresses · Port scans");
    expect(screen.queryByRole("heading", { name: "Network" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByRole("heading", { name: "Network" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Settings" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByText("Allowed")).not.toBeInTheDocument();
  });

  it("says a closed project is closed, never that its window is open", async () => {
    serve(project({ status: "closed", window_open: true }));
    renderPage(["projects:read"]);
    const state = (await screen.findByText("Window state")).parentElement!;
    expect(state).toHaveTextContent("Project closed");
    expect(screen.queryByText("Open now")).not.toBeInTheDocument();
  });

  it("says so when closing fails, and keeps the confirmation open", async () => {
    serve(project(), {
      extra: (method, path) =>
        path === "/projects/p1/close" && method === "POST" ? apiError(409, "A scan is still running") : undefined,
    });
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    // Closing is under More actions, and asks first.
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Close project…" }));
    await userEvent.click(screen.getByRole("button", { name: "Close project" }));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't close the project", description: "A scan is still running" }),
      ),
    );
    expect(screen.getByRole("dialog", { name: "Close project?" })).toBeInTheDocument();
  });

  it("names the person in charge among the details, and the description above them", async () => {
    serve(project({ pic: "Jane Client, CISO", description: "External web and API assessment" }));
    renderPage(["projects:read"]);
    const row = (await screen.findByText("Person in charge")).parentElement!;
    expect(row).toHaveTextContent("Jane Client, CISO");
    expect(within((await panel("Details")).getByText("External web and API assessment")).getByText(/External/)).toBeTruthy();
  });
});

describe("ProjectDetailPage · editing the details", () => {
  it("is offered on the Details panel and under More actions, and sends only what changed", async () => {
    const { sent } = serve(project({ pic: "Jane" }));
    renderPage(["projects:read", "projects:manage"]);
    await userEvent.click((await panel("Details")).getByRole("button", { name: "Edit details" }));
    let dialog = within(await screen.findByRole("dialog", { name: "Edit details" }));
    expect(dialog.getByLabelText("Name")).toHaveValue("Q4 Assessment");
    expect(dialog.getByText("Optional", { selector: "#edit-desc-hint" })).toBeInTheDocument();
    await userEvent.clear(dialog.getByLabelText("Name"));
    expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(dialog.getByText("Name the project")).toBeInTheDocument();
    await fill(dialog.getByLabelText("Name"), "Q4 External Assessment ");
    await userEvent.clear(dialog.getByLabelText("Person in charge"));
    await fill(dialog.getByLabelText("Person in charge"), "Daniel Reyes");
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));

    await vi.waitFor(() =>
      expect(sent).toEqual([
        { method: "PATCH", path: "/projects/p1", body: { name: "Q4 External Assessment", pic: "Daniel Reyes" } },
      ]),
    );
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(toastStore.getSnapshot()).toContainEqual(expect.objectContaining({ title: "Details saved" }));
    expect(await screen.findByRole("heading", { name: "Q4 External Assessment" })).toBeInTheDocument();

    // The same dialog from More actions.
    await userEvent.click(screen.getByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Edit details…" }));
    dialog = within(await screen.findByRole("dialog", { name: "Edit details" }));
    expect(dialog.getByLabelText("Person in charge")).toHaveValue("Daniel Reyes");
  });

  it("asks before moving the window, naming the running scans it stops and what the RoE must cover", async () => {
    const { sent } = serve(project(), {
      targets: [summary("t1", "shop.example")],
      scans: [
        scan({ id: "s1", status: "running" }),
        scan({ id: "s2", status: "queued" }),
        scan({ id: "s3", status: "completed" }),
      ],
    });
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    await userEvent.click((await panel("Details")).getByRole("button", { name: "Edit details" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Edit details" }));
    // The window closes in the past: it leaves this moment out.
    fireEvent.change(dialog.getByLabelText("Window closes"), { target: { value: "2026-02-01" } });
    fireEvent.change(dialog.getByLabelText("Closes at"), { target: { value: "18:00" } });
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));

    const confirm = within(await screen.findByRole("dialog", { name: "Move the window?" }));
    expect(confirm.getByText(/1 running scan stops now: the new window leaves this moment out\./)).toBeInTheDocument();
    expect(confirm.getByText(/1 approved scan will not start\./)).toBeInTheDocument();
    expect(confirm.getByText("The signed Rules of Engagement must authorize the new dates.")).toBeInTheDocument();
    expect(sent).toEqual([]);

    // Back keeps what was typed.
    await userEvent.click(confirm.getByRole("button", { name: "Back" }));
    const form = within(await screen.findByRole("dialog", { name: "Edit details" }));
    expect(form.getByLabelText("Window closes")).toHaveValue("2026-02-01");
    expect(form.getByLabelText("Closes at")).toHaveValue("18:00");
    await userEvent.click(form.getByRole("button", { name: "Save" }));
    await userEvent.click(
      within(await screen.findByRole("dialog", { name: "Move the window?" })).getByRole("button", {
        name: "Move the window",
      }),
    );
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({
      method: "PATCH",
      path: "/projects/p1",
      // The project's window is kept in UTC: 18:00 there, whatever the reader's clock.
      body: { window_end: "2026-02-01T18:00:00.000Z" },
    });
  });

  it("reads the window on another zone's clock without moving it", async () => {
    const { sent } = serve(project({ window_start: "2026-01-01T02:00:00Z", window_end: "2027-01-01T10:00:00Z" }));
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    await userEvent.click((await panel("Details")).getByRole("button", { name: "Edit details" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Edit details" }));
    expect(dialog.getByLabelText("Window time zone")).toHaveValue("UTC");
    expect(dialog.getByLabelText("Opens at")).toHaveValue("02:00");

    fireEvent.change(dialog.getByLabelText("Window time zone"), { target: { value: "Asia/Jakarta" } });
    // The same two moments, on Jakarta's clock, with UTC said under each.
    expect(dialog.getByLabelText("Opens at")).toHaveValue("09:00");
    expect(dialog.getByLabelText("Closes at")).toHaveValue("17:00");
    expect(dialog.getByText(/2026-01-01 02:00 UTC$/)).toBeInTheDocument();
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));
    // Nothing moved: no second look, and only the zone is sent.
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ method: "PATCH", path: "/projects/p1", body: { timezone: "Asia/Jakarta" } });
    expect(screen.queryByRole("dialog", { name: "Move the window?" })).not.toBeInTheDocument();
  });

  it("takes a 24-hour time only", async () => {
    serve(project());
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    await userEvent.click((await panel("Details")).getByRole("button", { name: "Edit details" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Edit details" }));
    fireEvent.change(dialog.getByLabelText("Closes at"), { target: { value: "6 PM" } });
    expect(dialog.getByText("24-hour time, like 09:00")).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("stops nothing when the window still holds this moment", async () => {
    serve(project(), { scans: [scan({ id: "s1", status: "running" })] });
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    await userEvent.click((await panel("Details")).getByRole("button", { name: "Edit details" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Edit details" }));
    fireEvent.change(dialog.getByLabelText("Window closes"), { target: { value: "2099-02-01" } });
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));
    const confirm = within(await screen.findByRole("dialog", { name: "Move the window?" }));
    expect(confirm.queryByText(/stop/)).not.toBeInTheDocument();
    expect(confirm.getByText("The signed Rules of Engagement must authorize the new dates.")).toBeInTheDocument();
  });

  it("is not offered to someone who cannot manage the project, nor on a closed one", async () => {
    serve(project());
    const reader = renderPage(["projects:read"]);
    await screen.findByRole("heading", { name: "Details" });
    expect(screen.queryByRole("button", { name: "Edit details" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "More actions" })).not.toBeInTheDocument();
    reader.unmount();

    serve(project({ status: "closed" }));
    renderPage(["projects:read", "projects:manage"]);
    await screen.findByRole("heading", { name: "Details" });
    expect(screen.queryByRole("button", { name: "Edit details" })).not.toBeInTheDocument();
  });
});

describe("ProjectDetailPage · a draft", () => {
  it("lists only what activation needs, and Activate names what is missing", async () => {
    serve(draft());
    renderPage(["projects:read", "projects:manage"]);
    const todo = await panel("To activate");
    expect(todo.getByText("1 step left")).toBeInTheDocument();
    expect(todo.getByText("Rules of Engagement, signed")).toBeInTheDocument();
    expect(
      todo.getByText("Missing: the signed document, who signed it and the date it was signed"),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Activate · the RoE is missing" })).toBeDisabled();
  });

  it("names the signer or the date when only they are missing", async () => {
    serve(draft({ roe_document: project().roe_document, roe_signed_by: "A. Signer" }));
    renderPage(["projects:read", "projects:manage"]);
    expect(await screen.findByRole("button", { name: "Activate · the signing date is missing" })).toBeDisabled();
  });

  it("saves the document, the signer and the date with one Save", async () => {
    const { sent } = serve(draft());
    renderPage(["projects:read", "projects:manage"]);
    const todo = await panel("To activate");
    await userEvent.upload(
      screen.getByLabelText("The signed Rules of Engagement"),
      new File(["%PDF"], "signed.pdf", { type: "application/pdf" }),
    );
    expect(todo.getByText("signed.pdf")).toBeInTheDocument();
    await fill(todo.getByLabelText("Signed by"), "R. Okoye, CISO");
    fireEvent.change(todo.getByLabelText("Signed on"), { target: { value: "2026-12-18" } });
    await userEvent.click(todo.getByRole("button", { name: "Save" }));

    await vi.waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[0]).toMatchObject({ method: "PUT", path: "/projects/p1/roe" });
    expect(sent[1]).toEqual({
      method: "PATCH",
      path: "/projects/p1",
      body: { roe_signed_by: "R. Okoye, CISO", roe_signed_on: "2026-12-18" },
    });
    expect(await screen.findByRole("button", { name: "Activate" })).toBeEnabled();
    expect(await todo.findByText("Ready to activate")).toBeInTheDocument();
  });

  it("asks before activating, then activates and reads the targets again", async () => {
    const { calls } = serve(draft({ roe_document: project().roe_document, roe_signed_by: "A. Signer", roe_signed_on: "2026-01-01" }), {
      targets: [summary("t1", "shop.example", { last_scan_at: null, last_scan_status: null })],
    });
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    await userEvent.click(await screen.findByRole("button", { name: "Activate" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Activate project?" }));
    expect(dialog.getByText(`Signed by`, { exact: false })).toHaveTextContent(`on ${dayDate("2026-01-01")}`);
    const before = count(calls, "GET /projects/p1/targets");
    await userEvent.click(dialog.getByRole("button", { name: "Activate" }));
    await vi.waitFor(() => expect(calls).toContain("POST /projects/p1/activate"));
    await vi.waitFor(() => expect(count(calls, "GET /projects/p1/targets")).toBeGreaterThan(before));
    expect(toastStore.getSnapshot()).toContainEqual(expect.objectContaining({ title: "Project activated" }));
  });

  it("shows whoever cannot activate it where it stands, with nothing to change", async () => {
    serve(draft());
    renderPage(["projects:read", "targets:read"]);
    const todo = await panel("To activate");
    expect(todo.getByText("A Lead or Admin records it and activates the project.")).toBeInTheDocument();
    expect(todo.queryByRole("button", { name: "Save" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Activate/ })).not.toBeInTheDocument();
  });
});

describe("ProjectDetailPage · before the first scan", () => {
  const RANGE = summary("t2", "10.40.12.0/24", {
    type: "network_range",
    label: "Depot office network",
    base_url: "10.40.12.0/24",
    verification_status: "unverified",
    status: "draft",
    actionable: false,
    gate_reasons: ["Target ownership is not verified"],
    last_scan_at: null,
    last_scan_status: null,
  });
  const SHOP = summary("t1", "shop.example", { last_scan_at: null, last_scan_status: null });

  it("lists, as warnings, the targets to verify and what the RoE must cover", async () => {
    serve(draft(), { targets: [SHOP, RANGE] });
    renderPage(LEAD);
    const before = await panel("Before the first scan");
    expect(before.getByText("2 to do")).toBeInTheDocument();
    expect(before.getByText("1 target needs verification")).toBeInTheDocument();
    expect(before.getByRole("link", { name: "Verify Depot office network" })).toHaveAttribute(
      "href",
      "/targets/t2?tab=settings",
    );
    expect(
      before.getByText("A network range needs the RoE to cover port scans and private addresses"),
    ).toBeInTheDocument();
  });

  it("records what the RoE covers in Settings, once confirmed", async () => {
    const { sent } = serve(draft(), { targets: [SHOP, RANGE] });
    renderPage(LEAD);
    await userEvent.click((await panel("Before the first scan")).getByRole("button", { name: "Record in Settings…" }));

    const dialog = within(await screen.findByRole("dialog", { name: "Record what the RoE allows?" }));
    expect(
      dialog.getByText("Record only what the signed Rules of Engagement authorize. The RoE, not this setting, is what allows it."),
    ).toBeInTheDocument();
    expect(dialog.getByRole("checkbox", { name: /Port scans/ })).toBeChecked();
    expect(dialog.getByRole("checkbox", { name: /Private and internal addresses/ })).toBeChecked();
    expect(sent).toEqual([]);
    await userEvent.click(dialog.getByRole("button", { name: "Record" }));
    await vi.waitFor(() =>
      expect(sent).toEqual([
        { method: "PATCH", path: "/projects/p1", body: { allow_private_ips: true, allow_port_scan: true } },
      ]),
    );
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    // It opened Settings, where the switches now say so.
    expect(screen.getByRole("tab", { name: "Settings" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("switch", { name: "Allow port scans" })).toBeChecked();
  });

  it("is gone once a scan has run", async () => {
    serve(project(), { targets: [summary("t1", "shop.example"), { ...RANGE, last_scan_at: "2026-02-01T00:00:00Z" }] });
    renderPage(LEAD);
    await screen.findByRole("heading", { name: "Targets" });
    expect(screen.queryByRole("heading", { name: "Before the first scan" })).not.toBeInTheDocument();
  });

  it("tells whoever cannot record it who can", async () => {
    serve(draft(), { targets: [SHOP, RANGE] });
    renderPage(ALL_READ);
    const before = await panel("Before the first scan");
    expect(before.getByText("A Lead or Admin records it")).toBeInTheDocument();
    expect(before.queryByRole("button", { name: "Record in Settings…" })).not.toBeInTheDocument();
    expect(before.queryByRole("link", { name: /^Verify/ })).not.toBeInTheDocument();
  });
});

describe("ProjectDetailPage · what the RoE authorizes on the network", () => {
  it("asks before recording that the RoE allows port scans, then sends it and says so", async () => {
    const { sent, calls } = serve(project());
    renderPage(["projects:read", "projects:manage", "targets:read"], "settings");
    expect(await screen.findByRole("heading", { name: "Network" })).toBeInTheDocument();
    const portScans = screen.getByRole("switch", { name: "Allow port scans" });
    expect(portScans).not.toBeChecked();

    await userEvent.click(portScans);
    const dialog = within(await screen.findByRole("dialog", { name: "Record that the RoE allows port scans?" }));
    expect(sent).toEqual([]);
    await userEvent.click(dialog.getByRole("button", { name: "Record" }));
    await vi.waitFor(() => expect(sent).toEqual([{ method: "PATCH", path: "/projects/p1", body: { allow_port_scan: true } }]));
    await vi.waitFor(() => expect(screen.getByRole("switch", { name: "Allow port scans" })).toBeChecked());
    expect(toastStore.getSnapshot()).toContainEqual(
      expect.objectContaining({ title: "Port scans allowed", tone: "success" }),
    );
    expect(calls).toContain("GET /projects/p1");
  });

  it("records nothing when the confirmation is cancelled", async () => {
    const { sent } = serve(project());
    renderPage(["projects:read", "projects:manage"], "settings");
    await userEvent.click(await screen.findByRole("switch", { name: "Allow private and internal addresses" }));
    await userEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", { name: "Cancel" }),
    );
    expect(sent).toEqual([]);
    expect(screen.getByRole("switch", { name: "Allow private and internal addresses" })).not.toBeChecked();
  });

  it("switches private and internal addresses off at once, with a PATCH of that field alone", async () => {
    const { sent } = serve(project({ allow_private_ips: true }));
    renderPage(["projects:read", "projects:manage"], "settings");
    const internal = await screen.findByRole("switch", { name: "Allow private and internal addresses" });
    expect(internal).toBeChecked();
    await userEvent.click(internal);
    await vi.waitFor(() =>
      expect(sent).toEqual([{ method: "PATCH", path: "/projects/p1", body: { allow_private_ips: false } }]),
    );
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Private and internal addresses no longer allowed" }),
      ),
    );
  });

  it("does not wait for the RoE: a draft project without one can be changed", async () => {
    serve(draft());
    renderPage(["projects:read", "projects:manage"], "settings");
    expect(await screen.findByRole("switch", { name: "Allow port scans" })).toBeEnabled();
    // The destructive grant still does, and says what it waits for.
    expect(
      screen.getByText(
        "Missing from the Rules of Engagement: the signed document, who signed it and the date it was signed.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Allow destructive scans" })).not.toBeInTheDocument();
  });

  it("says so when the change is refused, and leaves the switch where it was", async () => {
    serve(project({ allow_port_scan: true }), {
      extra: (method, path) =>
        path === "/projects/p1" && method === "PATCH" ? apiError(409, "A closed project cannot be changed") : undefined,
    });
    renderPage(["projects:read", "projects:manage"], "settings");
    await userEvent.click(await screen.findByRole("switch", { name: "Allow port scans" }));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't update", description: "A closed project cannot be changed" }),
      ),
    );
    expect(screen.getByRole("switch", { name: "Allow port scans" })).toBeChecked();
  });
});

describe("ProjectDetailPage · settings for whoever cannot change them", () => {
  it("is a summary in words, with no switches, saying who changes them", async () => {
    serve(project({ allow_port_scan: true, keep_screenshots: true }));
    renderPage(["projects:read"], "settings");
    const settings = await panel("Settings");
    const row = (label: string) => settings.getByText(label).parentElement!;
    expect(row("Port scans")).toHaveTextContent("Allowed");
    expect(row("Private and internal addresses")).toHaveTextContent("Not allowed");
    expect(row("Destructive testing")).toHaveTextContent("Off");
    expect(row("Screenshots")).toHaveTextContent("Kept");
    expect(row("Rules of Engagement")).toHaveTextContent(`Signed by A. Signer on ${dayDate("2026-01-01")}`);
    expect(await settings.findByText("PCI DSS · ISO 27001")).toBeInTheDocument();
    expect(settings.getByText("A Lead or Admin changes these.")).toBeInTheDocument();
    expect(screen.queryByRole("switch")).not.toBeInTheDocument();
    expect(screen.queryByText(/manager/i)).not.toBeInTheDocument();
  });

  it("offers no way into Settings from the overview", async () => {
    serve(project());
    renderPage(["projects:read"]);
    const roe = await panel("Rules of Engagement");
    expect(roe.getByText("A. Signer")).toBeInTheDocument();
    expect(roe.queryByRole("button", { name: "Change in Settings" })).not.toBeInTheDocument();
  });

  it("is a summary for a closed project too, for a Lead or Admin", async () => {
    serve(project({ status: "closed" }));
    renderPage(["projects:read", "projects:manage"], "settings");
    const settings = await panel("Settings");
    expect(settings.getByText("A closed project can't be changed.")).toBeInTheDocument();
    expect(screen.queryByRole("switch")).not.toBeInTheDocument();
  });
});

describe("ProjectDetailPage · depth of testing", () => {
  it("has proof of impact and filters in scope off until a person switches one on", async () => {
    const { sent } = serve(project());
    renderPage(["projects:read", "projects:manage"], "settings");
    const depth = await panel("Depth of testing");
    const proof = depth.getByRole("switch", { name: "Proof of impact" });
    const filters = depth.getByRole("switch", { name: "Filters in scope" });
    expect(proof).not.toBeChecked();
    expect(filters).not.toBeChecked();
    // What each means is behind a tip, not a paragraph on the screen.
    expect(screen.queryByText(/No table is named and no row is read/)).not.toBeInTheDocument();
    await userEvent.click(proof);
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ method: "PATCH", path: "/projects/p1", body: { allow_proof: true } });
    await vi.waitFor(() => expect(depth.getByRole("switch", { name: "Proof of impact" })).toBeChecked());
    await userEvent.click(depth.getByRole("switch", { name: "Filters in scope" }));
    await vi.waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1]!.body).toEqual({ filters_in_scope: true });
  });
});

describe("ProjectDetailPage · how much AI a project uses", () => {
  const ai = (over: Record<string, unknown> = {}) => ({
    enabled: true,
    mode: "anthropic",
    configured_mode: "anthropic",
    model_label: "claude-opus-5-5 (hosted)",
    offline: false,
    air_gapped: false,
    redact_pii: true,
    base_url_set: false,
    models_licensed: true,
    level: "half",
    error: null,
    ...over,
  });
  const withAi = (status: unknown) => (method: string, path: string, body: unknown) => {
    if (path === "/ai" && method === "GET") return status;
    if (path === "/projects/p1/ai-level" && method === "PUT") return project(body as Partial<Project>);
    return undefined;
  };
  const may = ["projects:read", "projects:manage", "ai:propose"];

  it("offers the installation's level and those below it, and saves the one chosen", async () => {
    const { sent } = serve(project(), { extra: withAi(ai()) });
    renderPage(may, "settings");
    const level = await panel("How much AI");
    expect(level.getByRole("radio", { name: "Installation's (Half)" })).toBeChecked();
    expect(level.getByRole("radio", { name: "No AI" })).toBeInTheDocument();
    expect(level.getByRole("radio", { name: "Less" })).toBeInTheDocument();
    // Never more than the installation allows.
    expect(level.queryByRole("radio", { name: "Full" })).not.toBeInTheDocument();
    await userEvent.click(level.getByRole("radio", { name: "Less" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ method: "PUT", path: "/projects/p1/ai-level", body: { level: "less" } });
  });

  it("gives the level back to the installation", async () => {
    const { sent } = serve(project({ ai_level: "none" }), { extra: withAi(ai()) });
    renderPage(may, "settings");
    const level = await panel("How much AI");
    expect(level.getByRole("radio", { name: "No AI" })).toBeChecked();
    await userEvent.click(level.getByRole("radio", { name: "Installation's (Half)" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]!.body).toEqual({ level: null });
  });

  it("lets a model write requests only at the Full level, and only once a person says so", async () => {
    // At Half: the switch is there, off, and cannot be turned on.
    serve(project(), { extra: withAi(ai()) });
    const first = renderPage(may, "settings");
    const half = await panel("How much AI");
    const locked = half.getByRole("switch", { name: "A model may write requests" });
    expect(locked).not.toBeChecked();
    expect(locked).toBeDisabled();
    expect(half.getByText("Needs the Full AI level.")).toBeInTheDocument();
    first.unmount();

    const { sent } = serve(project(), { extra: withAi(ai({ level: "full" })) });
    renderPage(may, "settings");
    const full = await panel("How much AI");
    const allow = full.getByRole("switch", { name: "A model may write requests" });
    expect(allow).not.toBeChecked();
    // What leaves the installation is said on the screen; how it works is behind the tip.
    expect(full.getByText("Parts of the target's answers are shown to the model, masked.")).toBeInTheDocument();
    expect(screen.queryByText(/Never DELETE, never another host/)).not.toBeInTheDocument();
    await userEvent.click(allow);
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ method: "PATCH", path: "/projects/p1", body: { allow_model_requests: true } });
  });

  it("is not there where no model answers", async () => {
    serve(project(), { extra: withAi(ai({ mode: "heuristic", configured_mode: "heuristic" })) });
    renderPage(may, "settings");
    await screen.findByRole("switch", { name: "Keep screenshots" });
    await vi.waitFor(() => expect(screen.queryByRole("region", { name: "How much AI" })).not.toBeInTheDocument());
  });
});

describe("ProjectDetailPage · the frameworks a project is held to", () => {
  it("shows the catalog with what is chosen, and adds a regulator's rules with a PATCH", async () => {
    const { sent } = serve(project());
    renderPage(["projects:read", "projects:manage"], "settings");
    expect(await screen.findByRole("switch", { name: "PCI DSS v4.0.1" })).toBeChecked();
    const ojk = screen.getByRole("switch", { name: "OJK — commercial banks" });
    expect(ojk).not.toBeChecked();
    expect(screen.getByText("13 controls · 1 regulation")).toHaveAttribute("title", "Read in: POJK 11/POJK.03/2022");
    await userEvent.click(ojk);
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]!.body).toEqual({ compliance_frameworks: ["pci_dss", "iso_27001", "ojk_bank"] });
  });

  it("does not let the last framework be switched off", async () => {
    const { sent } = serve(project({ compliance_frameworks: ["iso_27001"] }));
    renderPage(["projects:read", "projects:manage"], "settings");
    await userEvent.click(await screen.findByRole("switch", { name: "ISO/IEC 27001:2022 Annex A" }));
    expect(sent).toHaveLength(0);
  });

  it("says which edition of the OWASP Top 10 its reports count by, and changes it with a PATCH", async () => {
    // A project from before the choice says nothing: it counts by 2021.
    const { sent } = serve(project());
    renderPage(["projects:read", "projects:manage"], "settings");
    expect(await screen.findByRole("radio", { name: "2021" })).toHaveAttribute("data-state", "on");
    expect(screen.getByLabelText("OWASP Top 10 edition")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("radio", { name: "2025" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ method: "PATCH", path: "/projects/p1", body: { owasp_top10: "2025" } });
  });
});

describe("ProjectDetailPage · an edition of the Top 10 that was added as a file", () => {
  it("is offered like the two before it", async () => {
    const { sent } = serve(project(), {
      extra: (_method, path) =>
        path === "/system/standards"
          ? {
              standards: [],
              top10: { editions: ["2021", "2025", "2029"], new_projects_count_by: "2025", a_project_that_chose_nothing: "2021" },
            }
          : undefined,
    });
    renderPage(["projects:read", "projects:manage"], "settings");
    await userEvent.click(await screen.findByRole("radio", { name: "2029" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ method: "PATCH", path: "/projects/p1", body: { owasp_top10: "2029" } });
  });
});

describe("ProjectDetailPage · the Rules of Engagement", () => {
  it("shows on the overview what is on file and what is missing, and signs under Settings", async () => {
    serve(project({ roe_signed_on: null }));
    renderPage(["projects:read", "projects:manage"]);
    const card = await panel("Rules of Engagement");
    expect(card.getByRole("link", { name: "roe.pdf" })).toHaveAttribute("href", "/api/documents/d1");
    expect(card.getByText("A. Signer")).toBeInTheDocument();
    expect(card.getByText("Missing: the date it was signed.")).toBeInTheDocument();
    // Status only: the signer's form is not on the overview.
    expect(screen.queryByLabelText("Signed on")).not.toBeInTheDocument();

    await userEvent.click(card.getByRole("button", { name: "Change in Settings" }));
    expect(screen.getByRole("tab", { name: "Settings" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByLabelText("Signed on")).toHaveValue("");
    expect(screen.getByLabelText("Signed by")).toHaveValue("A. Signer");
    expect(screen.getByRole("button", { name: /Replace document/ })).toBeInTheDocument();
  });

  it("asks before replacing the document, and says destructive testing is switched off", async () => {
    const { sent } = serve(project({ allow_destructive: true, destructive_authorized_at: "2026-01-02T10:00:00Z" }));
    renderPage(["projects:read", "projects:manage"], "settings");
    const roe = await panel("Rules of Engagement");
    await userEvent.upload(
      screen.getByLabelText("The signed Rules of Engagement"),
      new File(["%PDF"], "amended.pdf", { type: "application/pdf" }),
    );
    await userEvent.click(roe.getByRole("button", { name: "Save" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Replace the Rules of Engagement?" }));
    expect(dialog.getByText("amended.pdf replaces roe.pdf.")).toBeInTheDocument();
    expect(dialog.getByText(/Destructive testing is switched off/)).toBeInTheDocument();
    expect(sent).toEqual([]);
    await userEvent.click(dialog.getByRole("button", { name: "Replace the RoE" }));
    await vi.waitFor(() => expect(sent).toEqual([expect.objectContaining({ method: "PUT", path: "/projects/p1/roe" })]));
  });

  it("says destructive testing waits only for the signing date when that is all that is missing", async () => {
    serve(project({ roe_signed_on: null }));
    renderPage(["projects:read", "projects:manage"], "settings");
    const destructive = await panel("Destructive testing");
    expect(destructive.getByText("Missing from the Rules of Engagement: the date it was signed.")).toBeInTheDocument();
    expect(destructive.queryByRole("switch")).not.toBeInTheDocument();
  });

  it("puts a line in place of the switch when the edition has no destructive testing", async () => {
    serve(project(), { extra: (_method, path) => (path === "/system/entitlements" ? entitlements("community") : undefined) });
    renderPage(["projects:read", "projects:manage"], "settings");
    const destructive = await panel("Destructive testing");
    expect(await destructive.findByText("Destructive testing needs Standard.")).toBeInTheDocument();
    expect(destructive.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
    expect(destructive.queryByRole("switch")).not.toBeInTheDocument();
  });

  it("lets a granted authorization be revoked whatever the edition", async () => {
    serve(project({ allow_destructive: true }), {
      extra: (_method, path) => (path === "/system/entitlements" ? entitlements("community") : undefined),
    });
    renderPage(["projects:read", "projects:manage"], "settings");
    expect(await screen.findByRole("switch", { name: "Allow destructive scans" })).toBeChecked();
    expect(screen.getByRole("switch", { name: "Allow destructive scans" })).toBeEnabled();
  });
});

describe("ProjectDetailPage · its targets, findings and runs", () => {
  it("names each target first, its address under it, with its state and its open findings in words", async () => {
    serve(project(), {
      targets: [
        summary("t1", "shop.example", { label: "Shop web", open_findings: { critical: 1, high: 4, medium: 7, low: 0, info: 2 } }),
        summary("t2", "admin.example", {
          verification_status: "unverified",
          status: "draft",
          actionable: false,
          gate_reasons: ["Ownership is not verified"],
          open_findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          last_scan_at: null,
          last_scan_status: null,
        }),
      ],
    });
    renderPage(["projects:read", "targets:read"], "targets");
    const table = within(await screen.findByRole("table"));
    const shop = (await table.findByRole("link", { name: "Shop web" })).closest("tr")!;
    expect(within(shop).getByTitle("shop.example")).toBeInTheDocument();
    expect(within(shop).getByRole("button", { name: /^Ready to scan/ })).toBeInTheDocument();
    expect(within(shop).getByRole("img", { name: "14 open: 1 critical, 4 high, 7 medium, 2 info" })).toBeInTheDocument();
    expect(within(shop).getByText(dayTime("2026-02-01T00:00:00Z"))).toBeInTheDocument();
    // No label: the address is the name.
    const admin = table.getByRole("link", { name: "admin.example" }).closest("tr")!;
    expect(within(admin).getByRole("button", { name: "Needs verification: Ownership is not verified" })).toBeInTheDocument();
    expect(within(admin).getByText("Not scanned yet")).toBeInTheDocument();
    expect(screen.getByText("1 of 2 ready to scan")).toBeInTheDocument();
    expect(table.getAllByRole("columnheader").map((h) => h.textContent)).toEqual([
      "Target",
      "Type",
      "Open findings",
      "Last run",
      "State",
    ]);
  });

  it("lists the project's findings, what is open first, each a link to its page", async () => {
    serve(project(), {
      findings: [
        finding({ id: "f1", title: "SQL injection in /search", target_label: "Shop web" }),
        finding({ id: "f2", title: "Verbose error", status: "closed", severity: "low" }),
      ],
    });
    renderPage(ALL_READ, "findings");
    const link = await screen.findByRole("link", { name: "SQL injection in /search" });
    expect(link).toHaveAttribute("href", "/findings/f1");
    expect(screen.queryByText("Verbose error")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("radio", { name: /All/ }));
    expect(screen.getByRole("link", { name: "Verbose error" })).toBeInTheDocument();
  });

  it("lists the project's runs, each opening its scan's page, a pentest's rounds as one run", async () => {
    serve(project(), {
      targets: [summary("t1", "shop.example", { label: "Shop web" })],
      scans: [
        scan({ id: "s2", status: "awaiting_approval", profile: "quick", created_at: "2026-11-24T07:00:00Z" }),
        scan({ id: "r2", pentest_id: "pt1", round: 2, findings_total: 3, created_at: "2026-11-23T09:00:00Z" }),
        scan({ id: "r1", pentest_id: "pt1", round: 1, findings_total: 2, created_at: "2026-11-23T08:00:00Z" }),
      ],
    });
    renderPage(ALL_READ, "runs");
    const table = within(await screen.findByRole("table", { name: "Runs" }));
    expect(table.getAllByRole("link", { name: "Shop web" })[0]).toHaveAttribute("href", "/targets/t1");
    expect(table.getByRole("link", { name: /^Open the scan: Shop web, Quick, Awaiting approval/ })).toHaveAttribute(
      "href",
      "/scans/s2",
    );
    // When, in the one date format of the project's pages.
    expect(table.getByText(dayTime("2026-11-24T07:00:00Z"))).toBeInTheDocument();
    // The pentest is one line until opened.
    expect(table.queryByRole("link", { name: "Round 1" })).not.toBeInTheDocument();
    await userEvent.click(table.getByRole("button", { name: "Show the 2 rounds of the pentest on Shop web" }));
    expect(table.getByRole("link", { name: "Round 1" })).toHaveAttribute("href", "/scans/r1");

    await userEvent.click(screen.getByRole("radio", { name: /Awaiting approval/ }));
    expect(within(screen.getByRole("table", { name: "Runs" })).getAllByRole("row")).toHaveLength(2);
  });
});

describe("ProjectDetailPage · deleting the project", () => {
  const ADMIN = ["projects:read", "projects:manage", "projects:delete", "targets:read", "reports:read"];

  /** The page under its route, with the list it goes back to after a delete. */
  const renderWithList = (permissions: string[]) =>
    renderApp(
      <Routes>
        <Route path="/projects" element={<p>The projects list</p>} />
        <Route path="/projects/:id" element={<ProjectDetailPage />} />
      </Routes>,
      { permissions, url: "/projects/p1" },
    );

  const served = (onDelete: () => unknown = () => new Response(null, { status: 204 })) =>
    serve(project({ status: "closed" }), {
      extra: (method, path) => (method === "DELETE" && path === "/projects/p1" ? onDelete() : undefined),
      targets: [summary("t1", "shop.example"), summary("t2", "api.example")],
      findings: [finding({ id: "f1" }), finding({ id: "f2" }), finding({ id: "f3" })],
      reports: [REPORT],
    }).calls;

  /** Opens the header's More actions and returns the menu. */
  async function moreActions() {
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    return within(await screen.findByRole("menu"));
  }

  it("is offered to an admin only", async () => {
    // A lead of an open project gets a menu with Edit details and Close.
    const open = serve(project()).calls;
    const lead = renderWithList(["projects:read", "projects:manage"]);
    await screen.findByRole("heading", { name: "Q4 Assessment" });
    const menu = await moreActions();
    expect(menu.getAllByRole("menuitem").map((m) => m.textContent?.trim())).toEqual(["Edit details…", "Close project…"]);
    lead.unmount();
    expect(open).not.toContain("DELETE /projects/p1");

    // A closed project cannot be changed or closed again: a lead has nothing more to do with it.
    served();
    const closed = renderWithList(["projects:read", "projects:manage"]);
    await screen.findByRole("heading", { name: "Q4 Assessment" });
    expect(screen.queryByRole("button", { name: "More actions" })).not.toBeInTheDocument();
    closed.unmount();

    renderWithList(ADMIN);
    expect((await moreActions()).getByRole("menuitem", { name: "Delete project…" })).toBeInTheDocument();
  });

  it("says what goes with it, arms only once the name is typed, then goes back to the list", async () => {
    const calls = served();
    renderWithList(ADMIN);
    await userEvent.click((await moreActions()).getByRole("menuitem", { name: "Delete project…" }));
    const dialog = await screen.findByRole("dialog", { name: "Delete this project?" });
    expect(await within(dialog).findByText(/2 targets, 3 findings and 1 report/)).toBeInTheDocument();

    const confirm = within(dialog).getByRole("button", { name: "Delete project" });
    expect(confirm).toBeDisabled();
    const name = within(dialog).getByLabelText("Type Q4 Assessment to confirm");
    await userEvent.type(name, "Q4");
    expect(confirm).toBeDisabled();
    await userEvent.type(name, " Assessment");
    expect(confirm).toBeEnabled();

    await userEvent.click(confirm);
    expect(await screen.findByText("The projects list")).toBeInTheDocument();
    expect(count(calls, "DELETE /projects/p1")).toBe(1);
    expect(toastStore.getSnapshot()).toContainEqual(
      expect.objectContaining({ title: "Project deleted", description: "Q4 Assessment" }),
    );
  });

  it("stays put and says why when the server refuses", async () => {
    served(() => apiError(409, "A scan is running or queued in this project; wait for it or stop it"));
    renderWithList(ADMIN);
    await userEvent.click((await moreActions()).getByRole("menuitem", { name: "Delete project…" }));
    const dialog = await screen.findByRole("dialog", { name: "Delete this project?" });
    // Enter submits, like the button.
    await userEvent.type(within(dialog).getByLabelText("Type Q4 Assessment to confirm"), "Q4 Assessment{Enter}");

    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({
          title: "Couldn't delete the project",
          description: "A scan is running or queued in this project; wait for it or stop it",
        }),
      ),
    );
    expect(screen.getByRole("dialog", { name: "Delete this project?" })).toBeInTheDocument();
    expect(screen.queryByText("The projects list")).not.toBeInTheDocument();
  });
});

/** The authorization an active project has on record. */
const authorization = (over: Partial<Authorization> = {}): Authorization => ({
  id: "a1",
  project_id: "p1",
  version: 1,
  origin: "activation",
  in_force: true,
  approver_name: "A. Signer",
  approver_title: "CISO",
  approver_organization: "Acme",
  approver_contact: "",
  signed_on: "2026-01-01",
  window_start: "2026-01-01T00:00:00Z",
  window_end: "2027-01-01T00:00:00Z",
  timezone: "UTC",
  daily_hours: null,
  scope: [{ target_id: "t1", type: "web_app", hostname: "shop.example", base_url: "https://shop.example" }],
  out_of_scope: ["pay.example"],
  sign_in_hosts: [],
  techniques: { port_scan: true },
  rate_ceiling: null,
  emergency_contact: "",
  data_handling: "",
  document_id: "d1",
  document_sha256: "ab".repeat(32),
  document_filename: "roe.pdf",
  note: "",
  created_by_name: "Lead",
  created_at: "2026-01-01T00:00:00Z",
  ...over,
});

// jsdom has no ResizeObserver, which a Radix checkbox inside a form measures itself with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

describe("ProjectDetailPage · the authorization on record", () => {
  const MANAGE = ["projects:read", "projects:manage", "targets:read"];
  beforeEach(() => vi.stubGlobal("ResizeObserver", NoopResizeObserver));

  it("shows the version in force in place of the form, with what it permits", async () => {
    serve(project({ allow_port_scan: true, authorization: authorization() }), {
      targets: [summary("t1", "shop.example")],
    });
    renderPage(MANAGE, "settings");
    const card = await panel("Rules of Engagement");
    expect(card.getByText("version 1")).toBeInTheDocument();
    expect(card.getByRole("link", { name: /roe\.pdf/ })).toHaveAttribute("href", "/api/documents/d1");
    expect(card.getByText("A. Signer, CISO, Acme")).toBeInTheDocument();
    expect(card.getByText("Any hour")).toBeInTheDocument();
    expect(card.getByText("1 target")).toBeInTheDocument();
    expect(card.getByText("pay.example")).toBeInTheDocument();
    expect(card.getByText("Port scans")).toBeInTheDocument();
    // The record is not a form: nothing of it is typed over.
    expect(screen.queryByLabelText("Signed by")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Replace document/ })).not.toBeInTheDocument();
    expect(card.getByRole("button", { name: "Amend…" })).toBeInTheDocument();
  });

  it("names the targets the version in force does not cover", async () => {
    serve(project({ authorization: authorization() }), {
      targets: [summary("t1", "shop.example"), summary("t2", "new.example")],
    });
    renderPage(MANAGE, "settings");
    const card = await panel("Rules of Engagement");
    expect(await card.findByText(/1 target is not in this version and cannot be tested: new\.example\./)).toBeInTheDocument();
  });

  it("opens the amendment, with the technique ticked, where a switch goes beyond the record", async () => {
    const { sent } = serve(project({ authorization: authorization() }));
    renderPage(MANAGE, "settings");
    await userEvent.click(await screen.findByRole("switch", { name: "Allow private and internal addresses" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Amend the authorization" }));
    expect(dialog.getByRole("checkbox", { name: "Private and internal addresses" })).toBeChecked();
    expect(dialog.getByRole("checkbox", { name: "Port scans" })).toBeChecked();
    expect(dialog.getByRole("checkbox", { name: "Destructive testing" })).not.toBeChecked();
    // Nothing was switched: the record comes first.
    expect(sent).toEqual([]);
    expect(dialog.getByRole("button", { name: "Record version 2" })).toBeDisabled();
  });

  it("switches on what the record covers the ordinary way", async () => {
    const { sent } = serve(project({ authorization: authorization() }));
    renderPage(MANAGE, "settings");
    await userEvent.click(await screen.findByRole("switch", { name: "Allow port scans" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Record that the RoE allows port scans?" }));
    await userEvent.click(dialog.getByRole("button", { name: "Record" }));
    await vi.waitFor(() => expect(sent).toEqual([{ method: "PATCH", path: "/projects/p1", body: { allow_port_scan: true } }]));
  });

  it("records an amendment: the note, the document, and only the terms that changed", async () => {
    const made = authorization({ id: "a2", version: 2, origin: "amendment", techniques: { port_scan: true, proof: true } });
    const { sent } = serve(project({ authorization: authorization() }), {
      targets: [summary("t1", "shop.example")],
      extra: (method, path) => (method === "POST" && path === "/projects/p1/authorization" ? made : undefined),
    });
    renderPage(MANAGE, "settings");
    await userEvent.click(await (await panel("Rules of Engagement")).findByRole("button", { name: "Amend…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Amend the authorization" }));
    const record = dialog.getByRole("button", { name: "Record version 2" });
    expect(record).toBeDisabled();

    await fill(dialog.getByLabelText("What changes, and why"), "Proof of impact added by letter of 3 March");
    await userEvent.upload(
      screen.getByLabelText("The signatory's written permission"),
      new File(["%PDF"], "letter.pdf", { type: "application/pdf" }),
    );
    await userEvent.click(dialog.getByRole("checkbox", { name: "Proof of impact" }));
    expect(record).toBeEnabled();
    await userEvent.click(record);

    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ method: "POST", path: "/projects/p1/authorization" });
    const form = sent[0]!.body as FormData;
    expect((form.get("file") as File).name).toBe("letter.pdf");
    expect(JSON.parse(form.get("terms") as string)).toEqual({
      note: "Proof of impact added by letter of 3 March",
      techniques: { proof: true },
    });
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Authorization amended: version 2 is in force", tone: "success" }),
      ),
    );
  });

  it("shows the record, and no way to amend it, to whoever cannot manage the project", async () => {
    serve(project({ authorization: authorization() }));
    renderPage(["projects:read"], "settings");
    const card = await panel("Rules of Engagement");
    expect(card.getByText("version 1")).toBeInTheDocument();
    expect(card.queryByRole("button", { name: "Amend…" })).not.toBeInTheDocument();
  });

  it("says on the overview which version is in force and that a target is outside it", async () => {
    serve(project({ authorization: authorization() }), {
      targets: [summary("t1", "shop.example"), summary("t2", "new.example")],
    });
    renderPage([...MANAGE]);
    const card = await panel("Rules of Engagement");
    expect(card.getByText("version 1")).toBeInTheDocument();
    expect(await card.findByText("1 target is not in the authorization on record.")).toBeInTheDocument();
    expect(card.getByRole("button", { name: "Amend in Settings" })).toBeInTheDocument();
  });

  it("sends with the activation what was typed of the document's other terms", async () => {
    const { sent } = serve(draft({ roe_document: project().roe_document, roe_signed_by: "A. Signer", roe_signed_on: "2026-01-01" }), {
      targets: [summary("t1", "shop.example")],
    });
    renderPage(MANAGE);
    await userEvent.click(await screen.findByRole("button", { name: "Activate" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Activate project?" }));
    expect(await dialog.findByText(/Recorded as version 1 of the project's authorization/)).toBeInTheDocument();
    await userEvent.click(dialog.getByText("More of what the document says (optional)"));
    await fill(dialog.getByLabelText("Out of scope"), "pay.example");
    await fill(dialog.getByLabelText("Emergency contact"), "SOC, +62 21 555 0100");
    await userEvent.click(dialog.getByRole("button", { name: "Activate" }));
    await vi.waitFor(() =>
      expect(sent).toEqual([
        {
          method: "POST",
          path: "/projects/p1/activate",
          body: { out_of_scope: ["pay.example"], emergency_contact: "SOC, +62 21 555 0100" },
        },
      ]),
    );
  });
});

describe("ProjectDetailPage · halting the testing of this project", () => {
  const HALTED = {
    halted_at: "2026-12-11T03:00:00Z",
    halted_by: "u-tester",
    halted_by_name: "T. Tester",
    halt_reason: "The client reports an outage",
  };
  const me = (id: string): Me => ({
    id,
    email: `${id}@example.test`,
    name: id,
    role: "Tester",
    is_active: true,
    has_password: true,
    sso_linked: false,
    last_login_at: null,
    created_at: "2026-01-01T00:00:00Z",
    organization_id: null,
    organization_name: null,
    permissions: [],
  });

  it("asks why, sends the reason, and then says across the page that testing is halted", async () => {
    const { sent } = serve(project(), {
      extra: (method, path, body) =>
        path === "/projects/p1/halt" && method === "POST"
          ? project({ ...HALTED, halt_reason: (body as { reason: string }).reason })
          : undefined,
    });
    renderPage([...ALL_READ, "scans:run"]);
    await userEvent.click(await screen.findByRole("button", { name: "Halt testing" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Halt the testing of Q4 Assessment?" }));
    expect(dialog.getByText("No scan of its targets starts until the halt is lifted.")).toBeInTheDocument();
    // Not without a reason.
    expect(dialog.getByRole("button", { name: "Halt testing" })).toBeDisabled();
    await fill(dialog.getByLabelText("Why"), " The client called ");
    await userEvent.click(dialog.getByRole("button", { name: "Halt testing" }));
    await vi.waitFor(() =>
      expect(sent).toEqual([{ method: "POST", path: "/projects/p1/halt", body: { reason: "The client called" } }]),
    );
    // Someone who may only run scans has no empty menu beside the button.
    expect(screen.queryByRole("button", { name: "More actions" })).not.toBeInTheDocument();
  });

  it("is not offered to a reader, on a draft, or while it is already halted", async () => {
    serve(project());
    const first = renderPage(ALL_READ);
    await screen.findByRole("heading", { name: "Q4 Assessment" });
    expect(screen.queryByRole("button", { name: "Halt testing" })).not.toBeInTheDocument();
    first.unmount();

    serve(draft());
    const second = renderPage([...ALL_READ, "scans:run"]);
    await screen.findByRole("heading", { name: "Q4 Assessment" });
    expect(screen.queryByRole("button", { name: "Halt testing" })).not.toBeInTheDocument();
    second.unmount();

    serve(project(HALTED));
    renderPage([...ALL_READ, "scans:run"]);
    expect(await screen.findByText("Testing of this project is halted")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Halt testing" })).not.toBeInTheDocument();
  });

  it("says who halted it and why, to everyone, and offers the lift only to who may lift it", async () => {
    serve(project(HALTED));
    const reader = renderPage(ALL_READ);
    const banner = within(
      (await screen.findByText("Testing of this project is halted")).closest<HTMLElement>('[role="status"]')!,
    );
    expect(banner.getByText(/by T\. Tester/)).toBeInTheDocument();
    expect(banner.getByText(/“The client reports an outage”/)).toBeInTheDocument();
    expect(banner.queryByRole("button", { name: "Lift the halt…" })).not.toBeInTheDocument();
    reader.unmount();

    // Another tester: no.
    serve(project(HALTED));
    const other = renderApp(
      <Routes>
        <Route path="/projects/:id" element={<ProjectDetailPage />} />
      </Routes>,
      { permissions: [...ALL_READ, "scans:run"], url: "/projects/p1", user: me("u-other") },
    );
    await screen.findByText("Testing of this project is halted");
    expect(screen.queryByRole("button", { name: "Lift the halt…" })).not.toBeInTheDocument();
    other.unmount();

    // The one who halted: yes.
    serve(project(HALTED));
    renderApp(
      <Routes>
        <Route path="/projects/:id" element={<ProjectDetailPage />} />
      </Routes>,
      { permissions: [...ALL_READ, "scans:run"], url: "/projects/p1", user: me("u-tester") },
    );
    expect(await screen.findByRole("button", { name: "Lift the halt…" })).toBeInTheDocument();
  });

  it("lifts the halt after a confirmation that says what stays ended", async () => {
    const { sent } = serve(project(HALTED), {
      extra: (method, path) => (path === "/projects/p1/halt" && method === "DELETE" ? project() : undefined),
    });
    renderPage([...LEAD, "scans:run", "scans:resume"]);
    await userEvent.click(await screen.findByRole("button", { name: "Lift the halt…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Lift the halt?" }));
    expect(dialog.getByText(/Scans the halt ended stay ended/)).toBeInTheDocument();
    await userEvent.click(dialog.getByRole("button", { name: "Lift the halt" }));
    await vi.waitFor(() => expect(sent).toEqual([{ method: "DELETE", path: "/projects/p1/halt", body: undefined }]));
  });
});
