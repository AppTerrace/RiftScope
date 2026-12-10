/* Every target across the projects: each by its name, with one state saying
   whether it can be scanned now (its reasons and the way to lift them a click
   away), its open findings and its newest run of any kind; one filter per
   state, filters by project and type, the most at risk first; and Add targets,
   the project its first field, ending on how to verify what was added. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Project } from "@/lib/types";
import type { TargetLastRun, TargetSummary } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { TargetsPage } from "./TargetsPage";

const NONE = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

const run = (over: Partial<TargetLastRun>): TargetLastRun => ({
  kind: "scan",
  id: "s1",
  status: "completed",
  profile: "full",
  round: null,
  version: "",
  created_at: "2026-11-26T04:00:00Z",
  finished_at: "2026-11-26T04:05:00Z",
  findings_total: 0,
  findings_new: 0,
  findings_reopened: 0,
  ...over,
});

const target = (over: Partial<TargetSummary>): TargetSummary =>
  ({
    id: "t1",
    project_id: "p1",
    project_name: "Q4 Assessment",
    project_status: "active",
    window_open: true,
    type: "web_app",
    label: "",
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
    open_findings: NONE,
    last_scan_at: null,
    last_scan_status: null,
    last_run: null,
    ...over,
  }) as TargetSummary;

const TARGETS = [
  target({
    id: "t1",
    label: "Shop web",
    watch: "paused",
    open_findings: { ...NONE, high: 2, medium: 1 },
    last_run: run({ id: "s1", findings_total: 25 }),
    last_scan_at: "2026-11-26T04:00:00Z",
  }),
  target({
    id: "t2",
    label: "Patient portal",
    base_url: "http://127.0.0.1:8101",
    hostname: "127.0.0.1",
    open_findings: { ...NONE, critical: 7, high: 3 },
    last_run: run({ id: "r2", kind: "round", round: 2, findings_total: 21, findings_new: 8 }),
    last_scan_at: "2026-11-26T04:00:00Z",
  }),
  target({
    id: "t3",
    label: "Admin portal",
    base_url: "https://admin.example",
    hostname: "admin.example",
    type: "api",
    status: "draft",
    verification_status: "unverified",
    actionable: false,
    gate_reasons: ["Target ownership is not verified"],
  }),
  target({
    id: "t4",
    label: "Partner API",
    project_id: "p2",
    project_name: "Shipment Tracking",
    type: "api",
    status: "draft",
    verification_status: "pending_review",
    letter_document_id: "d1",
    letter_uploaded_by_name: "Priya Raman",
    can_approve_letter: false,
    actionable: false,
    gate_reasons: ["Target ownership is not verified"],
  }),
  target({
    id: "t5",
    label: "Telehealth booking",
    project_id: "p3",
    project_name: "Telehealth Pilot Review",
    project_status: "closed",
    window_open: false,
    actionable: false,
    gate_reasons: ["Project is not active"],
    open_findings: { ...NONE, high: 2 },
    last_run: run({ id: "s5", findings_total: 26 }),
    last_scan_at: "2026-11-20T04:00:00Z",
  }),
  target({
    id: "t6",
    type: "mobile_app",
    label: "Shop app",
    base_url: "android://com.example.shop",
    hostname: "com.example.shop",
    status: "draft",
    verification_status: "unverified",
    actionable: false,
    gate_reasons: ["A mobile app is analysed from its APK or IPA; it is not scanned over the network"],
    open_findings: { ...NONE, critical: 1 },
    last_run: run({ id: "a1", kind: "build", profile: null, version: "3.4.1 (341)", findings_total: 9 }),
    last_scan_at: "2026-11-26T04:00:00Z",
  }),
];

const project = (over: Partial<Project>) => ({ organization_name: "Acme", ...over }) as Project;
const PROJECTS = [
  project({ id: "p1", name: "Q4 Assessment", status: "active" }),
  project({ id: "p2", name: "Mobile app 2026", status: "draft" }),
  project({ id: "p3", name: "Telehealth Pilot Review", status: "closed" }),
];

const LEAD = ["targets:read", "targets:manage", "targets:verify", "projects:read", "projects:manage", "scans:run"];

function Where() {
  const at = useLocation();
  return <div data-testid="where">{at.pathname + at.search}</div>;
}

function serve(permissions = LEAD, url = "/targets") {
  const bulk: { path: string; body: unknown }[] = [];
  const calls = stubApi((method, path, body) => {
    if (method === "GET" && path === "/targets") return TARGETS;
    if (method === "GET" && path === "/projects") return PROJECTS;
    if (method === "POST" && path.endsWith("/targets/bulk")) {
      bulk.push({ path, body });
      const lines = (body as { lines: string[] }).lines.filter((l) => l.trim());
      const dry = (body as { dry_run: boolean }).dry_run;
      return {
        created: dry ? 0 : lines.length,
        rows: lines.map((l, i) => ({
          line: i + 1,
          input: l,
          base_url: `https://${l.split(/\s+/)[0]}`,
          hostname: l.split(/\s+/)[0],
          label: l.split(/\s+/)[1] ?? "",
          outcome: dry ? "ok" : "created",
          message: "",
          warning: null,
          target_id: dry ? null : `new${i + 1}`,
        })),
      };
    }
    return undefined;
  });
  renderApp(
    <>
      <Where />
      <TargetsPage />
    </>,
    { permissions, url },
  );
  return { calls, bulk };
}

const row = (name: string) => screen.getByRole("link", { name }).closest("tr")!;
const names = () =>
  screen
    .getAllByRole("row")
    .slice(1)
    .map((r) => within(r).getAllByRole("link")[0]!.textContent);

describe("TargetsPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("names each target, with its state, its open findings and its newest run", async () => {
    serve();
    await screen.findByRole("link", { name: "Shop web" });
    expect(screen.getAllByRole("columnheader").map((h) => h.textContent)).toEqual([
      "Target",
      "Type",
      "Project",
      "State",
      "Open findings",
      "Last run",
    ]);
    const shop = within(row("Shop web"));
    expect(row("Shop web").querySelector("a")).toHaveAttribute("href", "/targets/t1");
    expect(shop.getByRole("button", { name: /^Ready to scan/ })).toBeInTheDocument();
    expect(shop.getByRole("img", { name: "3 open: 2 high, 1 medium" })).toBeInTheDocument();
    // How its newest run stands, as a chip; what it was, when and what it found, under it.
    expect(shop.getByText("Completed")).toBeInTheDocument();
    expect(shop.getByText("Full scan · 26 Nov · 25 findings")).toBeInTheDocument();
    // A watched target is marked beside its name; one that is not carries no mark.
    expect(shop.getByRole("img", { name: "Watch paused" })).toBeInTheDocument();
    expect(within(row("Patient portal")).queryByRole("img", { name: /Watch/ })).not.toBeInTheDocument();
    // A pentest's round is a run like any other; an app's is a build.
    expect(within(row("Patient portal")).getByText(/^Pentest round 2 · 26 Nov/)).toBeInTheDocument();
    expect(within(row("Shop app")).getByText("Analysed")).toBeInTheDocument();
    expect(within(row("Shop app")).getByText("Build 3.4.1 (341) analysed · 26 Nov")).toBeInTheDocument();
    expect(within(row("Shop app")).getByRole("button", { name: /^Static analysis only/ })).toBeInTheDocument();

    // Nothing run yet: said so; a target to verify is verified from its row.
    const admin = within(row("Admin portal"));
    expect(admin.getByText("Not scanned yet")).toBeInTheDocument();
    expect(admin.getByRole("link", { name: "Verify Admin portal" })).toHaveAttribute("href", "/targets/t3?tab=settings");
    // A letter in review waits for someone else.
    const partner = within(row("Partner API"));
    expect(partner.getByRole("button", { name: /^Letter in review/ })).toBeInTheDocument();
    expect(partner.getByText("Waiting for a second Lead or Admin")).toBeInTheDocument();
  });

  it("shows a run at work in full, under its progress, and counts what runs now above the table", async () => {
    const running = {
      id: "live1",
      target_id: "t1",
      project_id: "p1",
      status: "running",
      pentest_id: null,
      started_at: "2026-11-26T04:00:00Z",
      progress: {
        phase: "nuclei",
        step: 24,
        steps: 30,
        stages: [
          { key: "security_headers", kind: "check", state: "done", started_at: null, seconds: 1, requests: 1, detail: "" },
          { key: "nuclei", kind: "engine", state: "running", started_at: null, seconds: null, requests: 0, detail: "" },
        ],
      },
    };
    const waiting = { ...running, id: "live2", target_id: "t5", status: "awaiting_approval", progress: null, started_at: null };
    stubApi((_method, path) => {
      if (path === "/targets") return TARGETS;
      if (path === "/projects") return PROJECTS;
      // The runs under way, asked for by their statuses.
      if (path.startsWith("/scans?") && path.includes("status=running")) return [running, waiting];
      return undefined;
    });
    renderApp(<TargetsPage />, { permissions: LEAD, url: "/targets" });
    const shop = within(await screen.findByRole("link", { name: "Shop web" }).then((l) => l.closest("tr")!));
    expect(await shop.findByText(/Running · stage 24 of 30/)).toBeInTheDocument();
    expect(shop.getByText(/^Nuclei · since/)).toBeInTheDocument();
    expect(shop.getByRole("link", { name: "Open the scan" })).toHaveAttribute("href", "/scans/live1");

    const now = within(screen.getByRole("group", { name: "Runs on these targets now" }));
    expect(now.getByRole("button", { name: /1\s*running/ })).toHaveAttribute("aria-pressed", "false");
    expect(now.getByRole("button", { name: /1\s*awaiting approval/ })).toBeInTheDocument();
    // A plan waiting for a decision is said as its chip.
    expect(within(screen.getByRole("link", { name: "Telehealth booking" }).closest("tr")!).getByText("Awaiting approval")).toBeInTheDocument();
    // A count narrows the table to the targets it holds, and says how to see them all again.
    await userEvent.click(now.getByRole("button", { name: /1\s*running/ }));
    expect(screen.getAllByRole("link", { name: /Open the scan|Shop web/ })).toHaveLength(2);
    expect(screen.queryByRole("link", { name: "Patient portal" })).not.toBeInTheDocument();
    await userEvent.click(now.getByRole("button", { name: "Show every target" }));
    expect(screen.getByRole("link", { name: "Patient portal" })).toBeInTheDocument();
  });

  it("says how they stand under its title, with its explanation behind the ⓘ", async () => {
    serve();
    expect(
      await screen.findByText("6 targets · 2 ready to scan · 1 needs verification · 1 letter in review"),
    ).toBeInTheDocument();
    expect(screen.queryByText("Assess")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About Targets" }));
    expect(
      within(screen.getByRole("dialog", { name: "About Targets" })).getByText(/whether it can be scanned now/),
    ).toBeInTheDocument();
  });

  it("filters one state at a time, in the chips' words, and the filters add up to all", async () => {
    serve();
    await screen.findByRole("link", { name: "Shop web" });
    const filters = within(screen.getByRole("radiogroup", { name: "Filter targets" }));
    expect(filters.getAllByRole("radio").map((r) => r.textContent)).toEqual([
      "All 6",
      "Ready to scan 2",
      "Needs verification 1",
      "Letter in review 1",
      "Not scannable 2",
    ]);
    await userEvent.click(filters.getByRole("radio", { name: /Letter in review/ }));
    expect(names()).toEqual(["Partner API"]);
    // A closed project's target and an app cannot be scanned.
    await userEvent.click(filters.getByRole("radio", { name: /Not scannable/ }));
    expect(names().sort()).toEqual(["Shop app", "Telehealth booking"]);
    expect(screen.getByTestId("where")).toHaveTextContent("/targets?filter=not_scannable");
  });

  it("keeps the addresses of its old filters working", async () => {
    serve(LEAD, "/targets?filter=locked");
    await screen.findByRole("link", { name: "Shop app" });
    expect(screen.getByRole("radio", { name: /Not scannable/ })).toBeChecked();
  });

  it("opens on the filter a link names", async () => {
    serve(LEAD, "/targets?filter=actionable");
    await screen.findByRole("link", { name: "Shop web" });
    expect(screen.getByRole("radio", { name: /Ready to scan/ })).toBeChecked();
    expect(screen.queryByRole("link", { name: "Admin portal" })).not.toBeInTheDocument();
  });

  it("filters by project and by type", async () => {
    serve();
    await screen.findByRole("link", { name: "Shop web" });
    await userEvent.click(screen.getByRole("combobox", { name: "Filter by project" }));
    await userEvent.click(await screen.findByRole("option", { name: "Shipment Tracking" }));
    expect(names()).toEqual(["Partner API"]);
    await userEvent.click(screen.getByRole("combobox", { name: "Filter by project" }));
    await userEvent.click(await screen.findByRole("option", { name: "Any project" }));
    await userEvent.click(screen.getByRole("combobox", { name: "Filter by type" }));
    await userEvent.click(await screen.findByRole("option", { name: "API" }));
    expect(names().sort()).toEqual(["Admin portal", "Partner API"]);
  });

  it("puts the most at risk first, and what nothing has run against last", async () => {
    serve();
    await screen.findByRole("link", { name: "Shop web" });
    expect(screen.getByRole("columnheader", { name: /Open findings/ })).toHaveAttribute("aria-sort", "descending");
    expect(names()).toEqual([
      "Patient portal",
      "Shop app",
      "Shop web",
      "Telehealth booking",
      "Admin portal",
      "Partner API",
    ]);
  });

  it("opens a state's reasons and the way to lift them, without leaving the list", async () => {
    serve();
    await userEvent.click(
      within(await screen.findByRole("link", { name: "Admin portal" }).then((a) => a.closest("tr")!)).getByRole(
        "button",
        { name: /^Needs verification/ },
      ),
    );
    const why = within(await screen.findByRole("dialog", { name: "Why this target cannot be scanned now" }));
    expect(why.getByText("Target ownership is not verified")).toBeInTheDocument();
    expect(why.getByText("A Lead or Admin verifies it")).toBeInTheDocument();
    expect(why.getByRole("link", { name: "Verify" })).toHaveAttribute("href", "/targets/t3?tab=settings");
    expect(screen.getByTestId("where")).toHaveTextContent(/^\/targets$/);
  });

  it("adds targets to a project chosen first, then offers to verify them with one letter", async () => {
    const { bulk } = serve();
    await userEvent.click(await screen.findByRole("button", { name: "Add targets" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Add targets" }));
    // Open projects only, active first: a closed one takes no targets.
    await userEvent.click(dialog.getByRole("combobox", { name: "Project" }));
    expect((await screen.findAllByRole("option")).map((o) => o.textContent)).toEqual([
      "Q4 AssessmentAcme",
      "Mobile app 2026Draft",
    ]);
    await userEvent.click(screen.getByRole("option", { name: /Q4 Assessment/ }));
    await userEvent.click(dialog.getByLabelText("Targets"));
    await userEvent.paste("app.example.test App\napi.example.test");
    await vi.waitFor(() => expect(bulk.length).toBeGreaterThan(0));
    expect(bulk.at(-1)).toMatchObject({ path: "/projects/p1/targets/bulk", body: { dry_run: true } });
    await userEvent.click(await dialog.findByRole("button", { name: "Add 2 targets" }));

    // Not a toast: the dialog ends on how to verify what was added.
    const added = within(await screen.findByRole("dialog", { name: "Added 2 targets" }));
    expect(bulk.at(-1)).toMatchObject({ body: { dry_run: false } });
    expect(added.getByText("None can be scanned until each one's ownership is verified.")).toBeInTheDocument();
    expect(added.getByRole("button", { name: "One by one" })).toBeInTheDocument();
    await userEvent.click(added.getByRole("button", { name: "Verify these 2 with one letter" }));
    const letter = within(await screen.findByRole("dialog", { name: "Verify with one letter" }));
    expect(letter.getByText("app.example.test")).toBeInTheDocument();
    expect(letter.getByText("api.example.test")).toBeInTheDocument();
    expect(letter.getByRole("button", { name: "Upload for 2 targets" })).toBeDisabled();
  });

  it("lists what was added with a way to verify each, one by one", async () => {
    serve();
    await userEvent.click(await screen.findByRole("button", { name: "Add targets" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Add targets" }));
    await userEvent.click(dialog.getByRole("combobox", { name: "Project" }));
    await userEvent.click(await screen.findByRole("option", { name: /Q4 Assessment/ }));
    await userEvent.click(dialog.getByLabelText("Targets"));
    await userEvent.paste("app.example.test");
    await userEvent.click(await dialog.findByRole("button", { name: "Add 1 target" }));
    const added = within(await screen.findByRole("dialog", { name: "Added 1 target" }));
    await userEvent.click(added.getByRole("button", { name: "One by one" }));
    expect(added.getByRole("link", { name: "Verify app.example.test" })).toHaveAttribute(
      "href",
      "/targets/new1?tab=settings",
    );
  });

  it("opens Add targets from its address, and drops the address when it closes", async () => {
    serve(LEAD, "/targets?add=1");
    const dialog = within(await screen.findByRole("dialog", { name: "Add targets" }));
    await userEvent.click(dialog.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByTestId("where")).toHaveTextContent(/^\/targets$/);
  });

  it("offers Add targets only to someone who may add them", async () => {
    const { calls } = serve(["targets:read", "projects:read"]);
    await screen.findByRole("link", { name: "Shop web" });
    expect(screen.queryByRole("button", { name: "Add targets" })).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /projects");
    // Nor Verify: only a Lead or Admin verifies.
    expect(screen.queryByRole("link", { name: "Verify Admin portal" })).not.toBeInTheDocument();
  });
});
