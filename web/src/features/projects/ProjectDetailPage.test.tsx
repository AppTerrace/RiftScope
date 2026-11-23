import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { Project, Report } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { apiError, renderApp, stubApi } from "@/test/harness";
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

function serve(initial: Project, extra: (method: string, path: string) => unknown = () => undefined) {
  let current = initial;
  return stubApi((method, path) => {
    const custom = extra(method, path);
    if (custom !== undefined) return custom;
    if (path === "/projects/p1" && method === "GET") return current;
    if (path === "/projects/p1/targets") return [];
    if (path === "/projects/p1/reports") return [];
    if (path === "/system/compliance-frameworks") return FRAMEWORKS;
    if (path === "/projects/p1/activate" && method === "POST") return (current = { ...current, status: "active" });
    return undefined;
  });
}

const renderPage = (permissions: string[], tab: "overview" | "settings" = "overview") =>
  renderApp(
    <Routes>
      <Route path="/projects/:id" element={<ProjectDetailPage />} />
    </Routes>,
    { permissions, url: tab === "settings" ? "/projects/p1?tab=settings" : "/projects/p1" },
  );

const count = (calls: string[], call: string) => calls.filter((c) => c === call).length;

describe("ProjectDetailPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("leaves the targets out for someone without targets:read, and never asks for them", async () => {
    const calls = serve(project());
    renderPage(["projects:read", "findings:read", "reports:read"]);
    expect(await screen.findByRole("heading", { name: "Reports" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Targets" })).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /projects/p1/targets");
  });

  it("shows the window with its time zone, and in UTC on hover", async () => {
    serve(project({ window_start: "2026-01-01T09:30:00Z" }));
    renderPage(["projects:read"]);
    const opens = (await screen.findByText("Window opens")).parentElement!;
    const shown = within(opens).getByTitle("2026-01-01 09:30 UTC");
    // The zone is the test machine's; what matters is that one is named.
    expect(shown).toHaveTextContent(/:30:00.* (GMT[+-][\d:]+|[A-Z]{3,5})$/);
  });

  it("opens on the overview, sums up the settings there, and shows them under a tab of their own", async () => {
    serve(project({ allow_port_scan: true, allow_private_ips: true }));
    renderPage(["projects:read", "projects:manage"]);
    const allowed = (await screen.findByText("Allowed")).parentElement!;
    expect(allowed).toHaveTextContent("Private addresses · Port scans");
    expect(screen.queryByRole("heading", { name: "Network" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Settings" }));
    expect(await screen.findByRole("heading", { name: "Network" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Settings" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByText("Allowed")).not.toBeInTheDocument();
  });

  it("shows the targets to someone who may read them", async () => {
    const calls = serve(project());
    renderPage(["projects:read", "targets:read", "reports:read"]);
    expect(await screen.findByRole("heading", { name: "Targets" })).toBeInTheDocument();
    await vi.waitFor(() => expect(calls).toContain("GET /projects/p1/targets"));
  });

  it("refetches the targets after activation, since each target's gate depends on the project", async () => {
    const calls = serve(project({ status: "draft" }));
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    await userEvent.click(await screen.findByRole("button", { name: "Activate" }));
    await vi.waitFor(() => expect(count(calls, "GET /projects/p1/targets")).toBe(1));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Activate" }));
    await vi.waitFor(() => expect(count(calls, "GET /projects/p1/targets")).toBe(2));
  });

  it("says so when closing fails, and keeps the confirmation open", async () => {
    serve(project(), (method, path) =>
      path === "/projects/p1/close" && method === "POST" ? apiError(409, "A scan is still running") : undefined,
    );
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    await userEvent.click(await screen.findByRole("button", { name: "Close" }));
    await userEvent.click(screen.getByRole("button", { name: "Close project" }));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't close the project", description: "A scan is still running" }),
      ),
    );
    expect(screen.getByRole("dialog", { name: "Close project?" })).toBeInTheDocument();
  });
});

describe("ProjectDetailPage · what the RoE authorizes on the network", () => {
  afterEach(() => vi.unstubAllGlobals());

  /** The project page with a PATCH that is applied and recorded. */
  function serveGrants(initial: Project) {
    let current = initial;
    const sent: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/projects/p1" && method === "PATCH") {
        sent.push(body);
        return (current = { ...current, ...(body as Partial<Project>) });
      }
      if (path === "/projects/p1" && method === "GET") return current;
      if (path === "/projects/p1/targets") return [];
      return undefined;
    });
    return { sent, calls };
  }

  it("switches port scans on with a PATCH, says so, and reads the project again", async () => {
    const { sent, calls } = serveGrants(project());
    renderPage(["projects:read", "projects:manage", "targets:read"], "settings");
    expect(await screen.findByRole("heading", { name: "Network" })).toBeInTheDocument();
    const portScans = screen.getByRole("switch", { name: "Allow port scans" });
    expect(portScans).not.toBeChecked();

    await userEvent.click(portScans);
    await vi.waitFor(() => expect(sent).toEqual([{ allow_port_scan: true }]));
    await vi.waitFor(() => expect(screen.getByRole("switch", { name: "Allow port scans" })).toBeChecked());
    expect(toastStore.getSnapshot()).toContainEqual(
      expect.objectContaining({ title: "Port scans allowed", tone: "success" }),
    );
    // Only the open tab is mounted: the targets are not asked for here.
    expect(calls).not.toContain("GET /projects/p1/targets");
  });

  it("switches private and internal addresses off with a PATCH of that field alone", async () => {
    const { sent } = serveGrants(project({ allow_private_ips: true }));
    renderPage(["projects:read", "projects:manage"], "settings");
    const internal = await screen.findByRole("switch", { name: "Allow private and internal addresses" });
    expect(internal).toBeChecked();
    await userEvent.click(internal);
    await vi.waitFor(() => expect(sent).toEqual([{ allow_private_ips: false }]));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Private and internal addresses no longer allowed" }),
      ),
    );
  });

  it("does not wait for the RoE: a draft project without one can be changed", async () => {
    serveGrants(project({ status: "draft", roe_document: null, roe_signed_by: "", roe_signed_on: null }));
    renderPage(["projects:read", "projects:manage"], "settings");
    expect(await screen.findByRole("switch", { name: "Allow port scans" })).toBeEnabled();
    // The destructive grant still does.
    expect(screen.getByText("Complete the signed Rules of Engagement first.")).toBeInTheDocument();
  });

  it("shows someone who is not a manager what is allowed, and why they cannot change it", async () => {
    const { sent } = serveGrants(project({ allow_port_scan: true }));
    renderPage(["projects:read"], "settings");
    const portScans = await screen.findByRole("switch", { name: "Allow port scans" });
    expect(portScans).toBeChecked();
    expect(portScans).toBeDisabled();
    expect(screen.getByRole("switch", { name: "Allow private and internal addresses" })).toBeDisabled();
    expect(screen.getByText("Only a manager can change what is authorized on the network.")).toBeInTheDocument();
    expect(sent).toEqual([]);
  });

  it("leaves a closed project as it is", async () => {
    serveGrants(project({ status: "closed" }));
    renderPage(["projects:read", "projects:manage"], "settings");
    const panel = within((await screen.findByRole("heading", { name: "Network" })).closest("section")!);
    expect(panel.getByRole("switch", { name: "Allow port scans" })).toBeDisabled();
    expect(panel.getByText("A closed project can't be changed.")).toBeInTheDocument();
  });

  it("says so when the change is refused, and leaves the switch where it was", async () => {
    serve(project(), (method, path) =>
      path === "/projects/p1" && method === "PATCH" ? apiError(409, "A closed project cannot be changed") : undefined,
    );
    renderPage(["projects:read", "projects:manage"], "settings");
    await userEvent.click(await screen.findByRole("switch", { name: "Allow port scans" }));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't update", description: "A closed project cannot be changed" }),
      ),
    );
    expect(screen.getByRole("switch", { name: "Allow port scans" })).not.toBeChecked();
  });
});

/** A target as the project's targets list returns it. */
const summary = (id: string, hostname: string): TargetSummary => ({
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
  project_status: "closed",
  window_open: false,
  actionable: false,
  gate_reasons: ["The project is closed"],
  open_findings: { critical: 0, high: 1, medium: 2, low: 0, info: 0 },
  last_scan_at: null,
  last_scan_status: null,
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
};

describe("ProjectDetailPage · deleting the project", () => {
  afterEach(() => vi.unstubAllGlobals());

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
    serve(project({ status: "closed" }), (method, path) => {
      if (method === "DELETE" && path === "/projects/p1") return onDelete();
      if (path === "/projects/p1/targets") return [summary("t1", "shop.example"), summary("t2", "api.example")];
      if (path === "/projects/p1/findings") return [{ id: "f1" }, { id: "f2" }, { id: "f3" }];
      if (path === "/projects/p1/reports") return [REPORT];
      return undefined;
    });

  it("is offered to an admin only", async () => {
    served();
    const lead = renderWithList(["projects:read", "projects:manage"]);
    await screen.findByRole("heading", { name: "Q4 Assessment" });
    expect(screen.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
    lead.unmount();

    renderWithList(ADMIN);
    expect(await screen.findByRole("button", { name: "Delete" })).toBeInTheDocument();
  });

  it("says what goes with it, arms only once the name is typed, then goes back to the list", async () => {
    const calls = served();
    renderWithList(ADMIN);
    await userEvent.click(await screen.findByRole("button", { name: "Delete" }));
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
    await userEvent.click(await screen.findByRole("button", { name: "Delete" }));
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

describe("ProjectDetailPage · the frameworks a project is held to", () => {
  afterEach(() => vi.unstubAllGlobals());

  function serveFrameworks(initial: Project) {
    let current = initial;
    const sent: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/projects/p1" && method === "PATCH") {
        sent.push(body);
        return (current = { ...current, ...(body as Partial<Project>) });
      }
      if (path === "/projects/p1" && method === "GET") return current;
      if (path === "/system/compliance-frameworks") return FRAMEWORKS;
      if (path === "/projects/p1/targets") return [];
      return undefined;
    });
    return { sent, calls };
  }

  it("shows the catalog with what is chosen, and adds a regulator's rules with a PATCH", async () => {
    const { sent } = serveFrameworks(project());
    renderPage(["projects:read", "projects:manage"], "settings");
    expect(await screen.findByRole("switch", { name: "PCI DSS v4.0.1" })).toBeChecked();
    const ojk = screen.getByRole("switch", { name: "OJK — commercial banks" });
    expect(ojk).not.toBeChecked();
    const count = screen.getByText("13 controls · 1 regulation");
    expect(count).toHaveAttribute("title", "Read in: POJK 11/POJK.03/2022");
    await userEvent.click(ojk);
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ compliance_frameworks: ["pci_dss", "iso_27001", "ojk_bank"] });
  });

  it("does not let the last framework be switched off", async () => {
    const { sent } = serveFrameworks(project({ compliance_frameworks: ["iso_27001"] }));
    renderPage(["projects:read", "projects:manage"], "settings");
    await userEvent.click(await screen.findByRole("switch", { name: "ISO/IEC 27001:2022 Annex A" }));
    expect(sent).toHaveLength(0);
  });

  it("is read-only for someone who is not a manager", async () => {
    serveFrameworks(project());
    renderPage(["projects:read"], "settings");
    expect(await screen.findByRole("switch", { name: "PCI DSS v4.0.1" })).toBeDisabled();
    expect(screen.getByText("Only a manager can change which frameworks apply.")).toBeInTheDocument();
  });
});
