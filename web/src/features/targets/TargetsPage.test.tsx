/* Every target across the projects: each by its name, with one state saying
   whether it can be scanned now, and Add targets to a chosen project. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Project } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { TargetsPage } from "./TargetsPage";

const target = (over: Partial<TargetRow>): TargetRow =>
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
    ...over,
  }) as TargetRow;

const TARGETS = [
  target({ id: "t1", label: "Shop web" }),
  target({ id: "t2", label: "", base_url: "https://api.example:8443/v1", hostname: "api.example" }),
  target({
    id: "t3",
    label: "Admin portal",
    base_url: "https://admin.example",
    hostname: "admin.example",
    status: "draft",
    verification_status: "unverified",
    actionable: false,
    gate_reasons: ["Ownership is not verified"],
  }),
  target({
    id: "t4",
    label: "Portal",
    project_id: "p3",
    project_name: "Patient portal retest",
    project_status: "closed",
    window_open: false,
    actionable: false,
    gate_reasons: ["The project is closed"],
  }),
  target({
    id: "t5",
    type: "mobile_app",
    label: "Shop app",
    base_url: "android://com.example.shop",
    hostname: "com.example.shop",
    status: "draft",
    verification_status: "unverified",
    actionable: false,
    gate_reasons: ["A mobile app is analysed from its file"],
  }),
];

const project = (over: Partial<Project>) => ({ organization_name: "Acme", ...over }) as Project;
const PROJECTS = [
  project({ id: "p1", name: "Q4 Assessment", status: "active" }),
  project({ id: "p2", name: "Mobile app 2026", status: "draft" }),
  project({ id: "p3", name: "Patient portal retest", status: "closed" }),
];

function serve(permissions = ["targets:read", "targets:manage", "projects:read"], url = "/targets") {
  const bulk: { path: string; body: unknown }[] = [];
  const calls = stubApi((method, path, body) => {
    if (method === "GET" && path === "/targets") return TARGETS;
    if (method === "GET" && path === "/projects") return PROJECTS;
    if (method === "POST" && path.endsWith("/targets/bulk")) {
      bulk.push({ path, body });
      return { created: 0, rows: [] };
    }
    return undefined;
  });
  renderApp(<TargetsPage />, { permissions, url });
  return { calls, bulk };
}

const row = (name: string) => screen.getByRole("link", { name }).closest("tr")!;

describe("TargetsPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("names each target first, its address under it, with one State in place of three columns", async () => {
    serve();
    await screen.findByRole("link", { name: "Shop web" });
    expect(screen.getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["Target", "Type", "Project", "State"]);

    const shop = within(row("Shop web"));
    expect(row("Shop web").querySelector("a")).toHaveAttribute("href", "/projects/p1/targets/t1");
    expect(shop.getByTitle("shop.example")).toBeInTheDocument();
    expect(shop.getByRole("button", { name: "Ready to scan: Every authorization check passes." })).toBeInTheDocument();
    // Without a label, the address is the name.
    expect(within(row("api.example:8443/v1")).getByRole("button", { name: /^Ready to scan/ })).toBeInTheDocument();
    expect(
      within(row("Admin portal")).getByRole("button", { name: "Needs verification: Ownership is not verified" }),
    ).toBeInTheDocument();
    expect(within(row("Portal")).getByRole("button", { name: /^Project closed/ })).toBeInTheDocument();
    expect(within(row("Shop app")).getByRole("button", { name: /^Static analysis/ })).toBeInTheDocument();
    for (const gone of ["Verification", "Status", "Gate"]) {
      expect(screen.queryByRole("columnheader", { name: gone })).not.toBeInTheDocument();
    }
  });

  it("filters to what is ready to scan, locked or unverified, keeping the address it had", async () => {
    serve();
    await screen.findByRole("link", { name: "Shop web" });
    const filters = screen.getByRole("radiogroup", { name: "Filter targets" });
    // A mobile app is neither locked nor unverified: it has no gate.
    expect(within(filters).getAllByRole("radio").map((r) => r.textContent)).toEqual([
      "All 5",
      "Ready to scan 2",
      "Locked 2",
      "Unverified 1",
    ]);
    await userEvent.click(within(filters).getByRole("radio", { name: /Ready to scan/ }));
    expect(screen.getAllByRole("link", { name: /Shop web|api\.example|Admin portal|Portal|Shop app/ }).map((a) => a.textContent)).toEqual([
      "Shop web",
      "api.example:8443/v1",
    ]);
  });

  it("opens on the filter a link names", async () => {
    serve(undefined, "/targets?filter=actionable");
    await screen.findByRole("link", { name: "Shop web" });
    expect(screen.getByRole("radio", { name: /Ready to scan/ })).toBeChecked();
    expect(screen.queryByRole("link", { name: "Admin portal" })).not.toBeInTheDocument();
  });

  it("adds targets to a project chosen first, active or draft", async () => {
    const { bulk } = serve();
    await userEvent.click(await screen.findByRole("button", { name: "Add targets" }));
    const menu = within(await screen.findByRole("menu"));
    expect(menu.getAllByRole("menuitem").map((i) => i.textContent)).toEqual([
      "Q4 AssessmentAcme",
      "Mobile app 2026Draft",
    ]);
    await userEvent.click(menu.getByRole("menuitem", { name: /Q4 Assessment/ }));

    const dialog = within(await screen.findByRole("dialog", { name: "Add targets" }));
    expect(dialog.getByText("Q4 Assessment")).toBeInTheDocument();
    await userEvent.type(dialog.getByLabelText("Targets"), "10.0.0.5  db-server");
    await vi.waitFor(() => expect(bulk.length).toBeGreaterThan(0));
    expect(bulk[0]).toMatchObject({ path: "/projects/p1/targets/bulk", body: { dry_run: true, lines: ["10.0.0.5  db-server"] } });

    await userEvent.click(dialog.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("offers Add targets only to someone who may add them", async () => {
    const { calls } = serve(["targets:read", "projects:read"]);
    await screen.findByRole("link", { name: "Shop web" });
    expect(screen.queryByRole("button", { name: "Add targets" })).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /projects");
  });
});
