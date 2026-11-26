import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { renderApp, stubApi } from "@/test/harness";
import { OrganizationsPage } from "./OrganizationsPage";

// Many clicks through pickers and dialogs: room for a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const ORGS = [
  { id: "o1", name: "Brightwater", notes: "Contact: Ana", created_at: "2026-10-01T09:00:00Z" },
  { id: "o2", name: "Larkspur Health", notes: "", created_at: "2026-10-02T09:00:00Z" },
];
const PROJECTS = [
  { id: "p1", organization_id: "o1", name: "Shipment Tracking & Partner API", status: "active" },
  { id: "p2", organization_id: "o2", name: "Patient Portal Assessment", status: "active" },
  { id: "p3", organization_id: "o2", name: "Depot Network Review", status: "draft" },
];
const USERS = [
  { id: "u1", name: "Elena Marsh", email: "elena@lark.test", role: "ClientViewer", organization_id: "o2", is_active: true },
  { id: "u2", name: "Tom Lindqvist", email: "tom@bright.test", role: "Developer", organization_id: "o1", is_active: true },
];

function serve() {
  const bodies: Record<string, unknown> = {};
  stubApi((method, path, body) => {
    if (method !== "GET") bodies[`${method} ${path}`] = body;
    if (path === "/organizations") return ORGS;
    if (path === "/projects") return PROJECTS;
    if (path === "/users") return USERS;
    if (method === "PATCH" && path === "/organizations/o2") return { ...ORGS[1], ...(body as object) };
    return undefined;
  });
  return bodies;
}

const ADMIN = ["orgs:manage", "projects:read", "users:read", "users:manage"];

describe("OrganizationsPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("counts each organization's projects and client viewers", async () => {
    serve();
    renderApp(<OrganizationsPage />, { permissions: ADMIN, url: "/admin/organizations" });
    const row = (await screen.findByRole("button", { name: "Larkspur Health" })).closest("tr")!;
    await waitFor(() => expect(within(row).getAllByText(/^\d+$/).map((c) => c.textContent)).toEqual(["2", "1"]));
    expect(screen.getByText("2 organizations · 3 projects")).toBeInTheDocument();
  });

  it("opens an organization from its row, with its projects and people, and renames it", async () => {
    const bodies = serve();
    renderApp(<OrganizationsPage />, { permissions: ADMIN, url: "/admin/organizations" });
    await userEvent.click(await screen.findByRole("button", { name: "Larkspur Health" }));

    const panel = await screen.findByRole("dialog", { name: "Larkspur Health" });
    const projects = within(panel).getByRole("region", { name: "Projects" });
    expect(within(projects).getByRole("link", { name: "Patient Portal Assessment" })).toHaveAttribute("href", "/projects/p2");
    expect(within(projects).getByText("Draft")).toBeInTheDocument();
    expect(within(panel).getByRole("region", { name: "People" })).toHaveTextContent("1 client viewer · 0 developers");
    expect(within(panel).getByText("Elena Marsh · client viewer")).toBeInTheDocument();

    const save = within(panel).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    const name = within(panel).getByLabelText("Name");
    await userEvent.clear(name);
    await userEvent.type(name, "Larkspur Health Group");
    await userEvent.type(within(panel).getByLabelText("Notes"), "Signs RoEs via legal");
    await userEvent.click(save);
    await waitFor(() =>
      expect(bodies["PATCH /organizations/o2"]).toEqual({ name: "Larkspur Health Group", notes: "Signs RoEs via legal" }),
    );
  });

  it("opens from a link to the organization (the audit log's)", async () => {
    serve();
    renderApp(<OrganizationsPage />, { permissions: ADMIN, url: "/admin/organizations?org=o1" });
    const panel = await screen.findByRole("dialog", { name: "Brightwater" });
    expect(within(panel).getByText("Tom Lindqvist · developer")).toBeInTheDocument();
  });
});
