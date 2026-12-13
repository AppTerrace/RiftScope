import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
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

  it("keeps edited notes when Escape is cancelled and discards them only on request", async () => {
    const bodies = serve();
    renderApp(<OrganizationsPage />, { permissions: ADMIN, url: "/admin/organizations?org=o1" });
    const panel = within(await screen.findByRole("dialog", { name: "Brightwater" }));
    const notes = panel.getByLabelText("Notes");
    await userEvent.type(notes, " and Ali");
    await userEvent.keyboard("{Escape}");
    await userEvent.click(await panel.findByRole("button", { name: "Keep editing" }));
    expect(notes).toHaveValue("Contact: Ana and Ali");
    await userEvent.click(panel.getByRole("button", { name: "Close" }));
    await userEvent.click(await panel.findByRole("button", { name: "Discard" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(bodies).toEqual({});
  });

  it("asks before a project link leaves unfinished organization edits", async () => {
    serve();
    renderApp(
      <Routes>
        <Route path="/admin/organizations" element={<OrganizationsPage />} />
        <Route path="/projects/p2" element={<p>Project opened</p>} />
      </Routes>,
      { permissions: ADMIN, url: "/admin/organizations?org=o2" },
    );
    const panel = within(await screen.findByRole("dialog", { name: "Larkspur Health" }));
    await userEvent.type(panel.getByLabelText("Notes"), "My draft");
    const project = await panel.findByRole("link", { name: "Patient Portal Assessment" });
    await userEvent.click(project);
    await userEvent.click(await screen.findByRole("button", { name: "Stay" }));
    expect(panel.getByLabelText("Notes")).toHaveValue("My draft");
    await userEvent.click(project);
    await userEvent.click(await screen.findByRole("button", { name: "Leave without saving" }));
    expect(await screen.findByText("Project opened")).toBeInTheDocument();
  });

  it("clears discarded drafts when Add organization reopens", async () => {
    serve();
    renderApp(<OrganizationsPage />, { permissions: ADMIN, url: "/admin/organizations" });
    const add = await screen.findByRole("button", { name: "Add organization" });
    await userEvent.click(add);
    const panel = within(await screen.findByRole("dialog", { name: "Add organization" }));
    await userEvent.type(panel.getByLabelText("Notes"), "Draft notes");
    await userEvent.keyboard("{Escape}");
    await userEvent.click(await panel.findByRole("button", { name: "Discard" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await userEvent.click(add);
    expect(await screen.findByLabelText("Notes")).toHaveValue("");
  });
});

describe("OrganizationsPage · deleting an organization", () => {
  afterEach(() => vi.unstubAllGlobals());

  const DELETER = [...ADMIN, "projects:delete"];

  function serveDelete(answer: () => unknown) {
    const sent: unknown[] = [];
    stubApi((method, path, body) => {
      if (path === "/organizations") return ORGS;
      if (path === "/projects") return PROJECTS;
      if (path === "/users") return USERS;
      if (method === "POST" && path === "/organizations/o2/delete") {
        sent.push(body);
        return answer();
      }
      return undefined;
    });
    return sent;
  }

  it("is asked for, takes the name typed, and says what went with it", async () => {
    const sent = serveDelete(() => ({ projects: 2, erased_accounts_unpinned: 1 }));
    renderApp(<OrganizationsPage />, { permissions: DELETER, url: "/admin/organizations" });
    await userEvent.click(await screen.findByRole("button", { name: "Larkspur Health" }));
    const panel = await screen.findByRole("dialog", { name: "Larkspur Health" });

    // Nothing to type into until deleting is asked for.
    expect(within(panel).queryByLabelText("Type Larkspur Health to delete it")).not.toBeInTheDocument();
    await userEvent.click(within(panel).getByRole("button", { name: "Delete organization…" }));
    const confirm = within(panel).getByRole("button", { name: "Delete Larkspur Health and 2 projects" });
    expect(confirm).toBeDisabled();
    await userEvent.type(within(panel).getByLabelText("Type Larkspur Health to delete it"), "larkspur health");
    expect(confirm).toBeDisabled(); // as it is written
    await userEvent.clear(within(panel).getByLabelText("Type Larkspur Health to delete it"));
    await userEvent.type(within(panel).getByLabelText("Type Larkspur Health to delete it"), "Larkspur Health");
    expect(sent).toEqual([]);

    await userEvent.click(confirm);
    await waitFor(() => expect(sent).toEqual([{ confirm: "Larkspur Health" }]));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("says why it was refused, and can be left", async () => {
    serveDelete(
      () =>
        new Response(
          JSON.stringify({
            detail: "1 account(s) are pinned to this organization: erase each, or change its organization, first",
          }),
          { status: 409, headers: { "Content-Type": "application/json" } },
        ),
    );
    renderApp(<OrganizationsPage />, { permissions: DELETER, url: "/admin/organizations" });
    await userEvent.click(await screen.findByRole("button", { name: "Larkspur Health" }));
    const panel = await screen.findByRole("dialog", { name: "Larkspur Health" });
    await userEvent.click(within(panel).getByRole("button", { name: "Delete organization…" }));
    await userEvent.type(within(panel).getByLabelText("Type Larkspur Health to delete it"), "Larkspur Health");
    await userEvent.click(within(panel).getByRole("button", { name: /^Delete Larkspur Health and/ }));
    expect(await within(panel).findByRole("alert")).toHaveTextContent("1 account(s) are pinned");

    await userEvent.click(within(panel).getByRole("button", { name: "Keep it" }));
    expect(within(panel).getByRole("button", { name: "Delete organization…" })).toBeInTheDocument();
  });

  it("is not offered to someone who may not delete projects", async () => {
    serveDelete(() => undefined);
    renderApp(<OrganizationsPage />, { permissions: ADMIN, url: "/admin/organizations" });
    await userEvent.click(await screen.findByRole("button", { name: "Larkspur Health" }));
    const panel = await screen.findByRole("dialog", { name: "Larkspur Health" });
    expect(within(panel).queryByRole("button", { name: "Delete organization…" })).not.toBeInTheDocument();
  });
});
