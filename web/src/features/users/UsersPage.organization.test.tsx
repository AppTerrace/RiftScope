import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me, Organization, UserRow } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { UsersPage } from "./UsersPage";

// Many clicks through pickers and dialogs: room for a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const user = (over: Partial<UserRow>): UserRow => ({
  id: "u1",
  email: "someone@example.test",
  name: "Someone",
  role: "Tester",
  is_active: true,
  has_password: true,
  sso_linked: false,
  last_login_at: null,
  created_at: "2026-10-01T00:00:00Z",
  organization_id: null,
  organization_name: null,
  ...over,
});

const ADMIN = user({ id: "admin", email: "admin@example.test", name: "Admin", role: "Admin" });
const USERS = [
  ADMIN,
  user({ id: "dev", email: "dev@example.test", name: "Dev", role: "Developer" }),
  user({
    id: "pinned",
    email: "pinned@acme.test",
    name: "Pinned Dev",
    role: "Developer",
    organization_id: "o1",
    organization_name: "Acme Corp",
  }),
  user({
    id: "viewer",
    email: "viewer@acme.test",
    name: "Viewer",
    role: "ClientViewer",
    organization_id: "o1",
    organization_name: "Acme Corp",
  }),
  user({ id: "legacy", email: "legacy@client.test", name: "Legacy", role: "ClientViewer" }),
  user({ id: "tester", email: "priya@example.test", name: "Priya Raman", role: "Tester" }),
];
const ORGS: Organization[] = [
  { id: "o1", name: "Acme Corp", notes: "", created_at: "2026-10-01T00:00:00Z" },
  { id: "o2", name: "Globex", notes: "", created_at: "2026-10-01T00:00:00Z" },
];

type Call = { method: string; path: string; body: unknown };

function renderPage() {
  const calls: Call[] = [];
  stubApi((method, path, body) => {
    calls.push({ method, path, body });
    if (path === "/users" && method === "GET") return USERS;
    if (path === "/organizations") return ORGS;
    // Echo a plausible saved user for a create or an update.
    const b = (body ?? {}) as Partial<UserRow>;
    const org = ORGS.find((o) => o.id === b.organization_id);
    return user({ ...b, id: "saved", email: b.email ?? "dev@example.test", organization_name: org?.name ?? null });
  });
  renderApp(<UsersPage />, {
    permissions: ["users:read", "users:manage"],
    user: { ...ADMIN, permissions: [] } as Me,
  });
  return calls;
}

const writes = (calls: Call[]) => calls.filter((c) => c.method !== "GET");

async function choose(combobox: HTMLElement, option: string | RegExp) {
  await userEvent.click(combobox);
  await userEvent.click(await screen.findByRole("option", { name: option }));
}

describe("UsersPage · organizations", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows whom each client viewer and developer sees, and warns of nothing or everything", async () => {
    renderPage();
    const pinned = (await screen.findByText("viewer@acme.test")).closest("tr")!;
    expect(within(pinned).getByText("Acme Corp")).toBeInTheDocument();
    const legacy = screen.getByText("legacy@client.test").closest("tr")!;
    expect(within(legacy).getByText("No organization — sees nothing")).toBeInTheDocument();
    // A developer left unpinned sees every client.
    const dev = screen.getByText("dev@example.test").closest("tr")!;
    expect(within(dev).getByText(/Every organization · sees every client's projects and findings/)).toBeInTheDocument();
    const devPinned = screen.getByText("pinned@acme.test").closest("tr")!;
    expect(within(devPinned).getByText("Acme Corp")).toBeInTheDocument();
    // Other roles are not tied to an organization and show none.
    const tester = screen.getByText("priya@example.test").closest("tr")!;
    expect(within(tester).queryByText(/organization/i)).not.toBeInTheDocument();
  });

  it("asks for an organization when adding a client viewer, and requires it", async () => {
    const calls = renderPage();
    await screen.findByText("dev@example.test");
    await userEvent.click(screen.getByRole("button", { name: "Add user" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByRole("combobox", { name: "Organization" })).not.toBeInTheDocument();

    await userEvent.type(within(dialog).getByLabelText("Email"), "new@acme.test");
    await choose(within(dialog).getByRole("combobox", { name: "Role" }), /Client viewer/);
    const picker = await within(dialog).findByRole("combobox", { name: "Organization" });

    // Submitting without one is stopped here, before the API refuses it.
    await userEvent.click(within(dialog).getByRole("button", { name: "Add user" }));
    expect(await within(dialog).findByText("Choose the organization they belong to.")).toBeInTheDocument();
    expect(writes(calls)).toEqual([]);

    await choose(picker, "Globex");
    await userEvent.click(within(dialog).getByRole("button", { name: "Add user" }));
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]).toMatchObject({
      method: "POST",
      path: "/users",
      body: { email: "new@acme.test", role: "ClientViewer", organization_id: "o2" },
    });
  });

  it("offers a developer one organization or every one, and warns of every one", async () => {
    const calls = renderPage();
    await screen.findByText("dev@example.test");
    await userEvent.click(screen.getByRole("button", { name: "Add user" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Email"), "tom@client.test");
    await choose(within(dialog).getByRole("combobox", { name: "Role" }), /Developer/);
    const picker = await within(dialog).findByRole("combobox", { name: "Organization" });
    expect(picker).toHaveTextContent("Every organization");
    expect(within(dialog).getByRole("note")).toHaveTextContent("Sees every client's projects and findings.");

    await choose(picker, "Acme Corp");
    expect(within(dialog).queryByRole("note")).not.toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Add user" }));
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]?.body).toMatchObject({ role: "Developer", organization_id: "o1" });
  });

  it("sends no organization for a role that is never pinned", async () => {
    const calls = renderPage();
    await screen.findByText("dev@example.test");
    await userEvent.click(screen.getByRole("button", { name: "Add user" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Email"), "t@example.test");
    await userEvent.click(within(dialog).getByRole("button", { name: "Add user" }));
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]?.body).toMatchObject({ role: "Tester", organization_id: null });
  });

  it("asks before a role changes, and says who is signed out", async () => {
    const calls = renderPage();
    await screen.findByText("priya@example.test");
    await choose(screen.getByRole("combobox", { name: "Role for priya@example.test" }), /Lead/);

    const dialog = await screen.findByRole("dialog", { name: "Priya Raman becomes Lead" });
    expect(dialog).toHaveTextContent("They are signed out now");
    expect(writes(calls)).toEqual([]); // nothing saved on pick
    await userEvent.click(within(dialog).getByRole("button", { name: "Change role" }));
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]).toEqual({ method: "PATCH", path: "/users/tester", body: { role: "Lead" } });
  });

  it("changing a role to client viewer asks for the organization first", async () => {
    const calls = renderPage();
    await screen.findByText("dev@example.test");
    await choose(screen.getByRole("combobox", { name: "Role for dev@example.test" }), /Client viewer/);

    const dialog = await screen.findByRole("dialog", { name: "Dev becomes Client viewer" });
    expect(within(dialog).getByRole("button", { name: "Change role" })).toBeDisabled();
    await choose(within(dialog).getByRole("combobox", { name: "Organization" }), "Acme Corp");
    await userEvent.click(within(dialog).getByRole("button", { name: "Change role" }));

    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]).toEqual({
      method: "PATCH",
      path: "/users/dev",
      body: { role: "ClientViewer", organization_id: "o1" },
    });
  });

  it("making a client viewer a developer keeps their organization unless changed", async () => {
    const calls = renderPage();
    await screen.findByText("viewer@acme.test");
    await choose(screen.getByRole("combobox", { name: "Role for viewer@acme.test" }), /Developer/);
    const dialog = await screen.findByRole("dialog", { name: "Viewer becomes Developer" });
    expect(within(dialog).getByRole("combobox", { name: "Organization" })).toHaveTextContent("Acme Corp");
    await userEvent.click(within(dialog).getByRole("button", { name: "Change role" }));
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]).toEqual({
      method: "PATCH",
      path: "/users/viewer",
      body: { role: "Developer", organization_id: "o1" },
    });
  });

  it("moves a client viewer or a developer to another organization from the row menu", async () => {
    const calls = renderPage();
    await screen.findByText("viewer@acme.test");
    // A tester has no organization to change.
    await userEvent.click(screen.getByRole("button", { name: "Actions for priya@example.test" }));
    expect(screen.queryByRole("menuitem", { name: /Change organization/ })).not.toBeInTheDocument();
    await userEvent.keyboard("{Escape}");

    await userEvent.click(screen.getByRole("button", { name: "Actions for viewer@acme.test" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Change organization/ }));
    const dialog = await screen.findByRole("dialog", { name: "Organization for Viewer" });
    const save = within(dialog).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled(); // still their current organization
    await choose(within(dialog).getByRole("combobox", { name: "Organization" }), "Globex");
    await userEvent.click(save);
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]).toEqual({ method: "PATCH", path: "/users/viewer", body: { organization_id: "o2" } });

    // A pinned developer can be let see every organization again.
    await userEvent.click(screen.getByRole("button", { name: "Actions for pinned@acme.test" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Change organization/ }));
    const devDialog = await screen.findByRole("dialog", { name: "Organization for Pinned Dev" });
    await choose(within(devDialog).getByRole("combobox", { name: "Organization" }), "Every organization");
    await userEvent.click(within(devDialog).getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(2));
    expect(writes(calls)[1]).toEqual({ method: "PATCH", path: "/users/pinned", body: { organization_id: null } });
  });
});
