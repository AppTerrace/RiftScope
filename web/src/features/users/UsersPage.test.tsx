import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { Me, Organization, User } from "@/lib/types";
import { UsersPage } from "./UsersPage";

const user = (over: Partial<User>): User => ({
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
    id: "viewer",
    email: "viewer@acme.test",
    name: "Viewer",
    role: "ClientViewer",
    organization_id: "o1",
    organization_name: "Acme Corp",
  }),
  user({ id: "legacy", email: "legacy@client.test", name: "Legacy", role: "ClientViewer" }),
];
const ORGS: Organization[] = [
  { id: "o1", name: "Acme Corp", notes: "", created_at: "2026-10-01T00:00:00Z" },
  { id: "o2", name: "Globex", notes: "", created_at: "2026-10-01T00:00:00Z" },
];

type Call = { method: string; url: string; body: unknown };

function renderPage() {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(init.body as string) : undefined;
      calls.push({ method, url, body });
      const json = { headers: { "content-type": "application/json" } };
      if (url === "/api/users" && method === "GET") return new Response(JSON.stringify(USERS), json);
      if (url === "/api/organizations") return new Response(JSON.stringify(ORGS), json);
      // Echo a plausible saved user for a create or an update.
      const org = ORGS.find((o) => o.id === body?.organization_id);
      const saved = user({
        ...body,
        id: "saved",
        email: body?.email ?? "dev@example.test",
        organization_name: org?.name ?? null,
      });
      return new Response(JSON.stringify(saved), { status: method === "POST" ? 201 : 200, ...json });
    }),
  );
  const auth: AuthValue = {
    user: { ...ADMIN, permissions: [] } as Me,
    isLoading: false,
    can: () => true,
    refetch: vi.fn(),
    logout: vi.fn(),
  };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <UsersPage />
      </AuthContext>
    </QueryClientProvider>,
  );
  return calls;
}

const writes = (calls: Call[]) => calls.filter((c) => c.method !== "GET");

async function choose(combobox: HTMLElement, option: string | RegExp) {
  await userEvent.click(combobox);
  await userEvent.click(await screen.findByRole("option", { name: option }));
}

describe("UsersPage organization assignment", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows each client viewer's organization, and flags one that has none", async () => {
    renderPage();
    const pinned = (await screen.findByText("viewer@acme.test")).closest("tr")!;
    expect(within(pinned).getByText("Acme Corp")).toBeInTheDocument();
    const legacy = screen.getByText("legacy@client.test").closest("tr")!;
    expect(within(legacy).getByText("No organization — sees nothing")).toBeInTheDocument();
    // Staff are not tied to an organization and show none.
    const dev = screen.getByText("dev@example.test").closest("tr")!;
    expect(within(dev).queryByText(/organization/i)).not.toBeInTheDocument();
  });

  it("asks for an organization only when adding a client viewer, and requires it", async () => {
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
      url: "/api/users",
      body: { email: "new@acme.test", role: "ClientViewer", organization_id: "o2" },
    });
  });

  it("sends no organization for a staff role", async () => {
    const calls = renderPage();
    await screen.findByText("dev@example.test");
    await userEvent.click(screen.getByRole("button", { name: "Add user" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Email"), "t@example.test");
    await userEvent.click(within(dialog).getByRole("button", { name: "Add user" }));
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]?.body).toMatchObject({ role: "Tester", organization_id: null });
  });

  it("changing a role to client viewer asks for the organization first", async () => {
    const calls = renderPage();
    await screen.findByText("dev@example.test");
    await choose(screen.getByRole("combobox", { name: "Role for dev@example.test" }), /Client viewer/);

    const dialog = await screen.findByRole("dialog", { name: "Make dev@example.test a client viewer" });
    expect(writes(calls)).toEqual([]); // nothing saved until an organization is chosen
    expect(within(dialog).getByRole("button", { name: "Change role" })).toBeDisabled();
    await choose(within(dialog).getByRole("combobox", { name: "Organization" }), "Acme Corp");
    await userEvent.click(within(dialog).getByRole("button", { name: "Change role" }));

    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]).toEqual({
      method: "PATCH",
      url: "/api/users/dev",
      body: { role: "ClientViewer", organization_id: "o1" },
    });
  });

  it("changing to a staff role saves at once, with no organization", async () => {
    const calls = renderPage();
    await screen.findByText("viewer@acme.test");
    await choose(screen.getByRole("combobox", { name: "Role for viewer@acme.test" }), /Developer/);
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]).toEqual({ method: "PATCH", url: "/api/users/viewer", body: { role: "Developer" } });
  });

  it("moves a client viewer to another organization from the row menu", async () => {
    const calls = renderPage();
    await screen.findByText("viewer@acme.test");
    // Only client viewers have the action.
    await userEvent.click(screen.getByRole("button", { name: "Actions for dev@example.test" }));
    expect(screen.queryByRole("menuitem", { name: /Change organization/ })).not.toBeInTheDocument();
    await userEvent.keyboard("{Escape}");

    await userEvent.click(screen.getByRole("button", { name: "Actions for viewer@acme.test" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Change organization/ }));
    const dialog = await screen.findByRole("dialog", { name: "Organization for viewer@acme.test" });
    const save = within(dialog).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled(); // still their current organization

    await choose(within(dialog).getByRole("combobox", { name: "Organization" }), "Globex");
    await userEvent.click(save);
    await vi.waitFor(() => expect(writes(calls)).toHaveLength(1));
    expect(writes(calls)[0]).toEqual({
      method: "PATCH",
      url: "/api/users/viewer",
      body: { organization_id: "o2" },
    });
  });
});
