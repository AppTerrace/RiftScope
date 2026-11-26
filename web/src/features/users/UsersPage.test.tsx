import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { User, UserRow } from "@/lib/types";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { UsersPage } from "./UsersPage";

// Many clicks through pickers and dialogs: room for a busy machine.
vi.setConfig({ testTimeout: 20_000 });

describe("UsersPage · Add user", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens empty after a user was added, not with the last email and password", async () => {
    const calls = stubApi((method, path, body) => {
      if (path === "/users" && method === "GET") return [];
      if (path === "/users" && method === "POST") {
        const b = body as Pick<User, "email" | "name" | "role">;
        return { id: "u1", ...b, is_active: true, has_password: true, sso_linked: false, last_login_at: null, created_at: "" };
      }
      return undefined;
    });
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    await userEvent.click(screen.getByRole("button", { name: "Add user" }));
    await userEvent.type(screen.getByLabelText("Email"), "ana@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "a-long-secret-123");
    await userEvent.click(screen.getByRole("button", { name: "Show password" }));
    await userEvent.click(screen.getAllByRole("button", { name: "Add user" }).at(-1)!);
    await vi.waitFor(() => expect(calls).toContain("POST /users"));
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

    await userEvent.click(screen.getByRole("button", { name: "Add user" }));
    expect(screen.getByLabelText("Email")).toHaveValue("");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    // The reveal toggle is back to hidden as well.
    expect(screen.getByLabelText("Password")).toHaveAttribute("type", "password");
  });
});

describe("UsersPage · edition", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the seats in use, warns when none is left, and offers Client viewer only with client accounts", async () => {
    const community = entitlements("community");
    stubApi((method, path) => {
      if (path === "/users" && method === "GET") return [];
      if (path === "/system/entitlements") {
        return { ...community, limits: { ...community.limits, seats: { used: 2, max: 2 } } };
      }
      return undefined;
    });
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    expect((await screen.findByText("Seats")).parentElement).toHaveTextContent("Seats2 / 2");
    // What a seat counts is said, behind the ⓘ.
    await userEvent.click(screen.getByRole("button", { name: "About seats" }));
    expect(await screen.findByRole("dialog", { name: "About seats" })).toHaveTextContent(
      "Admins, leads and testers take a seat each; developers and client viewers take none.",
    );
    await userEvent.keyboard("{Escape}");
    await userEvent.click(screen.getByRole("button", { name: "Add user" }));
    // A tester takes a seat, and none is left.
    expect(await screen.findByText(/All 2 seats are in use/)).toBeInTheDocument();

    await userEvent.click(screen.getByRole("combobox", { name: "Role" }));
    const viewer = await screen.findByRole("option", { name: /Client viewer/ });
    expect(viewer).toHaveAttribute("aria-disabled", "true");
    expect(viewer).toHaveTextContent("Needs Professional");
    // A developer takes no seat: the warning goes.
    await userEvent.click(screen.getByRole("option", { name: /Developer/ }));
    expect(screen.queryByText(/All 2 seats are in use/)).not.toBeInTheDocument();
  });
});

describe("UsersPage · Delete user", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("asks first, then deletes the account", async () => {
    const invited: User = {
      id: "u2",
      email: "user1@example.com",
      name: "user1",
      role: "Tester",
      is_active: true,
      has_password: false,
      sso_linked: false,
      last_login_at: null,
      created_at: "",
    } as User;
    const calls = stubApi((method, path) => {
      if (path === "/users" && method === "GET") return [invited];
      if (path === "/users/u2" && method === "DELETE") return null;
      return undefined;
    });
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    await userEvent.click(await screen.findByRole("button", { name: "Actions for user1@example.com" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Delete user/ }));
    expect(calls).not.toContain("DELETE /users/u2");
    await userEvent.click(screen.getByRole("button", { name: "Delete user" }));
    await vi.waitFor(() => expect(calls).toContain("DELETE /users/u2"));
  });
});

const someone = (over: Partial<UserRow>): UserRow => ({
  id: "u2",
  email: "priya@example.test",
  name: "Priya Raman",
  role: "Tester",
  is_active: true,
  has_password: true,
  sso_linked: false,
  last_login_at: null,
  created_at: "",
  organization_id: null,
  organization_name: null,
  ...over,
});

describe("UsersPage · a forgotten password", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("asks first, then shows the new password once", async () => {
    const calls = stubApi((method, path) => {
      if (path === "/users" && method === "GET") return [someone({})];
      if (path === "/users/u2/reset-password" && method === "POST") return { password: "k7qmz-2xrtw-pa9fh-3ncve" };
      return undefined;
    });
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    await userEvent.click(await screen.findByRole("button", { name: "Actions for priya@example.test" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Reset password/ }));
    const ask = await screen.findByRole("dialog", { name: "Reset the password of Priya Raman?" });
    expect(ask).toHaveTextContent("Their sessions end now");
    expect(calls).not.toContain("POST /users/u2/reset-password");

    await userEvent.click(within(ask).getByRole("button", { name: "Reset password" }));
    const shown = await screen.findByRole("dialog", { name: "New password for Priya Raman" });
    expect(shown).toHaveTextContent("Shown this once");
    expect(within(shown).getByText("k7qmz-2xrtw-pa9fh-3ncve")).toBeInTheDocument();
    await userEvent.click(within(shown).getByRole("button", { name: "Done" }));
    expect(screen.queryByText("k7qmz-2xrtw-pa9fh-3ncve")).not.toBeInTheDocument();
  });

  it("is not offered for one's own account, and an admin reaches anyone's API tokens", async () => {
    stubApi((method, path) => (path === "/users" && method === "GET" ? [someone({ id: "me", email: "me@example.test" })] : undefined));
    renderApp(<UsersPage />, {
      permissions: ["users:read", "users:manage"],
      user: { ...someone({ id: "me", email: "me@example.test" }), permissions: [] },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Actions for me@example.test" }));
    expect(screen.queryByRole("menuitem", { name: /Reset password/ })).not.toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: /API tokens/ })).toBeInTheDocument();
  });
});

describe("UsersPage · states", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says until when an account is locked, and counts what stands out", async () => {
    const until = new Date(Date.now() + 10 * 60_000).toISOString();
    stubApi((method, path) =>
      path === "/users" && method === "GET"
        ? [
            someone({ locked_until: until }),
            someone({ id: "u3", email: "gone@example.test", name: "Gone", is_active: false }),
            someone({ id: "u4", email: "old@example.test", name: "Old lock", locked_until: "2020-01-01T00:00:00Z" }),
          ]
        : undefined,
    );
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    const row = (await screen.findByText("priya@example.test")).closest("tr")!;
    expect(within(row).getByText(/^Locked until \d{1,2} [A-Z][a-z]{2} \d{4}, \d{2}:\d{2}$/)).toBeInTheDocument();
    // A lock that ran out is no lock.
    expect(within(screen.getByText("old@example.test").closest("tr")!).getByText("Active")).toBeInTheDocument();
    expect(screen.getByText("3 people · 1 locked · 1 disabled")).toBeInTheDocument();
  });

  it("tells a lead the page is read only, and offers no change", async () => {
    stubApi((method, path) => (path === "/users" && method === "GET" ? [someone({})] : undefined));
    renderApp(<UsersPage />, { permissions: ["users:read"] });
    expect(await screen.findByText("Read only")).toBeInTheDocument();
    expect(await screen.findByText("Priya Raman")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add user" })).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: /Role for/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Actions for/ })).not.toBeInTheDocument();
  });
});
