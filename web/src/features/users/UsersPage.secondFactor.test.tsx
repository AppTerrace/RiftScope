import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { UserRow } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { UsersPage } from "./UsersPage";

vi.setConfig({ testTimeout: 20_000 });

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

describe("UsersPage · a lost second factor", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows who has one, asks first, then takes it away", async () => {
    const calls = stubApi((method, path) => {
      if (path === "/users" && method === "GET") return [someone({ second_factor: true })];
      if (path === "/users/u2/second-factor/reset" && method === "POST") return new Response(null, { status: 204 });
      return undefined;
    });
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    expect(await screen.findByText("2fa")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Actions for priya@example.test" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Reset second factor/ }));
    const ask = await screen.findByRole("dialog", { name: "Reset the second factor of Priya Raman?" });
    expect(ask).toHaveTextContent("Their sessions end now");
    expect(calls).not.toContain("POST /users/u2/second-factor/reset");

    await userEvent.click(within(ask).getByRole("button", { name: "Reset second factor" }));
    await vi.waitFor(() => expect(calls).toContain("POST /users/u2/second-factor/reset"));
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("is offered only for someone else who has a factor", async () => {
    stubApi((method, path) =>
      path === "/users" && method === "GET"
        ? [
            someone({ id: "me", email: "me@example.test", second_factor: true }),
            someone({ id: "u3", email: "nofactor@example.test", second_factor: false }),
          ]
        : undefined,
    );
    renderApp(<UsersPage />, {
      permissions: ["users:read", "users:manage"],
      user: { ...someone({ id: "me", email: "me@example.test", second_factor: true }), permissions: [] },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Actions for me@example.test" }));
    expect(screen.queryByRole("menuitem", { name: /Reset second factor/ })).not.toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    await userEvent.click(screen.getByRole("button", { name: "Actions for nofactor@example.test" }));
    expect(screen.queryByRole("menuitem", { name: /Reset second factor/ })).not.toBeInTheDocument();
  });
});
