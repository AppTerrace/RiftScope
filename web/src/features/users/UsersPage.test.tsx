import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { User } from "@/lib/types";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { UsersPage } from "./UsersPage";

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

  it("shows the tester seats in use, warns when none is left, and offers Client viewer only with client accounts", async () => {
    const community = entitlements("community");
    stubApi((method, path) => {
      if (path === "/users" && method === "GET") return [];
      if (path === "/system/entitlements") {
        return { ...community, limits: { ...community.limits, seats: { used: 2, max: 2 } } };
      }
      return undefined;
    });
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    expect((await screen.findByText("Tester seats")).parentElement).toHaveTextContent("Tester seats2 / 2");
    await userEvent.click(screen.getByRole("button", { name: "Add user" }));
    // A tester takes a seat, and none is left.
    expect(await screen.findByText(/All 2 tester seats are in use/)).toBeInTheDocument();

    await userEvent.click(screen.getByRole("combobox", { name: "Role" }));
    const viewer = await screen.findByRole("option", { name: /Client viewer/ });
    expect(viewer).toHaveAttribute("aria-disabled", "true");
    expect(viewer).toHaveTextContent("Needs Professional");
    // A developer takes no seat: the warning goes.
    await userEvent.click(screen.getByRole("option", { name: /Developer/ }));
    expect(screen.queryByText(/All 2 tester seats are in use/)).not.toBeInTheDocument();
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
