import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { User } from "@/lib/types";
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
