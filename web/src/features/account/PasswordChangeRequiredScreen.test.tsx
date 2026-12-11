import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me } from "@/lib/types";
import { ProtectedRoute } from "@/routes/ProtectedRoute";
import { apiError, renderApp, stubApi } from "@/test/harness";

vi.setConfig({ testTimeout: 20_000 });

const me = (over: Partial<Me> = {}): Me => ({
  id: "u1",
  email: "ana@example.test",
  name: "Ana",
  role: "Tester",
  is_active: true,
  has_password: true,
  sso_linked: false,
  last_login_at: null,
  created_at: "",
  organization_id: null,
  organization_name: null,
  permissions: [],
  second_factor: false,
  recovery_codes_left: 0,
  ...over,
});

const GIVEN = "given-by-an-admin-1";
const NEW = "a-long-new-passphrase";

function renderHeld(answer: () => unknown, user: Partial<Me> = { must_change_password: true }) {
  const bodies: unknown[] = [];
  const calls = stubApi((method, path, body) => {
    if (method === "POST" && path === "/auth/password") {
      bodies.push(body);
      return answer();
    }
    return undefined;
  });
  renderApp(
    <ProtectedRoute>
      <p>The app</p>
    </ProtectedRoute>,
    { user: me(user) },
  );
  return { calls, bodies };
}

async function fill(current: string, next: string, confirm: string) {
  await userEvent.type(screen.getByLabelText("The password you were given"), current);
  await userEvent.type(screen.getByLabelText("New password"), next);
  await userEvent.type(screen.getByLabelText("New password again"), confirm);
  await userEvent.click(screen.getByRole("button", { name: "Change password" }));
}

describe("A password that was made for the account", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the change of password in place of the app, with a way to sign out", () => {
    renderHeld(() => new Response(null, { status: 204 }));
    expect(screen.getByRole("heading", { name: /Choose your own password/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
    expect(screen.queryByText("The app")).not.toBeInTheDocument();
  });

  it("sends the given and the new password", async () => {
    const { bodies } = renderHeld(() => new Response(null, { status: 204 }));
    await fill(GIVEN, NEW, NEW);
    await vi.waitFor(() => expect(bodies).toEqual([{ current_password: GIVEN, new_password: NEW }]));
  });

  it("sends nothing while the new password is the given one, too short, or typed twice differently", async () => {
    const { calls } = renderHeld(() => new Response(null, { status: 204 }));
    await fill(GIVEN, GIVEN, GIVEN);
    expect(screen.getByLabelText("New password")).toHaveAccessibleDescription(
      "Choose a password other than the one you were given.",
    );
    await userEvent.clear(screen.getByLabelText("New password"));
    await userEvent.type(screen.getByLabelText("New password"), "short");
    await userEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(screen.getByLabelText("New password")).toHaveAccessibleDescription("Use at least 12 characters.");
    await userEvent.clear(screen.getByLabelText("New password"));
    await userEvent.type(screen.getByLabelText("New password"), NEW);
    await userEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(screen.getByLabelText("New password again")).toHaveAccessibleDescription(
      "The two new passwords are not the same.",
    );
    expect(calls.filter((c) => c.includes("/auth/password"))).toEqual([]);
  });

  it("says what the server refused and asks for the given password again", async () => {
    renderHeld(() => apiError(400, "Current password is incorrect"));
    await fill("wrong-one-entirely", NEW, NEW);
    expect(await screen.findByRole("alert")).toHaveTextContent("Current password is incorrect");
    expect(screen.getByLabelText("The password you were given")).toHaveValue("");
  });

  it("comes after the second factor where both are asked", () => {
    renderHeld(() => undefined, { must_change_password: true, must_enrol_second_factor: true });
    expect(screen.getByRole("heading", { name: /Set up a second factor/ })).toBeInTheDocument();
  });

  it("shows the app to an account that chose its own password", () => {
    renderHeld(() => undefined, {});
    expect(screen.getByText("The app")).toBeInTheDocument();
  });
});
