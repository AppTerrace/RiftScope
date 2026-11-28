import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me } from "@/lib/types";
import { ProtectedRoute } from "@/routes/ProtectedRoute";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { SecondFactorPage } from "./SecondFactorPage";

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

const CODES = Array.from({ length: 10 }, (_, i) => `aaaa-bbbb-cccc-dd${String(i).padStart(2, "0")}`);
const START = {
  secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
  secret_grouped: "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP",
  uri: "otpauth://totp/RiftScope%3Aana%40example.test?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=RiftScope",
};

describe("SecondFactorPage · setting it up", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("asks for the password, shows the key, takes a code, then shows the recovery codes once", async () => {
    const bodies: [string, unknown][] = [];
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/auth/second-factor/enrol") {
        bodies.push([path, body]);
        return START;
      }
      if (method === "POST" && path === "/auth/second-factor/confirm") {
        bodies.push([path, body]);
        return { recovery_codes: CODES };
      }
      return undefined;
    });
    renderApp(<SecondFactorPage />, { user: me() });
    expect(screen.getByText("Off")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Your password"), "a-long-password");
    await userEvent.click(screen.getByRole("button", { name: "Set up" }));

    expect(await screen.findByText(START.secret_grouped)).toBeInTheDocument();
    expect(screen.getByText(START.uri)).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Code from the app"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));

    const list = await screen.findByRole("list", { name: "Recovery codes" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(10);
    const done = screen.getByRole("button", { name: "Done" });
    expect(done).toBeDisabled();
    await userEvent.click(screen.getByLabelText("I have kept these codes somewhere safe"));
    expect(done).toBeEnabled();
    expect(bodies).toEqual([
      ["/auth/second-factor/enrol", { password: "a-long-password" }],
      ["/auth/second-factor/confirm", { code: "123456" }],
    ]);
  });

  it("says when the password is wrong, and keeps nothing typed", async () => {
    stubApi((method, path) =>
      method === "POST" && path === "/auth/second-factor/enrol" ? apiError(400, "Current password is incorrect") : undefined,
    );
    renderApp(<SecondFactorPage />, { user: me() });
    await userEvent.type(screen.getByLabelText("Your password"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Set up" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Current password is incorrect");
    expect(screen.getByLabelText("Your password")).toHaveValue("");
  });

  it("has nothing to set up for an account that signs in through its identity provider", () => {
    stubApi(() => undefined);
    renderApp(<SecondFactorPage />, { user: me({ has_password: false, sso_linked: true }) });
    expect(screen.getByText("You sign in through your identity provider: its second factor applies.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Set up" })).not.toBeInTheDocument();
  });
});

describe("SecondFactorPage · when it is on", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("counts the recovery codes left and turns it off with the password and a code", async () => {
    const bodies: unknown[] = [];
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/auth/second-factor/disable") {
        bodies.push(body);
        return new Response(null, { status: 204 });
      }
      return undefined;
    });
    renderApp(<SecondFactorPage />, { user: me({ second_factor: true, recovery_codes_left: 2 }) });
    expect(screen.getByText("2 of 10 unused")).toBeInTheDocument();
    expect(screen.getByText("Running low")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /Turn off/ }));
    const ask = await screen.findByRole("dialog", { name: "Turn the second factor off?" });
    await userEvent.type(within(ask).getByLabelText("Your password"), "a-long-password");
    await userEvent.type(within(ask).getByLabelText("Code"), "654321");
    await userEvent.click(within(ask).getByRole("button", { name: "Turn off" }));
    await vi.waitFor(() => expect(bodies).toEqual([{ password: "a-long-password", code: "654321" }]));
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("shows new recovery codes once they are made", async () => {
    stubApi((method, path) =>
      method === "POST" && path === "/auth/second-factor/recovery-codes" ? { recovery_codes: CODES } : undefined,
    );
    renderApp(<SecondFactorPage />, { user: me({ second_factor: true, recovery_codes_left: 9 }) });
    await userEvent.click(screen.getByRole("button", { name: /New recovery codes/ }));
    const ask = await screen.findByRole("dialog", { name: "Make new recovery codes?" });
    await userEvent.type(within(ask).getByLabelText("Your password"), "a-long-password");
    await userEvent.type(within(ask).getByLabelText("Code"), "654321");
    await userEvent.click(within(ask).getByRole("button", { name: "Make new codes" }));
    const shown = await screen.findByRole("dialog", { name: "New recovery codes" });
    expect(within(shown).getByText(CODES[0]!)).toBeInTheDocument();
  });
});

describe("The installation requires a second factor", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the enrolment in place of the app until one is set up", () => {
    stubApi(() => undefined);
    renderApp(
      <ProtectedRoute>
        <p>The app</p>
      </ProtectedRoute>,
      { user: me({ must_enrol_second_factor: true }) },
    );
    expect(screen.getByRole("heading", { name: /Set up a second factor/ })).toBeInTheDocument();
    expect(screen.getByLabelText("Your password")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
    expect(screen.queryByText("The app")).not.toBeInTheDocument();
  });

  it("shows the app once the account has one", () => {
    stubApi(() => undefined);
    renderApp(
      <ProtectedRoute>
        <p>The app</p>
      </ProtectedRoute>,
      { user: me({ second_factor: true }) },
    );
    expect(screen.getByText("The app")).toBeInTheDocument();
  });
});
