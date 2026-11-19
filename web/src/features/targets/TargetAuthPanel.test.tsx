import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { TargetAuth } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { TargetAuthPanel } from "./TargetAuthPanel";

const TARGET = {
  id: "t1",
  project_id: "p1",
  hostname: "shop.example.test",
  base_url: "https://shop.example.test",
  actionable: true,
} as TargetRow;

function renderPanel(stored: TargetAuth) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : null });
      const reply = url.endsWith("/auth/test") ? { ok: true, detail: "credentials applied" } : stored;
      return new Response(JSON.stringify(reply), { headers: { "content-type": "application/json" } });
    }),
  );
  const auth: AuthValue = {
    user: null,
    isLoading: false,
    can: () => true,
    refetch: vi.fn(),
    logout: vi.fn(),
  };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <TargetAuthPanel target={TARGET} />
      </AuthContext>
    </QueryClientProvider>,
  );
  return calls;
}

const tests = (calls: { url: string; body: unknown }[]) =>
  calls.filter((c) => c.url.endsWith("/auth/test"));

describe("TargetAuthPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("tests the stored credentials as they are when nothing was edited", async () => {
    const calls = renderPanel({ kind: "cookie", config: {}, secret_set: true, updated_at: null });
    await userEvent.click(await screen.findByRole("button", { name: "Test login" }));
    expect(tests(calls)).toEqual([expect.objectContaining({ method: "POST", body: null })]);
  });

  it("tests what is on screen when it has not been saved yet", async () => {
    const calls = renderPanel({ kind: "cookie", config: {}, secret_set: true, updated_at: null });
    await userEvent.type(await screen.findByLabelText("Cookie value"), "sid=fresh");
    await userEvent.click(screen.getByRole("button", { name: "Test login" }));
    // The edit is sent with the test — and nothing was saved along the way.
    expect(tests(calls)).toEqual([
      expect.objectContaining({ body: { kind: "cookie", secret: "sid=fresh" } }),
    ]);
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
  });

  it("offers a test before the first save, once there is a secret to try", async () => {
    const calls = renderPanel({
      kind: "form",
      config: { login_url: "https://shop.example.test/login", username: "ops" },
      secret_set: false,
      updated_at: null,
    });
    const button = await screen.findByRole("button", { name: "Test login" });
    expect(button).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Password"), "hunter2");
    await userEvent.click(button);
    expect(tests(calls)[0]?.body).toMatchObject({
      kind: "form",
      login_url: "https://shop.example.test/login",
      username: "ops",
      secret: "hunter2",
    });
  });

  const FORM_LOGIN: TargetAuth = {
    kind: "form",
    config: {
      login_url: "https://shop.example.test/login",
      username: "ops",
      // Set through the API: this panel has an input for the first only.
      extra_fields: { tenant: "acme", next: "/home?a=b" },
      logout_markers: ["/bye"],
      logged_out_statuses: [401, 419],
    },
    secret_set: true,
    updated_at: "2026-01-01T00:00:00Z",
  };
  const saves = (calls: { method: string; body: unknown }[]) => calls.filter((c) => c.method === "PUT");

  it("shows the stored extra form fields and keeps what it has no input for on save", async () => {
    const calls = renderPanel(FORM_LOGIN);
    const extra = await screen.findByLabelText("Extra form fields");
    expect(extra).toHaveValue("tenant=acme\nnext=/home?a=b");

    // An unrelated edit, then save: nothing set through the API is dropped.
    await userEvent.type(screen.getByLabelText("Expected text on that page"), "Sign out");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(saves(calls)).toHaveLength(1);
    expect(saves(calls)[0]?.body).toMatchObject({
      kind: "form",
      logged_in_contains: "Sign out",
      extra_fields: { tenant: "acme", next: "/home?a=b" },
      logout_markers: ["/bye"],
      logged_out_statuses: [401, 419],
    });
  });

  it("adds a one-time code to a login, and asks for its secret once", async () => {
    const calls = renderPanel(FORM_LOGIN);
    await userEvent.type(await screen.findByLabelText("One-time code field (two-factor)"), "code");
    // A code nobody can make: not saved until the authenticator's secret is there.
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Authenticator secret"), "JBSWY3DPEHPK3PXP");
    await userEvent.click(screen.getByRole("switch", { name: "The password is asked for on a second page" }));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(saves(calls)[0]?.body).toMatchObject({
      kind: "form",
      two_page_login: true,
      totp_field: "code",
      totp_step: "next",
      totp_secret: "JBSWY3DPEHPK3PXP",
    });
  });

  it("keeps a stored authenticator secret when an edit does not type a new one", async () => {
    const calls = renderPanel({
      ...FORM_LOGIN,
      config: { ...FORM_LOGIN.config, totp_field: "otp", totp_step: "with_password", totp_digits: 8 },
    });
    expect(await screen.findByLabelText("One-time code field (two-factor)")).toHaveValue("otp");
    expect(screen.getByRole("switch", { name: "Send the code together with the password" })).toBeChecked();
    await userEvent.type(screen.getByLabelText("Expected text on that page"), "Sign out");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    const body = saves(calls)[0]?.body as Record<string, unknown>;
    expect(body).toMatchObject({ totp_field: "otp", totp_step: "with_password", totp_digits: 8 });
    expect(body).not.toHaveProperty("totp_secret");
  });

  it("adds an extra form field, to a save and to a test of the unsaved edit", async () => {
    const calls = renderPanel(FORM_LOGIN);
    const extra = await screen.findByLabelText("Extra form fields");
    await userEvent.type(extra, "\nremember=");
    await userEvent.click(screen.getByRole("button", { name: "Test login" }));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    const wanted = { extra_fields: { tenant: "acme", next: "/home?a=b", remember: "" } };
    expect(tests(calls)[0]?.body).toMatchObject(wanted);
    expect(saves(calls)[0]?.body).toMatchObject(wanted);
  });

  it("sends a JSON login as stored, without the options that only a form has", async () => {
    const calls = renderPanel({
      ...FORM_LOGIN,
      config: {
        login_url: "https://shop.example.test/api/auth/login",
        login_format: "json",
        username_field: "email",
        username: "ops@example.test",
      },
    });
    expect(await screen.findByLabelText("Login URL")).toHaveValue(
      "https://shop.example.test/api/auth/login",
    );
    // There is no login page to fetch first when the login is an API call.
    expect(screen.queryByRole("switch", { name: "Fetch the login page first" })).toBeNull();
    await userEvent.type(screen.getByLabelText("Password"), "hunter2");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(saves(calls)[0]?.body).toMatchObject({
      kind: "form",
      login_format: "json",
      login_method: "POST",
      username_field: "email",
      username: "ops@example.test",
      secret: "hunter2",
    });
  });

  it("offers the logged-in check for a pasted cookie and sends it with a save and a test", async () => {
    const calls = renderPanel({
      kind: "cookie",
      config: { logged_in_url: "https://shop.example.test/account", logged_in_contains: "" },
      secret_set: true,
      updated_at: null,
    });
    expect(await screen.findByLabelText("Logged-in check URL")).toHaveValue(
      "https://shop.example.test/account",
    );
    await userEvent.type(screen.getByLabelText("Expected text on that page"), "Sign out");
    await userEvent.click(screen.getByRole("button", { name: "Test login" }));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    const wanted = {
      kind: "cookie",
      logged_in_url: "https://shop.example.test/account",
      logged_in_contains: "Sign out",
    };
    expect(tests(calls)[0]?.body).toMatchObject(wanted);
    expect(saves(calls)[0]?.body).toMatchObject(wanted);
  });

  it("shows the option to fetch the login page for an HTML form login", async () => {
    renderPanel(FORM_LOGIN);
    expect(await screen.findByRole("switch", { name: "Fetch the login page first" })).toBeChecked();
  });

  it("refuses a line that is not a field, or that would replace the password", async () => {
    const calls = renderPanel(FORM_LOGIN);
    const extra = await screen.findByLabelText("Extra form fields");
    await userEvent.clear(extra);
    await userEvent.type(extra, "just-a-token");
    expect(screen.getByText('"just-a-token" is not a "name=value" line')).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Test login" })).toBeDisabled();

    // The password belongs in the encrypted field, not in plain configuration.
    await userEvent.clear(extra);
    await userEvent.type(extra, "password=hunter2");
    expect(screen.getByText('"password" is already the password field')).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(saves(calls)).toHaveLength(0);
  });
});
