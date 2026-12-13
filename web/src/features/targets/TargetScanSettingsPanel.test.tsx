import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { TargetScanSettings } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { TargetScanSettingsPanel } from "./TargetScanSettingsPanel";

function target(scan_settings: TargetScanSettings = {}): TargetRow {
  return {
    id: "t1",
    project_id: "p1",
    hostname: "shop.example.test",
    base_url: "https://shop.example.test",
    scan_settings,
    scan_settings_updated_at: null,
  } as TargetRow;
}

function renderPanel(t: TargetRow, can: (p: string) => boolean = () => true) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ method: init?.method ?? "GET", url, body: init?.body ? JSON.parse(String(init.body)) : null });
      return new Response(JSON.stringify(t), { headers: { "content-type": "application/json" } });
    }),
  );
  const auth: AuthValue = { user: null, isLoading: false, can, refetch: vi.fn(), logout: vi.fn() };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <TargetScanSettingsPanel target={t} />
      </AuthContext>
    </QueryClientProvider>,
  );
  return calls;
}

describe("TargetScanSettingsPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows what is stored, and that the certificate is not verified", () => {
    renderPanel(
      target({
        excluded_paths: ["/admin/", "/billing/export"],
        max_rate_per_second: 2,
        extra_headers: { "X-Pentest": "acme-2026" },
        accept_invalid_certificate: true,
      }),
    );
    expect(screen.getByLabelText("Excluded paths")).toHaveValue("/admin/\n/billing/export");
    expect(screen.getByLabelText("Maximum requests per second")).toHaveValue(2);
    expect(screen.getByLabelText("Extra request headers")).toHaveValue("X-Pentest: acme-2026");
    expect(screen.getByRole("switch", { name: "Accept this target's certificate" })).toBeChecked();
    expect(screen.getByText("Certificate not verified")).toBeInTheDocument();
    // Nothing changed yet, so there is nothing to save.
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("saves every field as one document", async () => {
    const calls = renderPanel(target());
    expect(screen.getByText("Defaults")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Excluded paths"), "/admin/{enter}/private");
    await userEvent.type(screen.getByLabelText("Words for links that change something"), "Tambah, hapus tambah");
    await userEvent.type(screen.getByLabelText("Maximum requests per second"), "1.5");
    await userEvent.type(screen.getByLabelText("Extra request headers"), "X-Pentest: acme");
    await userEvent.click(screen.getByRole("switch", { name: "Accept this target's certificate" }));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    const [call] = calls;
    expect(call?.method).toBe("PUT");
    expect(call?.url).toBe("/api/targets/t1/scan-settings");
    expect(call?.body).toEqual({
      excluded_paths: ["/admin/", "/private"],
      // Lower-cased, each once.
      action_words: ["tambah", "hapus"],
      max_rate_per_second: 1.5,
      extra_headers: { "X-Pentest": "acme" },
      accept_invalid_certificate: true,
      reset_url: "",
      reset_field: "",
      reset_account: "",
      reset_json: false,
      idle_session_minutes: 0,
      ai_application: false,
    });
  });

  it("declares the target an AI application, and says what that sends", async () => {
    const calls = renderPanel(target());
    const declared = screen.getByRole("switch", { name: "This target is an AI application" });
    expect(declared).not.toBeChecked();
    // What it changes on the target is on the page.
    expect(screen.getByText("stores test notes in the target")).toBeInTheDocument();
    await userEvent.click(declared);
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]?.body).toMatchObject({ ai_application: true });
    // How it works is a click away.
    expect(screen.queryByText(/Nothing is guessed from the target/)).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "What declaring an AI application does" }));
    expect(await screen.findByText(/Nothing is guessed from the target/)).toBeInTheDocument();
  });

  it("shows a stored declaration", () => {
    renderPanel(target({ ai_application: true }));
    expect(screen.getByRole("switch", { name: "This target is an AI application" })).toBeChecked();
  });

  it("takes the wait of the idle-session test in whole minutes, an hour at most", async () => {
    const calls = renderPanel(target());
    const save = screen.getByRole("button", { name: "Save" });
    const wait = screen.getByLabelText("Idle session should end after (minutes)");
    await userEvent.type(wait, "90");
    expect(screen.getByText(/Whole minutes, 1 to 60/)).toBeInTheDocument();
    expect(save).toBeDisabled();
    await userEvent.clear(wait);
    await userEvent.type(wait, "15");
    expect(screen.queryByText(/Whole minutes, 1 to 60/)).not.toBeInTheDocument();
    await userEvent.click(save);
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]?.body).toMatchObject({ idle_session_minutes: 15 });
    // How the test runs is a click away, not a paragraph under the field.
    expect(screen.getByText(/never waits for it/)).not.toBeVisible();
  });

  it("shows a stored wait", () => {
    renderPanel(target({ idle_session_minutes: 30 }));
    expect(screen.getByLabelText("Idle session should end after (minutes)")).toHaveValue(30);
  });

  it("takes a reset test whole or not at all, and says that it sends a mail", async () => {
    const calls = renderPanel(target());
    expect(screen.getByText(/sends one reset mail to the\s+account/)).toBeInTheDocument();
    const save = screen.getByRole("button", { name: "Save" });
    await userEvent.type(screen.getByLabelText("Reset form path"), "/forgot");
    expect(screen.getByText(/needs all three/)).toBeInTheDocument();
    expect(save).toBeDisabled();
    expect(screen.getByRole("switch", { name: "Send the reset form as JSON" })).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Account field"), "email");
    await userEvent.type(screen.getByLabelText("Account you own"), "me@example.com");
    expect(screen.queryByText(/needs all three/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("switch", { name: "Send the reset form as JSON" }));
    await userEvent.click(save);
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]?.body).toMatchObject({
      reset_url: "/forgot",
      reset_field: "email",
      reset_account: "me@example.com",
      reset_json: true,
    });
  });

  it("keeps how each setting works a click away", async () => {
    renderPanel(target());
    // A field's explanation is still what a reader hears on it.
    expect(screen.getByLabelText("Excluded paths")).toHaveAccessibleDescription(
      "One path prefix per line, such as /admin/ The scanner never requests them; each refusal is in the scan's request log.",
    );
    // An example is a hint under the field, never a value that looks entered.
    for (const field of ["Excluded paths", "Extra request headers", "Reset form path", "Account field", "Account you own"]) {
      expect(screen.getByLabelText(field)).not.toHaveAttribute("placeholder");
    }
    expect(screen.queryByText(/skip certificate verification/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About Accept this target's certificate" }));
    expect(
      within(screen.getByRole("dialog", { name: "About Accept this target's certificate" })).getByText(
        /skip certificate verification/,
      ),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    // The reset test is named by its legend alone; how it runs is in its tip.
    expect(screen.getByRole("group", { name: "Password-reset test" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About Password-reset test" }));
    expect(
      within(screen.getByRole("dialog", { name: "About Password-reset test" })).getByText(/sends the form twice/),
    ).toBeInTheDocument();
  });

  it("shows a stored reset test", () => {
    renderPanel(target({ reset_url: "/forgot", reset_field: "email", reset_account: "me@example.com" }));
    expect(screen.getByLabelText("Reset form path")).toHaveValue("/forgot");
    expect(screen.getByLabelText("Account you own")).toHaveValue("me@example.com");
  });

  it("refuses input the server would reject", async () => {
    renderPanel(target());
    const save = screen.getByRole("button", { name: "Save" });
    await userEvent.type(screen.getByLabelText("Extra request headers"), "not-a-header");
    expect(screen.getByText(/is not a "Name: value" line/)).toBeInTheDocument();
    expect(save).toBeDisabled();
    await userEvent.clear(screen.getByLabelText("Extra request headers"));

    await userEvent.type(screen.getByLabelText("Excluded paths"), "/");
    expect(screen.getByText("'/' would exclude the whole site")).toBeInTheDocument();
    expect(save).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Excluded paths"), "admin/");
    expect(save).toBeEnabled();

    await userEvent.type(screen.getByLabelText("Maximum requests per second"), "500");
    expect(screen.getByText("Between 0.1 and 50, or empty for no ceiling")).toBeInTheDocument();
    expect(save).toBeDisabled();
  });

  it("is read-only for someone who cannot manage targets", () => {
    renderPanel(target({ excluded_paths: ["/admin/"] }), (p) => p === "targets:read");
    expect(screen.getByLabelText("Excluded paths")).toBeDisabled();
    expect(screen.getByRole("switch", { name: "Accept this target's certificate" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save" })).not.toBeInTheDocument();
    expect(screen.getByText("Customised")).toBeInTheDocument();
  });
});
