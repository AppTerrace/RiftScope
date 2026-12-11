import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { EraseResult, UserRow } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { UsersPage } from "./UsersPage";

vi.setConfig({ testTimeout: 20_000 });

const someone = (over: Partial<UserRow>): UserRow => ({
  id: "u2",
  email: "ana@example.test",
  name: "Ana Pratama",
  role: "Lead",
  is_active: true,
  has_password: true,
  sso_linked: false,
  last_login_at: null,
  created_at: "",
  organization_id: null,
  organization_name: null,
  ...over,
});

const ERASED = someone({
  email: "erased-u2@erased.invalid",
  name: "Erased account",
  is_active: false,
  has_password: false,
  erased_at: "2026-12-11T09:00:00Z",
});

const RESULT: EraseResult = {
  user: ERASED,
  removed: { api_tokens: 2, recovery_codes: 0, ai_conversations: 1 },
  rewritten: { finding_assignments: 3, halted_by_name: 0 },
  kept: { records_that_refer_to_the_account: 40, earlier_audit_entries_with_the_address: 7 },
  address_still_found: [{ table: "notification_channels", column: "recipients", rows: 1 }],
  not_searched: [],
  pseudonym: "3f9a1c2b4d5e:0123456789abcdef01234567",
};

describe("UsersPage · erasing an account's personal data", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("asks for the address, erases, and shows what was removed and what still holds it", async () => {
    const sent: unknown[] = [];
    let erased = false;
    stubApi((method, path, body) => {
      if (path === "/users" && method === "GET") return [erased ? ERASED : someone({})];
      if (path === "/users/u2/erase" && method === "POST") {
        sent.push(body);
        erased = true;
        return RESULT;
      }
      return undefined;
    });
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    await userEvent.click(await screen.findByRole("button", { name: "Actions for ana@example.test" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Erase personal data/ }));
    const ask = await screen.findByRole("dialog", { name: "Erase this account's personal data?" });
    expect(ask).toHaveTextContent("This cannot be taken back.");
    const erase = within(ask).getByRole("button", { name: "Erase personal data" });
    expect(erase).toBeDisabled();

    // A name is not the address; the address is, however it is typed.
    const field = within(ask).getByLabelText("Type ana@example.test to confirm");
    await userEvent.type(field, "Ana Pratama");
    expect(erase).toBeDisabled();
    await userEvent.clear(field);
    await userEvent.type(field, " ANA@example.test ");
    expect(erase).toBeEnabled();
    expect(sent).toEqual([]);

    await userEvent.click(erase);
    const done = await screen.findByRole("dialog", { name: "Personal data erased" });
    expect(sent).toEqual([{ confirm: "ANA@example.test" }]);
    expect(done).toHaveTextContent("API tokens2");
    expect(done).toHaveTextContent("AI conversations1");
    expect(done).toHaveTextContent("Findings unassigned3");
    // What was not there to remove is not listed.
    expect(done).not.toHaveTextContent("Recovery codes");
    expect(done).toHaveTextContent("Earlier audit entries7");
    expect(done).toHaveTextContent("notification_channels.recipients1");
    expect(done).toHaveTextContent(RESULT.pseudonym);

    await userEvent.click(within(done).getByRole("button", { name: "Done" }));
    // The row stays, as an erased account's, with no address on it.
    expect(await screen.findByText("Erased")).toBeInTheDocument();
    expect(screen.getByText(/^personal data erased /)).toBeInTheDocument();
    expect(screen.queryByText("erased-u2@erased.invalid")).not.toBeInTheDocument();
  });

  it("offers nothing that changes an erased account", async () => {
    stubApi((method, path) => (path === "/users" && method === "GET" ? [ERASED] : undefined));
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    await userEvent.click(await screen.findByRole("button", { name: "Actions for an erased account" }));
    const items = (await screen.findAllByRole("menuitem")).map((i) => i.textContent?.trim());
    expect(items).toEqual(["What is held about it", "Delete user…"]);
    // Its role is read, not chosen.
    expect(screen.queryByRole("combobox", { name: /Role for/ })).not.toBeInTheDocument();
  });

  it("says why an account was not erased, and leaves the dialog open", async () => {
    stubApi((method, path) => {
      if (path === "/users" && method === "GET") return [someone({ role: "Admin" })];
      if (path === "/users/u2/erase") return apiError(409, "Cannot erase the last active admin");
      return undefined;
    });
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    await userEvent.click(await screen.findByRole("button", { name: "Actions for ana@example.test" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Erase personal data/ }));
    const ask = await screen.findByRole("dialog", { name: "Erase this account's personal data?" });
    await userEvent.type(within(ask).getByLabelText("Type ana@example.test to confirm"), "ana@example.test");
    await userEvent.click(within(ask).getByRole("button", { name: "Erase personal data" }));
    expect(await screen.findByText("Cannot erase the last active admin")).toBeInTheDocument();
    expect(screen.getByRole("dialog", { name: "Erase this account's personal data?" })).toBeInTheDocument();
  });

  it("hands over what is held about someone as a file", async () => {
    stubApi((method, path) => (path === "/users" && method === "GET" ? [someone({})] : undefined));
    const clicked: string[] = [];
    const click = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) {
        clicked.push(this.getAttribute("href") ?? "");
      });
    renderApp(<UsersPage />, { permissions: ["users:read", "users:manage"] });

    await userEvent.click(await screen.findByRole("button", { name: "Actions for ana@example.test" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "What is held about them" }));
    expect(clicked).toEqual(["/api/users/u2/personal-data"]);
    click.mockRestore();
  });
});
