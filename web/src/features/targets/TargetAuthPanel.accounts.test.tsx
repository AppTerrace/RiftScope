import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { TargetAuth, TargetIdentity } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { TargetAuthPanel } from "./TargetAuthPanel";

const TARGET = {
  id: "t1",
  project_id: "p1",
  hostname: "shop.example.test",
  base_url: "https://shop.example.test",
  actionable: true,
} as TargetRow;

const PRIMARY: TargetAuth = {
  kind: "form",
  config: { login_url: "https://shop.example.test/login", username: "admin" },
  secret_set: true,
  updated_at: "2026-11-21T08:00:00Z",
  rank: 100,
};

const CUSTOMER: TargetIdentity = {
  id: "i1",
  label: "customer",
  rank: 10,
  kind: "form",
  config: { login_url: "https://shop.example.test/login", username: "alice" },
  secret_set: true,
  updated_at: "2026-11-21T08:05:00Z",
};

const PERMISSIONS = ["targets:manage", "scans:run"];

afterEach(() => vi.unstubAllGlobals());

async function choose(label: RegExp) {
  await userEvent.click(await screen.findByRole("combobox", { name: "Account" }));
  await userEvent.click(await screen.findByRole("option", { name: label }));
}

describe("TargetAuthPanel · further accounts", () => {
  it("shows the scan's own account first, and saves a further one to its own address", async () => {
    const bodies: [string, unknown][] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/targets/t1/identities" && method === "GET") return [CUSTOMER];
      if (path === "/targets/t1/auth" && method === "GET") return PRIMARY;
      if (path === "/targets/t1/identities/i1" && method === "GET") return CUSTOMER;
      if (path === "/targets/t1/identities/i1" && method === "PUT") {
        bodies.push([path, body]);
        return { ...CUSTOMER, rank: 20 };
      }
      if (path === "/targets/t1/identities/i1/test") return { ok: true, detail: "logged in" };
      return undefined;
    });
    renderApp(<TargetAuthPanel target={TARGET} />, { permissions: PERMISSIONS });

    // The account every scan runs as; its rank is the higher by default.
    expect(await screen.findByDisplayValue("admin")).toBeInTheDocument();
    expect(screen.getByLabelText("Rank among this target's accounts")).toHaveValue("100");
    expect(screen.getByText("The account every scan runs as.")).toBeInTheDocument();

    await choose(/customer · rank 10/);
    expect(await screen.findByDisplayValue("alice")).toBeInTheDocument();
    expect(screen.getByText(/never what a scan runs as/)).toBeInTheDocument();
    // A further account is removed, not cleared.
    expect(screen.queryByRole("button", { name: "Clear" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove account" })).toBeInTheDocument();

    // Unedited, its stored login is tested — at its own address.
    await userEvent.click(screen.getByRole("button", { name: "Test login" }));
    expect(calls).toContain("POST /targets/t1/identities/i1/test");

    const rank = screen.getByLabelText("Rank among this target's accounts");
    await userEvent.clear(rank);
    await userEvent.type(rank, "20");
    await userEvent.type(screen.getByLabelText("Logout address"), "https://shop.example.test/bye");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(bodies).toHaveLength(1);
    const sent = bodies[0]?.[1];
    expect(sent).toMatchObject({
      kind: "form",
      username: "alice",
      rank: 20,
      logout_url: "https://shop.example.test/bye",
    });
    // The stored secret is kept: none was typed, none is sent.
    expect(sent).not.toHaveProperty("secret");
    expect(calls).not.toContain("PUT /targets/t1/auth");
  });

  it("sends the rank only when it was changed, and refuses one that is no rank", async () => {
    const bodies: unknown[] = [];
    stubApi((method, path, body) => {
      if (path === "/targets/t1/identities") return [];
      if (path === "/targets/t1/auth" && method === "PUT") bodies.push(body);
      if (path === "/targets/t1/auth") return PRIMARY;
      return undefined;
    });
    renderApp(<TargetAuthPanel target={TARGET} />, { permissions: PERMISSIONS });
    const rank = await screen.findByLabelText("Rank among this target's accounts");
    await userEvent.type(screen.getByLabelText("Expected text on that page"), "Sign out");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(bodies[0]).not.toHaveProperty("rank");
    expect(bodies[0]).not.toHaveProperty("logout_url");

    await userEvent.clear(rank);
    await userEvent.type(rank, "top");
    expect(screen.getByText("A whole number from 0 to 1000")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("adds an account by name and opens it, and removes one with its credentials", async () => {
    const bodies: unknown[] = [];
    let list: TargetIdentity[] = [];
    const fresh: TargetIdentity = { id: "i2", label: "auditor", rank: 50, kind: "none", config: {}, secret_set: false, updated_at: null };
    const calls = stubApi((method, path, body) => {
      if (path === "/targets/t1/identities" && method === "POST") {
        bodies.push(body);
        list = [fresh];
        return fresh;
      }
      if (path === "/targets/t1/identities") return list;
      if (path === "/targets/t1/identities/i2" && method === "DELETE") {
        list = [];
        return new Response(null, { status: 204 });
      }
      if (path === "/targets/t1/identities/i2") return fresh;
      if (path === "/targets/t1/auth") return PRIMARY;
      return undefined;
    });
    renderApp(<TargetAuthPanel target={TARGET} />, { permissions: PERMISSIONS });

    await userEvent.click(await screen.findByRole("button", { name: "Add account" }));
    const add = screen.getByRole("button", { name: "Add" });
    expect(add).toBeDisabled(); // a name first
    await userEvent.type(screen.getByLabelText("Name of the new account"), " auditor ");
    await userEvent.click(add);
    expect(bodies).toEqual([{ label: "auditor", rank: 50 }]);

    // The new account is on screen, with no login yet: a method is chosen next.
    const picker = await screen.findByRole("combobox", { name: "Account" });
    expect(await within(picker).findByText(/auditor · rank 50 · no login yet/)).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Method" })).toHaveTextContent("None");

    await userEvent.click(screen.getByRole("button", { name: "Remove account" }));
    expect(await screen.findByDisplayValue("admin")).toBeInTheDocument();
    expect(calls).toContain("DELETE /targets/t1/identities/i2");
  });
});
