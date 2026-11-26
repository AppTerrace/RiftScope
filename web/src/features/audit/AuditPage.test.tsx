import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { apiError, renderApp, stubApi } from "@/test/harness";
import { AuditPage } from "./AuditPage";

describe("AuditPage · chain verification", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("reports a failed verification and lets it be run again, instead of spinning", async () => {
    let healthy = false;
    stubApi((_method, path) => {
      if (path.startsWith("/audit?")) return { items: [], total: 0, limit: 50, offset: 0 };
      if (path === "/audit/facets") return { actions: [], entity_types: [], actors: [] };
      if (path === "/audit/verify") return healthy ? { ok: true, entries: 12, first_bad_id: null } : apiError(500, "boom");
      return undefined;
    });
    renderApp(<AuditPage />, { permissions: ["audit:read"], url: "/audit" });

    expect(await screen.findByText("Couldn't verify the chain")).toBeInTheDocument();
    expect(screen.queryByText("Verifying chain")).not.toBeInTheDocument();

    healthy = true;
    await userEvent.click(screen.getByRole("button", { name: "Re-verify" }));
    expect(await screen.findByText("Chain intact")).toBeInTheDocument();
    expect(screen.queryByText("Couldn't verify the chain")).not.toBeInTheDocument();
  });
});

const ROWS = [
  {
    id: 7,
    created_at: "2026-11-17T04:04:00Z",
    actor_email: "daniel@example.test",
    actor_name: "Daniel Reyes",
    action: "scan.plan",
    entity_type: "scan",
    entity_id: "s1",
    project_id: "p1",
    target_id: "t1",
    target_name: "Patient portal",
    project_name: "Q4 External Assessment",
    entity_name: "",
    // One long detail: it must wrap in its own cell, cut to two lines.
    details: { profile: "full", checks: Array.from({ length: 40 }, (_, i) => `check_number_${i}`) },
    hash: "abcdef0123456789",
  },
  {
    id: 6,
    created_at: "2026-11-17T04:00:00Z",
    actor_email: "daniel@example.test",
    actor_name: "Daniel Reyes",
    action: "auth.login",
    entity_type: "user",
    entity_id: "u1",
    project_id: null,
    target_id: null,
    entity_name: "Daniel Reyes",
    details: { email: "daniel@example.test", method: "password" },
    hash: "0123456789abcdef",
  },
];

describe("AuditPage · entries as sentences", () => {
  afterEach(() => vi.unstubAllGlobals());

  const serve = () =>
    stubApi((_method, path) => {
      if (path.startsWith("/audit?")) {
        const hide = path.includes("no_sign_ins=true");
        const items = hide ? ROWS.filter((r) => !r.action.startsWith("auth.")) : ROWS;
        return { items, total: items.length, limit: 50, offset: 0 };
      }
      if (path === "/audit/facets") return { actions: ["auth.login", "scan.plan"], entity_types: ["scan", "user"], actors: [] };
      if (path === "/audit/verify") return { ok: true, entries: 2, first_bad_id: null };
      return undefined;
    });

  it("tells each entry with names and links, its details cut to two lines", async () => {
    serve();
    renderApp(<AuditPage />, { permissions: ["audit:read"], url: "/admin/audit" });

    const row = (await screen.findByText(/Planned/)).closest("tr")!;
    expect(row).toHaveTextContent("Planned a full scan of Patient portal");
    expect(within(row).getByRole("link", { name: "a full scan" })).toHaveAttribute("href", "/scans/s1");
    expect(within(row).getByRole("link", { name: "Patient portal" })).toHaveAttribute("href", "/targets/t1");
    // The actor by name, the entity by what it is about, the time as the app writes it.
    expect(within(row).getByText("Daniel Reyes")).toBeInTheDocument();
    expect(within(row).getByRole("link", { name: "Scan of Patient portal" })).toHaveAttribute("href", "/scans/s1");
    expect(within(row).getByRole("button", { name: /Nov 2026/ })).toBeInTheDocument();

    const detail = within(row).getByText(/check_number_0/);
    expect(detail).toHaveClass("line-clamp-2");
    await userEvent.click(within(row).getByRole("button", { name: "More" }));
    expect(detail).not.toHaveClass("line-clamp-2");
    expect(within(row).getByRole("button", { name: "Less" })).toHaveAttribute("aria-expanded", "true");
    // The line under the title says how things stand.
    expect(screen.getByText("2 entries, newest first")).toBeInTheDocument();
  });

  it("hides sign-ins when asked, and keeps the choice in the address", async () => {
    const calls = serve();
    renderApp(<AuditPage />, { permissions: ["audit:read"], url: "/admin/audit" });
    expect(await screen.findByText("Signed in")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("switch", { name: "Hide sign-ins" }));
    await waitFor(() => expect(screen.queryByText("Signed in")).not.toBeInTheDocument());
    expect(calls.some((c) => c.includes("no_sign_ins=true"))).toBe(true);
    expect(screen.getByText("1 entry matches, newest first")).toBeInTheDocument();
  });
});
