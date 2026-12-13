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

  const CHECKPOINTS = {
    ok: true,
    count: 3,
    newest_seq: 3,
    newest_at: "2026-12-11T09:00:00Z",
    newest_through_id: 40,
    entries_after: 2,
    key_fingerprint: "ab".repeat(32),
    problems: [],
    gaps: [],
  };

  function serve(verify: object) {
    stubApi((_method, path) => {
      if (path.startsWith("/audit?")) return { items: [], total: 0, limit: 50, offset: 0 };
      if (path === "/audit/facets") return { actions: [], entity_types: [], actors: [] };
      if (path === "/audit/verify") return verify;
      return undefined;
    });
    renderApp(<AuditPage />, { permissions: ["audit:read"], url: "/audit" });
  }

  it("shows what the signed checkpoints cover, and the key's fingerprint, behind a tip", async () => {
    serve({ ok: true, chain_ok: true, entries: 42, first_bad_id: null, checkpoints: CHECKPOINTS });
    expect(await screen.findByText("Chain intact")).toBeInTheDocument();
    expect(screen.queryByText("ab".repeat(32))).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Signed checkpoints of the audit log" }));
    expect(await screen.findByText(/3 signed\. The newest/)).toHaveTextContent(
      "covers the log up to entry #40; 2 newer entries are held by the chain only until the next one.",
    );
    expect(screen.getByText("ab".repeat(32))).toBeInTheDocument();
  });

  it("says that a chain which verifies does not match a checkpoint, and which", async () => {
    const problem = "Checkpoint 2: the log no longer has, at entry 17, the hash this checkpoint signed.";
    serve({
      ok: false,
      chain_ok: true,
      entries: 42,
      first_bad_id: null,
      checkpoints: {
        ...CHECKPOINTS,
        ok: false,
        problems: [problem],
        gaps: [{ after: "2026-12-01T09:00:00Z", before: "2026-12-08T09:00:00Z" }],
      },
    });
    expect(await screen.findByText("Does not match a signed checkpoint")).toBeInTheDocument();
    expect(screen.queryByText(/Broken at/)).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Signed checkpoints of the audit log" }));
    expect(await screen.findByText(problem)).toBeInTheDocument();
    expect(screen.getByText(/No checkpoint between/)).toBeInTheDocument();
  });

  it("names the entry where the chain itself is broken", async () => {
    serve({ ok: false, chain_ok: false, entries: 42, first_bad_id: 9, checkpoints: CHECKPOINTS });
    expect(await screen.findByText("Broken at #9")).toBeInTheDocument();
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
