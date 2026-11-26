/* The Approvals inbox: every decision a person may take, by kind, with what
   each plan sends, changes and is held to — and the decisions themselves. */
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ACTIVE, AWAITING, PERMISSIONS, SCANS, SHOP, TARGETS, USERS, at, me, proposal, scan } from "@/features/home/fixtures";
import type { Role } from "@/lib/types";
import type { RoundPlanPreview } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { ApprovalsPage } from "./ApprovalsPage";

const ROUND_SCAN = scan({
  id: "s-round",
  status: "awaiting_approval",
  pentest_id: "pt1",
  round: 3,
  requested_by: "u-lead",
  created_at: at(-0.05),
});
const RATING = proposal({ id: "p-rating", subject_id: "f-redirect" });
const ROUND = proposal({
  id: "p-round",
  agent: "round_designer",
  subject_type: "pentest",
  subject_id: "pt1",
  title: "Round 4 — Directories and sensitive files",
  proposed: { round: 4 },
  rationale: "Rounds 1 to 3 never asked for backups.",
});
const PREVIEW: RoundPlanPreview = {
  proposal_id: "p-round",
  digest: "d".repeat(64),
  round: 4,
  destructive: false,
  families: [{ key: "enumeration", title: "Directories and sensitive files" }],
  left_out: [],
  plan: { test_classes: ["sensitive_files"], destructive_classes: [], notes: [], estimated_requests: 600, rate_per_second: 4 },
  second_person: false,
};

function inbox(role: Role, scans = [...SCANS, ROUND_SCAN]) {
  const bodies: Record<string, unknown> = {};
  const calls = stubApi((method, path, body) => {
    if (method === "POST") {
      bodies[`${method} ${path}`] = body;
      if (path.startsWith("/scans/")) return { ...AWAITING, status: "running" };
      if (path.endsWith("/approve-and-start")) return { proposal: { ...ROUND, status: "applied" }, scan_id: "s9", started: true, detail: "" };
      return { ...RATING, status: path.endsWith("/reject") ? "rejected" : "applied" };
    }
    if (path === "/scans") return scans;
    if (path === "/ai/proposals?status=pending&limit=200") return [RATING, ROUND];
    if (path === "/ai/proposals/p-round/plan") return PREVIEW;
    if (path === "/findings/f-redirect") return { id: "f-redirect", title: "Open redirect after login", priority: null, cvss4_score: 0 };
    if (path === "/targets") return TARGETS;
    if (path === "/users") return USERS;
    if (path === "/system/scan-settings") return { settings: { second_approver: "destructive" }, defaults: {}, checks: [], updated_at: null };
    if (path.startsWith("/audit?entity_type=scan")) {
      return {
        items: [{ id: 7, created_at: at(-1), actor_email: "dana@acme-review.test", action: "scan.approve", entity_type: "scan", entity_id: "s-full", project_id: ACTIVE.id, target_id: SHOP.id, details: {}, hash: "" }],
        total: 1, limit: 40, offset: 0,
      };
    }
    if (path.startsWith("/audit?entity_type=ai_proposal")) {
      return {
        items: [{ id: 6, created_at: at(-2), actor_email: "dana@acme-review.test", action: "ai.reject", entity_type: "ai_proposal", entity_id: "p0", project_id: ACTIVE.id, target_id: null, details: { agent: "triage" }, hash: "" }],
        total: 1, limit: 40, offset: 0,
      };
    }
    return undefined;
  });
  renderApp(<ApprovalsPage />, { permissions: PERMISSIONS[role], user: me(role), url: "/approvals" });
  return { calls, bodies };
}

/** A tab by its label and the count beside it. */
const tab = (label: string, count: number) => new RegExp(`^${label}\\s*${count}$`);

const card = async (name: string | RegExp) => within(await screen.findByRole("article", { name }));

describe("ApprovalsPage · a lead", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("counts the decisions by kind and lists each kind under its tab", async () => {
    inbox("Lead");
    const user = userEvent.setup();
    expect(await screen.findByRole("tab", { name: tab("All", 4) })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tab", { name: tab("Scan plans", 1) })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("Pentest rounds", 2) })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("AI proposals", 1) })).toBeInTheDocument();
    expect(screen.getByText("4 decisions waiting. Nothing runs until a person approves it.")).toBeInTheDocument();
    expect(await screen.findAllByRole("article")).toHaveLength(4);

    await user.click(screen.getByRole("tab", { name: tab("Scan plans", 1) }));
    expect(screen.getAllByRole("article")).toHaveLength(1);
    expect(screen.getByRole("article", { name: "Shop web · Full · Active" })).toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: tab("Pentest rounds", 2) }));
    expect(screen.getAllByRole("article").map((a) => within(a).getByRole("heading").textContent)).toEqual([
      "Shop web · Round 3 · Full · Active",
      "Shop web · Round 4 · Directories and sensitive files",
    ]);

    await user.click(screen.getByRole("tab", { name: tab("AI proposals", 1) }));
    expect(await screen.findByRole("article", { name: "Open redirect after login" })).toBeInTheDocument();
  });

  it("says what a plan sends, what it changes on the target and its limits", async () => {
    inbox("Lead");
    const plan = await card("Shop web · Full · Active");
    expect(plan.getByText("Scan plan")).toBeInTheDocument();
    expect(plan.getByText(/^Asked by Riko Tester ·/)).toBeInTheDocument();
    const facts = within(plan.getByRole("list", { name: "What it does" }));
    expect(facts.getByText("GET, HEAD, OPTIONS")).toBeInTheDocument();
    expect(facts.getByText("None")).toBeInTheDocument();
    expect(facts.getByText("5,000 requests + Nuclei 60 min")).toBeInTheDocument();

    const round = await card("Shop web · Round 4 · Directories and sensitive files");
    expect(await round.findByText("Up to 600 requests")).toBeInTheDocument();
    expect(round.getByText(/^Round designer, asked by Dana Lead ·/)).toBeInTheDocument();

    const rating = await card("Open redirect after login");
    expect(rating.getByText("AI proposal · Rating")).toBeInTheDocument();
    expect(await rating.findByText("none → P2")).toBeInTheDocument();
    expect(rating.getByText("not rated → 5.3 Medium")).toBeInTheDocument();
    expect(rating.getByRole("link", { name: "Open the finding" })).toHaveAttribute("href", "/findings/f-redirect");
  });

  it("approves a scan plan, and rejects one with a reason", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const plan = await card("Shop web · Full · Active");
    await user.click(plan.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(bodies[`POST /scans/${AWAITING.id}/approve`]).toEqual({}));

    const round = await card("Shop web · Round 3 · Full · Active");
    await user.click(round.getByRole("button", { name: "Reject" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Reject round 3" }));
    expect(dialog.getByText("Nothing is sent. The plan stays on record as rejected.")).toBeInTheDocument();
    await user.type(dialog.getByRole("textbox", { name: "Reason" }), "The window ends first");
    await user.click(dialog.getByRole("button", { name: "Reject" }));
    await waitFor(() => expect(bodies["POST /scans/s-round/reject"]).toEqual({ note: "The window ends first" }));
  });

  it("accepts an AI proposal, and approves and starts a round for exactly the plan it showed", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const rating = await card("Open redirect after login");
    await user.click(rating.getByRole("button", { name: "Accept" }));
    await waitFor(() => expect(Object.keys(bodies)).toContain("POST /ai/proposals/p-rating/approve"));

    const round = await card("Shop web · Round 4 · Directories and sensitive files");
    const start = round.getByRole("button", { name: "Approve and start" });
    await waitFor(() => expect(start).toBeEnabled());
    await user.click(start);
    await waitFor(() =>
      expect(bodies["POST /ai/proposals/p-round/approve-and-start"]).toEqual({ plan_digest: PREVIEW.digest }),
    );
  });

  it("opens a round's full plan in place, the dialog the pentest panel uses", async () => {
    inbox("Lead");
    const user = userEvent.setup();
    const round = await card("Shop web · Round 4 · Directories and sensitive files");
    await user.click(round.getByRole("button", { name: "Review the plan" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
  });

  it("shows the latest decisions from the audit log, and the approval policy in a line", async () => {
    inbox("Lead");
    const decided = within((await screen.findByRole("heading", { name: "Decided recently" })).closest("section")!);
    expect(await decided.findByText("Dana Lead approved the full scan of Shop web")).toBeInTheDocument();
    expect(decided.getByText("Dana Lead rejected a rating proposal")).toBeInTheDocument();
    expect(
      await screen.findByText("State-changing plans need a second person. Other plans: one approver."),
    ).toBeInTheDocument();
    // Changing it is an admin's.
    expect(screen.queryByRole("link", { name: "Change in Scan configuration" })).not.toBeInTheDocument();
  });
});

describe("ApprovalsPage · permissions", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("gives a tester the plans they may approve, and no AI proposal they could not accept", async () => {
    const { calls } = inbox("Tester");
    const plan = await card("Shop web · Full · Active");
    expect(plan.getByText(/^Asked by you ·/)).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: /AI proposals/ })).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("Pentest rounds", 1) })).toBeInTheDocument();
    expect(screen.queryByText("Open redirect after login")).not.toBeInTheDocument();
    expect(calls.some((c) => c.includes("/ai/proposals"))).toBe(false);
    // The audit log is a lead's: no "Decided recently" for a tester.
    expect(screen.queryByRole("heading", { name: "Decided recently" })).not.toBeInTheDocument();
  });

  it("does not let whoever asked approve a plan that needs a second person", async () => {
    const mine = scan({ ...AWAITING, plan: { ...AWAITING.plan, second_approver_required: true } });
    inbox("Tester", [mine]);
    const plan = await card("Shop web · Full · Active");
    expect(plan.getByRole("button", { name: /Needs a second approver/ })).toBeDisabled();
    expect(plan.getByRole("button", { name: "Reject" })).toBeEnabled();
  });

  it("tells a developer there is nothing for them to decide, and asks the API nothing", async () => {
    const { calls } = inbox("Developer");
    expect(await screen.findByText("Nothing for you to decide")).toBeInTheDocument();
    expect(screen.queryByRole("tab")).not.toBeInTheDocument();
    expect(calls.filter((c) => c.startsWith("GET /scans") || c.includes("/ai/proposals"))).toEqual([]);
  });
});
