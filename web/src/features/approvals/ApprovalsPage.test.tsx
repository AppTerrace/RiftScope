/* The Approvals inbox: every decision a person may take, by kind — scan
   plans, pentest rounds, letters, schedules and AI proposals — with what
   each one sends, changes and is held to, where it belongs, and the
   decisions themselves. */
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  ACTIVE,
  AWAITING,
  DRAFT,
  PERMISSIONS,
  SCANS,
  TARGETS,
  USERS,
  at,
  letter,
  me,
  proposal,
  scan,
  schedule,
} from "@/features/home/fixtures";
import { shortDate } from "@/features/home/format";
import type { Role } from "@/lib/types";
import type { RoundPlanPreview, TargetRow } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { ApprovalsPage } from "./ApprovalsPage";

// A page full of cards, each reading the API: on a busy machine it can take
// longer than the default second to settle.
configure({ asyncUtilTimeout: 4000 });

const DEPOT: TargetRow = {
  ...TARGETS[1]!,
  id: "t4",
  type: "host",
  label: "Depot gateway",
  base_url: "https://127.0.0.1:8104",
  hostname: "127.0.0.1",
};
const ALL_TARGETS = [...TARGETS, DEPOT];

const ROUND_SCAN = scan({
  id: "s-round",
  status: "awaiting_approval",
  pentest_id: "pt1",
  round: 3,
  requested_by: "u-lead",
  created_at: at(-0.05),
});
const DESTRUCTIVE = scan({
  id: "s-attack",
  status: "awaiting_approval",
  target_id: "t2",
  target_hostname: "api.acme-retail.test",
  destructive: true,
  plan: { test_classes: ["security_headers"], destructive_classes: ["brute_force"], estimated_requests: 900, max_requests: 5000 },
  created_at: at(-0.1),
});
const PORT_SCAN = scan({
  id: "s-ports",
  status: "awaiting_approval",
  target_id: DEPOT.id,
  target_hostname: DEPOT.hostname,
  plan: {
    test_classes: ["network_services"],
    ports: Array.from({ length: 1068 }, (_, i) => i + 1),
    estimated_requests: 1068,
    max_requests: 5000,
    rate_per_second: 4,
  },
  created_at: at(-0.2),
});
const REJECTED = {
  ...scan({
    id: "s-rejected",
    status: "rejected",
    profile: "quick",
    decision_note: "Duplicate of this morning's full scan",
    finished_at: at(-0.01),
    created_at: at(-0.3),
  }),
  decided_by: "u-lead",
  decided_by_name: "Dana Lead",
};
const APPROVED = {
  ...SCANS[1]!,
  approved_at: at(-2),
  decided_by: "u-lead",
  decided_by_name: "Dana Lead",
};

const RATING = proposal({ id: "p-rating", subject_id: "f-redirect" });
const SAME = proposal({ id: "p-same", subject_id: "f-same" });
const SUMMARY = proposal({
  id: "p-summary",
  agent: "reporter",
  subject_type: "project",
  subject_id: ACTIVE.id,
  title: "Executive summary — Q4 External Assessment",
  summary: "Acme's shop has one critical issue.",
  proposed: {
    executive_summary: "Acme's shop has one critical issue.\n\nIt lets an outsider read other customers' orders.",
    key_risks: ["1 open critical finding"],
    recommended_next_steps: ["Fix the critical first"],
  },
});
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

function inbox(
  role: Role,
  {
    scans = [...SCANS.map((s) => (s.id === APPROVED.id ? APPROVED : s)), ROUND_SCAN, DESTRUCTIVE, PORT_SCAN, REJECTED],
    letters = [letter({})],
    schedules = [schedule({})],
    url = "/approvals",
  }: { scans?: unknown[]; letters?: unknown[]; schedules?: unknown[]; url?: string } = {},
) {
  const bodies: Record<string, unknown> = {};
  const calls = stubApi((method, path, body) => {
    if (method === "POST") {
      bodies[`${method} ${path}`] = body ?? null;
      if (path.startsWith("/scans/")) return { ...AWAITING, status: "running" };
      if (path.startsWith("/schedules/")) return schedule({ approval_problem: "" });
      if (path.startsWith("/projects/")) return [{ ...TARGETS[2], verification_status: "verified" }];
      if (path.endsWith("/approve-and-start")) return { proposal: { ...ROUND, status: "applied" }, scan_id: "s9", started: true, detail: "" };
      return { ...RATING, status: path.endsWith("/reject") ? "rejected" : "applied" };
    }
    if (path === "/scans") return scans;
    if (path === "/ai/proposals?status=pending&limit=200") return [RATING, SAME, SUMMARY, ROUND];
    if (path === "/ai/proposals/p-round/plan") return PREVIEW;
    if (path === "/letters?state=in_review") return letters;
    if (path === "/schedules?state=awaiting_approval") return schedules;
    if (path === "/findings/f-redirect") {
      return { id: "f-redirect", title: "Open redirect after login", priority: null, cvss4_score: 0, severity: "medium", target_id: "t1" };
    }
    if (path === "/findings/f-same") {
      return { id: "f-same", title: "Open redirect via ‘next’", priority: "p2", cvss4_score: 5.3, severity: "medium", target_id: "t1" };
    }
    if (path === "/targets") return ALL_TARGETS;
    if (path === "/projects") return [ACTIVE, DRAFT];
    if (path === "/users") return USERS;
    if (path === "/system/scan-settings") return { settings: { second_approver: "off" }, defaults: {}, checks: [], updated_at: null };
    return undefined;
  });
  renderApp(<ApprovalsPage />, { permissions: PERMISSIONS[role], user: me(role), url });
  return { calls, bodies };
}

/** A tab by its label and the count beside it. */
const tab = (label: string, count: number) => new RegExp(`^${label}\\s*${count}$`);

/** The card of a kind ("Scan plan · Full · Active") about a target. */
async function card(kind: string | RegExp, title: string) {
  await screen.findAllByRole("article");
  const found = (await screen.findAllByRole("article", { name: title })).find((a) => within(a).queryByText(kind));
  if (!found) throw new Error(`No ${String(kind)} card for ${title}`);
  return within(found);
}

const closes = `Window closes ${shortDate(ACTIVE.window_end, Date.now())}`;

describe("ApprovalsPage · a lead", { timeout: 20_000 }, () => {
  afterEach(() => vi.unstubAllGlobals());

  it("counts the decisions by kind, says how things stand under the title, and lists each kind under its tab", async () => {
    inbox("Lead");
    const user = userEvent.setup();
    expect(await screen.findByRole("tab", { name: tab("All", 10) })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tab", { name: tab("Scan plans", 3) })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("Pentest rounds", 2) })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("Letters", 1) })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("Schedules", 1) })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("AI proposals", 3) })).toBeInTheDocument();
    expect(screen.getByText("10 decisions waiting")).toBeInTheDocument();
    // What the page is for is behind its ⓘ, not under the title.
    expect(screen.queryByText(/Nothing runs until a person approves it/)).not.toBeInTheDocument();
    expect(await screen.findAllByRole("article")).toHaveLength(10);

    await user.click(screen.getByRole("tab", { name: tab("Letters", 1) }));
    expect(screen.getAllByRole("article")).toHaveLength(1);
    await user.click(screen.getByRole("tab", { name: tab("Pentest rounds", 2) }));
    expect(screen.getAllByRole("article").map((a) => within(a).getByRole("heading").textContent)).toEqual([
      "Shop web",
      "Shop web · Round 4 · Directories and sensitive files",
    ]);
  });

  it("opens the tab a link names", async () => {
    inbox("Lead", { url: "/approvals?kind=schedule" });
    expect(await screen.findByRole("tab", { name: tab("Schedules", 1) })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findAllByRole("article")).toHaveLength(1);
  });

  it("names a plan's target, project, client and window, and says what it sends, changes and is held to", async () => {
    inbox("Lead");
    const plan = await card("Scan plan · Full · Active", "Shop web");
    expect(plan.getByText(/^Asked by Riko Tester ·/)).toBeInTheDocument();
    expect(await plan.findByRole("link", { name: "Project: Q4 External Assessment" })).toHaveAttribute(
      "href",
      `/projects/${ACTIVE.id}`,
    );
    expect(plan.getByText("Acme Retail")).toBeInTheDocument();
    expect(plan.getByText(closes)).toBeInTheDocument();
    const facts = within(plan.getByRole("list", { name: "What it does" }));
    expect(facts.getByText("GET, HEAD and OPTIONS only")).toBeInTheDocument();
    expect(facts.getByText("None")).toBeInTheDocument();
    expect(facts.getByText("5,000 requests + Nuclei 60 min")).toBeInTheDocument();
  });

  it("says a port scan sends TCP connections only, counted as its plan counts them", async () => {
    inbox("Lead");
    const plan = await card("Scan plan · Full · Active", "Depot gateway");
    const facts = within(plan.getByRole("list", { name: "What it does" }));
    expect(facts.getByText("TCP connections only · a port scan of 1,068 ports")).toBeInTheDocument();
    expect(facts.getByText("Up to 1,068 connection attempts")).toBeInTheDocument();
  });

  it("approves and runs a plan that changes nothing at once", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const plan = await card("Scan plan · Full · Active", "Shop web");
    await user.click(plan.getByRole("button", { name: "Approve and run" }));
    await waitFor(() => expect(bodies[`POST /scans/${AWAITING.id}/approve`]).toEqual({}));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("asks once more before running a plan that changes the target, restating what runs where", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const plan = await card("Scan plan · Full · Active", "Public API");
    const facts = within(plan.getByRole("list", { name: "What it does" }));
    expect(facts.getByText("GET, POST and other methods")).toBeInTheDocument();
    expect(facts.getByText("Default passwords")).toBeInTheDocument();
    await user.click(plan.getByRole("button", { name: "Approve and run…" }));

    const dialog = within(await screen.findByRole("dialog", { name: "Run the full scan on Public API now?" }));
    expect(dialog.getByRole("list", { name: "What it changes" })).toHaveTextContent("Default passwords");
    expect(
      dialog.getByText(`api.acme-retail.test · Q4 External Assessment · window open until ${shortDate(ACTIVE.window_end, Date.now())}`),
    ).toBeInTheDocument();
    expect(dialog.getByText("Up to 900 requests; stop it any time from its page or with the kill switch.")).toBeInTheDocument();
    expect(bodies[`POST /scans/${DESTRUCTIVE.id}/approve`]).toBeUndefined();

    await user.click(dialog.getByRole("button", { name: "Run it now" }));
    await waitFor(() => expect(bodies[`POST /scans/${DESTRUCTIVE.id}/approve`]).toEqual({}));
  });

  it("rejects a plan with a reason", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const round = await card("Pentest round 3 · Full · Active", "Shop web");
    await user.click(round.getByRole("button", { name: "Reject…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Reject round 3" }));
    await user.type(dialog.getByRole("textbox", { name: "Reason" }), "The window ends first");
    await user.click(dialog.getByRole("button", { name: "Reject" }));
    await waitFor(() => expect(bodies["POST /scans/s-round/reject"]).toEqual({ note: "The window ends first" }));
  });

  it("approves an authorization letter for every target it covers", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const l = await card("Authorization letter", "Admin portal");
    expect(l.getByText(/^Uploaded by Dana Lead ·/)).toBeInTheDocument();
    expect(l.getByText("admin-portal-authorization.pdf")).toBeInTheDocument();
    expect(l.getByText("admin.acme-retail.test")).toBeInTheDocument();
    expect(l.getByRole("link", { name: "Open the letter" })).toHaveAttribute("href", "/api/documents/d-letter");
    await user.click(l.getByRole("button", { name: "Approve letter" }));
    await waitFor(() => expect(Object.keys(bodies)).toContain(`POST /projects/${ACTIVE.id}/verify/letter/d-letter/approve`));
  });

  it("does not let the reviewer the API refuses approve a letter, and says why", async () => {
    inbox("Lead", {
      letters: [letter({ can_approve: false, cannot_approve_reason: "You uploaded this letter: another Lead or Admin approves it." })],
    });
    const waiting = within(await screen.findByRole("region", { name: "Waiting for someone else" }));
    const l = within(waiting.getByRole("article", { name: "Admin portal" }));
    expect(l.getByRole("button", { name: "Approve letter" })).toBeDisabled();
    expect(l.getByText("You uploaded this letter: another Lead or Admin approves it.")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("Letters", 0) })).toBeInTheDocument();
  });

  it("approves a schedule with when it runs, and rejects one by switching it off", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const s = await card("Schedule · Quick · Passive", "Public API");
    expect(s.getByText(/^Asked by Riko Tester ·/)).toBeInTheDocument();
    const facts = within(s.getByRole("list", { name: "What it does" }));
    expect(facts.getByText("GET, HEAD and OPTIONS only")).toBeInTheDocument();
    expect(facts.getByText(/^\w+ at \d\d:\d\d until .+ · unattended, (\d+ times|once)$/)).toBeInTheDocument();
    expect(s.getByRole("link", { name: "Review the schedule" })).toHaveAttribute("href", "/targets/t2?tab=runs");

    await user.click(s.getByRole("button", { name: "Approve the schedule" }));
    await waitFor(() => expect(Object.keys(bodies)).toContain("POST /schedules/sch1/approve"));

    await user.click(s.getByRole("button", { name: "Reject…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Reject “Weekly passive”" }));
    // Nothing would keep a reason: the dialog asks for none.
    expect(dialog.queryByRole("textbox")).not.toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Reject" }));
    await waitFor(() => expect(Object.keys(bodies)).toContain("POST /schedules/sch1/disable"));
  });

  it("shows an AI proposal's text and where it goes, and approves it", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const rating = await card("AI proposal · Rating", "Open redirect after login");
    expect(await rating.findByText("none → P2")).toBeInTheDocument();
    expect(rating.getByText("Approved, it becomes the finding's rating.")).toBeInTheDocument();
    expect(rating.getByText("Triage agent")).toBeInTheDocument();
    expect(await rating.findByRole("link", { name: "Target: Shop web" })).toHaveAttribute("href", "/targets/t1");
    expect(rating.queryByRole("button", { name: /Accept/ })).not.toBeInTheDocument();
    await user.click(rating.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(Object.keys(bodies)).toContain("POST /ai/proposals/p-rating/approve"));

    const summary = await card("AI proposal · Executive summary", ACTIVE.name);
    expect(summary.getByText("Acme's shop has one critical issue.")).toBeInTheDocument();
    expect(summary.queryByText("It lets an outsider read other customers' orders.")).not.toBeInTheDocument();
    await user.click(summary.getByRole("button", { name: "Read all 2 paragraphs" }));
    expect(summary.getByText("It lets an outsider read other customers' orders.")).toBeInTheDocument();
    expect(summary.getByText("1 open critical finding")).toBeInTheDocument();
    expect(summary.getByText(/^Approved, it is kept as an approved draft/)).toBeInTheDocument();
  });

  it("says when a proposal would change nothing, and dismisses it", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const same = await card("AI proposal · Rating", "Open redirect via ‘next’");
    expect(
      await same.findByText("Agrees with the current rating: P2 · CVSS 4.0 5.3. Nothing would change."),
    ).toBeInTheDocument();
    expect(same.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
    await user.click(same.getByRole("button", { name: "Dismiss" }));
    await waitFor(() => expect(bodies["POST /ai/proposals/p-same/reject"]).toEqual({ note: "No change" }));
  });

  it("approves and runs a round for exactly the plan it showed, and opens the plan in place", async () => {
    const { bodies } = inbox("Lead");
    const user = userEvent.setup();
    const round = await card("Pentest round", "Shop web · Round 4 · Directories and sensitive files");
    expect(await round.findByText("Up to 600 requests")).toBeInTheDocument();
    const run = round.getByRole("button", { name: "Approve and run" });
    await waitFor(() => expect(run).toBeEnabled());
    await user.click(run);
    await waitFor(() =>
      expect(bodies["POST /ai/proposals/p-round/approve-and-start"]).toEqual({ plan_digest: PREVIEW.digest }),
    );
    await user.click(round.getByRole("button", { name: "Review the plan" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
  });

  it("keeps the approval policy in view, and the plans decided lately with their reasons", async () => {
    inbox("Lead");
    expect(await screen.findByText("One approver per plan, who may be the person who asked.")).toBeInTheDocument();
    // A lead reads the policy; an admin changes it.
    expect(screen.getByText(/An Admin changes it in/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Admin › Scan configuration" })).toHaveAttribute("href", "/admin/scan-configuration?tab=approval");

    const decided = within(await screen.findByRole("list", { name: "Decided recently" }));
    const rows = decided.getAllByRole("listitem");
    expect(rows[0]).toHaveTextContent(/^Rejected · Quick scan of Shop web/);
    expect(rows[0]).toHaveTextContent("You: “Duplicate of this morning's full scan”");
    expect(within(rows[0]!).getByRole("link", { name: "Plan again" })).toHaveAttribute("href", "/scans?new=1&target=t1");
    expect(rows[1]).toHaveTextContent(/^Approved · Full scan of Shop web/);
  });
});

describe("ApprovalsPage · permissions", { timeout: 20_000 }, () => {
  afterEach(() => vi.unstubAllGlobals());

  it("gives a tester the plans and schedules they may approve, and nothing they could not decide", async () => {
    const { calls } = inbox("Tester");
    const plan = await card("Scan plan · Full · Active", "Shop web");
    expect(plan.getByText(/^Asked by you ·/)).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("Schedules", 1) })).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: /AI proposals/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: /Letters/ })).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: tab("Pentest rounds", 1) })).toBeInTheDocument();
    expect(calls.some((c) => c.includes("/ai/proposals") || c.includes("/letters"))).toBe(false);
    // Built from the scans, not the audit log: a tester sees decisions too.
    const decided = within(await screen.findByRole("list", { name: "Decided recently" }));
    expect(decided.getAllByRole("listitem")[0]).toHaveTextContent("Dana Lead: “Duplicate of this morning's full scan”");
    expect(calls.some((c) => c.startsWith("GET /audit"))).toBe(false);
  });

  it("shows whoever asked a plan that needs a second person that it waits for someone else, and does not count it", async () => {
    const mine = scan({ ...AWAITING, plan: { ...AWAITING.plan, second_approver_required: true } });
    inbox("Tester", { scans: [mine], schedules: [] });
    const waiting = within(await screen.findByRole("region", { name: "Waiting for someone else" }));
    const plan = within(waiting.getByRole("article", { name: "Shop web" }));
    expect(plan.getByRole("button", { name: "Approve and run" })).toBeDisabled();
    expect(plan.getByText("You asked for it: the approval policy needs someone else to approve it.")).toBeInTheDocument();
    expect(plan.getByRole("button", { name: "Reject…" })).toBeEnabled();
    expect(screen.getByRole("tab", { name: tab("All", 0) })).toBeInTheDocument();
    expect(screen.getByText("Nothing waits for your decision · 1 more for someone else")).toBeInTheDocument();
  });

  it("lets an admin change the policy", async () => {
    inbox("Admin");
    expect(await screen.findByRole("link", { name: "Change in Admin › Scan configuration" })).toHaveAttribute(
      "href",
      "/admin/scan-configuration?tab=approval",
    );
  });

  it("tells a developer there is nothing for them to decide, and asks the API nothing", async () => {
    const { calls } = inbox("Developer");
    expect(await screen.findByText("Nothing for you to decide")).toBeInTheDocument();
    expect(screen.queryByRole("tab")).not.toBeInTheDocument();
    expect(
      calls.filter((c) => /^GET \/(scans|ai\/proposals|letters|schedules)/.test(c)),
    ).toEqual([]);
  });
});
