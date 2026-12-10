/* Home is built for the person signed in: each role is shown what it can act
   on, and nothing it could only be told it may not see. */
import { configure, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { FindingRow, FindingSummary, FindingViewCounts, Report, Role } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { RELEASED } from "@/test/reports";
import {
  ACTIVE,
  API,
  AWAITING,
  DRAFT,
  PENTEST,
  SCANS,
  SHOP,
  TARGETS,
  USERS,
  at,
  finding,
  letter,
  me,
  PERMISSIONS,
  scan,
  schedule,
} from "./fixtures";
import { weekdayDate } from "./format";
import { HomePage } from "./HomePage";

// A page full of cards, each reading the API: on a busy machine it can take
// longer than the default second to settle.
configure({ asyncUtilTimeout: 4000 });

const views = (over: Partial<FindingViewCounts>): FindingViewCounts => ({
  open: 22,
  triage: 17,
  retest: 2,
  developers: 2,
  mine: 0,
  not_retested: 4,
  closed: 3,
  all: 25,
  ...over,
});

const summary = (by_severity: Partial<FindingSummary["by_severity"]>, by_status: Partial<FindingSummary["by_status"]> = {}) =>
  ({
    total: Object.values(by_severity).reduce((a, b) => a + (b ?? 0), 0),
    by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0, ...by_severity },
    by_status: {
      open: 0, confirmed: 0, assigned: 0, in_progress: 0, fix_claimed: 0, retest: 0, closed: 0,
      reopened: 0, risk_accepted: 0, false_positive: 0, remediated: 0, ...by_status,
    },
  }) as FindingSummary;

const RETEST = [
  finding({ id: "f-order", title: "Another customer's order readable by ID", status: "fix_claimed", assignee_name: "Sam Developer", severity: "high" }),
  finding({ id: "f-session", title: "Session not invalidated on logout", status: "retest" }),
];

const mine = (over: Partial<FindingRow> & { last_retest_at?: string | null; retest_reproduced?: boolean | null }) =>
  finding({ assignee_id: "u-dev", assignee_name: "Sam Developer", ...over });

const MINE = [
  mine({ id: "f-xss", title: "Stored XSS in product review", severity: "high", status: "in_progress" }),
  mine({ id: "f-order", title: "Another customer's order readable by ID", severity: "high", status: "fix_claimed" }),
  mine({ id: "f-cookie", title: "Session cookie without Secure flag", severity: "medium", status: "assigned" }),
  mine({
    id: "f-redirect",
    title: "Open redirect via ‘next’",
    severity: "medium",
    status: "reopened",
    last_retest_at: at(-0.5),
    retest_reproduced: true,
  }),
];
const CLOSED = [
  mine({ id: "f-verbose", title: "Verbose error messages", severity: "low", status: "closed", last_retest_at: at(-1), retest_reproduced: false }),
  finding({ id: "f-theirs", title: "Someone else's fix", status: "closed", assignee_id: "u-other" }),
];

/** Riko's quick scan, rejected by Dana an hour ago with a reason. */
const REJECTED = {
  ...scan({
    id: "s-rejected",
    status: "rejected",
    profile: "quick",
    decision_note: "Duplicate of this morning's full scan",
    finished_at: at(-0.04),
    created_at: at(-0.1),
  }),
  decided_by: "u-lead",
  decided_by_name: "Dana Lead",
};

const REPORT: Report = {
  id: "r1",
  project_id: ACTIVE.id,
  project_name: ACTIVE.name,
  kind: "technical",
  format: "pdf",
  lang: "en",
  title: "",
  filename: "acme-technical.pdf",
  content_type: "application/pdf",
  size: 2048,
  finding_count: 19,
  targets: [],
  base_report_id: null,
  generated_by_name: "Dana Lead",
  created_at: at(-1),
  up_to_date: true,
  ...RELEASED,
};

/** The API as the sample workspace answers it. */
function api(role: Role, extra: (method: string, path: string) => unknown = () => undefined) {
  return stubApi((method, path) => {
    const own = extra(method, path);
    if (own !== undefined) return own;
    if (path === "/projects") return [ACTIVE, DRAFT];
    if (path === "/scans") return [...SCANS, REJECTED];
    if (path === "/targets") return TARGETS;
    if (path === `/projects/${ACTIVE.id}/targets`) return TARGETS;
    if (path === `/projects/${DRAFT.id}/targets`) return [];
    if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
    if (path === "/findings/views") return views(role === "Developer" ? { mine: 12 } : {});
    if (path.startsWith("/findings?view=retest")) return RETEST;
    if (path.startsWith("/findings?view=triage")) return [finding({ id: "f-new", target_label: "Shop web" })];
    if (path === "/findings/summary?view=triage") return summary({ high: 3, medium: 6, low: 6, info: 2 });
    if (path.startsWith("/findings?view=mine")) return MINE;
    if (path === "/findings/summary?view=mine") return summary({ high: 6, medium: 6 });
    if (path.startsWith("/findings?status=closed")) return CLOSED;
    if (path === `/targets/${SHOP.id}/pentests`) return [PENTEST];
    if (path === "/schedules") return [schedule({ target_id: SHOP.id, approval_problem: "", next_run_at: at(2) })];
    if (path === "/schedules?state=awaiting_approval") return [];
    if (path === "/letters?state=in_review") return [];
    if (path === "/ai/proposals?status=pending&limit=200") return [];
    if (path === "/users") return USERS;
    if (path === "/auth/config") return { password_login_enabled: true, oidc_enabled: false, oidc_provider_name: "SSO" };
    if (path === "/organizations") return [{ id: "o1", name: "Acme Retail", notes: "", created_at: at(-30) }];
    if (path.startsWith("/audit?")) return { items: [], total: 0, limit: 100, offset: 0 };
    return undefined;
  });
}

const home = (role: Role) => renderApp(<HomePage />, { permissions: PERMISSIONS[role], user: me(role) });

const needsYou = async () => within(await screen.findByRole("list", { name: "Needs you" }));

beforeEach(() => localStorage.clear());

describe("HomePage · a tester", { timeout: 20_000 }, () => {
  afterEach(() => vi.unstubAllGlobals());

  it("greets them and lists what their role can act on, each row opening its own list", async () => {
    const calls = api("Tester");
    home("Tester");

    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(/^Good (morning|afternoon|evening), Riko$/);
    expect(await screen.findByText("5 things need you. Q4 External Assessment closes in 18 days.")).toBeInTheDocument();

    const list = await needsYou();
    expect(list.getByText("Approve 1 scan plan")).toBeInTheDocument();
    expect(list.getByText("Shop web · Full · Active · asked by you")).toBeInTheDocument();
    // Each decision row opens its own tab of Approvals.
    expect(list.getByRole("link", { name: "Review: Approve 1 scan plan" })).toHaveAttribute("href", "/approvals?kind=scan");
    // Testers triage now.
    expect(list.getByText("Triage 17 findings")).toBeInTheDocument();
    expect(list.getByText("Retest 2 claimed fixes")).toBeInTheDocument();
    expect(await list.findByText("Plan pentest round 3")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Plan round: Plan pentest round 3" })).toHaveAttribute("href", `/targets/${SHOP.id}`);

    // Nothing a tester cannot act on: no AI proposal, no letter.
    expect(list.queryByText(/AI proposal|letter/)).not.toBeInTheDocument();
    expect(calls.some((c) => c.includes("/ai/proposals") || c.includes("/letters"))).toBe(false);
    expect(calls.some((c) => c.startsWith("GET /audit"))).toBe(false);

    // New scan opens the New scan flow, not the Scans page.
    expect(screen.getByRole("link", { name: "New scan" })).toHaveAttribute("href", "/scans?new=1");
    expect(screen.getByRole("button", { name: "New finding" })).toBeInTheDocument();
  });

  it("brings a rejected plan back to its author with the reason, and Plan again", async () => {
    api("Tester");
    home("Tester");
    const list = await needsYou();
    const row = await list.findByText("Your quick scan of Shop web was rejected");
    expect(list.getByText("Dana Lead: “Duplicate of this morning's full scan”")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Plan again: Your quick scan of Shop web was rejected" })).toHaveAttribute(
      "href",
      "/scans?new=1&target=t1",
    );
    expect(row).toBeInTheDocument();
  });

  it("lists a verified target that was not marked ready, for whoever may mark it", async () => {
    const unready = { ...API, status: "draft", actionable: false, gate_reasons: ["Target is not marked ready"] };
    const targets = (_m: string, path: string) => (path === "/targets" ? [SHOP, unready] : undefined);
    api("Lead", targets);
    home("Lead");
    const list = await needsYou();
    expect(await list.findByText("Mark Public API ready to scan")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Open: Mark Public API ready to scan" })).toHaveAttribute(
      "href",
      "/targets/t2?tab=settings",
    );
  });

  it("does not list it for someone who may not mark targets ready", async () => {
    const unready = { ...API, status: "draft", actionable: false, gate_reasons: ["Target is not marked ready"] };
    api("Tester", (_m, path) => (path === "/targets" ? [SHOP, unready] : undefined));
    home("Tester");
    const list = await needsYou();
    await list.findByText("Your quick scan of Shop web was rejected");
    expect(list.queryByText(/ready to scan$/)).not.toBeInTheDocument();
  });

  it("does not bring it back once it was planned again", async () => {
    api("Tester", (_m, path) =>
      path === "/scans" ? [...SCANS, REJECTED, scan({ id: "s-again", status: "awaiting_approval", created_at: at(-0.01) })] : undefined,
    );
    home("Tester");
    const list = await needsYou();
    expect(await list.findByText("Approve 2 scan plans")).toBeInTheDocument();
    expect(list.queryByText(/was rejected/)).not.toBeInTheDocument();
  });

  it("shows their targets with open findings in words, the last run and whether each can be scanned", async () => {
    api("Tester");
    home("Tester");
    const table = within(await screen.findByRole("table", { name: "Your targets" }));
    const shop = table.getByRole("link", { name: "Shop web" }).closest("tr")!;
    expect(within(shop).getByText("19 open · 1 critical, 4 high")).toBeInTheDocument();
    expect(within(shop).getByText(/^Full scan · /)).toBeInTheDocument();
    expect(within(shop).getAllByText("Ready to scan").length).toBeGreaterThan(0);
    const api_ = table.getByRole("link", { name: "Public API" }).closest("tr")!;
    expect(within(api_).getByText("3 open · 1 high")).toBeInTheDocument();
    const portal = table.getByRole("link", { name: "Admin portal" }).closest("tr")!;
    expect(within(portal).getByText("Not scanned yet")).toBeInTheDocument();
    expect(within(portal).getAllByText("Needs verification").length).toBeGreaterThan(0);
    expect(table.getAllByRole("link").map((l) => l.textContent)).toEqual(["Shop web", "Public API", "Admin portal"]);
    expect(API.open_findings.high).toBe(1);
  });

  it("lists the assessment windows, and what a draft still lacks", async () => {
    api("Tester");
    home("Tester");
    const windows = within(screen.getByRole("heading", { name: "Assessment windows" }).closest("section")!);
    expect(await windows.findByText(/^Open · closes \d+ \w{3} \(in 18 days\)$/)).toBeInTheDocument();
    expect(windows.getByText(/^Draft · opens .+ · Rules of Engagement not uploaded$/)).toBeInTheDocument();
    // Finishing a draft is a Lead's or an Admin's.
    expect(windows.queryByRole("link", { name: "Finish setup" })).not.toBeInTheDocument();
  });
});

describe("HomePage · when what waits cannot be read", { timeout: 20_000 }, () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says so with a way to try again, not that nothing needs them", async () => {
    stubApi(() => new Response("Internal Server Error", { status: 500 }));
    home("Tester");
    expect(await screen.findByText("Couldn't check what needs you")).toBeInTheDocument();
    expect(screen.queryByText(/Nothing needs you/)).not.toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Retry" }).length).toBeGreaterThan(0);
  });
});

describe("HomePage · a lead", { timeout: 20_000 }, () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists letters and schedules to approve, each opening its tab, and what waits for someone else", async () => {
    api("Lead", (_m, path) => {
      if (path === "/letters?state=in_review") {
        return [letter({}), letter({ document_id: "d-own", can_approve: false, cannot_approve_reason: "You uploaded this letter." })];
      }
      if (path === "/schedules?state=awaiting_approval") return [schedule({})];
      return undefined;
    });
    home("Lead");
    const list = await needsYou();
    expect(await list.findByText("Approve 1 authorization letter")).toBeInTheDocument();
    expect(list.getByText("Admin portal · uploaded by Dana Lead")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Review: Approve 1 authorization letter" })).toHaveAttribute(
      "href",
      "/approvals?kind=letter",
    );
    expect(list.getByText("Approve 1 schedule")).toBeInTheDocument();
    expect(list.getByText(/^Public API · \w+ at \d\d:\d\d$/)).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Review: Approve 1 schedule" })).toHaveAttribute("href", "/approvals?kind=schedule");
    // The letter Dana uploaded waits for another reviewer: shown, not counted.
    expect(list.getByText("A letter waits for another Lead or Admin")).toBeInTheDocument();
  });
});

describe("HomePage · a developer", { timeout: 20_000 }, () => {
  afterEach(() => vi.unstubAllGlobals());

  it("leads with a fix that failed its retest, then counts every finding assigned to them", async () => {
    api("Developer");
    home("Developer");

    expect(await screen.findByText("1 fix failed its retest. 12 findings are assigned to you.")).toBeInTheDocument();
    const rows = (await needsYou()).getAllByRole("listitem");
    expect(rows[0]).toHaveTextContent("A fix you claimed failed its retest: Open redirect via ‘next’");
    expect(within(rows[0]!).getByRole("link", { name: /^Open: A fix you claimed failed/ })).toHaveAttribute(
      "href",
      "/findings/f-redirect",
    );
    // The full count, not the rows shown.
    expect(rows[1]).toHaveTextContent("12 findings assigned to you");
    expect(rows[1]).toHaveTextContent("6 high, 6 medium · Shop web");
    expect(within(rows[1]!).getByRole("link")).toHaveAttribute("href", "/findings?view=mine");
    // A claimed fix waits for someone else, and says when it is checked again.
    expect(rows[2]).toHaveTextContent("Your claimed fix waits for a retest");
    expect(rows[2]).toHaveTextContent(`The next scan of Shop web is planned for ${weekdayDate(at(2), Date.now())}`);
    expect(screen.getByRole("link", { name: "All my findings" })).toHaveAttribute("href", "/findings?view=mine");
  });

  it("shows their findings by target, and the fixes retested lately", async () => {
    api("Developer");
    home("Developer");
    const table = within(await screen.findByRole("table", { name: "Your findings by target" }));
    const shop = table.getByRole("link", { name: "Shop web" }).closest("tr")!;
    const cells = within(shop).getAllByRole("cell").map((c) => c.textContent);
    expect(cells[1]).toBe("4 open · 2 high, 2 medium");
    expect(cells.slice(2)).toEqual(["1", "1", weekdayDate(at(2), Date.now())]);

    const retested = within(await screen.findByRole("list", { name: "Recently retested" }));
    const lines = retested.getAllByRole("listitem").map((l) => l.textContent);
    expect(lines[0]).toMatch(/^Still there · Open redirect via ‘next’/);
    expect(lines[1]).toMatch(/^Fixed · Verbose error messages/);
    // Only their own fixes.
    expect(retested.queryByText("Someone else's fix")).not.toBeInTheDocument();
  });

  it("is not shown plans, triage, targets to scan, or actions it cannot take", async () => {
    const calls = api("Developer");
    home("Developer");
    await screen.findByText("12 findings assigned to you");
    expect(AWAITING.status).toBe("awaiting_approval");
    expect(screen.queryByText(/scan plan|Ready to scan/)).not.toBeInTheDocument();
    expect(screen.queryByText(/^Triage/)).not.toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Your targets" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "New scan" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New finding" })).not.toBeInTheDocument();
    for (const path of ["/system/scan-state", "/pentests", "/letters", "/ai/proposals", "/schedules?state"]) {
      expect(calls.some((c) => c.includes(path))).toBe(false);
    }
  });
});

describe("HomePage · a client viewer", { timeout: 20_000 }, () => {
  afterEach(() => vi.unstubAllGlobals());

  function client() {
    return api("ClientViewer", (_m, path) => {
      if (path === "/findings/summary?unresolved=true") return summary({ critical: 1, high: 5, medium: 9, low: 6, info: 1 });
      if (path === "/findings/summary?status=open") return summary({ critical: 1, high: 3, medium: 7, low: 5 });
      if (path === "/findings/summary?view=closed") return summary({ medium: 4 }, { closed: 2, remediated: 1, risk_accepted: 1 });
      if (path === "/reports?limit=100") return [REPORT];
      if (path === `/projects/${ACTIVE.id}/findings`) {
        return [
          finding({ id: "a", severity: "critical", status: "confirmed" }),
          finding({ id: "b", severity: "high", status: "assigned" }),
          finding({ id: "c", severity: "high", status: "open" }),
          finding({ id: "d", severity: "low", status: "closed" }),
        ];
      }
      if (path === `/projects/${DRAFT.id}/findings`) return [];
      return undefined;
    });
  }

  it("counts confirmed findings apart from those awaiting review, which stay in view by severity", async () => {
    const calls = client();
    home("ClientViewer");

    expect(
      await screen.findByText(
        "Q4 External Assessment closes in 18 days. 6 confirmed findings are open; 16 more are awaiting the testers' review.",
      ),
    ).toBeInTheDocument();
    const tiles = within(screen.getByRole("list", { name: "Your findings" }));
    const [confirmed, awaiting, fixed, accepted] = tiles.getAllByRole("listitem");
    expect(confirmed).toHaveTextContent(/^Confirmed and open6/);
    expect(confirmed).toHaveTextContent("2 high, 2 medium, 1 low, 1 info");
    expect(awaiting).toHaveTextContent(/^Awaiting the testers' review16/);
    // An unreviewed critical is never hidden.
    expect(awaiting).toHaveTextContent("1 critical, 3 high, 7 medium, 5 low");
    expect(fixed).toHaveTextContent(/^Fixed3/);
    expect(accepted).toHaveTextContent(/^Accepted as a risk1/);

    // Nothing of the staff's: no queue, no targets, scans or team views.
    expect(screen.queryByText("Needs you")).not.toBeInTheDocument();
    for (const forbidden of ["/scans", "/targets", "/findings/views", "/ai/proposals", "/audit", "/letters", "/schedules"]) {
      expect(calls.some((c) => c.startsWith(`GET ${forbidden}`))).toBe(false);
    }
  });

  it("gives one row per project: its window and lead, its findings, and its latest report or what it waits for", async () => {
    client();
    home("ClientViewer");
    const projects = within(await screen.findByRole("list", { name: "Your projects" }));
    const active = within(projects.getByRole("listitem", { name: ACTIVE.name }));
    expect(active.getByText("Active")).toBeInTheDocument();
    expect(active.getByText(/· closes in 18 days$/)).toBeInTheDocument();
    expect(await active.findByText("1 critical, 1 high")).toBeInTheDocument();
    expect(active.getByText("Awaiting review").nextSibling).toHaveTextContent("1");
    expect(active.getByText("Fixed").nextSibling).toHaveTextContent("1");
    expect(active.getByText("Technical report")).toBeInTheDocument();
    expect(active.getByRole("link", { name: "Download acme-technical.pdf" })).toHaveAttribute("href", "/api/reports/r1/download");

    const draft = within(projects.getByRole("listitem", { name: DRAFT.name }));
    expect(draft.getByText("Draft")).toBeInTheDocument();
    expect(draft.getByText("Before it starts")).toBeInTheDocument();
    expect(draft.getByText("Rules of Engagement not signed yet")).toBeInTheDocument();
  });
});

describe("HomePage · an admin", { timeout: 20_000 }, () => {
  afterEach(() => vi.unstubAllGlobals());

  const AUDIT = {
    items: [
      { id: 4, created_at: at(-0.05), actor_email: "administrator@acme-review.test", action: "project.activate", entity_type: "project", entity_id: ACTIVE.id, project_id: ACTIVE.id, target_id: null, details: {}, hash: "" },
      { id: 3, created_at: at(-0.1), actor_email: "administrator@acme-review.test", action: "auth.login", entity_type: "user", entity_id: "u", project_id: null, target_id: null, details: {}, hash: "" },
      { id: 2, created_at: at(-0.2), actor_email: "dana@acme-review.test", action: "scan.approve", entity_type: "scan", entity_id: "s-full", project_id: ACTIVE.id, target_id: SHOP.id, details: {}, hash: "" },
      { id: 1, created_at: at(-0.3), actor_email: "", action: "scan.executed", entity_type: "scan", entity_id: "s-full", project_id: ACTIVE.id, target_id: SHOP.id, details: { status: "completed", findings_total: 14, findings_new: 3 }, hash: "" },
    ],
    total: 4,
    limit: 100,
    offset: 0,
  };

  it("tells recent activity as links, saying “you” for their own", async () => {
    api("Admin", (_m, path) => (path.startsWith("/audit?") ? AUDIT : undefined));
    home("Admin");
    const activity = within(await screen.findByRole("list", { name: "Recent activity" }));
    expect(await activity.findByRole("link", { name: /^You activated Q4 External Assessment/ })).toHaveAttribute(
      "href",
      `/projects/${ACTIVE.id}`,
    );
    expect(activity.getByRole("link", { name: /^Dana Lead approved the full scan of Shop web/ })).toHaveAttribute(
      "href",
      "/scans/s-full",
    );
    expect(activity.getByRole("link", { name: /^Full scan of Shop web finished: 14 findings, 3 new/ })).toBeInTheDocument();
    // Sign-ins are in the audit log, not in what happened to the work.
    expect(activity.queryByText(/login|signed in/i)).not.toBeInTheDocument();

    // An admin also triages and may finish a draft.
    expect(await screen.findByText("Triage 17 findings")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Finish setup" })).toHaveAttribute("href", `/projects/${DRAFT.id}`);
  });

  it("shows an admin no setup checklist, even with setup steps left", async () => {
    // No client organization yet and single sign-on not connected.
    api("Admin", (_m, path) => (path === "/organizations" ? [] : undefined));
    home("Admin");
    expect(await screen.findByText("Triage 17 findings")).toBeInTheDocument();
    await screen.findByRole("heading", { name: "Assessment windows" });
    expect(screen.queryByText("Get the workspace ready")).not.toBeInTheDocument();
    expect(screen.queryByText("Connect single sign-on")).not.toBeInTheDocument();
  });
});
