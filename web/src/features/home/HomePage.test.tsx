/* Home is built for the person signed in: each role is shown what it can act
   on, and nothing it could only be told it may not see. */
import { screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { FindingSummary, FindingViewCounts, Report, Role } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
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
  me,
  PERMISSIONS,
} from "./fixtures";
import { HomePage } from "./HomePage";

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

const MINE = [
  finding({ id: "f-xss", title: "Stored XSS in product review", severity: "high", status: "in_progress", assignee_name: "Sam Developer" }),
  finding({ id: "f-order", title: "Another customer's order readable by ID", severity: "high", status: "fix_claimed", assignee_name: "Sam Developer" }),
  finding({ id: "f-cookie", title: "Session cookie without Secure flag", severity: "medium", status: "assigned", assignee_name: "Sam Developer" }),
];

const REPORT: Report = {
  id: "r1",
  project_id: ACTIVE.id,
  project_name: ACTIVE.name,
  kind: "executive",
  format: "pdf",
  lang: "id",
  title: "Ringkasan Eksekutif",
  filename: "acme-executive-id.pdf",
  content_type: "application/pdf",
  size: 2048,
  finding_count: 19,
  targets: [],
  base_report_id: null,
  generated_by_name: "Dana Lead",
  created_at: at(-1),
  up_to_date: true,
};

/** The API as the sample workspace answers it. */
function api(role: Role, extra: (method: string, path: string) => unknown = () => undefined) {
  return stubApi((method, path) => {
    const own = extra(method, path);
    if (own !== undefined) return own;
    if (path === "/projects") return [ACTIVE, DRAFT];
    if (path === "/scans") return SCANS;
    if (path === "/targets") return TARGETS;
    if (path === `/projects/${ACTIVE.id}/targets`) return TARGETS;
    if (path === `/projects/${DRAFT.id}/targets`) return [];
    if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
    if (path === "/findings/views") return views(role === "Developer" ? { mine: 3 } : {});
    if (path.startsWith("/findings?view=retest")) return RETEST;
    if (path.startsWith("/findings?view=triage")) return [finding({ id: "f-new", target_label: "Shop web" })];
    if (path === "/findings/summary?view=triage") return summary({ high: 3, medium: 6, low: 6, info: 2 });
    if (path.startsWith("/findings?view=mine")) return MINE;
    if (path === `/targets/${SHOP.id}/pentests`) return [PENTEST];
    if (path === "/users") return USERS;
    if (path === "/auth/config") return { password_login_enabled: true, oidc_enabled: false, oidc_provider_name: "SSO" };
    if (path === "/organizations") return [{ id: "o1", name: "Acme Retail", notes: "", created_at: at(-30) }];
    if (path.startsWith("/audit?")) return { items: [], total: 0, limit: 100, offset: 0 };
    return undefined;
  });
}

const home = (role: Role) => renderApp(<HomePage />, { permissions: PERMISSIONS[role], user: me(role) });

const needsYou = () => within(screen.getByRole("list", { name: "Needs you" }));

describe("HomePage · a tester", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("greets them and lists what their role can act on: plans to approve, fixes to retest, the next pentest round", async () => {
    const calls = api("Tester");
    home("Tester");

    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(/^Good (morning|afternoon|evening), Riko$/);
    expect(await screen.findByText("3 things need you. Q4 External Assessment closes in 18 days.")).toBeInTheDocument();

    const list = needsYou();
    expect(list.getByText("Approve 1 scan plan")).toBeInTheDocument();
    expect(list.getByText("Shop web · Full · Active · asked by you")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Review: Approve 1 scan plan" })).toHaveAttribute("href", "/approvals");
    expect(list.getByText("Retest 2 claimed fixes")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Retest: Retest 2 claimed fixes" })).toHaveAttribute("href", "/findings?view=retest");
    expect(await list.findByText("Plan pentest round 3")).toBeInTheDocument();
    expect(list.getByText("Shop web · 2 rounds done · 9 findings so far")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Plan round: Plan pentest round 3" })).toHaveAttribute(
      "href",
      `/projects/${ACTIVE.id}/targets/${SHOP.id}`,
    );

    // Nothing a tester cannot act on: they neither triage nor accept AI proposals.
    expect(list.queryByText(/Triage/)).not.toBeInTheDocument();
    expect(list.queryByText(/AI proposal/)).not.toBeInTheDocument();
    expect(calls.some((c) => c.includes("/ai/proposals"))).toBe(false);
    expect(calls.some((c) => c.includes("view=triage"))).toBe(false);
    expect(calls.some((c) => c.startsWith("GET /audit"))).toBe(false);

    expect(screen.getByRole("link", { name: "New scan" })).toHaveAttribute("href", "/scans");
    expect(screen.getByRole("button", { name: "New finding" })).toBeInTheDocument();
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
    expect(within(portal).getByText("Never")).toBeInTheDocument();
    expect(within(portal).getAllByText("Needs verification").length).toBeGreaterThan(0);
    // Ready first, the one most at risk first.
    expect(table.getAllByRole("link").map((l) => l.textContent)).toEqual(["Shop web", "Public API", "Admin portal"]);
    expect(API.open_findings.high).toBe(1);
  });

  it("lists the assessment windows, and what a draft still lacks", async () => {
    api("Tester");
    home("Tester");
    const windows = within(screen.getByRole("heading", { name: "Assessment windows" }).closest("section")!);
    expect(await windows.findByText(/^Open · closes .+ \(in 18 days\)$/)).toBeInTheDocument();
    expect(windows.getByText(/^Draft · opens .+ · Rules of Engagement not uploaded$/)).toBeInTheDocument();
    // Finishing a draft is a manager's: a tester is told what is missing, not offered to fix it.
    expect(windows.queryByRole("link", { name: "Finish setup" })).not.toBeInTheDocument();
  });

  it("drops what the old overview showed to everyone: the authorization chain, the team, the locked tiles", async () => {
    api("Tester");
    home("Tester");
    await screen.findByText("Approve 1 scan plan");
    expect(screen.queryByText("Authorization chain")).not.toBeInTheDocument();
    expect(screen.queryByText("Team")).not.toBeInTheDocument();
    expect(screen.queryByText(/Not visible to your role/)).not.toBeInTheDocument();
    expect(screen.queryByText("Get the workspace ready")).not.toBeInTheDocument();
  });
});

describe("HomePage · a developer", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists the findings assigned to them, and the fix they claimed that waits for a retest", async () => {
    api("Developer");
    home("Developer");

    const xss = await screen.findByRole("link", { name: "Open: Stored XSS in product review" });
    expect(xss).toHaveAttribute("href", "/findings/f-xss");
    const list = needsYou();
    expect(list.getByText("High · Shop web · In progress")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Open: Session cookie without Secure flag" })).toHaveAttribute(
      "href",
      "/findings/f-cookie",
    );
    expect(list.getByText("Your claimed fix waits for a retest")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "View: Your claimed fix waits for a retest" })).toHaveAttribute(
      "href",
      "/findings/f-order",
    );
    // The fix waits for someone else: it is not counted as needing them.
    expect(screen.getByText("2 things need you. Q4 External Assessment closes in 18 days.")).toBeInTheDocument();
  });

  it("is not shown a plan to approve, nor findings to triage, nor actions it cannot take", async () => {
    const calls = api("Developer");
    home("Developer");
    await screen.findByText("Stored XSS in product review");
    // A scan waits for approval, but a developer cannot approve it.
    expect(AWAITING.status).toBe("awaiting_approval");
    expect(screen.queryByText(/scan plan/)).not.toBeInTheDocument();
    expect(screen.queryByText(/^Triage/)).not.toBeInTheDocument();
    expect(screen.queryByText(/^Retest/)).not.toBeInTheDocument();
    expect(screen.queryByText(/^Plan pentest round/)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "New scan" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New finding" })).not.toBeInTheDocument();
    expect(calls.some((c) => c.includes("/system/scan-state"))).toBe(false);
    expect(calls.some((c) => c.includes("/pentests"))).toBe(false);
  });
});

describe("HomePage · a client viewer", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("has no queue: where their projects stand, and the latest reports to download", async () => {
    const calls = api("ClientViewer", (_m, path) => {
      if (path === "/findings/summary?unresolved=true") return summary({ critical: 1, high: 5, medium: 9, low: 6, info: 1 });
      if (path === "/findings/summary?view=closed") return summary({ medium: 4 }, { closed: 2, remediated: 1, risk_accepted: 1 });
      if (path === "/reports?limit=5") return [REPORT];
      return undefined;
    });
    home("ClientViewer");

    expect(await screen.findByText("22 findings open. Q4 External Assessment closes in 18 days.")).toBeInTheDocument();
    expect(screen.queryByText("Needs you")).not.toBeInTheDocument();
    const stand = within(screen.getByRole("heading", { name: "Where your projects stand" }).closest("section")!);
    expect(stand.getByText("1 critical, 5 high, 9 medium, 6 low, 1 info")).toBeInTheDocument();
    expect(stand.getByRole("link", { name: "3 findings fixed" })).toHaveAttribute("href", "/findings?view=closed");
    expect(stand.getByText("· 1 accepted as a risk")).toBeInTheDocument();

    const reports = within(screen.getByRole("heading", { name: "Latest reports" }).closest("section")!);
    expect(await reports.findByText("Ringkasan Eksekutif")).toBeInTheDocument();
    expect(reports.getByText(/Q4 External Assessment · PDF · Indonesian/)).toBeInTheDocument();
    expect(reports.getByRole("link", { name: "Download acme-executive-id.pdf" })).toHaveAttribute(
      "href",
      "/api/reports/r1/download",
    );

    // Nothing of the staff's: targets, scans, the triage queue.
    expect(screen.queryByRole("table", { name: "Your targets" })).not.toBeInTheDocument();
    for (const forbidden of ["/scans", "/targets", "/findings/views", "/ai/proposals", "/audit"]) {
      expect(calls.some((c) => c.startsWith(`GET ${forbidden}`))).toBe(false);
    }
  });
});

describe("HomePage · an admin", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("keeps the setup checklist while it is incomplete, and tells recent activity from the audit log", async () => {
    api("Admin", (_m, path) => {
      if (path.startsWith("/audit?")) {
        return {
          items: [
            { id: 3, created_at: at(-0.1), actor_email: "admin@acme-review.test", action: "auth.login", entity_type: "user", entity_id: "u", project_id: null, target_id: null, details: {}, hash: "" },
            { id: 2, created_at: at(-0.2), actor_email: "dana@acme-review.test", action: "scan.approve", entity_type: "scan", entity_id: "s-full", project_id: ACTIVE.id, target_id: SHOP.id, details: {}, hash: "" },
            { id: 1, created_at: at(-0.3), actor_email: "", action: "scan.executed", entity_type: "scan", entity_id: "s-full", project_id: ACTIVE.id, target_id: SHOP.id, details: { status: "completed", findings_total: 14, findings_new: 3 }, hash: "" },
          ],
          total: 3,
          limit: 100,
          offset: 0,
        };
      }
      return undefined;
    });
    home("Admin");

    const setup = within((await screen.findByRole("heading", { name: "Get the workspace ready" })).closest("section")!);
    expect(setup.getByText("5/6")).toBeInTheDocument();
    expect(setup.getByText("Connect single sign-on")).toBeInTheDocument();
    expect(setup.getByRole("button", { name: "About Connect single sign-on" })).toBeInTheDocument();

    const activity = within(screen.getByRole("heading", { name: "Recent activity" }).closest("section")!);
    expect(await activity.findByText("Dana Lead approved the full scan of Shop web")).toBeInTheDocument();
    expect(activity.getByText("Full scan of Shop web finished: 14 findings, 3 new")).toBeInTheDocument();
    // Sign-ins are in the audit log, not in what happened to the work.
    expect(activity.queryByText(/login|signed in/i)).not.toBeInTheDocument();

    // An admin also triages and may finish a draft.
    expect(await screen.findByText("Triage 17 findings")).toBeInTheDocument();
    expect(screen.getByText("3 high, 6 medium, 6 low, 2 info · on Shop web")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Finish setup" })).toHaveAttribute("href", `/projects/${DRAFT.id}`);
  });
});
