/* A target's Overview, results first: what is open and what changed, the
   latest scan and pentest, the most urgent findings, the latest runs — and
   beside them what to do next, whether it may be tested, and its coverage. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me, Project } from "@/lib/types";
import type { MethodologyMatrix, Pentest, TargetRow } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { finding, ref, scan } from "./overview.fixtures";
import { TargetPage } from "./TargetPage";

class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const WEB = {
  id: "t1",
  project_id: "p1",
  project_name: "Q4 Assessment",
  project_status: "active",
  window_open: true,
  type: "web_app",
  label: "Shop web",
  base_url: "https://shop.example",
  hostname: "shop.example",
  status: "ready",
  verification_status: "verified",
  verification_method: "signed_letter",
  verified_at: "2026-11-14T22:13:00Z",
  letter_document_id: null,
  created_at: "2026-10-01T00:00:00Z",
  auth_kind: "none",
  tech_stack: "generic",
  actionable: true,
  gate_reasons: [],
  scan_settings: {},
} as unknown as TargetRow;

const PROJECT = {
  id: "p1",
  name: "Q4 Assessment",
  organization_name: "Acme",
  status: "active",
  window_start: "2026-01-01T00:00:00Z",
  window_end: "2099-12-13T00:00:00Z",
  window_open: true,
  roe_document: { id: "d1", filename: "roe.pdf" },
  roe_signed_by: "J. Park",
  roe_signed_on: null,
  allow_destructive: false,
} as unknown as Project;

const R1 = scan({ id: "r1", pentest_id: "pt", round: 1, started_at: "2026-11-23T16:30:00Z", finished_at: "2026-11-23T16:31:00Z", created_at: "2026-11-23T16:27:00Z", findings_total: 2, pentest_findings: 3 });
const R2 = scan({ id: "r2", pentest_id: "pt", round: 2, started_at: "2026-11-23T19:17:00Z", finished_at: "2026-11-23T19:21:00Z", created_at: "2026-11-23T19:14:00Z", findings_total: 3, pentest_findings: 3 });
const FULL = scan({ id: "full", findings_total: 14, findings_new: 2 });
const FAILED = scan({
  id: "failed",
  status: "failed",
  intensity: "thorough",
  error: "Signing in again failed 3 times (login answered 429)",
  started_at: "2026-11-24T11:26:00Z",
  finished_at: "2026-11-24T13:05:00Z",
  created_at: "2026-11-24T11:23:00Z",
});
const CANCELLED = scan({ id: "cancelled", status: "cancelled", intensity: "thorough", started_at: "2026-11-24T11:24:00Z", finished_at: "2026-11-24T11:24:30Z", created_at: "2026-11-24T11:21:00Z" });
const OLD = scan({ id: "old", profile: "quick", started_at: "2026-11-19T09:05:00Z", finished_at: "2026-11-19T09:16:00Z", created_at: "2026-11-19T09:02:00Z" });
const WAITING = scan({ id: "waiting", status: "awaiting_approval", started_at: null, finished_at: null, created_at: "2026-11-25T21:30:00Z" });
// Newest first, as the API lists them.
const SCANS = [WAITING, FULL, FAILED, CANCELLED, R2, R1, OLD];

const ROWS = [
  finding({ id: "new1", title: "security.txt missing", status: "open", found_by: ref(FULL), last_seen_by: ref(FULL), severity: "info" }),
  finding({ id: "new2", title: "Weak TLS cipher suites", status: "open", found_by: ref(FULL), last_seen_by: ref(FULL), severity: "low" }),
  finding({ id: "closed", title: "Backup file exposed", status: "closed", found_by: ref(OLD), last_seen_by: ref(OLD), severity: "high", priority: "p1" }),
  finding({ id: "price", title: "Price field accepted from hidden input", status: "reopened", found_by: ref(R2), last_seen_by: ref(FULL), severity: "high", priority: "p1", endpoint: "/cart/add", param: "price", cwe: "CWE-472" }),
  finding({ id: "sqli", title: "SQL injection in product search", status: "confirmed", found_by: ref(R2), last_seen_by: ref(R2), latest_run: "not_checked", severity: "critical", priority: "p1", endpoint: "/search?q=", param: "q", cwe: "CWE-89" }),
  finding({ id: "idor", title: "Another customer's order readable by ID", status: "fix_claimed", found_by: ref(R2), last_seen_by: ref(R2), latest_run: "not_checked", severity: "high", priority: "p1" }),
  finding({ id: "host", title: "Host header changes password-reset link", status: "open", found_by: ref(R2), last_seen_by: ref(R2), latest_run: "no_longer_observed", severity: "high", priority: "p1" }),
  finding({ id: "xss", title: "Stored XSS in product review", status: "in_progress", found_by: ref(R1), last_seen_by: ref(FULL), severity: "high", priority: "p1", assignee_name: "Sam Developer" }),
  finding({ id: "cookie", title: "Session cookie without Secure flag", status: "assigned", found_by: ref(OLD), last_seen_by: ref(FULL), priority: "p2", assignee_name: "Sam Developer" }),
];

const PENTEST = {
  id: "pt",
  target_id: "t1",
  status: "open",
  note: "",
  started_by_name: "Dana Lead",
  closed_by_name: "",
  created_at: null,
  closed_at: null,
  rounds: [
    { scan_id: "r1", round: 1, status: "completed", families: [], started_at: R1.started_at, finished_at: R1.finished_at, created_at: R1.created_at },
    { scan_id: "r2", round: 2, status: "completed", families: [], started_at: R2.started_at, finished_at: R2.finished_at, created_at: R2.created_at },
  ],
  families: [{ key: "enumeration", title: "Directories and sensitive files", suggested: true, available: true, done: false }],
  next_round: 3,
  blocked: "",
  proposal: null,
} as unknown as Pentest;

const COVERAGE = {
  target_id: "t1",
  applies: true,
  frameworks: { wstg: "OWASP Web Security Testing Guide v4.2" },
  summary: { finding: 23, incomplete: 0, not_tested: 21, person: 39, partly: 10, by_hand: 1, tested: 3, not_applicable: 0, total: 97 },
  items: [],
} as unknown as MethodologyMatrix;

function Where() {
  const at = useLocation();
  return <div data-testid="where">{at.pathname + at.search}</div>;
}

/** A lead: runs scans, verifies targets and triages findings. */
const LEAD = [
  "targets:read",
  "targets:manage",
  "targets:verify",
  "scans:run",
  "findings:read",
  "findings:triage",
  "projects:read",
];

function serve(
  target: TargetRow = WEB,
  over: (path: string) => unknown = () => undefined,
  { permissions = LEAD, user = null }: { permissions?: string[]; user?: Me | null } = {},
) {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const calls = stubApi((method, path) => {
    if (method !== "GET") return undefined;
    const custom = over(path);
    if (custom !== undefined) return custom;
    if (path === "/targets/t1") return target;
    if (path === "/targets/t1/findings") return ROWS;
    if (path === "/targets/t1/scans") return SCANS;
    if (path === "/targets/t1/pentests") return [PENTEST];
    if (path === "/targets/t1/methodology") return COVERAGE;
    if (path === "/projects/p1") return PROJECT;
    if (path.startsWith("/scans/")) return SCANS.find((s) => path === `/scans/${s.id}`);
    return undefined;
  });
  renderApp(
    <>
      <Where />
      <Routes>
        <Route path="/projects/:projectId/targets/:targetId" element={<TargetPage />} />
      </Routes>
    </>,
    { permissions, user, url: "/projects/p1/targets/t1" },
  );
  return calls;
}

const section = (name: string) => within(screen.getByRole("heading", { name }).closest("section, article")!);

describe("a target's overview", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says how much is open, what the latest scan changed, and what waits on someone", async () => {
    serve();
    const risk = within(await screen.findByRole("region", { name: "Risk now" }));
    expect(await risk.findByText("8")).toBeInTheDocument();
    expect(risk.getByText("open findings")).toBeInTheDocument();
    const bySeverity = risk.getByRole("list", { name: "Open findings by severity" });
    expect(within(bySeverity).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "1 critical",
      "4 high",
      "1 medium",
      "1 low",
      "1 info",
    ]);
    expect(risk.getByText("Since the previous full scan")).toBeInTheDocument();
    const link = (text: RegExp) => risk.getByRole("link", { name: text });
    expect(link(/^2 new$/)).toHaveAttribute("href", "/projects/p1/targets/t1?tab=findings");
    expect(link(/^1 reopened$/)).toBeInTheDocument();
    expect(link(/^1 no longer seen: confirm and close$/)).toBeInTheDocument();
    // Open and reopened ones wait for triage; the claimed fix, for a retest.
    expect(link(/^4 to triage$/)).toBeInTheDocument();
    expect(link(/^1 fix to retest$/)).toBeInTheDocument();
    expect(link(/^2 assigned to Sam Developer$/)).toBeInTheDocument();
  });

  it("shows the latest full scan beside the pentest, and how the open ones add up", async () => {
    serve();
    const latest = within((await screen.findByRole("heading", { name: "Latest full scan" })).closest("article")!);
    expect(latest.getByText(/^Full · Active · /)).toBeInTheDocument();
    // A count is said with its noun: the number is bold, the words beside it.
    expect(latest.getByText("reported")).toHaveTextContent(/^14 reported$/);
    expect(latest.getByText("new")).toHaveTextContent(/^2 new$/);
    expect(latest.getByText("no longer seen")).toHaveTextContent(/^1 no longer seen$/);

    const pentest = section("Pentest");
    expect(pentest.getByText(/^2 rounds · /)).toBeInTheDocument();
    expect(pentest.getByText("found across rounds")).toHaveTextContent(/^3 found across rounds$/);
    expect(pentest.getByText(/not re-tested by the .* scan/)).toHaveTextContent(/^2 not re-tested by the .* scan$/);
    expect(pentest.getByRole("link", { name: "Plan round 3" })).toHaveAttribute("href", "/projects/p1/targets/t1?tab=runs");
    expect(pentest.getByRole("link", { name: "Open pentest" })).toHaveAttribute("href", "/projects/p1/targets/t1?tab=runs");

    await userEvent.click(screen.getByRole("button", { name: /How the 8 open add up/ }));
    const tip = within(screen.getByRole("dialog", { name: "How the 8 open add up" }));
    expect(tip.getByText(/reported by the latest run/)).toHaveTextContent(/^5 reported by the latest run/);
    expect(tip.getByText(/it did not re-test/)).toHaveTextContent(/^2 it did not re-test/);
    expect(tip.getByText(/it no longer saw/)).toHaveTextContent(/^1 it no longer saw/);
  });

  it("lists the five most urgent open findings, with the run that found each and where it stands", async () => {
    serve();
    const urgent = within((await screen.findByRole("heading", { name: "Open findings, most urgent first" })).closest("section")!);
    expect(await urgent.findByRole("link", { name: "All 8 open" })).toHaveAttribute("href", "/projects/p1/targets/t1?tab=findings");
    const rows = urgent.getAllByRole("row").slice(1);
    expect(rows.map((r) => within(r).getAllByRole("link")[0]!.textContent)).toEqual([
      "SQL injection in product search",
      "Price field accepted from hidden input",
      "Another customer's order readable by ID",
      "Host header changes password-reset link",
      "Stored XSS in product review",
    ]);
    const [sqli, price, idor, host, xss] = rows.map((r) => within(r));
    expect(sqli!.getByRole("link", { name: "SQL injection in product search" })).toHaveAttribute("href", "/findings/sqli");
    const priority = within(within(rows[0]!).getAllByRole("cell")[0]!);
    expect(priority.getByText("P1")).toBeInTheDocument();
    expect(priority.getByText("critical")).toBeInTheDocument();
    expect(sqli!.getByText("/search?q= · CWE-89")).toBeInTheDocument();
    expect(sqli!.getByText("Pentest round 2")).toBeInTheDocument();
    expect(sqli!.getByText("Not re-tested since")).toBeInTheDocument();
    expect(price!.getByText("/cart/add · price · CWE-472")).toBeInTheDocument();
    expect(price!.getByText(/^Seen again /)).toBeInTheDocument();
    expect(price!.getByText("Reopened")).toBeInTheDocument();
    expect(idor!.getByRole("link", { name: "Retest" })).toHaveAttribute("href", "/findings/idor");
    expect(host!.getByText(/^No longer seen /)).toBeInTheDocument();
    expect(host!.getByRole("link", { name: "Confirm fixed" })).toBeInTheDocument();
    expect(xss!.getByText("In progress · Sam Developer")).toBeInTheDocument();
    expect(xss!.getByText("Pentest round 1")).toBeInTheDocument();
  });

  it("lists the latest four runs, a failed one with its reason, and opens a run", async () => {
    serve();
    const runs = within((await screen.findByRole("heading", { name: "Recent runs" })).closest("section")!);
    expect(await runs.findByRole("link", { name: "All 7 runs" })).toHaveAttribute("href", "/projects/p1/targets/t1?tab=runs");
    const items = runs.getAllByRole("listitem");
    expect(items).toHaveLength(4);
    expect(within(items[0]!).getByText("Awaiting approval")).toBeInTheDocument();
    expect(within(items[0]!).getByText("Nothing sent yet")).toBeInTheDocument();
    expect(within(items[1]!).getByText("Full · Active · 14 findings")).toBeInTheDocument();
    expect(within(items[2]!).getByText("Signing in again failed 3 times (login answered 429)")).toBeInTheDocument();
    expect(within(items[2]!).getByRole("button", { name: "Why it failed" })).toBeInTheDocument();
    expect(within(items[3]!).getByText("Stopped after 30 s")).toBeInTheDocument();

    // The waiting plan opens as the plan review, summary first.
    await userEvent.click(within(items[0]!).getByRole("button", { name: "Review plan" }));
    expect(await screen.findByRole("dialog", { name: "Review scan plan" })).toBeInTheDocument();
  });

  it("puts what to do next beside the results, with the authorization and the coverage", async () => {
    serve();
    const next = within((await screen.findByRole("heading", { name: "Next steps" })).closest("section")!);
    expect(await next.findByText("Approve the waiting plan")).toBeInTheDocument();
    expect(next.getByText("Retest 1 claimed fix")).toBeInTheDocument();
    expect(next.getByText("Another customer's order readable by ID")).toBeInTheDocument();
    expect(await next.findByText("Plan pentest round 3")).toBeInTheDocument();
    expect(next.getByText("Not run yet: Directories and sensitive files")).toBeInTheDocument();
    expect(next.getByRole("link", { name: "Plan round" })).toHaveAttribute("href", "/projects/p1/targets/t1?tab=runs");

    const auth = within(screen.getByRole("heading", { name: "Authorization" }).closest("section")!);
    expect(auth.getByText("Ownership").nextElementSibling).toHaveTextContent(/^Verified · signed letter · /);
    expect(await auth.findByText("On file · no signing date")).toBeInTheDocument();
    expect(auth.getByText("Window").nextElementSibling).toHaveTextContent(/^Open until /);
    expect(auth.getByText("Allowed").nextElementSibling).toHaveTextContent("Non-destructive");
    expect(auth.getByRole("link", { name: "Change in Settings" })).toHaveAttribute("href", "/projects/p1/targets/t1?tab=settings");

    const coverage = within((await screen.findByRole("heading", { name: "Test coverage" })).closest("section")!);
    expect(coverage.getByText("OWASP Web Security Testing Guide v4.2: 4 of 97 cases tested, 23 with findings")).toBeInTheDocument();
    await userEvent.click(coverage.getByRole("link", { name: "Open coverage" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1/targets/t1?tab=coverage");
    expect(screen.getByRole("tab", { name: "Coverage" })).toHaveAttribute("aria-selected", "true");
  });

  it("gives a developer the fixes assigned to them, and nothing they may not do", async () => {
    const mine = ROWS.map((f) => (f.assignee_name ? { ...f, assignee_id: "dev1" } : f));
    serve(WEB, (path) => (path === "/targets/t1/findings" ? mine : undefined), {
      permissions: ["targets:read", "findings:read", "projects:read"],
      user: { id: "dev1" } as Me,
    });
    const next = within((await screen.findByRole("heading", { name: "Next steps" })).closest("section")!);
    expect(await next.findByText("Fix 2 findings assigned to you")).toBeInTheDocument();
    expect(next.getByText("Stored XSS in product review, and 1 more")).toBeInTheDocument();
    expect(next.getByRole("link", { name: "Open the findings" })).toHaveAttribute("href", "/projects/p1/targets/t1?tab=findings");
    for (const theirs of ["Approve the waiting plan", "Retest 1 claimed fix", "Plan pentest round 3"]) {
      expect(next.queryByText(theirs)).not.toBeInTheDocument();
    }
    expect(screen.queryByRole("button", { name: /New scan/ })).not.toBeInTheDocument();
    // Nothing offered that would be refused: no retest, no plan to review.
    const urgent = within(screen.getByRole("heading", { name: "Open findings, most urgent first" }).closest("section")!);
    expect(await urgent.findByText("Fix claimed")).toBeInTheDocument();
    expect(urgent.queryByRole("link", { name: "Retest" })).not.toBeInTheDocument();
    const runs = within(screen.getByRole("heading", { name: "Recent runs" }).closest("section")!);
    expect(within(runs.getAllByRole("listitem")[0]!).getByRole("button", { name: "Open" })).toBeInTheDocument();
  });

  it("counts the open findings and the runs on their tabs", async () => {
    serve();
    expect(await screen.findByRole("tab", { name: "Findings, 8 open" })).toBeInTheDocument();
    expect(await screen.findByRole("tab", { name: "Runs, 7" })).toBeInTheDocument();
  });
});

describe("a target that cannot be scanned yet", () => {
  afterEach(() => vi.unstubAllGlobals());

  const UNVERIFIED = {
    ...WEB,
    status: "draft",
    verification_status: "unverified",
    verification_method: null,
    verified_at: null,
    actionable: false,
    gate_reasons: ["Ownership is not verified"],
  } as unknown as TargetRow;

  it("says so in one state, asks for the verification first, and offers no scan", async () => {
    serve(UNVERIFIED, (path) => (/\/(findings|scans|pentests)$/.test(path) ? [] : undefined));
    expect(await screen.findByText("Needs verification")).toBeInTheDocument();
    expect(screen.getByTitle("Ownership is not verified")).toHaveTextContent("Needs verification");
    expect(screen.queryByRole("button", { name: /New scan/ })).not.toBeInTheDocument();

    const next = within(screen.getByRole("heading", { name: "Next steps" }).closest("section")!);
    expect(next.getByText("Verify ownership")).toBeInTheDocument();
    expect(next.getByRole("link", { name: "Verify in Settings" })).toHaveAttribute(
      "href",
      "/projects/p1/targets/t1?tab=settings",
    );
    const auth = within(screen.getByRole("heading", { name: "Authorization" }).closest("section")!);
    expect(auth.getByText("Ownership").nextElementSibling).toHaveTextContent("Unverified");

    // Nothing open, nothing run: said in words, not left blank.
    expect(await screen.findByText("No scan has finished yet.", { selector: "article p" })).toBeInTheDocument();
    expect(screen.getByText("No finding is open.")).toBeInTheDocument();
    expect(screen.getByText("Nothing has run yet.")).toBeInTheDocument();
  });
});
