/* A target's Overview, results first: what is open beside the newest run of
   any kind and what it changed; whether it can be tested now, line by line,
   with who can lift what is missing; the most urgent findings, the latest
   runs (each a page of its own) — and beside them what to do next and its
   coverage. */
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
        <Route path="/targets/:targetId" element={<TargetPage />} />
      </Routes>
    </>,
    { permissions, user, url: "/targets/t1" },
  );
  return calls;
}

const region = async (name: string) => within(await screen.findByRole("region", { name }));
/** The lines of "Can it be tested now?", as read. */
const testLines = async () =>
  within(await screen.findByRole("list", { name: "What testing needs" }))
    .getAllByRole("listitem")
    .map((li) => li.textContent);

describe("a target's overview", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says how much is open, and what waits on someone", async () => {
    serve();
    const risk = await region("Risk now");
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
    const link = (text: RegExp) => risk.getByRole("link", { name: text });
    // Open and reopened ones wait for triage; the claimed fix, for a retest.
    expect(link(/^4 to triage$/)).toHaveAttribute("href", "/targets/t1?tab=findings");
    expect(link(/^1 fix to retest$/)).toBeInTheDocument();
    expect(link(/^2 assigned to Sam Developer$/)).toBeInTheDocument();

    await userEvent.click(risk.getByRole("button", { name: /How the 8 open add up/ }));
    const tip = within(screen.getByRole("dialog", { name: "How the 8 open add up" }));
    expect(tip.getByText(/reported by the latest run/)).toHaveTextContent(/^5 reported by the latest run/);
    expect(tip.getByText(/it did not re-test/)).toHaveTextContent(/^2 it did not re-test/);
    expect(tip.getByText(/it no longer saw/)).toHaveTextContent(/^1 it no longer saw/);
  });

  it("shows the newest run of any kind beside it, what it changed, and the plan after it", async () => {
    serve();
    const latest = await region("Latest run");
    // The full scan of 24 Nov is newer than the pentest's rounds of 23 Nov.
    expect(await latest.findByRole("link", { name: /^Full scan · 24 Nov/ })).toHaveAttribute("href", "/scans/full");
    const changed = within(latest.getByRole("list", { name: "What it changed" }));
    expect(changed.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "14 findings",
      "2 new",
      "0 reopened",
      "1 no longer seen",
    ]);
    expect(changed.getByRole("link", { name: "2 new" })).toHaveAttribute("href", "/targets/t1?tab=findings");
    // Nothing behind a zero.
    expect(changed.queryByRole("link", { name: "0 reopened" })).not.toBeInTheDocument();
    // The plan asked after it waits for approval: reviewed on its own page.
    expect(latest.getByText("Full scan: Awaiting approval")).toBeInTheDocument();
    expect(latest.getByRole("link", { name: "Review plan" })).toHaveAttribute("href", "/scans/waiting");
    expect(latest.getByRole("link", { name: "All 7 runs" })).toHaveAttribute("href", "/targets/t1?tab=runs");
    // A full scan finished: no line asking for one.
    expect(screen.queryByText("No full scan of this target yet.")).not.toBeInTheDocument();
  });

  it("counts a pentest's round as a run, and asks for a full scan in one quiet line", async () => {
    serve(WEB, (path) => (path === "/targets/t1/scans" ? [R2, R1] : undefined));
    const latest = await region("Latest run");
    expect(await latest.findByRole("link", { name: /^Pentest round 2 · 23 Nov/ })).toHaveAttribute("href", "/scans/r2");
    expect(screen.queryByText("No scan has finished yet.")).not.toBeInTheDocument();
    expect(await screen.findByText("No full scan of this target yet.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Plan a full scan" })).toHaveAttribute("href", "/scans?new=1&target=t1");
    await userEvent.click(screen.getByRole("button", { name: "About a full scan" }));
    expect(
      within(screen.getByRole("dialog", { name: "About a full scan" })).getByText(/Pentest rounds test what they plan/),
    ).toBeInTheDocument();
  });

  it("answers whether it can be tested now, line by line", async () => {
    serve();
    const card = await region("Can it be tested now?");
    expect(await card.findByText("Yes, any scan the RoE allows")).toBeInTheDocument();
    expect(await testLines()).toEqual([
      "Ownership verified by signed letter · 14 Nov",
      "Rules of Engagement on file, by J. Park",
      "Window open until 13 Dec 2099, 00:00",
      "Project allows non-destructive tests only",
      "Marked ready",
    ]);
    // In place of the Authorization card.
    expect(screen.queryByRole("heading", { name: "Authorization" })).not.toBeInTheDocument();
  });

  it("lists the five most urgent open findings, with the run that found each and where it stands", async () => {
    serve();
    const urgent = within((await screen.findByRole("heading", { name: "Open findings, most urgent first" })).closest("section")!);
    expect(await urgent.findByRole("link", { name: "All 8 open" })).toHaveAttribute("href", "/targets/t1?tab=findings");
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

  it("lists the latest four runs, a failed one with its reason, each a page of its own", async () => {
    serve();
    const runs = within((await screen.findByRole("heading", { name: "Recent runs" })).closest("section")!);
    expect(await runs.findByRole("link", { name: "All 7 runs" })).toHaveAttribute("href", "/targets/t1?tab=runs");
    const items = runs.getAllByRole("listitem");
    expect(items).toHaveLength(4);
    expect(within(items[0]!).getByText("Awaiting approval")).toBeInTheDocument();
    expect(within(items[0]!).getByText("Nothing sent yet")).toBeInTheDocument();
    expect(within(items[0]!).getByRole("link", { name: "Review plan" })).toHaveAttribute("href", "/scans/waiting");
    expect(within(items[1]!).getByText("Full · Active · 14 findings")).toBeInTheDocument();
    expect(within(items[2]!).getByText("Signing in again failed 3 times (login answered 429)")).toBeInTheDocument();
    expect(within(items[2]!).getByRole("link", { name: "Why it failed" })).toHaveAttribute("href", "/scans/failed");
    expect(within(items[3]!).getByText("Stopped after 30 s")).toBeInTheDocument();
  });

  it("puts what to do next beside the results, with the coverage", async () => {
    serve();
    const next = within((await screen.findByRole("heading", { name: "Next steps" })).closest("section")!);
    expect(await next.findByText("Review the waiting plan")).toBeInTheDocument();
    expect(next.getByRole("link", { name: "Review plan" })).toHaveAttribute("href", "/scans/waiting");
    expect(next.getByText("Retest 1 claimed fix")).toBeInTheDocument();
    expect(next.getByText("Another customer's order readable by ID")).toBeInTheDocument();
    expect(await next.findByText("Plan pentest round 3")).toBeInTheDocument();
    expect(next.getByText("Not run yet: Directories and sensitive files")).toBeInTheDocument();
    expect(next.getByRole("link", { name: "Plan round" })).toHaveAttribute("href", "/targets/t1?tab=runs");

    const coverage = within((await screen.findByRole("heading", { name: "Test coverage" })).closest("section")!);
    expect(coverage.getByText("OWASP Web Security Testing Guide v4.2: 4 of 97 cases tested, 23 with findings")).toBeInTheDocument();
    await userEvent.click(coverage.getByRole("link", { name: "Open coverage" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=coverage");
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
    expect(next.getByRole("link", { name: "Open the findings" })).toHaveAttribute("href", "/targets/t1?tab=findings");
    for (const theirs of ["Review the waiting plan", "Retest 1 claimed fix", "Plan pentest round 3"]) {
      expect(next.queryByText(theirs)).not.toBeInTheDocument();
    }
    expect(screen.queryByRole("button", { name: /New scan/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Plan a full scan" })).not.toBeInTheDocument();
    // Nothing offered that would be refused: no retest, no plan to review.
    const urgent = within(screen.getByRole("heading", { name: "Open findings, most urgent first" }).closest("section")!);
    expect(await urgent.findByText("Fix claimed")).toBeInTheDocument();
    expect(urgent.queryByRole("link", { name: "Retest" })).not.toBeInTheDocument();
    const runs = within(screen.getByRole("heading", { name: "Recent runs" }).closest("section")!);
    expect(within(runs.getAllByRole("listitem")[0]!).getByRole("link", { name: "Open" })).toBeInTheDocument();
  });

  it("shows no Next steps when nothing waits on the reader", async () => {
    serve(WEB, (path) => (/\/(findings|scans|pentests)$/.test(path) ? [] : undefined), {
      permissions: ["targets:read", "findings:read", "projects:read"],
    });
    await screen.findByRole("heading", { name: "Can it be tested now?" });
    expect(screen.queryByRole("heading", { name: "Next steps" })).not.toBeInTheDocument();
    expect(screen.queryByText("Nothing waits on you here.")).not.toBeInTheDocument();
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

  it("says so in one state, lists what is missing with who lifts it, and offers no scan", async () => {
    serve(UNVERIFIED, (path) => (/\/(findings|scans|pentests)$/.test(path) ? [] : undefined));
    expect(await screen.findByRole("button", { name: /^Needs verification/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /New scan/ })).not.toBeInTheDocument();

    const card = await region("Can it be tested now?");
    expect(await card.findByText("Not yet: 2 things are missing")).toBeInTheDocument();
    expect(await testLines()).toEqual([
      "Ownership not verified yet · a Lead or Admin verifies itVerify",
      "Rules of Engagement on file, by J. Park",
      "Window open until 13 Dec 2099, 00:00",
      "Project allows non-destructive tests only",
      "Marked ready not yet · once it is verified, a Lead or Admin marks it ready",
    ]);
    expect(card.getByRole("link", { name: "Verify" })).toHaveAttribute("href", "/targets/t1?tab=settings");

    // Nothing open, nothing run: said in words, not left blank.
    expect(screen.getByText("Nothing has finished yet.")).toBeInTheDocument();
    expect(screen.getByText("No finding is open.")).toBeInTheDocument();
    expect(screen.getByText("Nothing has run yet.")).toBeInTheDocument();
    expect(screen.getByText("No full scan of this target yet.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Plan a full scan" })).not.toBeInTheDocument();
  });

  it("says who reviews a letter in review, and lets someone else approve it", async () => {
    const letter = {
      ...UNVERIFIED,
      verification_status: "pending_review",
      letter_uploaded_by_name: "Priya Raman",
      can_approve_letter: false,
    } as unknown as TargetRow;
    serve(letter, (path) => (/\/(findings|scans|pentests)$/.test(path) ? [] : undefined));
    expect(await screen.findByRole("button", { name: /^Letter in review/ })).toBeInTheDocument();
    expect((await testLines())[0]).toBe(
      "Ownership letter in review · uploaded by Priya Raman · a second Lead or Admin approves it",
    );
    const card = await region("Can it be tested now?");
    expect(card.queryByRole("link", { name: "Review the letter" })).not.toBeInTheDocument();
  });

  it("says what a range's Rules of Engagement must cover, and who records it", async () => {
    const range = {
      ...WEB,
      type: "network_range",
      label: "Depot office network",
      base_url: "10.40.12.0/24",
      hostname: "10.40.12.0/24",
      actionable: false,
      roe_needs: ["port_scans", "private_addresses"],
      roe_gaps: ["port_scans", "private_addresses"],
      gate_reasons: [
        "The Rules of Engagement do not cover port scans, and scanning a range is one",
        "The Rules of Engagement do not cover private addresses, and this target has one",
      ],
    } as unknown as TargetRow;
    serve(range, (path) => (/\/(findings|scans)$/.test(path) ? [] : undefined), {
      permissions: [...LEAD, "projects:manage"],
    });
    expect(await screen.findByRole("button", { name: /^Not covered by the RoE/ })).toBeInTheDocument();
    const card = await region("Can it be tested now?");
    expect(await card.findByText("Not yet: 1 thing is missing")).toBeInTheDocument();
    expect(await testLines()).toContain(
      "Rules of Engagement covers no port scans, no private addresses · if the signed RoE does, a Lead or Admin records it on the projectProject settings",
    );
    expect(card.getByRole("link", { name: "Project settings" })).toHaveAttribute("href", "/projects/p1?tab=settings");
  });
});
