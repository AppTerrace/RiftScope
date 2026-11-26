/* A finding's own page: where it is and what showed it first, one next step
   for where it stands, the rest under More, its trace, owner and rating. */
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AuditPage, Finding, FindingRemediation, RunRef } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { FindingPage } from "./FindingPage";

const run = (over: Partial<RunRef> = {}): RunRef => ({
  scan_id: "s2",
  profile: "full",
  intensity: "active",
  pentest_id: "pt1",
  round: 2,
  finished_at: "2026-11-23T19:17:00Z",
  ...over,
});

const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "f1",
  project_id: "p1",
  target_id: "t1",
  fingerprint: "x",
  title: "SQL injection in product search",
  description: "A quote typed into the search box reaches the database query unchanged.",
  severity: "critical",
  confidence: "high",
  cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  cvss_score: 9.8,
  owasp_category: "A03",
  cwe: "CWE-89",
  cve: "",
  endpoint: "/search?q=",
  param: "q",
  evidence: "GET /search?q=shoes%27 HTTP/1.1\nHost: shop.acme-retail.test",
  engine: "baseline",
  status: "confirmed",
  times_seen: 2,
  last_seen_at: "2026-11-24T18:00:00Z",
  triage_note: "",
  created_at: "2026-11-23T19:17:00Z",
  catalog_function_id: null,
  trace: null,
  cvss4_vector: "",
  cvss4_score: 0,
  cvss4_proposed_vector: "",
  severity_confirmed: false,
  priority: "p1",
  assignee: null,
  fix_note: "",
  test_class: "injection_probes",
  is_manual: false,
  last_retest_at: null,
  retest_reproduced: null,
  risk_accepted_until: null,
  risk_accepted_by: null,
  lead: false,
  allowed_transitions: ["assigned", "open", "false_positive", "risk_accepted"],
  target_label: "Shop web",
  target_hostname: "shop.acme-retail.test",
  found_by: run(),
  last_seen_by: run({ scan_id: "s3", pentest_id: null, round: null, finished_at: "2026-11-24T18:00:00Z" }),
  latest_run: "not_checked",
  compliance: [],
  ...over,
});

const ADVICE: FindingRemediation = {
  source: "library",
  source_label: "Resolution library",
  title: "SQL injection",
  summary: "",
  short_term: "Put a WAF rule in front of the q parameter.",
  permanent_fix: "Use parameterised queries for every statement.",
  code_example: "",
  code_language: "",
  stack: "generic",
  target_stack: "generic",
  verify: [],
  references: [],
  action: "",
  engine_advice: "",
};

const STAFF = ["findings:read", "findings:triage", "targets:read"];

/** Serves one finding; a PATCH changes it as asked. Returns the calls and the bodies sent. */
function serve(initial: Finding, { history, refuse = [] }: { history?: AuditPage; refuse?: string[] } = {}) {
  let current = initial;
  const bodies: Record<string, unknown>[] = [];
  const calls = stubApi((method, path, body) => {
    if (refuse.includes(`${method} ${path}`)) return apiError(409, "Target is not actionable; retest refused");
    if (path === "/findings/f1" && method === "GET") return current;
    if (path === "/findings/f1" && method === "PATCH") {
      bodies.push(body as Record<string, unknown>);
      current = { ...current, ...(body as Partial<Finding>) };
      return current;
    }
    if (method === "POST" && path.startsWith("/findings/f1/")) {
      bodies.push(body as Record<string, unknown>);
      return current;
    }
    if (path === "/findings/f1/proof") return { exchanges: [], screenshot: null };
    if (path.startsWith("/findings/f1/remediation")) return ADVICE;
    if (path === "/findings/f1/issue") return { tracker: null, link: null };
    if (path === "/assignees") return [{ id: "u-sam", name: "Sam Developer", email: "sam@acme.test", role: "Developer" }];
    if (path === "/targets/t1") return { id: "t1", auth_kind: "none" };
    if (path.startsWith("/audit?")) return history ?? { items: [], total: 0, limit: 100, offset: 0 };
    return undefined;
  });
  return { calls, bodies };
}

const renderPage = (permissions = STAFF, url = "/findings/f1") =>
  renderApp(
    <Routes>
      <Route path="/findings/:findingId" element={<FindingPage />} />
    </Routes>,
    { permissions, url },
  );

/** The steps under the More menu. */
async function moreActions(): Promise<string[]> {
  await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
  const items = (await screen.findAllByRole("menuitem")).map((i) => i.textContent ?? "");
  await userEvent.keyboard("{Escape}");
  return items;
}

const region = (name: string) => within(screen.getByRole("region", { name }));

describe("FindingPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says where the finding is, then shows what showed it first", async () => {
    serve(finding());
    renderPage();
    expect(await screen.findByRole("heading", { level: 1, name: "SQL injection in product search" })).toBeInTheDocument();
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("· fix now")).toBeInTheDocument();
    expect(screen.getAllByText("Not re-tested")[0]).toBeInTheDocument();
    // Target · request · parameter · CWE · OWASP, the target linked to its page.
    expect(screen.getAllByRole("link", { name: "Shop web" })[0]).toHaveAttribute("href", "/projects/p1/targets/t1");
    expect(screen.getByText(/^parameter/)).toHaveTextContent("parameter q");
    expect(screen.getByText("OWASP A03")).toBeInTheDocument();

    // Details: evidence first, then the fix in short, then where.
    const panels = within(screen.getByRole("tabpanel"))
      .getAllByRole("region")
      .map((r) => r.getAttribute("aria-label"));
    expect(panels).toEqual(["Evidence", "Fix in short", "Where"]);
    expect(region("Evidence").getByText(/GET \/search\?q=shoes%27/)).toBeInTheDocument();
    expect(region("Evidence").getByText("Secrets redacted")).toBeInTheDocument();
    expect(await region("Fix in short").findByText("Put a WAF rule in front of the q parameter.")).toBeInTheDocument();
    expect(region("Where").getByText("Parameter")).toBeInTheDocument();
    // The proof shows no session at all, on a target scanned anonymously.
    expect(await region("Where").findByText("Seen while signed in")).toBeInTheDocument();

    await userEvent.click(region("Fix in short").getByRole("button", { name: "Full fix guidance" }));
    expect(screen.getByRole("tab", { name: "Fix guidance" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByRole("region", { name: "How to fix it" })).toBeInTheDocument();
  });

  it.each([
    ["open", ["confirmed", "false_positive", "risk_accepted"], "Confirm"],
    ["confirmed", ["assigned", "open", "false_positive", "risk_accepted"], "Assign to a developer"],
    ["assigned", ["in_progress", "confirmed", "risk_accepted", "false_positive"], "Start fixing"],
    ["in_progress", ["fix_claimed", "assigned", "risk_accepted"], "Claim fix"],
    ["fix_claimed", ["retest", "in_progress"], "Retest this check"],
    ["reopened", ["assigned", "in_progress", "risk_accepted", "false_positive"], "Assign to a developer"],
  ] as const)("offers one next step for a finding that is %s", async (status, allowed, step) => {
    serve(finding({ status, allowed_transitions: [...allowed] }));
    renderPage([...STAFF, "scans:run"]);
    await screen.findByRole("heading", { level: 1 });
    const primary = screen
      .getAllByRole("button")
      .filter((b) => b.className.includes("bg-accent") && !b.getAttribute("role"));
    expect(primary.map((b) => b.textContent?.trim())).toEqual([step]);
  });

  it("has no next step for a closed finding: reopening it is under More", async () => {
    serve(finding({ status: "closed", allowed_transitions: ["reopened"] }));
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByRole("button", { name: /Confirm|Assign|Start|Claim|Retest/ })).not.toBeInTheDocument();
    expect(await moreActions()).toEqual(["Reopen", "Copy as ticket", "Copy link"]);
  });

  it("confirms an open finding", async () => {
    const { bodies } = serve(finding({ status: "open", allowed_transitions: ["confirmed", "false_positive", "risk_accepted"] }));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(bodies).toEqual([{ status: "confirmed" }]));
  });

  it("assigns a confirmed finding to a developer and moves it to Assigned in one go", async () => {
    const { bodies } = serve(finding());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Assign to a developer" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Assign to a developer" }));
    expect(dialog.getByRole("button", { name: "Assign" })).toBeDisabled();
    await userEvent.click(dialog.getByRole("combobox", { name: "Assignee" }));
    await userEvent.click(await screen.findByRole("option", { name: /Sam Developer/ }));
    await userEvent.click(dialog.getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(bodies).toEqual([{ assignee_id: "u-sam", status: "assigned" }]));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("puts the other steps under More, and accepts a risk with its date", async () => {
    const { calls, bodies } = serve(finding());
    renderPage();
    expect(await moreActions()).toEqual([
      "Back to open",
      "Mark false positive",
      "Accept risk…",
      "Copy as ticket",
      "Copy link",
    ]);
    await userEvent.click(screen.getByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Accept risk…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Accept the risk" }));
    // What accepting it changes, before it is done.
    expect(dialog.getByText("After this day the finding is open again.")).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Accept risk" })).toBeDisabled();
    await userEvent.type(dialog.getByLabelText("Expires"), "2027-01-31");
    await userEvent.type(dialog.getByLabelText("Reason"), "WAF rule in place");
    await userEvent.click(dialog.getByRole("button", { name: "Accept risk" }));
    await waitFor(() => expect(calls).toContain("POST /findings/f1/risk-accept"));
    expect(bodies).toEqual([{ until: "2027-01-31", reason: "WAF rule in place" }]);
  });

  it("re-runs the check where it can, as a second button", async () => {
    const { calls } = serve(finding());
    renderPage([...STAFF, "scans:run"]);
    await userEvent.click(await screen.findByRole("button", { name: /Retest this check/ }));
    await waitFor(() => expect(calls).toContain("POST /findings/f1/retest"));
  });

  it("falls back to a manual retest when the server refuses to re-run the check", async () => {
    const { calls } = serve(finding({ status: "fix_claimed", allowed_transitions: ["retest", "in_progress"] }), {
      refuse: ["POST /findings/f1/retest"],
    });
    renderPage([...STAFF, "scans:run"]);
    await userEvent.click(await screen.findByRole("button", { name: /Retest this check/ }));
    await waitFor(() => expect(calls).toContain("POST /findings/f1/retest"));
    expect(await screen.findByText("The automated retest was refused.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Send to manual retest" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Retest this check/ })).not.toBeInTheDocument();
  });

  it("offers no re-run for a finding written by hand", async () => {
    serve(finding({ is_manual: true, found_by: null, last_seen_by: null }));
    renderPage([...STAFF, "scans:run"]);
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByRole("button", { name: /Retest this check/ })).not.toBeInTheDocument();
    expect(region("Trace").getByText("Recorded by hand")).toBeInTheDocument();
  });

  it("shows where the finding is on its path, or the state it left the path for", async () => {
    serve(finding());
    const { unmount } = renderPage();
    const path = within(await screen.findByRole("list", { name: "Status" }));
    expect(path.getAllByRole("listitem").map((li) => li.textContent?.replace(", done", ""))).toEqual([
      "Open",
      "Confirmed",
      "Assigned",
      "In progress",
      "Fix claimed",
      "Retest",
      "Closed",
    ]);
    expect(path.getByText("Confirmed").closest("li")).toHaveAttribute("aria-current", "step");
    unmount();
    vi.unstubAllGlobals();

    serve(finding({ status: "risk_accepted", risk_accepted_until: "2027-01-31", allowed_transitions: ["open", "reopened"] }));
    renderPage();
    expect(await screen.findByText("Risk accepted")).toBeInTheDocument();
    expect(screen.getByText(/until Jan 31, 2027/)).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Status" })).not.toBeInTheDocument();
  });

  it("traces the finding to the runs that reported it", async () => {
    serve(finding());
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    const trace = region("Trace");
    expect(await trace.findByText("Found by pentest round 2")).toBeInTheDocument();
    // When, and how it was run, under each run.
    expect(trace.getAllByText(/Full · Active/)).toHaveLength(2);
    expect(trace.getByRole("link", { name: "Open the target" })).toHaveAttribute("href", "/projects/p1/targets/t1");
    expect(trace.getByText("Seen again by a full scan")).toBeInTheDocument();
    expect(trace.getByText("Not re-tested by the latest scan")).toBeInTheDocument();
    expect(trace.getByText(/Seen 2 times/)).toBeInTheDocument();
  });

  it("says a CVSS 4.0 rating is missing rather than showing 0.0, and rates it", async () => {
    const { calls, bodies } = serve(finding());
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    const rating = region("Rating");
    expect(await rating.findByText("9.8 Critical")).toBeInTheDocument();
    expect(rating.getByText("Not rated yet")).toBeInTheDocument();
    expect(rating.queryByText(/0\.0/)).not.toBeInTheDocument();
    await userEvent.click(rating.getByRole("button", { name: "Rate" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Rate with CVSS 4.0" }));
    await userEvent.selectOptions(dialog.getByLabelText("Confidentiality (VC)"), "H");
    await userEvent.click(dialog.getByRole("button", { name: "Save rating" }));
    await waitFor(() => expect(calls).toContain("POST /findings/f1/confirm-severity"));
    expect(bodies).toEqual([{ cvss4_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N" }]);
  });

  it("confirms the CVSS 4.0 score the engine proposed", async () => {
    const vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N";
    const { bodies } = serve(finding({ cvss4_vector: vector, cvss4_proposed_vector: vector, cvss4_score: 9.3 }));
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    const rating = region("Rating");
    expect(await rating.findByText("9.3 Critical")).toBeInTheDocument();
    expect(rating.getByText("Proposed")).toBeInTheDocument();
    await userEvent.click(rating.getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(bodies).toEqual([{ cvss4_vector: vector }]));
  });

  it("lets a triager set the priority, and shows it to others", async () => {
    const { bodies } = serve(finding());
    const { unmount } = renderPage();
    await screen.findByRole("heading", { level: 1 });
    const who = region("Who and when");
    await userEvent.click(await who.findByRole("combobox", { name: "Priority" }));
    await userEvent.click(await screen.findByRole("option", { name: "P3 · scheduled" }));
    await waitFor(() => expect(bodies).toEqual([{ priority: "p3" }]));
    unmount();
    vi.unstubAllGlobals();

    serve(finding({ assignee: { id: "u-sam", name: "Sam Developer", email: null, role: null } }));
    renderPage(["findings:read"]);
    const read = within(await screen.findByRole("region", { name: "Who and when" }));
    expect(read.getByText("Sam Developer")).toBeInTheDocument();
    expect(read.getByText("P1 · fix now")).toBeInTheDocument();
    expect(read.queryByRole("combobox")).not.toBeInTheDocument();
    // Nothing to do for a reader, but copying.
    expect(await moreActions()).toEqual(["Copy as ticket", "Copy link"]);
  });

  it("lists who changed what for those who may read the audit log", async () => {
    const { calls } = serve(finding(), {
      history: {
        items: [
          {
            id: 2,
            created_at: "2026-11-24T09:12:00Z",
            actor_email: "riko@acme-review.test",
            action: "finding.update",
            entity_type: "finding",
            entity_id: "f1",
            project_id: "p1",
            target_id: "t1",
            details: { from: "open", to: "confirmed", changed: ["status", "priority"] },
            hash: "h",
          },
        ],
        total: 1,
        limit: 100,
        offset: 0,
      },
    });
    const { unmount } = renderPage([...STAFF, "audit:read"]);
    expect(await screen.findByRole("tab", { name: /History\s*1/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: /History/ }));
    const changes = region("Changes");
    expect(await changes.findByText("Moved from Open to Confirmed")).toBeInTheDocument();
    expect(changes.getByText("Priority changed")).toBeInTheDocument();
    expect(changes.getByText(/riko@acme-review\.test/)).toBeInTheDocument();
    expect(calls.find((c) => c.startsWith("GET /audit?"))).toContain("q=f1");
    unmount();
    vi.unstubAllGlobals();

    // Without the audit log: the facts the finding carries.
    const second = serve(finding());
    renderPage(STAFF, "/findings/f1?tab=history");
    expect(await screen.findByRole("region", { name: "Lifecycle" })).toBeInTheDocument();
    expect(region("Lifecycle").getByText("First found")).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Changes" })).not.toBeInTheDocument();
    expect(second.calls.some((c) => c.startsWith("GET /audit"))).toBe(false);
  });

  it("says when the finding does not exist", async () => {
    stubApi((_method, path) => (path === "/findings/f1" ? apiError(404, "Finding not found") : undefined));
    renderPage();
    expect(await screen.findByText("Finding not found")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to Findings" })).toHaveAttribute("href", "/findings");
  });
});
