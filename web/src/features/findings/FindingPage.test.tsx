/* A finding's own page: where it is and what showed it first, the Triage
   area for those who decide about it, one next step for the person fixing
   it, the rest under More, its trace, owner, rating and history, the AI's
   proposals about it, and the list it was opened from. */
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { Finding, FindingRemediation, FindingRow, Me, RunRef } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { FindingPage } from "./FindingPage";
import type { FindingHistoryEntry } from "./useFindingActions";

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
  cvss_version: "3.1",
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
const LEAD = [...STAFF, "findings:write", "findings:accept_risk", "projects:manage", "scans:run"];
const DEVELOPER = ["findings:read", "findings:fix", "targets:read", "ai:propose"];
const DEV: Me = { id: "u-dev", name: "Tom Lindqvist", role: "Developer" } as Me;
const assignedToDev = { id: "u-dev", name: "Tom Lindqvist", email: null, role: null };

interface Serve {
  history?: FindingHistoryEntry[];
  refuse?: string[];
  /** The list the page is opened from: GET /findings answers with it. */
  list?: FindingRow[];
  proposals?: AiProposal[];
  others?: Finding[];
}

/** Serves one finding; a PATCH changes it as asked. Returns the calls and the bodies sent. */
function serve(initial: Finding, { history = [], refuse = [], list, proposals = [], others = [] }: Serve = {}) {
  let current = initial;
  let rows = list ?? [];
  const bodies: Record<string, unknown>[] = [];
  const calls = stubApi((method, path, body) => {
    if (refuse.includes(`${method} ${path}`)) return apiError(409, "Target is not actionable; retest refused");
    if (path === "/findings/f1" && method === "GET") return current;
    if (path === "/findings/f1" && method === "PATCH") {
      bodies.push(body as Record<string, unknown>);
      current = { ...current, ...(body as Partial<Finding>) };
      // A decision takes it out of To triage.
      rows = rows.filter((r) => r.id !== "f1" || ["open", "reopened"].includes(current.status));
      return current;
    }
    const other = others.find((o) => path === `/findings/${o.id}` && method === "GET");
    if (other) return other;
    if (method === "POST" && path.startsWith("/findings/f1/")) {
      bodies.push(body as Record<string, unknown>);
      if (path.endsWith("/false-positive-rule")) return { finding: current, rule: { id: "r1" }, also_marked: 2 };
      return current;
    }
    if (method === "POST" && path.startsWith("/ai/proposals")) {
      bodies.push({ path, ...(body as object) });
      return { ...proposals[0], ...(body as object), id: "p-new", title: "Proposal" };
    }
    if (path.startsWith("/ai/proposals?")) return proposals;
    if (path === "/findings/f1/proof") return { exchanges: [], screenshot: null };
    if (path.startsWith("/findings/f1/remediation")) return ADVICE;
    if (path === "/findings/f1/issue") return { tracker: null, link: null };
    if (path === "/findings/f1/history") return history;
    if (path === "/findings/f1/attachments") return [];
    // Asked for the finding's project: those who can open it.
    if (path.startsWith("/assignees?project_id=")) return [{ id: "u-sam", name: "Sam Developer", email: "sam@acme.test", role: "Developer" }];
    if (path === "/targets/t1") return { id: "t1", auth_kind: "none" };
    if (path.startsWith("/findings?")) {
      const p = new URLSearchParams(path.split("?")[1]);
      const offset = Number(p.get("offset") ?? 0);
      const page = rows.slice(offset, offset + Number(p.get("limit") ?? 200));
      return new Response(JSON.stringify(page), {
        headers: { "content-type": "application/json", "X-Total-Count": String(rows.length) },
      });
    }
    return undefined;
  });
  return { calls, bodies };
}

function Where() {
  const { pathname, search } = useLocation();
  return <output data-testid="where">{pathname + search}</output>;
}

const renderPage = (permissions = STAFF, url = "/findings/f1", user: Me | null = null) =>
  renderApp(
    <>
      <Routes>
        <Route path="/findings/:findingId" element={<FindingPage />} />
      </Routes>
      <Where />
    </>,
    { permissions, url, user },
  );

/** The steps under the More menu. */
async function moreActions(): Promise<string[]> {
  await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
  const items = (await screen.findAllByRole("menuitem")).map((i) => i.textContent ?? "");
  await userEvent.keyboard("{Escape}");
  return items;
}

const region = (name: string) => within(screen.getByRole("region", { name }));
/** The page's primary buttons (the accent ones), wherever they are. */
const primaries = () =>
  screen
    .getAllByRole("button")
    .filter((b) => b.className.includes("bg-accent") && !b.getAttribute("role"))
    .map((b) => b.textContent?.trim());
const lastToast = () => toastStore.getSnapshot().at(-1);

describe("FindingPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says where the finding is, then shows what showed it first", async () => {
    serve(finding());
    renderPage();
    expect(await screen.findByRole("heading", { level: 1, name: "SQL injection in product search" })).toBeInTheDocument();
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("· fix now")).toBeInTheDocument();
    expect(screen.getAllByText("Not checked by latest run")[0]).toBeInTheDocument();
    // Target · request · parameter · CWE · OWASP, the target linked to its page.
    expect(screen.getAllByRole("link", { name: "Shop web" })[0]).toHaveAttribute("href", "/targets/t1");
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

  it("names the finding's category of both editions of the Top 10, and of the API list on an API", async () => {
    serve(finding({ owasp_category: "A03:2021", owasp_2021: "A03:2021", owasp_2025: "A05:2025", owasp_api: "" }));
    renderPage();
    expect(await screen.findByText("OWASP A03:2021 / A05:2025")).toBeInTheDocument();
  });

  it("shows the team's note first on Details", async () => {
    serve(finding({ triage_note: "Reproduced by hand: q=1%27 returns a MySQL error." }));
    renderPage(["findings:read"]);
    await screen.findByRole("heading", { level: 1 });
    const panels = within(screen.getByRole("tabpanel"))
      .getAllByRole("region")
      .map((r) => r.getAttribute("aria-label"));
    expect(panels[0]).toBe("Note");
    expect(region("Note").getByText(/returns a MySQL error/)).toBeInTheDocument();
  });

  it.each([
    ["open", ["confirmed", "false_positive", "risk_accepted"], ["Confirm"]],
    ["confirmed", ["assigned", "open", "false_positive", "risk_accepted"], ["Assign…"]],
    ["reopened", ["assigned", "in_progress", "risk_accepted", "false_positive"], ["Assign…"]],
  ] as const)("gathers the triage decisions of a finding that is %s in its Triage area", async (status, allowed, main) => {
    serve(finding({ status, allowed_transitions: [...allowed] }));
    renderPage(LEAD);
    const triage = within(await screen.findByRole("region", { name: "Triage" }));
    expect(primaries()).toEqual(main);
    expect(triage.getByRole("button", { name: "Mark false positive…" })).toBeInTheDocument();
    expect(triage.getByRole("button", { name: /Assign…/ })).toBeInTheDocument();
    // Not offered twice: More keeps what the Triage area does not.
    const more = await moreActions();
    expect(more).not.toContain("Confirm");
    expect(more).not.toContain("Mark false positive…");
  });

  it.each([
    ["assigned", ["in_progress", "confirmed", "risk_accepted", "false_positive"], []],
    ["in_progress", ["fix_claimed", "assigned", "risk_accepted"], []],
    ["fix_claimed", ["retest", "in_progress"], ["Retest this check"]],
  ] as const)("leaves a finding that is %s to the person fixing it, but for a retest", async (status, allowed, main) => {
    serve(finding({ status, allowed_transitions: [...allowed], assignee: { id: "u-sam", name: "Sam", email: null, role: null } }));
    renderPage(LEAD);
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByRole("region", { name: "Triage" })).not.toBeInTheDocument();
    expect(primaries()).toEqual(main);
  });

  it("confirms with the note, and moves on to the next finding of the list", async () => {
    const rows = [
      { id: "f1", title: "SQL injection in product search" },
      { id: "f2", title: "Login accepts default credentials" },
      { id: "f3", title: "Session cookie without Secure" },
    ] as FindingRow[];
    const f2 = finding({ id: "f2", title: "Login accepts default credentials", status: "open", allowed_transitions: ["confirmed"] });
    const { bodies } = serve(finding({ status: "open", allowed_transitions: ["confirmed", "false_positive", "risk_accepted"] }), {
      list: rows,
      others: [f2],
    });
    renderPage(STAFF, `/findings/f1?${new URLSearchParams({ from: "view=triage", at: "0" })}`);
    const pager = within(await screen.findByRole("navigation", { name: "Findings in this list" }));
    expect(pager.getByText(/1 of 3 in/)).toBeInTheDocument();
    expect(pager.getByRole("link", { name: "To triage" })).toHaveAttribute("href", "/findings?view=triage");
    expect(pager.getByRole("button", { name: "Previous finding" })).toBeDisabled();

    await userEvent.type(screen.getByLabelText("Note for the team"), "Reproduced by hand");
    await userEvent.click(within(screen.getByRole("region", { name: "Triage" })).getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(bodies).toEqual([{ status: "confirmed", triage_note: "Reproduced by hand" }]));
    // On to the next one: confirmed, the first has left To triage.
    expect(
      await screen.findByRole("heading", { level: 1, name: "Login accepts default credentials" }, { timeout: 4000 }),
    ).toBeInTheDocument();
    expect(screen.getByTestId("where")).toHaveTextContent("/findings/f2?from=view%3Dtriage&at=1");
    expect(await screen.findByText(/1 of 2 in/, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(lastToast()?.title).toBe("Confirmed");
  }, 15_000);

  it("walks the list with Next, Previous, J and K", async () => {
    const rows = [
      { id: "f0", title: "First" },
      { id: "f1", title: "SQL injection in product search" },
      { id: "f2", title: "Third" },
    ] as FindingRow[];
    serve(finding(), {
      list: rows,
      others: [finding({ id: "f0", title: "First" }), finding({ id: "f2", title: "Third" })],
    });
    renderPage(STAFF, `/findings/f1?${new URLSearchParams({ from: "view=open&sev=critical", at: "1" })}`);
    const pager = within(await screen.findByRole("navigation", { name: "Findings in this list" }));
    expect(await pager.findByText(/2 of 3 in/)).toBeInTheDocument();
    expect(pager.getByRole("link", { name: "Next finding" })).toHaveAttribute(
      "href",
      `/findings/f2?${new URLSearchParams({ from: "view=open&sev=critical", at: "2" })}`,
    );
    await userEvent.keyboard("j");
    expect(await screen.findByRole("heading", { level: 1, name: "Third" })).toBeInTheDocument();
    await userEvent.keyboard("k");
    expect(await screen.findByRole("heading", { level: 1, name: "SQL injection in product search" })).toBeInTheDocument();
    await userEvent.keyboard("k");
    expect(await screen.findByRole("heading", { level: 1, name: "First" })).toBeInTheDocument();
  });

  it("has no pager for a finding not opened from a list", async () => {
    serve(finding());
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByRole("navigation", { name: "Findings in this list" })).not.toBeInTheDocument();
  });

  it("marks a false positive with its reason, for this finding alone", async () => {
    const { bodies, calls } = serve(finding({ status: "open", allowed_transitions: ["confirmed", "false_positive"] }));
    renderPage(STAFF);
    await userEvent.click(await screen.findByRole("button", { name: "Mark false positive…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Mark false positive" }));
    expect(dialog.getByRole("button", { name: "Mark false positive" })).toBeDisabled();
    expect(dialog.getByRole("radio", { name: "Only this finding" })).toBeChecked();
    // Each rule says it reaches new findings too; the project's is a Lead's.
    expect(dialog.getByRole("radio", { name: /This check on Shop web, and new ones as scans find them/ })).toBeEnabled();
    expect(dialog.getByRole("radio", { name: /across the project, and new ones as scans find them/ })).toBeDisabled();
    expect(dialog.queryByLabelText("Expires")).not.toBeInTheDocument();
    await userEvent.type(dialog.getByLabelText("Why is it not a real issue?"), "The quote is escaped server-side");
    await userEvent.click(dialog.getByRole("button", { name: "Mark false positive" }));
    await waitFor(() =>
      expect(bodies).toEqual([{ status: "false_positive", triage_note: "The quote is escaped server-side" }]),
    );
    expect(calls).not.toContain("POST /findings/f1/false-positive-rule");
  });

  it("makes a rule for the check on the project, with an expiry, for a Lead", async () => {
    const { bodies } = serve(finding({ status: "open", allowed_transitions: ["confirmed", "false_positive"] }));
    renderPage(LEAD);
    await userEvent.click(await screen.findByRole("button", { name: "Mark false positive…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Mark false positive" }));
    await userEvent.type(dialog.getByLabelText("Why is it not a real issue?"), "Framing is blocked by the CDN");
    await userEvent.click(dialog.getByRole("radio", { name: /across the project/ }));
    await userEvent.click(dialog.getByRole("combobox", { name: "Expires" }));
    await userEvent.click(await screen.findByRole("option", { name: "On a date…" }));
    expect(dialog.getByRole("button", { name: "Mark false positive" })).toBeDisabled();
    await userEvent.type(dialog.getByLabelText("Expiry date"), "2027-06-30");
    await userEvent.click(dialog.getByRole("button", { name: "Mark false positive" }));
    await waitFor(() =>
      expect(bodies).toEqual([{ reason: "Framing is blocked by the CDN", scope: "project", expires_on: "2027-06-30" }]),
    );
    expect(lastToast()?.description).toBe("2 other open findings in this project marked too. New ones in this project will be as scans find them.");
  });

  it("assigns an open finding, confirming it first", async () => {
    const { bodies } = serve(finding({ status: "open", allowed_transitions: ["confirmed", "false_positive"] }));
    renderPage(STAFF);
    await userEvent.type(await screen.findByLabelText("Note for the team"), "Real");
    await userEvent.click(screen.getByRole("button", { name: /Assign…/ }));
    const dialog = within(await screen.findByRole("dialog", { name: "Assign to a developer" }));
    expect(dialog.getByRole("button", { name: "Confirm and assign" })).toBeDisabled();
    await userEvent.click(dialog.getByRole("combobox", { name: "Assignee" }));
    await userEvent.click(await screen.findByRole("option", { name: /Sam Developer/ }));
    await userEvent.click(dialog.getByRole("button", { name: "Confirm and assign" }));
    await waitFor(() =>
      expect(bodies).toEqual([
        { status: "confirmed", triage_note: "Real" },
        { assignee_id: "u-sam", status: "assigned" },
      ]),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("assigns a confirmed finding to a developer and moves it to Assigned in one go", async () => {
    const { bodies } = serve(finding());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign…/ }));
    const dialog = within(await screen.findByRole("dialog", { name: "Assign to a developer" }));
    expect(dialog.getByRole("button", { name: "Assign" })).toBeDisabled();
    await userEvent.click(dialog.getByRole("combobox", { name: "Assignee" }));
    await userEvent.click(await screen.findByRole("option", { name: /Sam Developer/ }));
    await userEvent.click(dialog.getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(bodies).toEqual([{ assignee_id: "u-sam", status: "assigned" }]));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("puts the other steps under More, and accepts a risk only with the right and a reason", async () => {
    const { calls, bodies } = serve(finding());
    const tester = renderPage(STAFF);
    // A tester triages but does not accept risks. Either records a retest done by hand.
    expect(await moreActions()).toEqual(["Back to open", "Record retest…", "Copy as ticket", "Copy link"]);
    tester.unmount();

    renderPage(LEAD);
    expect(await moreActions()).toEqual([
      "Back to open",
      "Accept risk…",
      "Record retest…",
      "Copy as ticket",
      "Copy link",
    ]);
    await userEvent.click(screen.getByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Accept risk…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Accept the risk" }));
    expect(dialog.getByRole("button", { name: "Accept risk" })).toBeDisabled();
    await userEvent.type(dialog.getByLabelText("Expires"), "2027-01-31");
    // The reason is required.
    expect(dialog.getByRole("button", { name: "Accept risk" })).toBeDisabled();
    await userEvent.type(dialog.getByLabelText("Why is the risk accepted?"), "WAF rule in place");
    await userEvent.click(dialog.getByRole("button", { name: "Accept risk" }));
    await waitFor(() => expect(calls).toContain("POST /findings/f1/risk-accept"));
    expect(bodies).toEqual([{ until: "2027-01-31", reason: "WAF rule in place" }]);
  });

  it("offers the signed statement of an acceptance that stands, to those who may accept a risk", async () => {
    const accepted = finding({ status: "risk_accepted", risk_accepted_until: "2027-01-31", allowed_transitions: ["open"] });
    serve(accepted);
    const tester = renderPage(STAFF);
    await userEvent.click(await screen.findByRole("tab", { name: /History/ }));
    expect(await screen.findByText("Risk accepted until")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Record of this risk acceptance" })).not.toBeInTheDocument();
    tester.unmount();

    serve(accepted);
    renderPage(LEAD);
    await userEvent.click(await screen.findByRole("tab", { name: /History/ }));
    await userEvent.click(await screen.findByRole("button", { name: "Record of this risk acceptance" }));
    const link = await screen.findByRole("link", { name: "Signed statement" });
    expect(link).toHaveAttribute("href", "/api/findings/f1/risk-acceptance/record");
    expect(link).toHaveAttribute("download", "risk-acceptance-f1.json");
    // It says what it is not.
    expect(screen.getByText(/It is not the client's own signature/)).toBeInTheDocument();
  });

  it("records whom at the client a risk is accepted for, where that was stated", async () => {
    const { bodies } = serve(finding());
    renderPage(LEAD);
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Accept risk…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Accept the risk" }));
    // Optional, and what it changes in a letter is behind its tip.
    expect(dialog.getByRole("button", { name: "About Accepted on behalf of" })).toBeInTheDocument();
    await userEvent.type(dialog.getByLabelText("Expires"), "2027-01-31");
    await userEvent.type(dialog.getByLabelText("Why is the risk accepted?"), "WAF rule in place");
    await userEvent.type(dialog.getByLabelText("Accepted on behalf of"), " Budi Santoso, CISO ");
    await userEvent.click(dialog.getByRole("button", { name: "Accept risk" }));
    await waitFor(() =>
      expect(bodies).toEqual([
        { until: "2027-01-31", reason: "WAF rule in place", on_behalf_of: "Budi Santoso, CISO" },
      ]),
    );
  });

  it("gives a developer the fixing steps of a finding assigned to them, and nothing else", async () => {
    const { bodies } = serve(
      finding({ status: "assigned", assignee: assignedToDev, allowed_transitions: ["in_progress", "confirmed", "risk_accepted", "false_positive"] }),
    );
    renderPage(DEVELOPER, "/findings/f1", DEV);
    await screen.findByRole("heading", { level: 1 });
    expect(primaries()).toEqual(["Start fixing"]);
    expect(screen.getByRole("button", { name: "Claim fix" })).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Triage" })).not.toBeInTheDocument();
    expect(region("Rating").queryByRole("button", { name: /Rate|Change|Confirm/ })).not.toBeInTheDocument();
    expect(await moreActions()).toEqual(["Copy as ticket", "Copy link"]);

    // Claiming the fix straight away is two steps the API takes one at a time.
    await userEvent.type(screen.getByLabelText("Fix note"), "Parameterised the query");
    await userEvent.click(screen.getByRole("button", { name: "Claim fix" }));
    await waitFor(() =>
      expect(bodies).toEqual([{ status: "in_progress" }, { status: "fix_claimed", fix_note: "Parameterised the query" }]),
    );
  });

  it("lets a developer take back a claimed fix, and gives them nothing on someone else's finding", async () => {
    serve(finding({ status: "fix_claimed", assignee: assignedToDev, allowed_transitions: ["retest", "in_progress"] }));
    const mine = renderPage(DEVELOPER, "/findings/f1", DEV);
    expect(await moreActions()).toEqual(["Back to in progress", "Copy as ticket", "Copy link"]);
    mine.unmount();
    vi.unstubAllGlobals();

    serve(finding({ status: "assigned", assignee: { id: "u-sam", name: "Sam", email: null, role: null }, allowed_transitions: ["in_progress"] }));
    renderPage(DEVELOPER, "/findings/f1", DEV);
    await screen.findByRole("heading", { level: 1 });
    expect(primaries()).toEqual([]);
    expect(screen.queryByLabelText("Fix note")).not.toBeInTheDocument();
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
    // The fix is retested by hand, and the retest recorded.
    expect(screen.getByRole("button", { name: /Record retest/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Retest this check/ })).not.toBeInTheDocument();
  });

  it("offers no re-run for a finding written by hand", async () => {
    serve(finding({ is_manual: true, found_by: null, last_seen_by: null }));
    renderPage([...STAFF, "scans:run"]);
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByRole("button", { name: /Retest this check/ })).not.toBeInTheDocument();
    expect(region("Trace").getByText("Recorded by hand")).toBeInTheDocument();
  });

  it("says who signed a finding off, or what holds a report with it back", async () => {
    serve(
      finding({
        status: "confirmed",
        signed_off_at: "2026-12-10T09:00:00Z",
        signed_off_by_name: "Priya Raman",
        signed_off_origin: "person",
        evidence_state: "recorded",
        awaiting: "",
      }),
    );
    const first = renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Trace").getByText("Signed off by Priya Raman")).toBeInTheDocument();
    first.unmount();
    vi.unstubAllGlobals();

    serve(finding({ status: "open", awaiting: "sign_off", evidence_state: "described" }));
    const second = renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Trace").getByText("Not signed off")).toBeInTheDocument();
    expect(region("Trace").getByText(/not released until a person confirms it/)).toBeInTheDocument();
    second.unmount();
    vi.unstubAllGlobals();

    serve(finding({ status: "confirmed", awaiting: "evidence", evidence_state: "none" }));
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Trace").getByText("Nothing on record behind it")).toBeInTheDocument();
  });

  it("shows where the finding is on its path as flat steps, or the state it left the path for", async () => {
    serve(finding());
    const { unmount } = renderPage();
    const path = within(await screen.findByRole("list", { name: "Status" }));
    expect(path.getAllByRole("listitem").map((li) => li.textContent?.replace(", done", ""))).toEqual([
      "Open",
      "Confirmed",
      "Assigned",
      "In progress",
      "Fix claimed",
      "Fix to verify",
      "Closed",
    ]);
    expect(path.getByText("Confirmed").closest("li")).toHaveAttribute("aria-current", "step");
    // Nothing in it looks or acts like a button.
    expect(path.queryByRole("button")).not.toBeInTheDocument();
    // On a phone: one line, with the next step.
    expect(screen.getByText(/step 2 of 7 · next: Assign/)).toBeInTheDocument();
    unmount();
    vi.unstubAllGlobals();

    serve(finding({ status: "risk_accepted", risk_accepted_until: "2027-01-31", allowed_transitions: ["open", "reopened"] }));
    renderPage();
    expect(await screen.findByText("Risk accepted")).toBeInTheDocument();
    expect(screen.getByText(/until 31 Jan 2027/)).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Status" })).not.toBeInTheDocument();
  });

  it("traces the finding to the runs that reported it, each linked to its page", async () => {
    serve(finding());
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    const trace = region("Trace");
    expect(await trace.findByRole("link", { name: "Found by pentest round 2" })).toHaveAttribute("href", "/scans/s2");
    // When, and how it was run, under each run.
    expect(trace.getAllByText(/Full · Active/)).toHaveLength(2);
    expect(trace.getByRole("link", { name: "Seen again by a full scan" })).toHaveAttribute("href", "/scans/s3");
    expect(trace.getByText("Not checked by the latest scan")).toBeInTheDocument();
    expect(trace.getByText(/Seen 2 times/)).toBeInTheDocument();
  });

  it("says of a finding a newer CVE feed filed that nothing has observed it", async () => {
    serve(
      finding({
        feed_matched_at: "2026-12-09T03:00:00Z",
        times_seen: 0,
        found_by: null,
        last_seen_by: null,
        latest_run: "reported",
        lead: true,
      }),
    );
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    // Marked where the finding is named, with why behind the mark …
    expect(
      screen.getByRole("button", { name: /^From the feed, not re-observed: A newer CVE feed matched a version/ }),
    ).toBeInTheDocument();
    // … and never traced to a run, nor counted as seen.
    const trace = region("Trace");
    expect(trace.getByText("Matched by the CVE feed")).toBeInTheDocument();
    expect(trace.getByText(/a version a scan had recorded; not observed since/)).toBeInTheDocument();
    expect(trace.getByText(/^Not observed · matched by the CVE feed /)).toBeInTheDocument();
    expect(trace.queryByText(/Found by/)).not.toBeInTheDocument();
    expect(trace.queryByText(/Seen 0 times/)).not.toBeInTheDocument();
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
    await userEvent.click(rating.getByRole("button", { name: "Confirm score" }));
    await waitFor(() => expect(bodies).toEqual([{ cvss4_vector: vector }]));
  });

  it("shows the EPSS score the finding keeps, as of its day, beside the known-exploited mark", async () => {
    const scored = {
      known: true,
      cve: "CVE-2021-44228",
      score: 0.99999,
      percentile: 1,
      scored_on: "2026-11-27",
      model_version: "v2026.06.15",
      age_days: 1,
      stale: false,
      stale_after_days: 30,
      now: null,
    };
    serve(
      finding({
        cve: "CVE-2021-44228",
        known_exploited: true,
        kev_added_on: "2021-12-10",
        kev_catalog_version: "2026.11.27",
        epss: scored,
      }),
    );
    const { unmount } = renderPage();
    await screen.findByRole("heading", { level: 1 });
    const rating = region("Rating");
    expect(rating.getByText("EPSS")).toBeInTheDocument();
    expect(rating.getByText("99.9% · percentile 100.0")).toBeInTheDocument();
    expect(rating.getByText("· as of 27 Nov 2026")).toBeInTheDocument();
    expect(rating.getByText("Known exploited")).toBeInTheDocument();
    expect(rating.queryByText(/days old/)).not.toBeInTheDocument();
    expect(rating.queryByText(/· now /)).not.toBeInTheDocument();
    // How it works, the model, the catalogue entry, and that it moves no
    // rating, are behind the tip.
    await userEvent.click(rating.getByRole("button", { name: "About EPSS" }));
    expect(await screen.findByText("It does not change the finding's severity or priority.")).toBeInTheDocument();
    expect(screen.getByText(/the model that made it \(v2026\.06\.15\)/)).toBeInTheDocument();
    expect(
      screen.getByText("Known exploited: CISA added it on 10 Dec 2021 (catalogue version 2026.11.27)."),
    ).toBeInTheDocument();
    unmount();

    // A score kept long ago says how old it is.
    serve(finding({ cve: "CVE-2021-44228", epss: { ...scored, age_days: 45, stale: true } }));
    const second = renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Rating").getByText("45 days old")).toBeInTheDocument();
    second.unmount();

    // The feed in use says something else today: beside it, named as now.
    const now = { cve: "CVE-2021-44228", score: 0.5, percentile: 0.97, scored_on: "2026-12-06", model_version: "v2026.06.15" };
    serve(finding({ cve: "CVE-2021-44228", epss: { ...scored, now } }));
    const newer = renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Rating").getByText("99.9% · percentile 100.0")).toBeInTheDocument();
    expect(region("Rating").getByText("· now 50.0% · percentile 97.0")).toBeInTheDocument();
    await userEvent.click(region("Rating").getByRole("button", { name: "About EPSS" }));
    expect(await screen.findByText(/what the feed in use says today, scored 6 Dec 2026/)).toBeInTheDocument();
    newer.unmount();

    // A CVE no feed had scored when the finding was stored: not known, never 0%.
    const none = { ...scored, known: false, cve: "", score: null, percentile: null, scored_on: null, age_days: null };
    serve(finding({ cve: "CVE-2023-0001", epss: none }));
    const third = renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Rating").getByText("Not known")).toBeInTheDocument();
    expect(region("Rating").queryByText(/%/)).not.toBeInTheDocument();
    third.unmount();

    // Not kept, and the feed in use scores it today: not known, and now.
    serve(finding({ cve: "CVE-2021-44228", epss: { ...none, now } }));
    const fourth = renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Rating").getByText("Not known")).toBeInTheDocument();
    expect(region("Rating").getByText("· now 50.0% · percentile 97.0")).toBeInTheDocument();
    fourth.unmount();

    // No CVE: no row at all.
    serve(finding({ epss: null }));
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Rating").queryByText("EPSS")).not.toBeInTheDocument();
  });

  it("names the engine's score by the CVSS version of its vector", async () => {
    const v30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N";
    serve(finding({ cvss_vector: v30, cvss_score: 6.1, cvss_version: "3.0" }));
    const first = renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Rating").getByText("Engine score (CVSS 3.0)")).toBeInTheDocument();
    first.unmount();
    // A score with no vector is not given a version it does not state.
    serve(finding({ cvss_vector: "", cvss_score: 5.3, cvss_version: "" }));
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(region("Rating").getByText("Engine score")).toBeInTheDocument();
    expect(region("Rating").queryByText(/Engine score \(CVSS/)).not.toBeInTheDocument();
  });

  it("does not show a client viewer the engine's own score", async () => {
    serve(finding());
    renderPage(["findings:read"], "/findings/f1", { id: "u-client", role: "ClientViewer" } as Me);
    await screen.findByRole("heading", { level: 1 });
    expect(region("Rating").queryByText(/Engine score/)).not.toBeInTheDocument();
    expect(region("Rating").getByText("CVSS 4.0")).toBeInTheDocument();
    // The path starts where a client reads an open finding: awaiting review.
    expect(within(screen.getByRole("list", { name: "Status" })).getByText("Awaiting review")).toBeInTheDocument();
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

  it("lists who changed what, by name, for anyone who reads the finding", async () => {
    const history: FindingHistoryEntry[] = [
      {
        id: 3,
        created_at: "2026-11-24T10:00:00Z",
        action: "finding.update",
        actor_name: "Priya Raman",
        details: { from: "confirmed", to: "assigned", changed: ["assignee_id", "status"], assignee: "Tom Lindqvist" },
      },
      {
        id: 2,
        created_at: "2026-11-24T09:12:00Z",
        action: "finding.update",
        actor_name: "Priya Raman",
        details: { from: "open", to: "confirmed", changed: ["priority", "status"] },
      },
      { id: 1, created_at: "2026-11-24T09:00:00Z", action: "finding.retest_done", actor_name: "", details: { reproduced: true } },
    ];
    const { calls } = serve(finding(), { history });
    // A developer reads the finding, not the audit log.
    renderPage(["findings:read", "targets:read"]);
    expect(await screen.findByRole("tab", { name: /History\s*3/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: /History/ }));
    const changes = region("Changes");
    expect(await changes.findByText("Moved from Open to Confirmed")).toBeInTheDocument();
    expect(changes.getByText("Priority changed")).toBeInTheDocument();
    expect(changes.getByText("Assigned to Tom Lindqvist")).toBeInTheDocument();
    expect(changes.getAllByText(/Priya Raman/)).toHaveLength(2);
    expect(changes.getByText(/RiftScope/)).toBeInTheDocument();
    expect(calls).toContain("GET /findings/f1/history");
    expect(calls.some((c) => c.startsWith("GET /audit"))).toBe(false);
    expect(region("Lifecycle").getByRole("link", { name: "Pentest round 2" })).toHaveAttribute("href", "/scans/s2");
  });

  it("says when the finding does not exist", async () => {
    stubApi((_method, path) => (path === "/findings/f1" ? apiError(404, "Finding not found") : undefined));
    renderPage();
    expect(await screen.findByText("Finding not found")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to Findings" })).toHaveAttribute("href", "/findings");
  });
});

describe("FindingPage · AI agents", () => {
  afterEach(() => vi.unstubAllGlobals());

  const pending = (over: Partial<AiProposal> = {}): AiProposal => ({
    id: "p1",
    agent: "triage",
    status: "pending",
    subject_type: "finding",
    subject_id: "f1",
    project_id: "p1",
    title: "Critical · CVSS 9.3 · P1",
    summary: "",
    proposed: { priority: "p1", cvss4_score: 9.3, severity: "critical" },
    rationale: "The evidence shows a database error for a quote.",
    mode: "heuristic",
    model: "",
    redaction: {},
    usage: {},
    apply_ref: "",
    created_by_name: "Priya Raman",
    reviewed_by_name: null,
    reviewed_at: null,
    decision_note: "",
    created_at: new Date(Date.now() - 12 * 60_000).toISOString(),
    ...over,
  });

  it("shows what waits for a decision about this finding, and who may take it", async () => {
    const { calls } = serve(finding({ priority: "p2" }), { proposals: [pending()] });
    const tester = renderPage([...STAFF, "ai:propose"]);
    const strip = within(await screen.findByRole("group", { name: "Triage agent proposal" }));
    expect(strip.getByText("Priority P2 → P1 · CVSS 4.0 9.3 Critical")).toBeInTheDocument();
    expect(strip.getByText(/asked by Priya Raman 12 min\. ago · waiting for a Lead or Admin/)).toBeInTheDocument();
    expect(strip.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
    expect(calls.find((c) => c.startsWith("GET /ai/proposals?"))).toBe(
      "GET /ai/proposals?subject_id=f1&status=pending&limit=20",
    );
    await userEvent.click(strip.getByRole("button", { name: "Details" }));
    expect(strip.getByText("The evidence shows a database error for a quote.")).toBeInTheDocument();
    tester.unmount();

    renderPage([...LEAD, "ai:propose", "ai:approve"]);
    const lead = within(await screen.findByRole("group", { name: "Triage agent proposal" }));
    await userEvent.click(lead.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(calls).toContain("POST /ai/proposals/p1/approve"));
  });

  it("asks the triage and remediation agents for a proposal", async () => {
    const { bodies } = serve(finding(), { proposals: [] });
    renderPage([...STAFF, "ai:propose"]);
    const ai = within(await screen.findByRole("region", { name: "AI agents" }));
    await userEvent.click(ai.getByRole("button", { name: "Propose triage" }));
    await waitFor(() => expect(bodies).toEqual([{ path: "/ai/proposals", agent: "triage", subject_id: "f1" }]));
    await userEvent.click(ai.getByRole("button", { name: "Propose fix guidance" }));
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect(bodies[1]).toEqual({ path: "/ai/proposals", agent: "remediation", subject_id: "f1" });
  });

  it("asks nothing of an agent for those who may not, or once it has proposed", async () => {
    serve(finding(), { proposals: [pending(), pending({ id: "p2", agent: "remediation", title: "Remediation for CWE-89", proposed: { summary: "Use bound parameters" } })] });
    const tester = renderPage([...STAFF, "ai:propose"]);
    expect(await screen.findByText("Use bound parameters")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Propose triage" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Propose fix guidance" })).not.toBeInTheDocument();
    tester.unmount();

    renderPage(STAFF);
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByRole("region", { name: "AI agents" })).not.toBeInTheDocument();
  });
});
