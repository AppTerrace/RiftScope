import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { renderApp, stubApi } from "@/test/harness";
import { RetestRoundsPanel } from "./RetestRoundsPanel";
import { roundProgress, roundScope, type RetestRound, type RetestRoundItem, type RetestRoundRow } from "./rounds";

const row = (over: Partial<RetestRoundRow> = {}): RetestRoundRow => ({
  id: "rr1",
  project_id: "p1",
  target_id: null,
  target_label: "",
  report_id: null,
  report_title: "",
  report_created_at: null,
  name: "After release 4.2",
  scope: "project",
  statuses: ["fix_claimed"],
  started_by_name: "Priya Raman",
  created_at: "2026-11-28T09:00:00Z",
  counts: { fixed: 1, still_there: 1, needs_plan: 1, needs_person: 1, inconclusive: 1 },
  total: 5,
  over: false,
  ended_at: null,
  ...over,
});

const item = (over: Partial<RetestRoundItem>): RetestRoundItem => ({
  finding_id: "f1",
  target_id: "t1",
  target_label: "Shop",
  title: "Content Security Policy (CSP) Header Not Set",
  severity: "medium",
  cwe: "CWE-693",
  endpoint: "/",
  param: "",
  kind: "engine",
  state: "fixed",
  reason: "",
  status_before: "fix_claimed",
  status_now: "closed",
  scan_id: null,
  scan_status: "",
  retest: null,
  updated_at: "2026-11-28T09:01:00Z",
  ...over,
});

const engineRecord = {
  id: "r9",
  finding_id: "f5",
  kind: "engine" as const,
  outcome: "inconclusive" as const,
  note: "every request was answered HTTP 503: the target is refusing requests",
  performed_by_name: "Priya Raman",
  round_id: "rr1",
  scan_id: null,
  status_before: "fix_claimed" as const,
  status_after: "fix_claimed" as const,
  created_at: "2026-11-28T09:02:00Z",
  finished_at: "2026-11-28T09:02:00Z",
  attachments: [],
};

const round = (): RetestRound => ({
  ...row(),
  project_name: "Q4 assessment",
  items: [
    item({ finding_id: "f1", state: "fixed" }),
    item({ finding_id: "f2", title: "Cookie without SameSite Attribute", state: "still_there", status_now: "reopened" }),
    item({
      finding_id: "f3",
      title: "SQL injection in parameter 'id'",
      severity: "critical",
      kind: "plan",
      state: "needs_plan",
      status_now: "fix_claimed",
      scan_id: "s3",
      scan_status: "awaiting_approval",
    }),
    item({
      finding_id: "f4",
      title: "Invoice of another customer",
      kind: "person",
      state: "needs_person",
      reason: "a person wrote this finding: a person retests it",
      status_now: "fix_claimed",
    }),
    item({ finding_id: "f5", state: "inconclusive", reason: engineRecord.note, retest: engineRecord, status_now: "fix_claimed" }),
  ],
});

const TESTER = ["findings:read", "findings:triage", "scans:run", "targets:read", "reports:read"];

describe("RetestRoundsPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists the project's rounds with how far each has come", async () => {
    stubApi((_m, path) => (path === "/projects/p1/retest-rounds" ? [row()] : undefined));
    renderApp(<RetestRoundsPanel projectId="p1" />, { permissions: TESTER });
    const list = within(await screen.findByRole("region", { name: "Retest rounds" }));
    expect(await list.findByText("After release 4.2")).toBeInTheDocument();
    expect(list.getByText("Fix claimed · every target · 5 findings · 3 done")).toBeInTheDocument();
    expect(list.getByText("Needs a person 1")).toBeInTheDocument();
    expect(list.getByRole("button", { name: /Start a round/ })).toBeInTheDocument();
  });

  it("shows a round's findings by state, with why a person's is theirs behind an ⓘ and no run's own words", async () => {
    const calls = stubApi((_m, path) => {
      if (path === "/projects/p1/retest-rounds") return [row()];
      if (path === "/retest-rounds/rr1") return round();
      return undefined;
    });
    renderApp(<RetestRoundsPanel projectId="p1" />, { permissions: TESTER });
    await userEvent.click(await screen.findByRole("button", { name: /After release 4.2/ }));
    const view = within(await screen.findByRole("region", { name: "Retest round" }));
    const items = within(await view.findByRole("list", { name: "Findings of the round" }));
    expect(items.getAllByRole("listitem")).toHaveLength(5);
    expect(items.getByText("Fixed")).toBeInTheDocument();
    expect(items.getByText("Still there")).toBeInTheDocument();
    expect(items.getByText("Needs a plan")).toBeInTheDocument();
    expect(items.getByRole("link", { name: "Open the plan" })).toHaveAttribute("href", "/scans/s3");
    expect(items.getByRole("link", { name: "Invoice of another customer" })).toHaveAttribute("href", "/findings/f4");
    // Why it is a person's is behind its ⓘ, not printed.
    expect(screen.queryByText(/a person wrote this finding/)).not.toBeInTheDocument();
    await userEvent.click(items.getByRole("button", { name: "About needs a person" }));
    expect(await screen.findByText(/a person wrote this finding/)).toBeInTheDocument();
    // Why a retest that ran gave no verdict is the run's own words: not here.
    expect(screen.queryByText(/HTTP 503/)).not.toBeInTheDocument();
    expect(items.queryByRole("button", { name: /Details of this retest/ })).not.toBeInTheDocument();
    expect(calls).toContain("GET /retest-rounds/rr1");
    // Back to the list.
    await userEvent.click(view.getByRole("button", { name: /Rounds/ }));
    expect(await screen.findByRole("region", { name: "Retest rounds" })).toBeInTheDocument();
  });

  it("records the retest a round waits on a person for, as that round's", async () => {
    const forms: FormData[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/projects/p1/retest-rounds") return [row()];
      if (path === "/retest-rounds/rr1") return round();
      if (path === "/findings/f4/retest-options") {
        return { kind: "person", reason: "", pending_scan_id: null, can_close: true, can_reopen: true };
      }
      if (method === "POST" && path === "/findings/f4/retests") {
        forms.push(body as FormData);
        return { ...engineRecord, id: "r10", kind: "person", outcome: "fixed", status_after: "closed" };
      }
      return undefined;
    });
    renderApp(<RetestRoundsPanel projectId="p1" />, { permissions: TESTER });
    await userEvent.click(await screen.findByRole("button", { name: /After release 4.2/ }));
    const items = within(await screen.findByRole("list", { name: "Findings of the round" }));
    const theirs = items.getByRole("link", { name: "Invoice of another customer" }).closest("li")!;
    await userEvent.click(within(theirs).getByRole("button", { name: /Record retest/ }));
    const dialog = within(await screen.findByRole("dialog", { name: "Record a retest" }));
    await userEvent.type(dialog.getByLabelText("What was done"), "Asked for invoice 8 as the other customer: 403.");
    await userEvent.click(dialog.getByRole("button", { name: "Record retest" }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f4/retests"));
    expect(forms[0]?.get("round_id")).toBe("rr1");
    expect(forms[0]?.get("outcome")).toBe("fixed");
  });

  it("starts a round of the findings whose fix is claimed, of a report, or of those chosen", async () => {
    const bodies: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/projects/p1/retest-rounds" && method === "GET") return [];
      if (path === "/projects/p1/retest-rounds" && method === "POST") {
        bodies.push(body);
        return round();
      }
      if (path === "/retest-rounds/rr1") return round();
      if (path === "/projects/p1/targets") return [{ id: "t1", label: "Shop", hostname: "shop.example.test" }];
      if (path === "/projects/p1/reports") {
        return [{ id: "rep1", title: "Technical report", filename: "r.pdf", created_at: "2026-11-20T09:00:00Z" }];
      }
      if (path === "/projects/p1/findings") {
        return [
          { id: "f7", title: "Open redirect", severity: "low", status: "fix_claimed", target_label: "Shop", target_hostname: "" },
          { id: "f8", title: "Old closed one", severity: "high", status: "closed", target_label: "Shop", target_hostname: "" },
        ];
      }
      return undefined;
    });
    const first = renderApp(<RetestRoundsPanel projectId="p1" />, { permissions: TESTER });
    expect(await screen.findByText("No retest round yet")).toBeInTheDocument();

    // By default: every target's findings whose fix is claimed.
    await userEvent.click(screen.getByRole("button", { name: /Start a round/ }));
    let dialog = within(await screen.findByRole("dialog", { name: "Start a retest round" }));
    await userEvent.type(dialog.getByLabelText("Name"), "After release 4.2");
    await userEvent.click(dialog.getByRole("button", { name: "Start round" }));
    await vi.waitFor(() => expect(bodies).toEqual([{ name: "After release 4.2" }]));
    // Started: the round is shown.
    expect(await screen.findByRole("list", { name: "Findings of the round" })).toBeInTheDocument();
    first.unmount();

    // Over a report: its findings that are still open.
    const second = renderApp(<RetestRoundsPanel projectId="p1" />, { permissions: TESTER });
    await userEvent.click(await screen.findByRole("button", { name: /Start a round/ }));
    dialog = within(await screen.findByRole("dialog", { name: "Start a retest round" }));
    await userEvent.click(dialog.getByRole("radio", { name: "From a report" }));
    expect(dialog.getByRole("button", { name: "Start round" })).toBeDisabled();
    await userEvent.click(dialog.getByRole("combobox", { name: "Report" }));
    await userEvent.click(await screen.findByRole("option", { name: /Technical report/ }));
    await userEvent.click(dialog.getByRole("button", { name: "Start round" }));
    await vi.waitFor(() => expect(bodies[1]).toEqual({ report_id: "rep1" }));
    second.unmount();

    // Chosen by hand, among the open findings only.
    renderApp(<RetestRoundsPanel projectId="p1" />, { permissions: TESTER });
    await userEvent.click(await screen.findByRole("button", { name: /Start a round/ }));
    dialog = within(await screen.findByRole("dialog", { name: "Start a retest round" }));
    await userEvent.click(dialog.getByRole("radio", { name: "Chosen" }));
    const open = within(await dialog.findByRole("list", { name: "Open findings" }));
    expect(open.queryByText("Old closed one")).not.toBeInTheDocument();
    await userEvent.click(open.getByRole("checkbox", { name: "Open redirect" }));
    await userEvent.click(dialog.getByRole("button", { name: "Start round" }));
    await vi.waitFor(() => expect(bodies[2]).toEqual({ finding_ids: ["f7"] }));
    expect(calls.filter((c) => c === "POST /projects/p1/retest-rounds")).toHaveLength(3);
  });

  it("starts none for someone who cannot run scans, who still reads the rounds", async () => {
    stubApi((_m, path) => (path === "/projects/p1/retest-rounds" ? [row({ started_by_name: "" })] : undefined));
    renderApp(<RetestRoundsPanel projectId="p1" />, { permissions: ["findings:read"] });
    expect(await screen.findByText("After release 4.2")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Start a round/ })).not.toBeInTheDocument();
  });

  it("offers to take up again what the engine gave up on", async () => {
    const given = { ...round(), items: [item({ state: "inconclusive", reason: "scanning was halted before the round got to it" })] };
    const calls = stubApi((method, path) => {
      if (path === "/projects/p1/retest-rounds") return [row()];
      if (path === "/retest-rounds/rr1" && method === "GET") return given;
      if (path === "/retest-rounds/rr1/resume" && method === "POST") {
        return { ...given, items: [item({ state: "waiting", reason: "" })] };
      }
      return undefined;
    });
    renderApp(<RetestRoundsPanel projectId="p1" />, { permissions: TESTER });
    await userEvent.click(await screen.findByRole("button", { name: /After release 4.2/ }));
    // RiftScope's own words about the round, not a run's: behind its ⓘ.
    await userEvent.click(await screen.findByRole("button", { name: "About could not tell" }));
    expect(await screen.findByText(/scanning was halted/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Take up again" }));
    await vi.waitFor(() => expect(calls).toContain("POST /retest-rounds/rr1/resume"));
  });

  it("offers to approve a round whose engine part waits for its approval", async () => {
    const given = { ...round(), awaiting_approval: true, items: [item({ state: "waiting", reason: "" })] };
    const calls = stubApi((method, path) => {
      if (path === "/projects/p1/retest-rounds") return [row()];
      if (path === "/retest-rounds/rr1" && method === "GET") return given;
      if (path === "/retest-rounds/rr1/resume" && method === "POST") return { ...given, awaiting_approval: false };
      return undefined;
    });
    renderApp(<RetestRoundsPanel projectId="p1" />, { permissions: TESTER });
    await userEvent.click(await screen.findByRole("button", { name: /After release 4.2/ }));
    await userEvent.click(await screen.findByRole("button", { name: "Approve and start" }));
    await vi.waitFor(() => expect(calls).toContain("POST /retest-rounds/rr1/resume"));
  });
});

describe("a round in a line", () => {
  it("says how its findings were chosen and how far it has come", () => {
    expect(roundScope(row({ scope: "target", target_label: "Shop" }))).toBe("Fix claimed · Shop");
    expect(roundScope(row({ scope: "report", report_title: "Technical report" }))).toBe("Report: Technical report");
    expect(roundScope(row({ scope: "findings", total: 1 }))).toBe("1 chosen finding");
    expect(roundProgress({ counts: { fixed: 2, waiting: 1 }, total: 3 })).toBe("3 findings · 2 done");
  });
});
