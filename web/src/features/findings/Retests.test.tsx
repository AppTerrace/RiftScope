import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Finding } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { FindingDetailDialog } from "./FindingDetailDialog";
import { describe as sentence } from "./history";
import { outcomeEffect, type RetestRecord } from "./retests";
import { RetestsPanel } from "./RetestsPanel";

const finding = (over: Partial<Finding>): Finding =>
  ({
    id: "f1",
    project_id: "p1",
    target_id: "t1",
    title: "SQL injection in parameter 'id'",
    description: "",
    severity: "critical",
    confidence: "high",
    cvss_vector: "",
    cvss_score: 0,
    owasp_category: "",
    cwe: "CWE-89",
    cve: "",
    endpoint: "/item",
    param: "id",
    evidence: "",
    engine: "baseline",
    status: "fix_claimed",
    times_seen: 1,
    last_seen_at: "2026-11-20T12:00:00Z",
    created_at: "2026-11-20T12:00:00Z",
    cvss4_vector: "",
    cvss4_score: 9.3,
    cvss4_proposed_vector: "",
    severity_confirmed: true,
    priority: "p1",
    assignee: null,
    fix_note: "",
    test_class: "active_sql_injection",
    is_manual: false,
    last_retest_at: null,
    retest_reproduced: null,
    risk_accepted_until: null,
    risk_accepted_by: null,
    trace: null,
    allowed_transitions: ["in_progress", "retest"],
    retest_kind: "plan",
    retest_reason: "",
    ...over,
  }) as Finding;

const record = (over: Partial<RetestRecord>): RetestRecord => ({
  id: "r1",
  finding_id: "f1",
  kind: "person",
  outcome: "fixed",
  note: "",
  performed_by_name: "Priya Raman",
  round_id: null,
  scan_id: null,
  status_before: "fix_claimed",
  status_after: "closed",
  created_at: "2026-11-28T09:00:00Z",
  finished_at: "2026-11-28T09:00:00Z",
  attachments: [],
  ...over,
});

const TESTER = ["findings:read", "findings:triage", "scans:run", "targets:read"];

describe("the retest of a finding found by changing the target", () => {
  afterEach(() => vi.unstubAllGlobals());

  function serve(initial: Finding, pending: string | null = null) {
    let waiting = pending;
    const calls = stubApi((method, path) => {
      if (path === "/findings/f1" && method === "GET") return initial;
      if (path === "/findings/f1/retest-options") {
        return { kind: "plan", reason: "", pending_scan_id: waiting, can_close: true, can_reopen: true };
      }
      if (path === "/findings/f1/retest-plan" && method === "POST") {
        waiting = "s9";
        return { id: "s9", status: "awaiting_approval" };
      }
      return undefined;
    });
    return calls;
  }

  it("is planned, not run: a plan a person approves", async () => {
    const calls = serve(finding({}));
    renderApp(<FindingDetailDialog findingId="f1" open onOpenChange={() => {}} />, { permissions: TESTER });
    await userEvent.click(await screen.findByRole("button", { name: /Plan a retest/ }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/retest-plan"));
    expect(calls).not.toContain("POST /findings/f1/retest");
    // Planned: the finding says its plan is under way, and links it.
    expect(await screen.findByText(/Retest plan under way/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the plan" })).toHaveAttribute("href", "/scans/s9");
    expect(screen.queryByRole("button", { name: /Plan a retest/ })).not.toBeInTheDocument();
  });

  it("offers no second plan while one waits, and a person without scans:run records it by hand", async () => {
    serve(finding({}), "s7");
    const { unmount } = renderApp(<FindingDetailDialog findingId="f1" open onOpenChange={() => {}} />, {
      permissions: TESTER,
    });
    expect(await screen.findByText(/Retest plan under way/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Plan a retest/ })).not.toBeInTheDocument();
    unmount();
    vi.unstubAllGlobals();
    serve(finding({}));
    renderApp(<FindingDetailDialog findingId="f1" open onOpenChange={() => {}} />, {
      permissions: ["findings:read", "findings:triage"],
    });
    expect(await screen.findByRole("button", { name: /Record retest/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Plan a retest/ })).not.toBeInTheDocument();
  });
});

describe("a retest recorded by hand", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends what was done and its files as the retest's evidence", async () => {
    const forms: FormData[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/findings/f1" && method === "GET") return finding({ is_manual: true, retest_kind: "person" });
      if (path === "/findings/f1/retest-options") {
        return { kind: "person", reason: "a person wrote this finding", pending_scan_id: null, can_close: true, can_reopen: true };
      }
      if (path === "/findings/f1/retests" && method === "POST") {
        forms.push(body as FormData);
        return record({ outcome: "still_there", status_after: "reopened" });
      }
      return undefined;
    });
    renderApp(<FindingDetailDialog findingId="f1" open onOpenChange={() => {}} />, { permissions: TESTER });
    await userEvent.click(await screen.findByRole("button", { name: /Record retest/ }));
    const dialog = within(await screen.findByRole("dialog", { name: "Record a retest" }));
    await userEvent.click(dialog.getByRole("radio", { name: "Still there" }));
    expect(await dialog.findByText("Reopens the finding.")).toBeInTheDocument();
    await userEvent.type(dialog.getByLabelText("What was done"), "Sent id=1' again: the database error is back.");
    const shot = new File(["png"], "after.png", { type: "image/png" });
    const log = new File(["GET /item?id=1'"], "request.txt", { type: "text/plain" });
    await userEvent.upload(dialog.getByLabelText("Evidence"), [shot, log]);
    expect(dialog.getByText("after.png")).toBeInTheDocument();
    expect(dialog.getByText("request.txt")).toBeInTheDocument();
    // A file chosen by mistake is taken off again.
    await userEvent.click(dialog.getByRole("button", { name: "Remove request.txt" }));
    await userEvent.click(dialog.getByRole("button", { name: "Record retest" }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/retests"));
    expect(forms[0]?.get("outcome")).toBe("still_there");
    expect(((forms[0]?.getAll("files") ?? []) as File[]).map((f) => f.name)).toEqual(["after.png"]);
    expect(forms[0]?.get("round_id")).toBeNull();
  });

  it("says what an outcome does from where the finding is", () => {
    const claimed = { can_close: true, can_reopen: true };
    const none = { can_close: false, can_reopen: false };
    expect(outcomeEffect("fix_claimed", "fixed", claimed)).toEqual({ hint: "Closes the finding.", refused: false });
    expect(outcomeEffect("closed", "fixed", none)).toEqual({ hint: "It stays closed.", refused: false });
    expect(outcomeEffect("open", "fixed", none).refused).toBe(true);
    expect(outcomeEffect("open", "still_there", none)).toEqual({ hint: "It stays open.", refused: false });
    expect(outcomeEffect("false_positive", "still_there", none).refused).toBe(true);
    expect(outcomeEffect("false_positive", "inconclusive", none)).toEqual({ hint: "Nothing moves.", refused: false });
  });

  it("is told in the finding's history", () => {
    expect(sentence({ action: "finding.retest_by_hand", details: { outcome: "fixed", from: "fix_claimed", to: "closed" } })).toEqual({
      title: "Retested by hand: fixed",
      detail: "Now Closed",
    });
    expect(
      sentence({ action: "finding.retest_by_hand", details: { outcome: "inconclusive", from: "open", to: "open" } }),
    ).toEqual({ title: "Retested by hand: could not tell", detail: undefined });
    expect(sentence({ action: "finding.retest_plan", details: {} }).title).toBe("Retest planned");
  });
});

describe("a finding's retests on record", () => {
  afterEach(() => vi.unstubAllGlobals());

  const rows = [
    record({
      id: "r3",
      note: "Asked for invoice 8 as the other customer: 403.",
      attachments: [
        {
          id: "a1",
          finding_id: "f1",
          filename: "after.png",
          content_type: "image/png",
          size: 2048,
          sha256: "ab".repeat(32),
          caption: "Retest evidence",
          created_at: "2026-11-28T09:00:00Z",
          uploaded_by_name: "Priya Raman",
          retest_id: "r3",
        },
      ],
    }),
    record({
      id: "r2",
      kind: "engine",
      outcome: "inconclusive",
      note: "every request was answered HTTP 503: the target is refusing requests",
      status_after: "fix_claimed",
    }),
    record({ id: "r1", kind: "plan", outcome: "", scan_id: "s4", status_after: "" }),
  ];

  it("shows each retest's outcome, a person's words and files, and keeps a run's own words off the page", async () => {
    stubApi((_m, path) => (path === "/findings/f1/retests" ? rows : undefined));
    renderApp(<RetestsPanel finding={finding({})} />, { permissions: TESTER });
    const panel = within(await screen.findByRole("region", { name: "Retests" }));
    expect(await panel.findByText("Fixed")).toBeInTheDocument();
    expect(panel.getByText("By hand")).toBeInTheDocument();
    expect(panel.getByText("Asked for invoice 8 as the other customer: 403.")).toBeInTheDocument();
    expect(panel.getByRole("link", { name: "after.png" })).toHaveAttribute("href", "/api/findings/f1/attachments/a1");
    expect(panel.getByText("Could not tell")).toBeInTheDocument();
    expect(panel.getByText("Under way")).toBeInTheDocument();
    expect(panel.getByRole("link", { name: "Open the plan" })).toHaveAttribute("href", "/scans/s4");
    // Why the engine's retest gave no verdict is not printed, nor offered to a tester.
    expect(screen.queryByText(/HTTP 503/)).not.toBeInTheDocument();
    expect(panel.queryByRole("button", { name: /Details of this retest/ })).not.toBeInTheDocument();
  });

  it("offers a run's own words to whoever runs the installation, behind an ⓘ", async () => {
    stubApi((_m, path) => (path === "/findings/f1/retests" ? rows : undefined));
    renderApp(<RetestsPanel finding={finding({})} />, { permissions: [...TESTER, "system:manage"] });
    const panel = within(await screen.findByRole("region", { name: "Retests" }));
    const details = await panel.findByRole("button", { name: "Details of this retest" });
    expect(screen.queryByText(/HTTP 503/)).not.toBeInTheDocument();
    await userEvent.click(details);
    expect(await screen.findByText(/HTTP 503/)).toBeInTheDocument();
  });

  it("shows no panel for a finding nobody has retested", async () => {
    stubApi((_m, path) => (path === "/findings/f1/retests" ? [] : undefined));
    const { container } = renderApp(<RetestsPanel finding={finding({})} />);
    await vi.waitFor(() => expect(container).toBeEmptyDOMElement());
  });
});
