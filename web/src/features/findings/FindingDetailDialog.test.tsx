import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Finding, FindingRow } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { FindingDetailDialog } from "./FindingDetailDialog";
import { FindingsTable } from "./FindingsTable";
import { ManualFindingDialog } from "./ManualFindingDialog";

const finding = (over: Partial<Finding>): Finding =>
  ({
    id: "f1",
    project_id: "p1",
    target_id: "t1",
    title: "IDOR on invoice export",
    description: "",
    severity: "high",
    confidence: "high",
    cvss_vector: "",
    cvss_score: 0,
    owasp_category: "",
    cwe: "CWE-639",
    cve: "",
    endpoint: "/api/invoices/export",
    param: "",
    evidence: "",
    engine: "baseline",
    status: "fix_claimed",
    times_seen: 1,
    last_seen_at: "2026-10-27T12:00:00Z",
    cvss4_vector: "",
    cvss4_score: 7.1,
    cvss4_proposed_vector: "",
    severity_confirmed: true,
    priority: "p2",
    assignee: null,
    fix_note: "",
    test_class: "",
    is_manual: true,
    last_retest_at: null,
    retest_reproduced: null,
    risk_accepted_until: null,
    risk_accepted_by: null,
    trace: null,
    allowed_transitions: ["in_progress", "retest"],
    ...over,
  }) as Finding;

/** Serves one finding; a PATCH moves it to the requested status. */
function serve(initial: Finding) {
  let current = initial;
  const calls = stubApi((method, path, body) => {
    if (path === "/findings/f1" && method === "GET") return current;
    if (path === "/findings/f1" && method === "PATCH") {
      current = { ...current, status: (body as { status: Finding["status"] }).status };
      return current;
    }
    if (path === "/findings/f1/retest" && method === "POST") {
      current = { ...current, status: "retest" };
      return current;
    }
    return undefined;
  });
  return calls;
}

const open = (permissions: string[]) =>
  renderApp(<FindingDetailDialog findingId="f1" open onOpenChange={() => {}} />, { permissions });

const TRIAGE = ["findings:read", "findings:triage"];
const TESTER = ["findings:read", "findings:write", "scans:run"];

describe("FindingDetailDialog lifecycle", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends a manual finding to a manual retest, since no check can be re-run", async () => {
    const calls = serve(finding({}));
    open([...TRIAGE, "scans:run"]);
    await userEvent.click(await screen.findByRole("button", { name: "Send to manual retest" }));
    await vi.waitFor(() => expect(calls).toContain("PATCH /findings/f1"));
    expect(calls).not.toContain("POST /findings/f1/retest");
    expect(screen.queryByRole("button", { name: "Retest" })).not.toBeInTheDocument();
  });

  it("lets a manual retest be closed or reopened by hand, without a spinner or polling", async () => {
    const calls = serve(
      finding({ status: "retest", allowed_transitions: ["closed", "in_progress", "reopened"] }),
    );
    open(TRIAGE);
    expect(await screen.findByText(/Awaiting manual retest/)).toBeInTheDocument();
    expect(screen.queryByText(/re-running the check/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reopen" })).toBeInTheDocument();

    // Longer than the 1.2s interval an automated retest is polled at.
    await new Promise((r) => setTimeout(r, 1500));
    expect(calls.filter((c) => c === "GET /findings/f1")).toHaveLength(1);

    await userEvent.click(screen.getByRole("button", { name: "Close · verified" }));
    await vi.waitFor(() => expect(calls).toContain("PATCH /findings/f1"));
    expect(await screen.findByText("Closed")).toBeInTheDocument();
  });

  it("treats a ZAP finding as manual: the server has no one check to re-run for it", async () => {
    serve(finding({ is_manual: false, engine: "zap", test_class: "zap", param: "10020" }));
    open([...TRIAGE, "scans:run"]);
    expect(await screen.findByRole("button", { name: "Send to manual retest" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retest" })).not.toBeInTheDocument();
  });

  it("retests a Nuclei finding by its template", async () => {
    const calls = serve(
      finding({ is_manual: false, engine: "nuclei", test_class: "nuclei", param: "exposed-file" }),
    );
    open(TESTER);
    await userEvent.click(await screen.findByRole("button", { name: "Retest" }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/retest"));
    expect(screen.queryByRole("button", { name: "Send to manual retest" })).not.toBeInTheDocument();
  });

  it("verifies an open finding without deciding about it, and shows what was answered", async () => {
    const nuclei = finding({
      is_manual: false,
      engine: "nuclei",
      test_class: "nuclei",
      param: "exposed-file",
      status: "open",
      allowed_transitions: ["confirmed", "false_positive", "risk_accepted"],
    });
    let current = nuclei;
    const calls = stubApi((method, path) => {
      if (path === "/findings/f1" && method === "GET") return current;
      if (path === "/findings/f1/verify" && method === "POST") {
        // The verification is over by the time the dialog asks again.
        current = {
          ...nuclei,
          last_retest_at: "2026-11-19T02:00:00Z",
          retest_reproduced: true,
          retest_evidence: "The Nuclei template exposed-file matched again at /exposed.txt.\n\nGET /exposed.txt HTTP/1.1",
        };
        return { ...nuclei, status: "retest" };
      }
      return undefined;
    });
    open([...TRIAGE, "scans:run"]);
    // Not a retest: nothing is there to close or reopen yet.
    expect(await screen.findByRole("button", { name: "Verify" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retest" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/verify"));
    expect(await screen.findByText("still present")).toBeInTheDocument();
    expect(screen.getByText(/GET \/exposed\.txt HTTP\/1\.1/)).toBeInTheDocument();
    // Still for a person to confirm.
    expect(screen.getByRole("button", { name: "Confirm" })).toBeInTheDocument();
  });

  it("does not call a verification that found nothing a fix", async () => {
    serve(
      finding({
        is_manual: false,
        test_class: "security_headers",
        param: "x-frame-options",
        status: "open",
        allowed_transitions: ["confirmed", "false_positive"],
        last_retest_at: "2026-11-19T02:00:00Z",
        retest_reproduced: false,
      }),
    );
    open(TESTER);
    expect(await screen.findByText("not reproduced")).toBeInTheDocument();
    expect(screen.queryByText(/fixed/)).not.toBeInTheDocument();
  });

  it("offers the automated Retest for a built-in check to someone who can run scans but not triage", async () => {
    const calls = serve(finding({ is_manual: false, test_class: "security_headers" }));
    open(TESTER);
    await userEvent.click(await screen.findByRole("button", { name: "Retest" }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/retest"));
    // Triage transitions stay with findings:triage.
    expect(screen.queryByRole("button", { name: "Start fixing" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send to manual retest" })).not.toBeInTheDocument();
  });

  it("polls a running automated retest for its result", async () => {
    const calls = serve(
      finding({ is_manual: false, test_class: "security_headers", status: "retest", allowed_transitions: [] }),
    );
    open(TRIAGE);
    expect(await screen.findByText(/re-running the check/)).toBeInTheDocument();
    await vi.waitFor(() => expect(calls.filter((c) => c === "GET /findings/f1").length).toBeGreaterThan(1), {
      timeout: 3000,
    });
  });

  it("hides Retest from a triager who cannot run scans, and says who retests", async () => {
    serve(finding({ is_manual: false, test_class: "security_headers", allowed_transitions: ["in_progress", "retest"] }));
    open(TRIAGE);
    expect(await screen.findByText(/someone who can run scans retests it/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retest" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send to manual retest" })).not.toBeInTheDocument();
  });
});

describe("FindingDetailDialog · the fix note", () => {
  afterEach(() => vi.unstubAllGlobals());

  /** Serves one finding and keeps what each PATCH sent. */
  function serveNote(initial: Finding) {
    let current = initial;
    const patches: Record<string, unknown>[] = [];
    stubApi((method, path, body) => {
      if (path === "/findings/f1" && method === "GET") return current;
      if (path === "/findings/f1" && method === "PATCH") {
        patches.push(body as Record<string, unknown>);
        current = { ...current, ...(body as Partial<Finding>) };
        return current;
      }
      return undefined;
    });
    return patches;
  }

  it("saves a note edited after the fix was claimed", async () => {
    const patches = serveNote(finding({ status: "fix_claimed", fix_note: "Patched the export" }));
    open(TRIAGE);
    const note = await screen.findByLabelText("Fix note");
    expect(screen.queryByRole("button", { name: "Save note" })).not.toBeInTheDocument();
    await userEvent.type(note, " in 4.2.1");
    await userEvent.click(screen.getByRole("button", { name: "Save note" }));
    await vi.waitFor(() => expect(patches).toEqual([{ fix_note: "Patched the export in 4.2.1" }]));
    // Saved: nothing is left to save.
    await vi.waitFor(() => expect(screen.queryByRole("button", { name: "Save note" })).not.toBeInTheDocument());
  });

  it("sends an edited note with the next step, whichever it is", async () => {
    const patches = serveNote(finding({ status: "fix_claimed", fix_note: "Patched the export" }));
    open(TRIAGE);
    await userEvent.type(await screen.findByLabelText("Fix note"), " in 4.2.1");
    await userEvent.click(screen.getByRole("button", { name: "Send to manual retest" }));
    await vi.waitFor(() =>
      expect(patches).toEqual([{ status: "retest", fix_note: "Patched the export in 4.2.1" }]),
    );
  });

  it("leaves the note out of a step when it was not edited", async () => {
    const patches = serveNote(finding({ status: "fix_claimed", fix_note: "Patched the export" }));
    open(TRIAGE);
    await userEvent.click(await screen.findByRole("button", { name: "Send to manual retest" }));
    await vi.waitFor(() => expect(patches).toEqual([{ status: "retest" }]));
  });
});

describe("ManualFindingDialog", () => {
  it("offers New finding only to someone who may record one", () => {
    const { unmount } = renderApp(<ManualFindingDialog />, { permissions: ["findings:read", "findings:triage"] });
    expect(screen.queryByRole("button", { name: "New finding" })).not.toBeInTheDocument();
    unmount();
    renderApp(<ManualFindingDialog />, { permissions: TESTER });
    expect(screen.getByRole("button", { name: "New finding" })).toBeInTheDocument();
  });
});

describe("FindingsTable", () => {
  afterEach(() => vi.unstubAllGlobals());

  const ROW = {
    id: "f1",
    project_id: "p1",
    target_id: "t1",
    title: "IDOR on invoice export",
    severity: "high",
    confidence: "high",
    cvss_score: 0,
    cvss4_score: 7.1,
    severity_confirmed: true,
    priority: "p2",
    cwe: "CWE-639",
    cve: "",
    owasp_category: "",
    endpoint: "/api/invoices/export",
    param: "",
    engine: "baseline",
    status: "open",
    is_manual: true,
    last_seen_at: "2026-10-27T12:00:00Z",
    target_hostname: "shop.example",
    in_latest_scan: true,
    latest_run: "reported",
  } as FindingRow;

  it("keeps the finding open when triaging it empties a filtered list", async () => {
    serve(finding({ status: "open", allowed_transitions: ["confirmed"] }));
    const table = (rows: FindingRow[]) => <FindingsTable rows={rows} isPending={false} isError={false} />;
    const { rerender } = renderApp(table([ROW]), { permissions: TRIAGE });
    await userEvent.click(screen.getByRole("row", { name: "Open finding: IDOR on invoice export" }));
    expect(await screen.findByRole("button", { name: "Confirm" })).toBeInTheDocument();

    // The row no longer matches the list's filter, so the list is now empty.
    rerender(table([]));
    expect(screen.getByText("No findings")).toBeInTheDocument();
    expect(screen.getByRole("dialog", { name: "IDOR on invoice export" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Confirm" })).toBeInTheDocument();
  });

  it("links the hostname to the target page only for someone who can open it", () => {
    const table = <FindingsTable rows={[ROW]} isPending={false} isError={false} />;
    const tester = renderApp(table, { permissions: ["findings:read", "targets:read"] });
    expect(screen.getByRole("link", { name: "shop.example" })).toHaveAttribute("href", "/projects/p1/targets/t1");
    tester.unmount();

    // A client viewer: findings, not targets.
    renderApp(table, { permissions: ["findings:read"] });
    expect(screen.getByText("shop.example")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "shop.example" })).not.toBeInTheDocument();
  });

  it("shows a network finding at its host and port, as written, and a web finding with its parameter", () => {
    const rows = [
      { ...ROW, id: "f2", title: "Telnet is reachable", is_manual: false, endpoint: "10.0.0.5:23/tcp", param: "tcp/23:telnet" },
      { ...ROW, id: "f3", title: "5 host(s) answer in 10.0.0.0/24", is_manual: false, endpoint: "10.0.0.0/24", param: "hosts" },
      { ...ROW, id: "f4", title: "Reflected input", is_manual: false, endpoint: "/search", param: "q" },
    ] as FindingRow[];
    renderApp(<FindingsTable rows={rows} isPending={false} isError={false} />, { permissions: ["findings:read"] });

    const port = screen.getByRole("row", { name: "Open finding: Telnet is reachable" });
    expect(within(port).getByText("· 10.0.0.5:23/tcp")).toBeInTheDocument();
    const range = screen.getByRole("row", { name: "Open finding: 5 host(s) answer in 10.0.0.0/24" });
    expect(within(range).getByText("· 10.0.0.0/24")).toBeInTheDocument();
    // Neither is made to look like a URL, and neither is a link out.
    expect(screen.queryByText(/\?tcp\/|\?hosts/)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /10\.0\.0\./ })).not.toBeInTheDocument();
    // A path still carries the parameter the finding is about.
    expect(within(screen.getByRole("row", { name: "Open finding: Reflected input" })).getByText("· /search?q")).toBeInTheDocument();
  });
  it("marks a lead apart from the findings, in the list and when it is opened", async () => {
    const rows = [
      { ...ROW, id: "f5", title: "Possible SQL injection", is_manual: false, confidence: "medium", lead: true },
      { ...ROW, id: "f6", title: "Missing header", is_manual: false, lead: false },
    ] as FindingRow[];
    renderApp(<FindingsTable rows={rows} isPending={false} isError={false} />, { permissions: ["findings:read"] });
    expect(within(screen.getByRole("row", { name: "Open finding: Possible SQL injection" })).getByText("lead")).toBeInTheDocument();
    expect(within(screen.getByRole("row", { name: "Open finding: Missing header" })).queryByText("lead")).not.toBeInTheDocument();

    serve(finding({ lead: true, confidence: "medium" }));
    open(TRIAGE);
    expect(await screen.findByRole("note")).toHaveTextContent("A lead, not yet a finding.");
  });
});
