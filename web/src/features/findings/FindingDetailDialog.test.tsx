import { fireEvent, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Finding, FindingRow, Me } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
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
    created_at: "2026-10-27T12:00:00Z",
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

/** Serves one finding; a PATCH moves it to the requested status, and a
 *  retest recorded by hand to where its outcome takes it. `forms` keeps what
 *  each retest by hand sent. */
function serve(initial: Finding, forms: FormData[] = []) {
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
    if (path === "/findings/f1/sign-off" && method === "POST") {
      current = { ...current, awaiting: "", signed_off_at: "2026-12-11T10:00:00Z", signed_off_by_name: "Lead" };
      return current;
    }
    if (path === "/findings/f1/retest-options") {
      const claimed = current.status === "fix_claimed" || current.status === "retest";
      return { kind: "person", reason: "", pending_scan_id: null, can_close: claimed, can_reopen: claimed };
    }
    if (path === "/findings/f1/retests" && method === "POST") {
      const form = body as FormData;
      forms.push(form);
      const before = current.status;
      const outcome = form.get("outcome");
      if (outcome !== "inconclusive") current = { ...current, status: outcome === "fixed" ? "closed" : "reopened" };
      return {
        id: "r1",
        finding_id: "f1",
        kind: "person",
        outcome,
        note: form.get("note"),
        performed_by_name: "Priya Raman",
        round_id: null,
        scan_id: null,
        status_before: before,
        status_after: current.status,
        created_at: "2026-11-28T09:00:00Z",
        finished_at: "2026-11-28T09:00:00Z",
        attachments: [],
      };
    }
    return undefined;
  });
  return calls;
}

const open = (permissions: string[]) =>
  renderApp(<FindingDetailDialog findingId="f1" open onOpenChange={() => {}} />, { permissions });

const TRIAGE = ["findings:read", "findings:triage"];
const TESTER = ["findings:read", "findings:write", "scans:run"];

/** The steps under the More menu. */
async function moreActions(): Promise<string[]> {
  await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
  const items = (await screen.findAllByRole("menuitem")).map((i) => i.textContent ?? "");
  await userEvent.keyboard("{Escape}");
  return items;
}

/** The step of the status path the finding is at. */
const currentStep = () =>
  within(screen.getByRole("list", { name: "Status" }))
    .getAllByRole("listitem")
    .find((li) => li.getAttribute("aria-current") === "step")?.textContent;

describe("FindingDetailDialog lifecycle", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("records the retest of a manual finding by hand, with what was done, since no check can be re-run", async () => {
    const forms: FormData[] = [];
    const calls = serve(finding({}), forms);
    open([...TRIAGE, "scans:run"]);
    expect(screen.queryByRole("button", { name: /Retest this check/ })).not.toBeInTheDocument();
    // Sending it to a manual retest without a record stays under More.
    expect(await moreActions()).toEqual(expect.arrayContaining(["Send to manual retest"]));
    await userEvent.click(await screen.findByRole("button", { name: /Record retest/ }));
    const dialog = within(await screen.findByRole("dialog", { name: "Record a retest" }));
    expect(await dialog.findByText("Closes the finding.")).toBeInTheDocument();
    // Words are asked for before it can be recorded.
    expect(dialog.getByRole("button", { name: "Record retest" })).toBeDisabled();
    await userEvent.type(dialog.getByLabelText("What was done"), "Asked for invoice 8 as the other customer: 403.");
    await userEvent.click(dialog.getByRole("button", { name: "Record retest" }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/retests"));
    expect(forms[0]?.get("outcome")).toBe("fixed");
    expect(forms[0]?.get("note")).toBe("Asked for invoice 8 as the other customer: 403.");
    expect(calls).not.toContain("PATCH /findings/f1");
    expect(calls).not.toContain("POST /findings/f1/retest");
    await vi.waitFor(() => expect(currentStep()).toBe("Closed"));
  });

  it("refuses an outcome a person may not record from where the finding is", async () => {
    serve(finding({ status: "in_progress", allowed_transitions: ["fix_claimed", "assigned"] }));
    open(TRIAGE);
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Record retest…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Record a retest" }));
    await userEvent.type(dialog.getByLabelText("What was done"), "Asked for invoice 8 again by hand.");
    // Nobody has claimed a fix: fixed does not close it.
    expect(await dialog.findByText(/a fix is claimed first/)).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Record retest" })).toBeDisabled();
    await userEvent.click(dialog.getByRole("radio", { name: "Still there" }));
    expect(dialog.getByText("It stays in progress.")).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Record retest" })).toBeEnabled();
  });

  it("asks a finding sent to a manual retest for that retest's record, without a spinner or polling", async () => {
    const calls = serve(
      finding({ status: "retest", allowed_transitions: ["closed", "in_progress", "reopened"] }),
    );
    open(TRIAGE);
    expect(await screen.findByText(/Waiting for a manual retest/)).toBeInTheDocument();
    expect(screen.queryByText(/re-running the check/)).not.toBeInTheDocument();
    // Recording the retest is the step suggested; closing or reopening without
    // a record is under More.
    expect(await moreActions()).toEqual(
      expect.arrayContaining(["Close as fixed", "Reopen", "Back to in progress"]),
    );
    expect(screen.getByRole("button", { name: /Record retest/ })).toBeInTheDocument();

    // Longer than the 1.2s interval an automated retest is polled at.
    await new Promise((r) => setTimeout(r, 1500));
    expect(calls.filter((c) => c === "GET /findings/f1")).toHaveLength(1);

    expect(currentStep()).toBe("Fix to verify");
    await userEvent.click(screen.getByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Close as fixed" }));
    await vi.waitFor(() => expect(calls).toContain("PATCH /findings/f1"));
    await vi.waitFor(() => expect(currentStep()).toBe("Closed"));
  });

  it("signs off a finding that was taken further before anybody vouched for it", async () => {
    const calls = serve(finding({ status: "risk_accepted", awaiting: "sign_off", allowed_transitions: ["open"] }));
    open(TRIAGE);
    expect(await moreActions()).toContain("Sign off");
    await userEvent.click(screen.getByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Sign off" }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/sign-off"));
    // Signed: no longer offered.
    await vi.waitFor(async () => expect(await moreActions()).not.toContain("Sign off"));
  });

  it("does not offer a sign-off beside Confirm, or to someone who cannot triage", async () => {
    serve(finding({ status: "open", awaiting: "sign_off", allowed_transitions: ["confirmed", "false_positive"] }));
    const first = open(TRIAGE);
    expect(await moreActions()).not.toContain("Sign off");
    first.unmount();
    vi.unstubAllGlobals();
    serve(finding({ status: "risk_accepted", awaiting: "sign_off", allowed_transitions: [] }));
    open(TESTER);
    expect(await moreActions()).not.toContain("Sign off");
  });

  it("goes by who the server says retests a finding: a person, or the engine", async () => {
    const zap = { is_manual: false, engine: "zap" as const, test_class: "zap" };
    // No built-in check covers this alert: a person retests it.
    serve(finding({ ...zap, param: "zap-10020", retest_kind: "person", retest_reason: "no check of RiftScope's own" }));
    const first = open([...TRIAGE, "scans:run"]);
    expect(await screen.findByRole("button", { name: /Record retest/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Retest this check/ })).not.toBeInTheDocument();
    first.unmount();
    vi.unstubAllGlobals();
    // One a built-in check covers (a missing header): the engine retests it.
    const calls = serve(finding({ ...zap, param: "zap-10038", retest_kind: "engine" }));
    open([...TRIAGE, "scans:run"]);
    await userEvent.click(await screen.findByRole("button", { name: /Retest this check/ }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/retest"));
  });

  it("retests a Nuclei finding by its template", async () => {
    const calls = serve(
      finding({ is_manual: false, engine: "nuclei", test_class: "nuclei", param: "exposed-file" }),
    );
    open(TESTER);
    // The step a claimed fix waits for: the main button.
    await userEvent.click(await screen.findByRole("button", { name: /Retest this check/ }));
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
    // On an open finding, re-running the check only looks again: nothing is
    // there to close or reopen yet.
    await userEvent.click(await screen.findByRole("button", { name: /Retest this check/ }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/verify"));
    expect(calls).not.toContain("POST /findings/f1/retest");
    expect(await screen.findByText(/Retested: still present/)).toBeInTheDocument();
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
    expect(await screen.findByText("Retested: not reproduced")).toBeInTheDocument();
    expect(screen.queryByText(/fixed/)).not.toBeInTheDocument();
  });

  it("offers the automated Retest for a built-in check to someone who can run scans but not triage", async () => {
    const calls = serve(finding({ is_manual: false, test_class: "security_headers" }));
    open(TESTER);
    await userEvent.click(await screen.findByRole("button", { name: /Retest this check/ }));
    await vi.waitFor(() => expect(calls).toContain("POST /findings/f1/retest"));
    // Triage transitions stay with findings:triage.
    expect(await moreActions()).toEqual(["Copy as ticket", "Copy link"]);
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
    expect(await screen.findByText(/Waiting for someone who can run scans to retest it/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Retest this check/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send to manual retest" })).not.toBeInTheDocument();
    // Nor is the hand-over to a manual retest under More: the check can be
    // re-run. A retest done by hand can be recorded for any finding.
    expect(await moreActions()).toEqual(["Back to in progress", "Record retest…", "Copy as ticket", "Copy link"]);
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

  /** Takes the step of that name from the More menu. */
  async function fromMore(name: string) {
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name }));
  }

  it("sends an edited note with the next step, whichever it is", async () => {
    const patches = serveNote(finding({ status: "fix_claimed", fix_note: "Patched the export" }));
    open(TRIAGE);
    await userEvent.type(await screen.findByLabelText("Fix note"), " in 4.2.1");
    await fromMore("Send to manual retest");
    await vi.waitFor(() =>
      expect(patches).toEqual([{ status: "retest", fix_note: "Patched the export in 4.2.1" }]),
    );
  });

  it("leaves the note out of a step when it was not edited", async () => {
    const patches = serveNote(finding({ status: "fix_claimed", fix_note: "Patched the export" }));
    open(TRIAGE);
    await fromMore("Send to manual retest");
    await vi.waitFor(() => expect(patches).toEqual([{ status: "retest" }]));
  });
});

describe("ManualFindingDialog", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("offers New finding only to someone who may record one", () => {
    const { unmount } = renderApp(<ManualFindingDialog />, { permissions: ["findings:read", "findings:triage"] });
    expect(screen.queryByRole("button", { name: "New finding" })).not.toBeInTheDocument();
    unmount();
    renderApp(<ManualFindingDialog />, { permissions: TESTER });
    expect(screen.getByRole("button", { name: "New finding" })).toBeInTheDocument();
  });

  const TARGETS = [
    { id: "t1", label: "Shipment tracking", hostname: "127.0.0.1", base_url: "http://127.0.0.1:8103", project_name: "Shipment Tracking & Partner API", project_status: "active" },
    { id: "t2", label: "Patient portal", hostname: "127.0.0.1", base_url: "http://127.0.0.1:8101", project_name: "Patient Portal Assessment", project_status: "active" },
    { id: "t3", label: "Partner API", hostname: "127.0.0.1", base_url: "http://127.0.0.1:8104", project_name: "Shipment Tracking & Partner API", project_status: "active" },
    { id: "t4", label: "Telehealth booking", hostname: "127.0.0.1", base_url: "http://127.0.0.1:8105", project_name: "Telehealth Pilot Review", project_status: "closed" },
  ];

  it("keeps the draft during a target list failure, retry and accidental close", async () => {
    let failed = true;
    stubApi(() => failed ? apiError(503, "Unavailable") : TARGETS);
    renderApp(<ManualFindingDialog />, { permissions: TESTER });
    await userEvent.click(screen.getByRole("button", { name: "New finding" }));
    const dialog = within(await screen.findByRole("dialog", { name: "New finding" }));
    const retry = await dialog.findByRole("button", { name: "Retry loading targets" });
    const title = dialog.getByLabelText("Title");
    fireEvent.change(title, { target: { value: "Documented issue" } });
    expect(dialog.getByRole("button", { name: "Add finding" })).toBeDisabled();
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    failed = false;
    await userEvent.click(retry);
    await userEvent.click(dialog.getByRole("combobox", { name: "Target" }));
    await userEvent.click(await screen.findByRole("option", { name: /Patient portal/ }));
    await userEvent.keyboard("{Escape}");
    await userEvent.click(await dialog.findByRole("button", { name: "Keep editing" }));
    expect(title).toHaveValue("Documented issue");
    expect(dialog.getByRole("button", { name: "Add finding" })).toBeEnabled();
    await userEvent.click(dialog.getByRole("button", { name: "Discard" }));
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
  });

  it("keeps long pasted notes intact and explains why they cannot yet be saved", async () => {
    renderApp(<ManualFindingDialog preset={{ target_id: "t1" }} />, { permissions: TESTER });
    await userEvent.click(screen.getByRole("button", { name: "New finding" }));
    const dialog = within(await screen.findByRole("dialog", { name: "New finding" }));
    const save = dialog.getByRole("button", { name: "Add finding" });
    expect(save).toHaveAccessibleDescription("Enter a title.");
    fireEvent.change(dialog.getByLabelText("Title"), { target: { value: "Observation" } });
    const notes = dialog.getByLabelText("Evidence");
    const long = "a".repeat(5000) + "!";
    await userEvent.click(notes);
    await userEvent.paste(long);
    expect(notes).toHaveValue(long);
    expect(notes).toHaveAttribute("aria-invalid", "true");
    expect(notes).toHaveAccessibleDescription(/5000 characters.*5001/);
    expect(save).toBeDisabled();
    fireEvent.change(notes, { target: { value: "a".repeat(4999) + "📄" } });
    expect(save).toBeEnabled();
    const ids = dialog.getByLabelText("CVE");
    fireEvent.change(ids, { target: { value: "CVE-2024-1234, CVE-2024-1" } });
    expect(ids).toHaveAccessibleDescription(/separated by commas/);
    expect(save).toBeDisabled();
    fireEvent.change(ids, { target: { value: "CVE-2024-1234, CVE-2024-12345" } });
    expect(save).toBeEnabled();
  });

  it("prevents edits and dismissal during a save, then lets the author correct a refused submission", async () => {
    let finish!: (response: Response) => void;
    const pending = new Promise<Response>((resolve) => { finish = resolve; });
    const send = vi.fn(() => pending);
    vi.stubGlobal("fetch", send);
    renderApp(<ManualFindingDialog preset={{ target_id: "t1", title: "Observation" }} />, { permissions: TESTER });
    await userEvent.click(screen.getByRole("button", { name: "New finding" }));
    const dialog = within(await screen.findByRole("dialog", { name: "New finding" }));
    const notes = dialog.getByLabelText("Description");
    fireEvent.change(notes, { target: { value: "Preserve this note" } });
    const save = dialog.getByRole("button", { name: "Add finding" });
    await userEvent.click(save);
    expect(save).toBeDisabled();
    expect(notes).toBeDisabled();
    await userEvent.keyboard("{Escape}");
    expect(notes).toBeInTheDocument();
    finish(apiError(422, "Please correct the title"));
    expect(await dialog.findByRole("alert")).toHaveTextContent("Please correct the title");
    expect(notes).toBeEnabled();
    expect(notes).toHaveValue("Preserve this note");
    fireEvent.change(dialog.getByLabelText("Title"), { target: { value: "Corrected title" } });
    expect(dialog.queryByRole("alert")).not.toBeInTheDocument();
    expect(save).toBeEnabled();
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("names each target first, by project, and leaves a closed project's out", async () => {
    stubApi((_method, path) => (path === "/targets" ? TARGETS : undefined));
    renderApp(<ManualFindingDialog />, { permissions: TESTER });
    await userEvent.click(screen.getByRole("button", { name: "New finding" }));
    await userEvent.click(await screen.findByRole("combobox", { name: "Target" }));
    const options = await screen.findAllByRole("option");
    expect(options.map((o) => o.textContent)).toEqual([
      "Patient portalhttp://127.0.0.1:8101",
      "Partner APIhttp://127.0.0.1:8104",
      "Shipment trackinghttp://127.0.0.1:8103",
    ]);
    expect(screen.getByText("Patient Portal Assessment")).toBeInTheDocument();
    expect(screen.getByText("Shipment Tracking & Partner API")).toBeInTheDocument();
    expect(screen.queryByText("Telehealth booking")).not.toBeInTheDocument();
  });

  it("sends the evidence, the parameter and a CVSS 4.0 vector, which sets the severity", async () => {
    const posted: unknown[] = [];
    stubApi((method, path, body) => {
      if (path === "/targets") return TARGETS;
      if (method === "POST" && path === "/targets/t2/findings") {
        posted.push(body);
        return finding({ id: "new1" });
      }
      return undefined;
    });
    renderApp(<ManualFindingDialog />, { permissions: TESTER });
    await userEvent.click(screen.getByRole("button", { name: "New finding" }));
    const dialog = within(await screen.findByRole("dialog", { name: "New finding" }));
    await userEvent.click(dialog.getByRole("combobox", { name: "Target" }));
    await userEvent.click(await screen.findByRole("option", { name: /Patient portal/ }));
    await userEvent.type(dialog.getByLabelText("Title"), "IDOR on letters");
    // Pasted, as long text is: typing it key by key is slow in a busy test run.
    const paste = async (label: string, text: string) => {
      await userEvent.click(dialog.getByLabelText(label));
      await userEvent.paste(text);
    };
    await paste("Description", "Changing the number\nshows another patient's letter");
    await paste("Parameter", "id");
    await paste("Evidence", "GET /documents/download?id=2\n200");
    await paste("CVSS 4.0 vector", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N");
    expect(dialog.getByText("Set by the CVSS vector")).toBeInTheDocument();
    await userEvent.click(dialog.getByRole("button", { name: "Add finding" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({
      title: "IDOR on letters",
      description: "Changing the number\nshows another patient's letter",
      param: "id",
      evidence: "GET /documents/download?id=2\n200",
      cvss4_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    });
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

  function Where() {
    return <output data-testid="where">{useLocation().pathname}</output>;
  }

  it("opens a finding's own page from its row, and links its title there", async () => {
    renderApp(
      <>
        <FindingsTable rows={[ROW]} isPending={false} isError={false} />
        <Where />
      </>,
      { permissions: TRIAGE, url: "/findings" },
    );
    expect(screen.getByRole("link", { name: "IDOR on invoice export" })).toHaveAttribute("href", "/findings/f1");
    // A click anywhere on the row, not only on its title.
    await userEvent.click(within(screen.getByRole("row", { name: "Open finding: IDOR on invoice export" })).getByText("· CWE-639"));
    expect(screen.getByTestId("where")).toHaveTextContent("/findings/f1");
  });

  it("links the hostname to the target page only for someone who can open it", () => {
    const table = <FindingsTable rows={[ROW]} isPending={false} isError={false} />;
    const tester = renderApp(table, { permissions: ["findings:read", "targets:read"] });
    expect(screen.getByRole("link", { name: "shop.example" })).toHaveAttribute("href", "/targets/t1");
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

    const port = within(screen.getByRole("row", { name: "Open finding: Telnet is reachable" }));
    expect(port.getByText("10.0.0.5:23/tcp")).toBeInTheDocument();
    const range = within(screen.getByRole("row", { name: "Open finding: 5 host(s) answer in 10.0.0.0/24" }));
    expect(range.getByText("10.0.0.0/24")).toBeInTheDocument();
    // What a port scan keys a finding by is not a parameter: it is not shown
    // as one, and neither address is a link out.
    expect(port.queryByText(/tcp\/23:telnet/)).not.toBeInTheDocument();
    expect(range.queryByText(/hosts/)).not.toBeInTheDocument();
    expect(port.getByText("10.0.0.5:23/tcp").closest("a")).toBeNull();
    expect(range.getByText("10.0.0.0/24").closest("a")).toBeNull();
    // A path still carries the parameter the finding is about, then its CWE.
    const web = within(screen.getByRole("row", { name: "Open finding: Reflected input" }));
    expect(web.getByText("/search")).toBeInTheDocument();
    expect(web.getByText("· q")).toBeInTheDocument();
    expect(web.getByText("· CWE-639")).toBeInTheDocument();
  });
  it("marks a lead apart from the findings, in the list and when it is opened", async () => {
    const rows = [
      { ...ROW, id: "f5", title: "Possible SQL injection", is_manual: false, confidence: "medium", lead: true },
      { ...ROW, id: "f6", title: "Missing header", is_manual: false, lead: false },
    ] as FindingRow[];
    const { unmount } = renderApp(<FindingsTable rows={rows} isPending={false} isError={false} />, {
      permissions: ["findings:read"],
    });
    const lead = within(screen.getByRole("row", { name: "Open finding: Possible SQL injection" }));
    expect(lead.getByText("Unconfirmed")).toBeInTheDocument();
    // Why, behind the marker: the keyboard reaches it too.
    expect(lead.getByRole("button", { name: /^Unconfirmed: An engine reported it without being sure/ })).toBeInTheDocument();
    expect(within(screen.getByRole("row", { name: "Open finding: Missing header" })).queryByText("Unconfirmed")).not.toBeInTheDocument();
    unmount();

    serve(finding({ lead: true, confidence: "medium", status: "open", allowed_transitions: ["confirmed", "false_positive"] }));
    open(TRIAGE);
    const dialog = within(await screen.findByRole("dialog", { name: "IDOR on invoice export" }));
    expect(await dialog.findByText("Unconfirmed")).toBeInTheDocument();
    // Confirming it is the step it waits for.
    expect(dialog.getByRole("button", { name: "Confirm" })).toBeInTheDocument();
  });

  it("says in plain words how each finding stands with its target's latest run", () => {
    const rows = [
      { ...ROW, id: "a", title: "Not looked for", latest_run: "not_checked" },
      { ...ROW, id: "b", title: "Gone from the latest scan", latest_run: "no_longer_observed", in_latest_scan: false },
      { ...ROW, id: "c", title: "Gone from the latest build", engine: "apk", latest_run: "no_longer_observed" },
      { ...ROW, id: "d", title: "Still reported" },
    ] as FindingRow[];
    renderApp(<FindingsTable rows={rows} isPending={false} isError={false} />, { permissions: ["findings:read"] });
    const row = (title: string) => within(screen.getByRole("row", { name: `Open finding: ${title}` }));
    expect(row("Not looked for").getByText("Not checked by latest run")).toBeInTheDocument();
    expect(row("Gone from the latest scan").getByText("No longer seen")).toBeInTheDocument();
    expect(row("Gone from the latest build").getByText("Not in latest build")).toBeInTheDocument();
    expect(row("Still reported").queryByRole("button")).not.toBeInTheDocument();
    // No internal names in capitals any more.
    expect(screen.queryByText(/not re-checked|earlier scan|earlier build/i)).not.toBeInTheDocument();
  });

  it("names the run that found each finding, its target and its owner", () => {
    const run = (over: Partial<NonNullable<FindingRow["found_by"]>>) => ({
      scan_id: "s1",
      profile: "full" as const,
      intensity: "active" as const,
      pentest_id: null,
      round: null,
      finished_at: "2026-11-23T19:17:00Z",
      ...over,
    });
    const rows = [
      { ...ROW, id: "a", title: "From a pentest", is_manual: false, target_label: "Shop web", assignee_name: "Sam Developer",
        found_by: run({ pentest_id: "pt1", round: 2 }), last_seen_by: run({ scan_id: "s2", finished_at: "2026-11-24T10:00:00Z" }) },
      { ...ROW, id: "b", title: "From a quick scan", is_manual: false, found_by: run({ profile: "quick" }), last_seen_by: run({ profile: "quick" }) },
      { ...ROW, id: "c", title: "Written by hand", is_manual: true, found_by: null },
    ] as FindingRow[];
    renderApp(<FindingsTable rows={rows} isPending={false} isError={false} />, { permissions: ["findings:read", "targets:read"] });
    const row = (title: string) => within(screen.getByRole("row", { name: `Open finding: ${title}` }));
    expect(row("From a pentest").getByText("Pentest round 2")).toBeInTheDocument();
    expect(row("From a pentest").getByText(/23 Nov, seen again 24 Nov/)).toBeInTheDocument();
    // The target by its name, its address under it.
    expect(row("From a pentest").getByRole("link", { name: "Shop web" })).toHaveAttribute("href", "/targets/t1");
    expect(row("From a pentest").getByText("shop.example")).toBeInTheDocument();
    expect(row("From a pentest").getByText("Sam Developer")).toBeInTheDocument();
    expect(row("From a quick scan").getByText("Quick scan")).toBeInTheDocument();
    expect(row("Written by hand").getByText("Manual")).toBeInTheDocument();
  });

  it("shows the CVSS 4.0 column only when a finding on the page has been rated", () => {
    const unrated = [{ ...ROW, cvss4_score: 0 }] as FindingRow[];
    const { unmount } = renderApp(<FindingsTable rows={unrated} isPending={false} isError={false} />, {
      permissions: ["findings:read"],
    });
    expect(screen.queryByRole("columnheader", { name: /CVSS 4\.0/ })).not.toBeInTheDocument();
    unmount();
    renderApp(<FindingsTable rows={[ROW, { ...ROW, id: "f2", cvss4_score: 0 }]} isPending={false} isError={false} />, {
      permissions: ["findings:read"],
    });
    expect(screen.getByRole("columnheader", { name: /CVSS 4\.0/ })).toBeInTheDocument();
    expect(screen.getByText("7.1")).toBeInTheDocument();
  });

  it("greys a score nobody has confirmed, and says why behind the column's ⓘ", async () => {
    const rows = [
      { ...ROW, id: "a", title: "Rated by a person", cvss4_score: 7.1, severity_confirmed: true },
      { ...ROW, id: "b", title: "Proposed by the engine", cvss4_score: 9.3, severity_confirmed: false },
    ] as FindingRow[];
    renderApp(<FindingsTable rows={rows} isPending={false} isError={false} />, { permissions: ["findings:read"] });
    expect(within(screen.getByRole("row", { name: "Open finding: Rated by a person" })).getByText("7.1")).toHaveClass("text-fg");
    const proposed = within(screen.getByRole("row", { name: "Open finding: Proposed by the engine" })).getByText("9.3");
    expect(proposed).toHaveClass("text-fg-subtle");
    expect(proposed).toHaveTextContent("9.3 (proposed)");
    await userEvent.click(screen.getByRole("button", { name: "About CVSS 4.0" }));
    expect(within(screen.getByRole("dialog", { name: "About CVSS 4.0" })).getByText(/A grey score is proposed/)).toBeInTheDocument();
  });

  it("links the run that found a finding to its page, for someone who can open it", () => {
    const found = { scan_id: "s7", profile: "full" as const, intensity: "active" as const, pentest_id: "pt", round: 1, finished_at: null };
    const rows = [{ ...ROW, is_manual: false, found_by: found }] as FindingRow[];
    const tester = renderApp(<FindingsTable rows={rows} isPending={false} isError={false} />, {
      permissions: ["findings:read", "targets:read"],
    });
    expect(screen.getByRole("link", { name: "Pentest round 1" })).toHaveAttribute("href", "/scans/s7");
    tester.unmount();
    renderApp(<FindingsTable rows={rows} isPending={false} isError={false} />, { permissions: ["findings:read"] });
    expect(screen.queryByRole("link", { name: "Pentest round 1" })).not.toBeInTheDocument();
  });

  it("keeps the priority, the target and the status under the title for a narrow table", () => {
    renderApp(<FindingsTable rows={[{ ...ROW, target_label: "Shop web" }]} isPending={false} isError={false} />, {
      permissions: ["findings:read"],
    });
    const row = within(screen.getByRole("row", { name: "Open finding: IDOR on invoice export" }));
    // The line a phone shows (its parts hidden while their own columns show).
    expect(row.getByText("P2 ·")).toBeInTheDocument();
    expect(row.getByText("Shop web ·")).toBeInTheDocument();
    expect(row.getAllByText("Open")).toHaveLength(2);
  });

  it("shows a client viewer no Found by, and an open finding as awaiting review", () => {
    renderApp(<FindingsTable rows={[{ ...ROW, is_manual: false, lead: true }]} isPending={false} isError={false} />, {
      permissions: ["findings:read"],
      user: { id: "u-client", role: "ClientViewer" } as Me,
    });
    expect(screen.queryByRole("columnheader", { name: "Found by" })).not.toBeInTheDocument();
    expect(screen.getAllByText("Awaiting review")[0]).toBeInTheDocument();
    // Said once: no "Unconfirmed" beside it.
    expect(screen.queryByText("Unconfirmed")).not.toBeInTheDocument();
  });

  it("leads a row where its list says", () => {
    renderApp(
      <FindingsTable rows={[ROW]} isPending={false} isError={false} linkTo={(f, i) => `/findings/${f.id}?from=view%3Dopen&at=${i + 25}`} />,
      { permissions: ["findings:read"] },
    );
    expect(screen.getByRole("link", { name: "IDOR on invoice export" })).toHaveAttribute(
      "href",
      "/findings/f1?from=view%3Dopen&at=25",
    );
  });
});
