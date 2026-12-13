/* A finding a person works on: its text edited (all of it when a person
   wrote it, only the additions when an engine filed it), what was written
   shown on its page, files attached, a CVSS 3.1 rating, its removal, and
   another tool's results imported into a target. */
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Finding, FindingRemediation, FindingRow } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { FindingPage } from "./FindingPage";
import { FindingsPanel } from "./FindingsPanel";
import { describe as describeChange } from "./history";
import { foundByLabel } from "./lifecycle";
import { changedText, parseReferences, textOf, type FindingAttachment, type FindingImportResult } from "./work";

const PERSON_FIELDS = ["title", "description", "evidence", "cwe", "cve", "owasp_category", "endpoint", "param", "severity"];
const ADDED_FIELDS = ["steps_to_reproduce", "impact", "tester_remediation", "tester_references", "test_case_id"];

const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "f1",
  project_id: "p1",
  target_id: "t1",
  fingerprint: "x",
  title: "Order of another customer can be read",
  description: "The order id is not checked against the session.",
  severity: "high",
  confidence: "medium",
  cvss_vector: "",
  cvss_score: 0,
  owasp_category: "A01",
  cwe: "CWE-639",
  cve: "",
  endpoint: "/orders/{id}",
  param: "id",
  evidence: "GET /orders/8 HTTP/1.1",
  engine: "baseline",
  status: "confirmed",
  times_seen: 1,
  last_seen_at: "2026-11-24T18:00:00Z",
  triage_note: "",
  created_at: "2026-11-23T19:17:00Z",
  catalog_function_id: null,
  trace: null,
  cvss4_vector: "",
  cvss4_score: 0,
  cvss4_proposed_vector: "",
  severity_confirmed: false,
  priority: "p2",
  assignee: null,
  fix_note: "",
  test_class: "",
  is_manual: true,
  last_retest_at: null,
  retest_reproduced: null,
  risk_accepted_until: null,
  risk_accepted_by: null,
  lead: false,
  allowed_transitions: ["assigned", "open"],
  target_label: "Shop web",
  target_hostname: "shop.acme-retail.test",
  found_by: null,
  last_seen_by: null,
  latest_run: "reported",
  compliance: [],
  title_override: "",
  steps_to_reproduce: "",
  impact: "",
  tester_remediation: "",
  tester_references: [],
  test_case_id: "",
  person_cvss3_vector: "",
  person_cvss3_score: 0,
  source_tool: "",
  imported_by_name: "",
  also_reported_by: [],
  editable_fields: [...PERSON_FIELDS, ...ADDED_FIELDS],
  ...over,
});

const engineFinding = (over: Partial<Finding> = {}) =>
  finding({
    title: "Missing security header: x-frame-options",
    is_manual: false,
    test_class: "security_headers",
    editable_fields: ["title_override", ...ADDED_FIELDS],
    ...over,
  });

const ADVICE: FindingRemediation = {
  source: "generic",
  source_label: "General guidance",
  title: "Fix",
  summary: "",
  short_term: "",
  permanent_fix: "Check the owner.",
  code_example: "",
  code_language: "",
  stack: "generic",
  target_stack: "generic",
  verify: [],
  references: [],
  action: "",
  engine_advice: "",
};

const attachment = (over: Partial<FindingAttachment> = {}): FindingAttachment => ({
  id: "a1",
  finding_id: "f1",
  filename: "order-8.png",
  content_type: "image/png",
  size: 48_200,
  sha256: "9f2c".repeat(16),
  caption: "Order 8, read as customer 7",
  created_at: "2026-11-25T09:00:00Z",
  uploaded_by_name: "Priya Raman",
  ...over,
});

interface Sent {
  method: string;
  path: string;
  body: unknown;
}

/** The request sent at `i`; a test that reads one that was never sent fails here. */
function nth(sent: Sent[], i: number): Sent {
  const one = sent[i];
  if (!one) throw new Error(`No request was sent at ${i}`);
  return one;
}

/** Serves one finding and its attachments; records what changes it. */
function serve(initial: Finding, files: FindingAttachment[] = [], refuse: Record<string, string> = {}) {
  let current = initial;
  let attached = files;
  const sent: Sent[] = [];
  const calls = stubApi((method, path, body) => {
    if (method !== "GET") sent.push({ method, path, body });
    const refused = refuse[`${method} ${path}`];
    if (refused) return apiError(409, refused);
    if (path === "/findings/f1" && method === "GET") return current;
    if (path === "/findings/f1" && method === "DELETE") return new Response(null, { status: 204 });
    if (path === "/findings/f1/text" && method === "PATCH") {
      current = { ...current, ...(body as Partial<Finding>) };
      return current;
    }
    if (path === "/findings/f1/cvss31" && method === "PUT") {
      const vector = (body as { vector: string }).vector;
      current = { ...current, person_cvss3_vector: vector, person_cvss3_score: vector ? 8.1 : 0 };
      return current;
    }
    if (path.startsWith("/cvss31/score?")) {
      const vector = new URLSearchParams(path.split("?")[1]).get("vector") ?? "";
      return { vector, score: vector.includes("C:H") ? 7.5 : 0, severity: "high" };
    }
    if (path === "/findings/f1/attachments" && method === "GET") return attached;
    if (path === "/findings/f1/attachments" && method === "POST") {
      const form = body as FormData;
      const made = attachment({
        id: "a-new",
        filename: (form.get("file") as File).name,
        caption: String(form.get("caption") ?? ""),
      });
      attached = [...attached, made];
      return made;
    }
    if (path.startsWith("/findings/f1/attachments/") && method === "DELETE") {
      attached = attached.filter((a) => !path.endsWith(`/${a.id}`));
      return new Response(null, { status: 204 });
    }
    if (path === "/findings/f1/proof") return { exchanges: [], screenshot: null };
    if (path.startsWith("/findings/f1/remediation")) return ADVICE;
    if (path === "/findings/f1/issue") return { tracker: null, link: null };
    if (path === "/findings/f1/history") return [];
    if (path.startsWith("/assignees")) return [];
    if (path === "/targets/t1") return { id: "t1", auth_kind: "none" };
    return undefined;
  });
  return { calls, sent };
}

function Where() {
  const { pathname } = useLocation();
  return <output data-testid="where">{pathname}</output>;
}

const READER = ["findings:read", "targets:read"];
const TESTER = [...READER, "findings:write", "findings:triage"];
const LEAD = [...TESTER, "findings:delete", "findings:accept_risk"];

const renderPage = (permissions = TESTER) =>
  renderApp(
    <>
      <Routes>
        <Route path="/findings/:findingId" element={<FindingPage />} />
        <Route path="/findings" element={<p>The findings list</p>} />
      </Routes>
      <Where />
    </>,
    { permissions, url: "/findings/f1" },
  );

async function openMore(name: string) {
  await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
  await userEvent.click(await screen.findByRole("menuitem", { name }));
}

async function moreItems(): Promise<string[]> {
  await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
  const items = (await screen.findAllByRole("menuitem")).map((i) => i.textContent ?? "");
  await userEvent.keyboard("{Escape}");
  return items;
}

const region = (name: string) => within(screen.getByRole("region", { name }));

/** Puts `text` into a field after what it holds, in one step: a sentence
 *  typed a key at a time takes seconds on a busy machine. */
async function put(field: HTMLElement, text: string) {
  await userEvent.click(field);
  await userEvent.paste(text);
}

describe("a finding a person works on", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("edits everything of a finding a person wrote, and sends only what changed", async () => {
    const { sent } = serve(finding());
    renderPage();
    await openMore("Edit…");
    const dialog = within(await screen.findByRole("dialog", { name: "Edit finding" }));
    // What a person wrote is theirs to rewrite; a second title is not offered.
    expect(dialog.getByLabelText("Title")).toHaveValue("Order of another customer can be read");
    expect(dialog.getByLabelText("Description")).toBeInTheDocument();
    expect(dialog.getByLabelText("Evidence")).toBeInTheDocument();
    expect(dialog.queryByLabelText("Your title")).not.toBeInTheDocument();
    // Nothing changed yet: nothing to save.
    expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();

    await userEvent.clear(dialog.getByLabelText("Title"));
    await put(dialog.getByLabelText("Title"), "Any customer reads any order");
    await put(dialog.getByLabelText("Impact"), "Every order of every customer.");
    await put(dialog.getByLabelText("References"), "Access control | https://example.test/a");
    await put(dialog.getByLabelText("Testing-guide case"), "WSTG-ATHZ-04");
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(sent).toHaveLength(1));
    expect(nth(sent, 0)).toEqual({
      method: "PATCH",
      path: "/findings/f1/text",
      body: {
        title: "Any customer reads any order",
        impact: "Every order of every customer.",
        tester_references: [{ title: "Access control", url: "https://example.test/a" }],
        test_case_id: "WSTG-ATHZ-04",
      },
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    // The page shows what was written.
    expect(await screen.findByRole("heading", { level: 1, name: "Any customer reads any order" })).toBeInTheDocument();
    const written = region("Written by a tester");
    expect(written.getByText("Every order of every customer.")).toBeInTheDocument();
    expect(written.getByText("WSTG-ATHZ-04")).toBeInTheDocument();
    expect(written.getByRole("link", { name: "https://example.test/a" })).toHaveAttribute("rel", "noreferrer noopener");
  });

  it("adds to an engine's finding and leaves what the engine observed alone", async () => {
    const { sent } = serve(engineFinding());
    renderPage();
    await openMore("Edit…");
    const dialog = within(await screen.findByRole("dialog", { name: "Edit finding" }));
    // Only what a person adds, and a title of their own.
    for (const label of ["Title", "Description", "Evidence", "Severity", "CWE", "Endpoint"]) {
      expect(dialog.queryByLabelText(label)).not.toBeInTheDocument();
    }
    expect(dialog.getByText("Engine's title: Missing security header: x-frame-options")).toBeInTheDocument();
    await put(dialog.getByLabelText("Your title"), "The portal can be framed by any site");
    await put(dialog.getByLabelText("Steps to reproduce"), "Open the frame page.");
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(nth(sent, 0).body).toEqual({
      title_override: "The portal can be framed by any site",
      steps_to_reproduce: "Open the frame page.",
    });
    // The person's title heads the page; the engine's stays visible under it.
    expect(
      await screen.findByRole("heading", { level: 1, name: "The portal can be framed by any site" }),
    ).toBeInTheDocument();
    const written = region("Written by a tester");
    expect(written.getByText("Engine's title")).toBeInTheDocument();
    expect(written.getByText("Missing security header: x-frame-options")).toBeInTheDocument();
    expect(written.getByText("Open the frame page.")).toBeInTheDocument();
  });

  it("says what the server refused and keeps the form open", async () => {
    serve(finding(), [], { "PATCH /findings/f1/text": "WSTG-NOPE-99 is not a case of the testing-guide catalog" });
    renderPage();
    await openMore("Edit…");
    const dialog = within(await screen.findByRole("dialog", { name: "Edit finding" }));
    await put(dialog.getByLabelText("Testing-guide case"), "WSTG-NOPE-99");
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));
    expect(await dialog.findByRole("alert")).toHaveTextContent("is not a case of the testing-guide catalog");
    expect(dialog.getByLabelText("Testing-guide case")).toHaveValue("WSTG-NOPE-99");
  });

  it("offers Edit to those who write findings and Remove to a lead, on a finding a person wrote", async () => {
    serve(finding());
    const { unmount } = renderPage(READER);
    expect(await moreItems()).toEqual(["Copy as ticket", "Copy link"]);
    unmount();

    serve(finding());
    const tester = renderPage(TESTER);
    const forTester = await moreItems();
    expect(forTester).toContain("Edit…");
    expect(forTester).not.toContain("Remove…");
    tester.unmount();

    serve(finding());
    const lead = renderPage(LEAD);
    expect(await moreItems()).toContain("Remove…");
    lead.unmount();

    // An engine's finding is never removed, whoever asks.
    serve(engineFinding());
    renderPage(LEAD);
    const forEngine = await moreItems();
    expect(forEngine).toContain("Edit…");
    expect(forEngine).not.toContain("Remove…");
  });

  it("removes a finding only with a reason, then goes back to the list", async () => {
    const { sent } = serve(finding());
    renderPage(LEAD);
    await openMore("Remove…");
    const dialog = within(await screen.findByRole("dialog", { name: "Remove this finding?" }));
    const remove = dialog.getByRole("button", { name: "Remove finding" });
    expect(remove).toBeDisabled();
    await put(dialog.getByLabelText("Why is it removed?"), "   ");
    expect(remove).toBeDisabled();
    await put(dialog.getByLabelText("Why is it removed?"), "Entered twice");
    await userEvent.click(remove);
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(nth(sent, 0)).toEqual({ method: "DELETE", path: "/findings/f1", body: { reason: "Entered twice" } });
    await waitFor(() => expect(screen.getByTestId("where")).toHaveTextContent("/findings"));
    expect(screen.getByText("The findings list")).toBeInTheDocument();
  });

  it("lists the attachments to a reader, who attaches and removes nothing", async () => {
    serve(finding(), [attachment(), attachment({ id: "a2", filename: "traffic.har", content_type: "application/json", caption: "" })]);
    renderPage(READER);
    const panel = within(await screen.findByRole("region", { name: "Attachments" }));
    expect(await panel.findByText("Order 8, read as customer 7")).toBeInTheDocument();
    const link = panel.getByRole("link", { name: "order-8.png" });
    expect(link).toHaveAttribute("href", "/api/findings/f1/attachments/a1");
    expect(link).toHaveAttribute("download", "order-8.png");
    // A picture is shown; another file is named.
    expect(panel.getByRole("img", { name: "Order 8, read as customer 7" })).toHaveAttribute(
      "src",
      "/api/findings/f1/attachments/a1",
    );
    expect(panel.getByRole("link", { name: "traffic.har" })).toBeInTheDocument();
    expect(panel.getAllByTitle("SHA-256")[0]).toHaveTextContent("9f2c".repeat(16));
    expect(panel.queryByRole("button", { name: /Attach a file/ })).not.toBeInTheDocument();
    expect(panel.queryByRole("button", { name: /^Remove / })).not.toBeInTheDocument();
  });

  it("shows a reader no empty attachments panel", async () => {
    const { calls } = serve(finding());
    renderPage(READER);
    await waitFor(() => expect(calls).toContain("GET /findings/f1/attachments"));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Attachments" })).not.toBeInTheDocument());
  });

  it("attaches a file with its caption and removes one after asking", async () => {
    const { sent } = serve(finding(), [attachment()]);
    renderPage(TESTER);
    const panel = within(await screen.findByRole("region", { name: "Attachments" }));
    await panel.findByText("order-8.png");
    await put(panel.getByLabelText("Caption"), "The answer for order 9");
    const picked = new File(["GET /orders/9"], "order-9.txt", { type: "text/plain" });
    await userEvent.upload(panel.getByLabelText("File to attach"), picked);
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(nth(sent, 0).method + " " + nth(sent, 0).path).toBe("POST /findings/f1/attachments");
    const form = nth(sent, 0).body as FormData;
    expect((form.get("file") as File).name).toBe("order-9.txt");
    expect(form.get("caption")).toBe("The answer for order 9");
    expect(await panel.findByRole("link", { name: "order-9.txt" })).toBeInTheDocument();
    // The caption is for the next file: emptied once this one is attached.
    expect(panel.getByLabelText("Caption")).toHaveValue("");

    await userEvent.click(panel.getByRole("button", { name: "Remove order-8.png" }));
    const confirm = within(await screen.findByRole("dialog", { name: "Remove this attachment?" }));
    // Nothing is removed until it is confirmed.
    expect(sent).toHaveLength(1);
    await userEvent.click(confirm.getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(nth(sent, 1).method + " " + nth(sent, 1).path).toBe("DELETE /findings/f1/attachments/a1");
    await waitFor(() => expect(panel.queryByRole("link", { name: "order-8.png" })).not.toBeInTheDocument());
  });

  it("asks for a text file to be masked only where that was ticked, and never for a picture", async () => {
    const { sent } = serve(finding(), []);
    renderPage(TESTER);
    const panel = within(await screen.findByRole("region", { name: "Attachments" }));
    const mask = await panel.findByRole("checkbox", { name: "Mask secrets and personal data before storing" });
    expect(mask).not.toBeChecked();
    expect(panel.getByText(/A file is kept as it is/)).toBeInTheDocument();

    // Not ticked: sent as it is, with nothing said of masking.
    await userEvent.upload(panel.getByLabelText("File to attach"), new File(["a"], "plain.txt", { type: "text/plain" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect((nth(sent, 0).body as FormData).get("mask")).toBeNull();

    await userEvent.click(mask);
    expect(panel.queryByText(/A file is kept as it is/)).not.toBeInTheDocument();
    await userEvent.upload(panel.getByLabelText("File to attach"), new File(["{}"], "traffic.har", { type: "" }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect((nth(sent, 1).body as FormData).get("mask")).toBe("true");

    // A picture cannot be masked by the server: it is not asked to.
    await userEvent.upload(panel.getByLabelText("File to attach"), new File(["x"], "screen.png", { type: "image/png" }));
    await waitFor(() => expect(sent).toHaveLength(3));
    expect((nth(sent, 2).body as FormData).get("mask")).toBeNull();
  });

  it("rates with CVSS 3.1: the server scores the vector the builder makes", async () => {
    const { sent } = serve(finding());
    renderPage(TESTER);
    const rating = within(await screen.findByRole("region", { name: "Rating" }));
    expect(rating.getByText("CVSS 3.1 by a tester")).toBeInTheDocument();
    expect(rating.getByText("Not rated")).toBeInTheDocument();
    await userEvent.click(rating.getByRole("button", { name: "Rate with CVSS 3.1" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Rate with CVSS 3.1" }));
    expect(dialog.getByText("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")).toBeInTheDocument();
    await userEvent.selectOptions(dialog.getByLabelText("Confidentiality"), "H");
    expect(dialog.getByText("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")).toBeInTheDocument();
    // The score is the server's, for the vector as it now stands.
    await waitFor(() => expect(dialog.getByRole("status")).toHaveTextContent("Base score 7.5 High"));
    await userEvent.click(dialog.getByRole("button", { name: "Save rating" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(nth(sent, 0)).toEqual({
      method: "PUT",
      path: "/findings/f1/cvss31",
      body: { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" },
    });
    expect(await rating.findByText("8.1 High")).toBeInTheDocument();
    // A rating can be taken back.
    await userEvent.click(rating.getByRole("button", { name: "Change CVSS 3.1" }));
    const again = within(await screen.findByRole("dialog", { name: "Rate with CVSS 3.1" }));
    await userEvent.click(again.getByRole("button", { name: "Remove rating" }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(nth(sent, 1).body).toEqual({ vector: "" });
  });

  it("shows a tester's CVSS 3.1 rating to a reader, with no way to change it", async () => {
    serve(finding({ person_cvss3_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", person_cvss3_score: 9.8 }));
    renderPage(READER);
    const rating = within(await screen.findByRole("region", { name: "Rating" }));
    expect(rating.getByText("9.8 Critical")).toBeInTheDocument();
    expect(rating.queryByRole("button", { name: /CVSS 3\.1/ })).not.toBeInTheDocument();
  });

  it("says where an imported finding came from, and which tools reported one too", async () => {
    serve(
      finding({
        source_tool: "burp",
        imported_by_name: "Priya Raman",
        also_reported_by: [{ tool: "zap", at: "2026-11-26T10:00:00Z" }],
      }),
    );
    renderPage(READER);
    const trace = within(await screen.findByRole("region", { name: "Trace" }));
    expect(trace.getByText("Imported from Burp Suite")).toBeInTheDocument();
    expect(trace.getByText(/^Priya Raman · /)).toBeInTheDocument();
    expect(trace.getByText("Also reported by ZAP")).toBeInTheDocument();
    expect(trace.queryByText("Recorded by hand")).not.toBeInTheDocument();
  });
});

/* ── Import ───────────────────────────────────────────────────────────────── */

const RESULT: FindingImportResult = {
  tool: "burp",
  filename: "issues.xml",
  sha256: "ab12".repeat(16),
  parsed: 5,
  imported: 3,
  already_known: 1,
  not_this_target: 1,
  refused: 0,
  imported_examples: [
    { title: "Cross-site scripting (reflected)", where: "api.example.test/search", why: "", finding_id: "f-new" },
  ],
  already_known_examples: [{ title: "Strict transport security not enforced", where: "api.example.test/", why: "", finding_id: "f-old" }],
  not_this_target_examples: [{ title: "SQL injection", where: "other.example.net/login", why: "On other.example.net", finding_id: null }],
  refused_examples: [],
  other_hosts: ["other.example.net"],
};

const ROW: FindingRow = {
  id: "f-old",
  project_id: "p1",
  target_id: "t1",
  title: "Strict transport security not enforced",
  title_override: "No HSTS on the portal",
  source_tool: "burp",
  severity: "low",
  confidence: "high",
  cvss_score: 0,
  cvss4_score: 2.1,
  severity_confirmed: false,
  priority: "p4",
  cwe: "CWE-523",
  cve: "",
  owasp_category: "",
  endpoint: "/",
  param: "burp-16777984",
  engine: "baseline",
  status: "open",
  is_manual: true,
  last_seen_at: "2026-11-27T00:00:00Z",
  target_hostname: "api.example.test",
  in_latest_scan: true,
  latest_run: "reported",
};

function serveTarget(answer: unknown, rows: FindingRow[] = [ROW]) {
  const sent: Sent[] = [];
  const calls = stubApi((method, path, body) => {
    if (method !== "GET") sent.push({ method, path, body });
    if (path === "/targets/t1/findings" && method === "GET") return rows;
    if (path.startsWith("/targets/t1/scans")) return [];
    if (path === "/targets/t1/findings/import" && method === "POST") return answer;
    return undefined;
  });
  return { calls, sent };
}

describe("importing another tool's results", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("imports a file into a target and says what became of every result", async () => {
    const { sent, calls } = serveTarget(RESULT);
    renderApp(<FindingsPanel targetId="t1" />, { permissions: TESTER });
    // An imported finding is named by the title a person gave it.
    expect(await screen.findByRole("row", { name: "Open finding: No HSTS on the portal" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Import" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Import findings" }));
    expect(dialog.getByText("No file chosen yet.")).toBeInTheDocument();
    const file = new File(["<issues/>"], "issues.xml", { type: "text/xml" });
    await userEvent.upload(dialog.getByLabelText("File to import"), file);
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(nth(sent, 0).method + " " + nth(sent, 0).path).toBe("POST /targets/t1/findings/import");
    expect(((nth(sent, 0).body as FormData).get("file") as File).name).toBe("issues.xml");

    // Counts for every way a result can go, each named.
    expect(await dialog.findByRole("status")).toHaveTextContent("Burp Suite · 5 results in issues.xml");
    const count = (label: string) => dialog.getByText(label).parentElement!;
    expect(count("Imported")).toHaveTextContent("Imported3");
    expect(count("Already known")).toHaveTextContent("Already known1");
    expect(count("Not this target's")).toHaveTextContent("Not this target's1");
    expect(count("Refused")).toHaveTextContent("Refused0");
    expect(dialog.getByRole("link", { name: "Cross-site scripting (reflected)" })).toHaveAttribute(
      "href",
      "/findings/f-new",
    );
    expect(dialog.getByText("On other.example.net")).toBeInTheDocument();
    expect(dialog.getByTitle("SHA-256 of the file")).toHaveTextContent("ab12".repeat(16));
    // The target's findings are read again.
    await waitFor(() => expect(calls.filter((c) => c === "GET /targets/t1/findings").length).toBeGreaterThan(1));
  });

  it("says why a file was refused", async () => {
    serveTarget(apiError(422, "The file declares an entity: such a file is not read"));
    renderApp(<FindingsPanel targetId="t1" />, { permissions: TESTER });
    await userEvent.click(await screen.findByRole("button", { name: "Import" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Import findings" }));
    await userEvent.upload(dialog.getByLabelText("File to import"), new File(["x"], "bomb.xml"));
    expect(await dialog.findByRole("alert")).toHaveTextContent("The file declares an entity");
  });

  it("is offered on a target with no findings yet, and not to a reader or for an app", async () => {
    serveTarget(RESULT, []);
    const first = renderApp(<FindingsPanel targetId="t1" />, { permissions: TESTER });
    expect(await screen.findByRole("button", { name: "Import" })).toBeInTheDocument();
    first.unmount();

    serveTarget(RESULT);
    const reader = renderApp(<FindingsPanel targetId="t1" />, { permissions: READER });
    await screen.findByRole("row", { name: /^Open finding: / });
    expect(screen.queryByRole("button", { name: "Import" })).not.toBeInTheDocument();
    reader.unmount();

    serveTarget(RESULT);
    renderApp(<FindingsPanel targetId="t1" app />, { permissions: TESTER });
    await screen.findByRole("row", { name: /^Open finding: / });
    expect(screen.queryByRole("button", { name: "Import" })).not.toBeInTheDocument();
  });
});

/* ── Words ────────────────────────────────────────────────────────────────── */

describe("what the history and the lists say", () => {
  it("names what an edit changed, a file attached and a CVSS 3.1 rating", () => {
    expect(
      describeChange({
        action: "finding.edit",
        details: {
          changed: ["cwe", "severity", "tester_remediation", "title_override"],
          before: { severity: "high" },
          after: { severity: "critical" },
        },
      }),
    ).toEqual({ title: "Text edited", detail: "Changed: CWE, severity, remediation, title · Severity high to critical" });
    // A client viewer is told which fields changed, with no before and after.
    expect(describeChange({ action: "finding.edit", details: { changed: ["impact"] } })).toEqual({
      title: "Text edited",
      detail: "Changed: impact",
    });
    expect(describeChange({ action: "finding.attachment_add", details: { filename: "shot.png" } })).toEqual({
      title: "File attached",
      detail: "shot.png",
    });
    expect(describeChange({ action: "finding.attachment_remove", details: { filename: "shot.png" } }).title).toBe(
      "Attachment removed",
    );
    expect(describeChange({ action: "finding.cvss31", details: { vector: "CVSS:3.1/…", score: 9.8 } })).toEqual({
      title: "CVSS 3.1 rating saved",
      detail: "9.8 Critical",
    });
    expect(describeChange({ action: "finding.cvss31", details: { vector: "", score: 0 } })).toEqual({
      title: "CVSS 3.1 rating removed",
    });
  });

  it("names an imported finding by its tool where a list says who found it", () => {
    expect(foundByLabel({ is_manual: true, engine: "baseline", found_by: null, source_tool: "nessus" })).toBe("Nessus");
    expect(foundByLabel({ is_manual: true, engine: "baseline", found_by: null, source_tool: "" })).toBe("Manual");
  });

  it("reads references a line each and sends only the fields a finding takes", () => {
    expect(parseReferences("OWASP | https://owasp.org/a\n\n  https://example.test/b  \nA | B | https://example.test/c")).toEqual([
      { title: "OWASP", url: "https://owasp.org/a" },
      { title: "", url: "https://example.test/b" },
      { title: "A | B", url: "https://example.test/c" },
    ]);
    const engine = engineFinding();
    const form = { ...textOf(engine), title: "Mine", description: "Mine", impact: "All of it" };
    // An engine's title and description are not this form's to send.
    expect(changedText(engine, form)).toEqual({ impact: "All of it" });
    expect(changedText(engine, textOf(engine))).toEqual({});
  });
});
