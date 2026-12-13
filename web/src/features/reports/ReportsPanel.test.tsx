import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import { TooltipProvider } from "@/components/ui";
import { toastStore } from "@/lib/toast";
import type { MappingDrift, Report } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { DRAFT, RELEASED } from "@/test/reports";
import { ReportsPanel } from "./ReportsPanel";
import { ReportContent } from "./ReportContent";

const REPORT = {
  id: "r1",
  project_id: "p1",
  kind: "executive",
  format: "pdf",
  lang: "en",
  title: "Executive summary",
  filename: "riftscope-acme-executive-en.pdf",
  content_type: "application/pdf",
  size: 2048,
  finding_count: 3,
  targets: [],
  base_report_id: null,
  generated_by_name: "Lead",
  created_at: "2026-11-01T00:00:00Z",
  up_to_date: true,
  ...RELEASED,
} as Report;

const NO_DRIFT: MappingDrift = { findings: 3, moved: 0, never_issued: 0, moves: [] };

function renderPanel(permissions: string[], reports: Report[] = [REPORT], drift: MappingDrift = NO_DRIFT) {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${url}${typeof init?.body === "string" ? ` ${init.body}` : ""}`);
      // What people wrote for the reports and who tested: nothing yet.
      const written = /\/(report-texts|testers)$/.test(url);
      const body = /\/mappings\//.test(url)
        ? drift
        : init?.method === "POST"
          ? { ...REPORT, id: "new" }
          : written
            ? []
            : reports;
      return new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
    }),
  );
  const auth: AuthValue = {
    user: null,
    isLoading: false,
    can: (p) => permissions.includes(p),
    refetch: vi.fn(),
    logout: vi.fn(),
  };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <TooltipProvider>
          <ReportsPanel projectId="p1" />
        </TooltipProvider>
      </AuthContext>
    </QueryClientProvider>,
  );
  return calls;
}

describe("ReportsPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("offers Generate to a role that may generate", async () => {
    renderPanel(["reports:read", "reports:generate"]);
    expect(await screen.findByRole("link", { name: /Download riftscope-acme/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Generate report/ })).toBeInTheDocument();
    // Nothing was generated before it, so there is no history to switch to.
    expect(screen.queryByRole("radio", { name: /History/ })).not.toBeInTheDocument();
  });

  it("offers the audit pack to whoever may generate reports and read the audit log, in a language named in words", async () => {
    // What the menu downloads: the address of the link it follows.
    const downloads: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      downloads.push(`${this.getAttribute("href")} ${this.hasAttribute("download") ? "download" : ""}`.trim());
    });
    renderPanel(["reports:read", "reports:generate", "audit:read"]);
    const user = userEvent.setup({ pointerEventsCheck: 0 });

    await user.click(await screen.findByRole("button", { name: "Audit pack" }));
    let menu = within(await screen.findByRole("menu"));
    expect(menu.getByText("Language")).toBeInTheDocument();
    await user.click(menu.getByRole("menuitem", { name: "Indonesian" }));
    expect(downloads).toEqual(["/api/projects/p1/audit-pack.zip?lang=id download"]);

    await user.click(screen.getByRole("button", { name: "Audit pack" }));
    menu = within(await screen.findByRole("menu"));
    await user.click(menu.getByRole("menuitem", { name: "English" }));
    expect(downloads.at(-1)).toBe("/api/projects/p1/audit-pack.zip?lang=en download");
    // No bare language code beside the button any more.
    expect(screen.queryByRole("link", { name: /^ID$|Bahasa/ })).not.toBeInTheDocument();
    vi.restoreAllMocks();
  });

  it("names a report's language in words", async () => {
    renderPanel(["reports:read"], [{ ...REPORT, lang: "id" }]);
    expect(await screen.findByText("Indonesian")).toBeInTheDocument();
    expect(screen.queryByText("Bahasa Indonesia")).not.toBeInTheDocument();
  });

  it("does not offer the audit pack without the permission to read the audit log", async () => {
    renderPanel(["reports:read", "reports:generate"]);
    expect(await screen.findByRole("button", { name: /Generate/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Audit pack" })).not.toBeInTheDocument();
  });

  it("shows a report's file digest behind a tip, and says of a draft that it is the draft's", async () => {
    const user = userEvent.setup();
    renderPanel(["reports:read"], [{ ...REPORT, ...DRAFT, releasable: false, sha256: "ab".repeat(32) }]);
    const tip = await screen.findByRole("button", { name: `File digest of ${REPORT.filename}` });
    expect(screen.queryByText("ab".repeat(32))).toBeNull();
    await user.click(tip);
    expect(await screen.findByText("ab".repeat(32))).toBeInTheDocument();
    expect(screen.getByText(/It is of the draft file; the released file has its own\./)).toBeInTheDocument();
    expect(screen.getByText(/Each download is checked against it\./)).toBeInTheDocument();
    // A draft has no manifest to hand over.
    expect(screen.queryByRole("link", { name: "Signed manifest" })).toBeNull();
  });

  it("offers the signed manifest of a released report in the same tip", async () => {
    const user = userEvent.setup();
    renderPanel(["reports:read"]);
    await user.click(await screen.findByRole("button", { name: `File digest of ${REPORT.filename}` }));
    const link = await screen.findByRole("link", { name: "Signed manifest" });
    expect(link).toHaveAttribute("href", `/api/reports/${REPORT.id}/manifest`);
    expect(link).toHaveAttribute("download", `${REPORT.filename}.manifest.json`);
  });

  it("lists the standards and versions a report used in the same tip", async () => {
    const user = userEvent.setup();
    renderPanel(["reports:read"], [
      {
        ...REPORT,
        standards: [
          { standard: "owasp_top10", version: "2025", title: "OWASP Top 10:2025", findings: 3, computed: 1, counted_by: true },
          { standard: "pci_dss", version: "4.0.1", title: "PCI DSS v4.0.1", findings: 2, held_to: true },
          { standard: "owasp_wstg", version: "4.2", title: "OWASP Web Security Testing Guide v4.2" },
        ],
      },
    ]);
    await user.click(await screen.findByRole("button", { name: `File digest of ${REPORT.filename}` }));
    expect(await screen.findByText("Standards and versions")).toBeInTheDocument();
    expect(screen.getByText(/OWASP Top 10:2025 · its Top 10 table counts by this/)).toBeInTheDocument();
    expect(screen.getByText("3 + 1 worked out")).toBeInTheDocument();
    expect(screen.getByText("PCI DSS v4.0.1")).toBeInTheDocument();
  });

  it("says nothing about mappings while this release's tables move none", async () => {
    renderPanel(["reports:read", "reports:release"]);
    await screen.findByRole("link", { name: /Download riftscope-acme/ });
    expect(screen.queryByRole("button", { name: "Review" })).toBeNull();
  });

  it("shows what this release's tables would move, and files the findings again when asked", async () => {
    const user = userEvent.setup();
    const calls = renderPanel(["reports:read", "reports:release"], [REPORT], {
      findings: 12,
      moved: 1,
      never_issued: 2,
      moves: [
        { id: "f1", title: "SQL injection", before: ["owasp_top10 2025 A05:2025"], after: ["owasp_top10 2025 A04:2025"] },
      ],
    });
    expect(
      await screen.findByText(/1 finding is filed otherwise by this release's tables · 2 findings have no mapping on record/),
    ).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review" }));
    const dialog = await screen.findByRole("dialog", { name: "File the findings again?" });
    expect(within(dialog).getByText("SQL injection")).toBeInTheDocument();
    expect(within(dialog).getByText("Top 10 2025 A05:2025 → Top 10 2025 A04:2025")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "File again" }));
    expect(calls).toContain("POST /api/projects/p1/mappings/reissue");
  });

  it("lets a role that does not release reports look, and not file again", async () => {
    const user = userEvent.setup();
    renderPanel(["reports:read"], [REPORT], { findings: 4, moved: 1, never_issued: 0, moves: [] });
    await user.click(await screen.findByRole("button", { name: "Review" }));
    const dialog = await screen.findByRole("dialog", { name: "File the findings again?" });
    expect(within(dialog).queryByRole("button", { name: "File again" })).toBeNull();
    expect(within(dialog).getByText(/takes the permission to release reports/)).toBeInTheDocument();
  });

  it("offers no digest tip for a report that has none on record", async () => {
    renderPanel(["reports:read"], [{ ...REPORT, sha256: "", digest_origin: "" }]);
    await screen.findByRole("link", { name: /Download riftscope-acme/ });
    expect(screen.queryByRole("button", { name: /File digest of/ })).toBeNull();
  });

  it("lets a read-only role download but not generate", async () => {
    renderPanel(["reports:read"]);
    expect(await screen.findByRole("link", { name: /Download riftscope-acme/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Generate/ })).not.toBeInTheDocument();
  });

  it("does not tell a read-only role to generate when there are no reports", async () => {
    renderPanel(["reports:read"], []);
    expect(await screen.findByText("No reports yet")).toBeInTheDocument();
    expect(screen.queryByText(/^Generate an executive summary/)).not.toBeInTheDocument();
  });

  it("renders nothing, and asks for nothing, without reports:read", () => {
    const calls = renderPanel([]);
    expect(screen.queryByText("Reports")).not.toBeInTheDocument();
    expect(calls).toEqual([]);
  });

  it("shows the newest of each report, whether it is up to date, and every file before it run by run", async () => {
    const at = (h: number) => new Date(Date.parse("2026-11-12T12:00:00Z") - h * 3600_000).toISOString();
    const reports = [
      { ...REPORT, id: "t2", kind: "technical", filename: "tech-2.pdf", finding_count: 26, created_at: at(3) },
      { ...REPORT, id: "e2", filename: "exec-2.pdf", finding_count: 26, created_at: at(3) },
      { ...REPORT, id: "t1", kind: "technical", filename: "tech-1.pdf", finding_count: 9, created_at: at(20), up_to_date: false },
      { ...REPORT, id: "e1", filename: "exec-1.pdf", finding_count: 9, created_at: at(20), up_to_date: false },
      { ...REPORT, id: "x1", kind: "tracker", format: "csv", filename: "tracker-1.csv", finding_count: 9, created_at: at(20), up_to_date: false,
        targets: [{ id: "t-app", hostname: "com.toyota.stg" }] },
    ] as Report[];
    const calls = renderPanel(["reports:read", "reports:generate"], reports);

    const latest = within(await screen.findByRole("table", { name: "Latest reports" }));
    expect(latest.getAllByRole("row")).toHaveLength(4); // the header, and three deliverables
    expect(screen.getByText("2 of 3")).toBeInTheDocument();
    expect(latest.getAllByText("Up to date")).toHaveLength(2);
    const tracker = latest.getByText("Tracker export").closest("tr")!;
    expect(within(tracker).getByText("Outdated")).toBeInTheDocument();
    expect(within(tracker).getByText("9")).toBeInTheDocument();
    // Its Scope cell says which target, and so does the line under its name where that column is left out.
    expect(within(tracker).getAllByText("com.toyota.stg")).not.toHaveLength(0);

    // Regenerate asks for the same report again: kind, format, language, scope.
    await userEvent.click(within(tracker).getByRole("button", { name: "Regenerate" }));
    await vi.waitFor(() => expect(calls.some((c) => c.startsWith("POST"))).toBe(true));
    const post = calls.find((c) => c.startsWith("POST"))!;
    expect(JSON.parse(post.slice(post.indexOf("{")))).toEqual({
      kind: "tracker",
      format: "csv",
      lang: "en",
      base_report_id: null,
      target_ids: ["t-app"],
    });

    await userEvent.click(screen.getByRole("radio", { name: /History/ }));
    const history = within(screen.getByRole("region", { name: "History" }));
    expect(history.getByText(/· Lead · 2 files$/)).toBeInTheDocument();
    expect(history.getByText(/· Lead · 3 files$/)).toBeInTheDocument();
    expect(history.getAllByRole("row")).toHaveLength(8); // the header, two runs, and five files
  });

  it("pages the history ten files at a time", async () => {
    // A day apart: every file is a run of its own.
    const reports = Array.from({ length: 12 }, (_, i) => ({
      ...REPORT,
      id: `r${i}`,
      filename: `exec-${i}.pdf`,
      created_at: new Date(Date.parse("2026-11-12T12:00:00Z") - i * 86400_000).toISOString(),
    })) as Report[];
    renderPanel(["reports:read"], reports);
    await userEvent.click(await screen.findByRole("radio", { name: /History/ }));
    const history = within(screen.getByRole("region", { name: "History" }));
    expect(history.getByText("1–10 of 12")).toBeInTheDocument();
    expect(history.getAllByText(/· 1 file$/)).toHaveLength(10);
    await userEvent.click(history.getByRole("button", { name: /next/i }));
    expect(history.getByText("11–12 of 12")).toBeInTheDocument();
    expect(history.getByRole("link", { name: "Download exec-11.pdf" })).toBeInTheDocument();
  });

  it("says when a run carries on from the page before", async () => {
    // A minute apart, by one person: one run of twelve files.
    const reports = Array.from({ length: 12 }, (_, i) => ({
      ...REPORT,
      id: `r${i}`,
      kind: i % 2 ? "technical" : "executive",
      filename: `file-${i}.pdf`,
      created_at: new Date(Date.parse("2026-11-12T12:00:00Z") - i * 60_000).toISOString(),
    })) as Report[];
    renderPanel(["reports:read"], reports);
    await userEvent.click(await screen.findByRole("radio", { name: /History/ }));
    const history = within(screen.getByRole("region", { name: "History" }));
    expect(history.getByText(/· 12 files$/)).toBeInTheDocument();
    await userEvent.click(history.getByRole("button", { name: /next/i }));
    expect(history.getByText(/· 12 files · continued$/)).toBeInTheDocument();
  });
});

describe("ReportsPanel · an AI executive summary", () => {
  afterEach(() => vi.unstubAllGlobals());

  const proposal = (over: Partial<AiProposal> = {}) =>
    ({
      id: "ai1",
      agent: "reporter",
      status: "pending",
      subject_type: "project",
      subject_id: "p1",
      project_id: "p1",
      title: "Executive summary — Q4",
      summary: "",
      created_by_name: "Riko Tester",
      created_at: new Date(Date.now() - 13 * 60_000).toISOString(),
      ...over,
    }) as AiProposal;

  function serve(proposals: AiProposal[], enabled = true) {
    const posted: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/projects/p1/reports") return [REPORT];
      if (path === "/ai") return { enabled };
      if (path === "/ai/proposals?agent=reporter&project_id=p1&limit=5") return proposals;
      if (method === "POST" && path === "/ai/proposals") {
        posted.push(body);
        return proposal();
      }
      return undefined;
    });
    return { posted, calls };
  }

  it("proposes one for the project, for whoever may propose", async () => {
    const { posted } = serve([proposal({ status: "approved" })]);
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "ai:propose"] });
    const strip = within(await screen.findByRole("group", { name: "AI executive summary" }));
    expect(strip.getByRole("button", { name: "About the AI executive summary" })).toBeInTheDocument();
    await userEvent.click(strip.getByRole("button", { name: "Propose an executive summary" }));
    await vi.waitFor(() => expect(posted).toEqual([{ agent: "reporter", subject_id: "p1" }]));
    expect(toastStore.getSnapshot()).toContainEqual(
      expect.objectContaining({ title: "Executive summary proposed", description: "It waits in Approvals for a Lead or Admin." }),
    );
  });

  it("shows where a proposal stands while it waits, and where to decide it", async () => {
    serve([proposal()]);
    const approver = renderApp(<ReportsPanel projectId="p1" />, {
      permissions: ["reports:read", "ai:propose", "ai:approve"],
    });
    const strip = within(await screen.findByRole("group", { name: "AI executive summary" }));
    expect(await strip.findByText(/Executive summary proposed by Riko Tester/)).toHaveTextContent(/waiting for a decision/);
    expect(strip.getByRole("link", { name: "Review in Approvals" })).toHaveAttribute("href", "/approvals?kind=ai");
    expect(strip.queryByRole("button", { name: "Propose an executive summary" })).not.toBeInTheDocument();
    approver.unmount();

    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "ai:propose"] });
    const tester = within(await screen.findByRole("group", { name: "AI executive summary" }));
    expect(await tester.findByText("A Lead or Admin decides")).toBeInTheDocument();
  });

  it("is not offered without ai:propose, or while the AI agents are off", async () => {
    const { calls } = serve([]);
    const reader = renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read"] });
    await screen.findByRole("link", { name: /Download riftscope-acme/ });
    expect(screen.queryByRole("group", { name: "AI executive summary" })).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /ai");
    reader.unmount();

    serve([], false);
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "ai:propose"] });
    await screen.findByRole("link", { name: /Download riftscope-acme/ });
    await vi.waitFor(() => expect(screen.queryByRole("group", { name: "AI executive summary" })).not.toBeInTheDocument());
  });
});

describe("ReportsPanel · draft, release and versions", () => {
  afterEach(() => vi.unstubAllGlobals());

  function serve(reports: Report[]) {
    return stubApi((method, path) => {
      if (path === "/projects/p1/reports") return reports;
      if (path === "/projects/p1/report-texts" || path === "/projects/p1/testers") return [];
      if (method === "POST" && path === "/reports/r1/release") return { ...REPORT, ...RELEASED, version: 2 };
      return undefined;
    });
  }

  it("shows a draft as a draft and releases it only after asking", async () => {
    const calls = serve([{ ...REPORT, ...DRAFT, version: 2 }]);
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "reports:generate", "reports:release"] });
    const table = within(await screen.findByRole("table", { name: "Latest reports" }));
    const row = within(table.getByText("Executive summary").closest("tr")!);
    expect(row.getByText("Draft")).toBeInTheDocument();
    expect(row.getByText("v2")).toBeInTheDocument();

    await userEvent.click(row.getByRole("button", { name: "Release" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Release this report?" }));
    // What releasing does is said before it is done.
    expect(dialog.getByText(/Client viewers will be able to read and download it/)).toBeInTheDocument();
    expect(calls).not.toContain("POST /reports/r1/release");
    await userEvent.click(dialog.getByRole("button", { name: "Release report" }));
    await vi.waitFor(() => expect(calls).toContain("POST /reports/r1/release"));
    expect(toastStore.getSnapshot()).toContainEqual(
      expect.objectContaining({ title: "Report released", description: "Executive summary · PDF · v2" }),
    );
  });

  it("says what holds a draft back, and offers no Release for it", async () => {
    serve([
      { ...REPORT, ...DRAFT, releasable: false, held: { sign_off: 2, evidence: 1, regenerate: false } },
      { ...REPORT, id: "t1", kind: "technical", ...DRAFT, releasable: false, held: { sign_off: 0, evidence: 0, regenerate: true } },
    ]);
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "reports:generate", "reports:release"] });
    const table = within(await screen.findByRole("table", { name: "Latest reports" }));
    const held = within(table.getByText("Executive summary").closest("tr")!);
    expect(held.getByText("2 findings not signed off · 1 finding with no evidence")).toBeInTheDocument();
    const old = within(table.getByText("Technical report").closest("tr")!);
    expect(old.getByText("Generate again to release")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Release" })).not.toBeInTheDocument();
    // What to do about it is behind the tip.
    await userEvent.click(held.getByRole("button", { name: /^Why .* is not released$/ }));
    expect(await screen.findByText(/Confirm each \(or give it its evidence, or mark it false positive\)/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Show the findings that hold a report back" })).toHaveAttribute(
      "href",
      "/findings?status=unsigned",
    );
  });

  it("does not offer Release for a released report, nor for a draft the reader may not release", async () => {
    serve([REPORT, { ...REPORT, id: "t1", kind: "technical", ...DRAFT, releasable: false, superseded: true }]);
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "reports:generate"] });
    const table = within(await screen.findByRole("table", { name: "Latest reports" }));
    const released = within(table.getByText("Executive summary").closest("tr")!);
    expect(released.getByText("Released")).toBeInTheDocument();
    const replaced = within(table.getByText("Technical report").closest("tr")!);
    expect(replaced.getByText("Draft · replaced")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Release" })).not.toBeInTheDocument();
  });

  it("calls the letter what the document is headed: a status letter while findings were open", async () => {
    serve([
      { ...REPORT, id: "c1", kind: "closure", title: "Assessment Status Letter" },
      { ...REPORT, id: "c2", kind: "closure", lang: "id", title: "Surat Penutupan Penilaian" },
    ]);
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read"] });
    expect(await screen.findByText("Status letter")).toBeInTheDocument();
    expect(screen.getByText("Closure letter")).toBeInTheDocument();
  });
});

describe("ReportsPanel · what a person writes, and who tested", () => {
  afterEach(() => vi.unstubAllGlobals());

  const TEXT = {
    revision: "r1",
    section: "conclusion",
    lang: "en",
    text: "Retest after the fix.",
    written_by_name: "Lia Lead",
    updated_at: "2026-11-20T10:00:00Z",
    from_proposal_id: null,
  };
  const AI_DRAFT = {
    proposal_id: "ai1",
    text: "Acme was assessed.\n\n- 1 open high finding",
    approved_by_name: "Lia Lead",
    approved_at: "2026-11-19T10:00:00Z",
    mode: "heuristic",
  };

  function serve() {
    const sent: { path: string; body: unknown }[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/projects/p1/reports") return [REPORT];
      if (path === "/projects/p1/report-texts" && method === "GET") return [TEXT];
      if (path === "/projects/p1/report-texts/ai-draft") return AI_DRAFT;
      if (path === "/projects/p1/testers" && method === "GET") return [];
      if (path === "/projects/p1/testers/candidates") return [{ id: "u1", name: "Tomi Tester", role: "Tester" }];
      if (method === "PUT" || method === "POST") {
        sent.push({ path, body });
        if (method === "PUT") {
          const text = (body as { text: string }).text;
          return text ? { ...TEXT, section: path.split("/").at(-2), lang: path.split("/").at(-1), text, revision: "r2" } : null;
        }
        return { id: "pt1", user_id: "u1", name: "Tomi Tester", account_role: "Tester", role_in_test: "", qualifications: "" };
      }
      return undefined;
    });
    return { calls, sent };
  }

  it("says how each text stands, for whoever generates reports only", async () => {
    serve();
    const writer = renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "reports:generate"] });
    const content = within(await screen.findByRole("group", { name: "Report content" }));
    expect(await content.findByText("Written · English")).toBeInTheDocument(); // the conclusion
    expect(content.getByText("Generated from counts")).toBeInTheDocument(); // the executive summary
    expect(content.getByText("The engine's records only")).toBeInTheDocument(); // limitations
    expect(content.getByText("None listed")).toBeInTheDocument(); // testers
    // How it works is behind the tip, not on the panel.
    expect(content.getByRole("button", { name: "About what a person writes" })).toBeInTheDocument();
    writer.unmount();

    const { calls } = serve();
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read"] });
    await screen.findByRole("link", { name: /Download riftscope-acme/ });
    expect(screen.queryByRole("group", { name: "Report content" })).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /projects/p1/report-texts");
  });

  it("waits for saved text and offers a retry instead of treating a failed read as empty", async () => {
    let finish!: (response: Response) => void;
    const pending = new Promise<Response>((resolve) => { finish = resolve; });
    let attempt = 0;
    vi.stubGlobal("fetch", async (url: string) => {
      if (url.endsWith("/testers")) return Response.json([]);
      return attempt++ === 0 ? pending : Response.json([TEXT]);
    });
    renderApp(<ReportContent projectId="p1" />);
    expect(await screen.findByRole("status")).toHaveTextContent("Loading report text");
    expect(screen.queryByRole("button", { name: /Conclusion/ })).not.toBeInTheDocument();
    finish(apiError(503, "Unavailable"));
    const error = await screen.findByRole("alert");
    expect(screen.queryByRole("button", { name: /Conclusion/ })).not.toBeInTheDocument();
    await userEvent.click(within(error).getByRole("button", { name: "Retry" }));
    await userEvent.click(await screen.findByRole("button", { name: "Edit Conclusion" }));
    expect(await screen.findByRole("textbox", { name: "Conclusion · English" })).toHaveValue(TEXT.text);
  });

  it("keeps both drafts on conflict and retries only after comparing the latest text", async () => {
    const writes: unknown[] = [];
    const latest = { ...TEXT, revision: "r2", text: "Changed by another writer" };
    stubApi((method, path, body) => {
      if (path.endsWith("/testers")) return [];
      if (method === "GET") return [writes.length === 0 ? TEXT : latest];
      writes.push(body);
      return writes.length === 1
        ? apiError(409, "Changed")
        : { ...TEXT, text: "My work", revision: "r3" };
    });
    renderApp(<ReportContent projectId="p1" />);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Conclusion" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Conclusion" }));
    const choose = (name: string) => userEvent.click(dialog.getByRole("radio", { name }));
    const box = () => dialog.getByRole("textbox");
    const save = dialog.getByRole("button", { name: "Save" });
    await choose("Indonesian");
    fireEvent.change(box(), { target: { value: "Draf saya" } });
    await choose("English");
    fireEvent.change(box(), { target: { value: "My work" } });
    await userEvent.click(save);
    expect(await dialog.findByRole("alert")).toHaveTextContent(latest.text);
    expect(box()).toHaveValue("My work");
    expect(save).toBeDisabled();
    expect(dialog.getByRole("button", { name: "Remove" })).toBeDisabled();
    await userEvent.click(dialog.getByRole("button", { name: "Keep my draft" }));
    expect(writes).toEqual([{ text: "My work", revision: "r1", from_proposal_id: null }]);
    await userEvent.click(save);
    await waitFor(() => expect(writes[1]).toMatchObject({ text: "My work", revision: "r2" }));
    await choose("Indonesian");
    expect(box()).toHaveValue("Draf saya");
  });

  it("takes the AI draft as a start and saves nothing until the person does", async () => {
    const { sent } = serve();
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "reports:generate"] });
    await userEvent.click(await screen.findByRole("button", { name: "Write Executive summary" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Executive summary" }));
    const box = dialog.getByRole("textbox", { name: "Executive summary · English" });
    expect(box).toHaveValue("");
    expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();

    await userEvent.click(await dialog.findByRole("button", { name: "Start from the AI draft" }));
    expect(box).toHaveValue(AI_DRAFT.text);
    expect(sent).toEqual([]); // in the box, in no report

    await userEvent.type(box, " Reviewed.");
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({
      path: "/projects/p1/report-texts/executive_summary/en",
      body: { text: `${AI_DRAFT.text} Reviewed.`, from_proposal_id: "ai1" },
    });
  });

  it("writes each language on its own, and removes a text", async () => {
    const { sent } = serve();
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "reports:generate"] });
    await userEvent.click(await screen.findByRole("button", { name: "Edit Conclusion" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Conclusion" }));
    expect(dialog.getByRole("textbox", { name: "Conclusion · English" })).toHaveValue("Retest after the fix.");
    expect(dialog.getByText(/^Saved by Lia Lead/)).toBeInTheDocument();
    // No AI draft is offered for a conclusion.
    expect(dialog.queryByRole("button", { name: "Start from the AI draft" })).not.toBeInTheDocument();

    await userEvent.click(dialog.getByRole("radio", { name: "Indonesian" }));
    const box = dialog.getByRole("textbox", { name: "Conclusion · Indonesian" });
    expect(box).toHaveValue("");
    await userEvent.type(box, "Uji ulang setelah perbaikan.");
    await userEvent.click(dialog.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({
      path: "/projects/p1/report-texts/conclusion/id",
      body: { text: "Uji ulang setelah perbaikan.", from_proposal_id: null },
    });

    await userEvent.click(dialog.getByRole("radio", { name: "English" }));
    await userEvent.click(dialog.getByRole("button", { name: "Remove" }));
    await vi.waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1]).toEqual({
      path: "/projects/p1/report-texts/conclusion/en",
      body: { text: "", revision: "r1", from_proposal_id: null },
    });
  });

  it("lists a tester from the accounts that test", async () => {
    const { sent } = serve();
    renderApp(<ReportsPanel projectId="p1" />, { permissions: ["reports:read", "reports:generate"] });
    await userEvent.click(await screen.findByRole("button", { name: "Add testers" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Testers" }));
    expect(dialog.getByRole("button", { name: "Add tester" })).toBeDisabled();
    await userEvent.click(dialog.getByRole("combobox", { name: "Add a tester" }));
    await userEvent.click(await screen.findByRole("option", { name: /Tomi Tester/ }));
    await userEvent.type(dialog.getByRole("textbox", { name: "Role in the test" }), "Lead tester");
    await userEvent.type(dialog.getByRole("textbox", { name: "Qualifications" }), "OSCP");
    await userEvent.click(dialog.getByRole("button", { name: "Add tester" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({
      path: "/projects/p1/testers",
      body: { user_id: "u1", role_in_test: "Lead tester", qualifications: "OSCP" },
    });
  });
});
