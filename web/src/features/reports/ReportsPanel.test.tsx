import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import { toastStore } from "@/lib/toast";
import type { Report } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { ReportsPanel } from "./ReportsPanel";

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
} as Report;

function renderPanel(permissions: string[], reports: Report[] = [REPORT]) {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${url}${typeof init?.body === "string" ? ` ${init.body}` : ""}`);
      const body = init?.method === "POST" ? { ...REPORT, id: "new" } : reports;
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
        <ReportsPanel projectId="p1" />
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
