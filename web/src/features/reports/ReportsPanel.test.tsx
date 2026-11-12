import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { Report } from "@/lib/types";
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

  it("shows the newest of each report, whether it is up to date, and the files before it", async () => {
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

    const latest = within(await screen.findByRole("list", { name: "Latest reports" }));
    expect(latest.getAllByRole("listitem")).toHaveLength(3);
    expect(screen.getByText("2 of 3")).toBeInTheDocument();
    expect(latest.getAllByText("Up to date")).toHaveLength(2);
    const tracker = latest.getByText("Tracker export").closest("li")!;
    expect(within(tracker).getByText("Outdated")).toBeInTheDocument();
    expect(tracker).toHaveTextContent(/9 findings · com\.toyota\.stg/);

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

    const history = within(screen.getByRole("region", { name: "History" }));
    expect(history.getByText("2 runs · 5 files")).toBeInTheDocument();
    expect(history.getAllByRole("row")).toHaveLength(6); // the header, and five files
  });

  it("pages the history five files at a time", async () => {
    const reports = Array.from({ length: 12 }, (_, i) => ({
      ...REPORT,
      id: `r${i}`,
      filename: `exec-${i}.pdf`,
      created_at: new Date(Date.parse("2026-11-12T12:00:00Z") - i * 86400_000).toISOString(),
    })) as Report[];
    renderPanel(["reports:read"], reports);
    const history = within(await screen.findByRole("region", { name: "History" }));
    expect(history.getAllByRole("row")).toHaveLength(6);
    expect(history.getByText("1–5 of 12")).toBeInTheDocument();
    await userEvent.click(history.getByRole("button", { name: /next/i }));
    expect(history.getByText("6–10 of 12")).toBeInTheDocument();
    expect(history.getByRole("link", { name: "Download exec-5.pdf" })).toBeInTheDocument();
  });
});
