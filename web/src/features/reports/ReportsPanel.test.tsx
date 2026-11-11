import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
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
} as Report;

function renderPanel(permissions: string[], reports: Report[] = [REPORT]) {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      return new Response(JSON.stringify(reports), { headers: { "content-type": "application/json" } });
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
});
