import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { FindingRow } from "@/lib/types";
import { FindingsPage } from "./FindingsPage";

const row = (over: Partial<FindingRow>): FindingRow => ({
  id: "f1",
  project_id: "p1",
  target_id: "t1",
  title: "Finding",
  severity: "low",
  confidence: "high",
  cvss_score: 0,
  cvss4_score: 2.3,
  severity_confirmed: false,
  priority: "p4",
  cwe: "CWE-693",
  cve: "",
  owasp_category: "A05:2021",
  endpoint: "/",
  param: "",
  engine: "baseline",
  status: "open",
  is_manual: false,
  last_seen_at: "2026-10-27T12:00:00Z",
  target_hostname: "shop.example",
  in_latest_scan: true,
  latest_run: "reported",
  ...over,
});

const FINDINGS = [
  row({ id: "a", title: "Known-vulnerable Apache", severity: "critical", priority: "p1", cvss4_score: 9.3, cve: "CVE-2021-41773" }),
  row({ id: "b", title: "Sensitive file exposed", severity: "high", priority: "p2", cvss4_score: 8.7, status: "closed" }),
  row({ id: "c", title: "Missing security header", severity: "low", target_hostname: "api.example" }),
];

const auth: AuthValue = {
  user: null,
  isLoading: false,
  can: () => true,
  refetch: vi.fn(),
  logout: vi.fn(),
};

function Where() {
  return <output data-testid="where">{useLocation().search}</output>;
}

function renderPage(url = "/findings") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <AuthContext value={auth}>
        <MemoryRouter initialEntries={[url]}>
          <FindingsPage />
          <Where />
        </MemoryRouter>
      </AuthContext>
    </QueryClientProvider>,
  );
}

const titles = () =>
  within(screen.getByRole("table"))
    .getAllByRole("row")
    .slice(1)
    .map((r) => r.querySelector("td:nth-child(3) .font-medium")?.textContent);

describe("FindingsPage", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const json = { headers: { "content-type": "application/json" } };
        // The list, or (for an opened finding) a detail lookup this test doesn't serve.
        return url === "/api/findings"
          ? new Response(JSON.stringify(FINDINGS), json)
          : new Response(JSON.stringify({ detail: "Not found" }), { status: 404, ...json });
      }),
    );
  });
  afterEach(() => vi.unstubAllGlobals());

  it("lists findings by priority", async () => {
    renderPage();
    expect(await screen.findByText("Known-vulnerable Apache")).toBeInTheDocument();
    expect(titles()).toEqual(["Known-vulnerable Apache", "Sensitive file exposed", "Missing security header"]);
  });

  it("starts from the filters in the URL", async () => {
    renderPage("/findings?status=unresolved&sev=critical");
    expect(await screen.findByText("Known-vulnerable Apache")).toBeInTheDocument();
    expect(titles()).toEqual(["Known-vulnerable Apache"]);
  });

  it("ignores a filter value it doesn't know", async () => {
    renderPage("/findings?sev=bogus");
    expect(await screen.findByText("Known-vulnerable Apache")).toBeInTheDocument();
    expect(titles()).toHaveLength(3);
  });

  it("searches across title, CVE and target, and mirrors the search into the URL", async () => {
    renderPage();
    await screen.findByText("Known-vulnerable Apache");
    const search = screen.getByRole("searchbox", { name: "Search findings" });
    await userEvent.type(search, "cve-2021");
    expect(titles()).toEqual(["Known-vulnerable Apache"]);
    await vi.waitFor(() => expect(screen.getByTestId("where")).toHaveTextContent("?q=cve-2021"));

    await userEvent.clear(search);
    await userEvent.type(search, "api.example");
    expect(titles()).toEqual(["Missing security header"]);
  });

  it("offers to clear filters when nothing matches", async () => {
    renderPage();
    await screen.findByText("Known-vulnerable Apache");
    await userEvent.type(screen.getByRole("searchbox", { name: "Search findings" }), "zzz");
    expect(screen.getByText("No findings match")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(titles()).toHaveLength(3);
  });

  it("sorts by a column header", async () => {
    renderPage();
    await screen.findByText("Known-vulnerable Apache");
    await userEvent.click(screen.getByRole("button", { name: "Finding" }));
    expect(titles()).toEqual(["Known-vulnerable Apache", "Missing security header", "Sensitive file exposed"]);
  });

  it("puts an opened finding in the URL so it can be linked", async () => {
    renderPage();
    await userEvent.click(await screen.findByText("Sensitive file exposed"));
    expect(screen.getByTestId("where")).toHaveTextContent("?finding=b");
  });
});
