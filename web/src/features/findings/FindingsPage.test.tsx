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

const UNRESOLVED = ["open", "confirmed", "assigned", "in_progress", "fix_claimed", "retest", "reopened"];
const SEVERITIES = ["info", "low", "medium", "high", "critical"];

/** GET /findings and /findings/summary as the API answers them: filtered,
 *  sorted and cut into a page there, with the number of matches in a header. */
function serve(all: FindingRow[], url: string): Response {
  const { pathname, searchParams: p } = new URL(url, "http://localhost");
  const q = (p.get("q") ?? "").toLowerCase();
  const matches = all.filter(
    (f) =>
      (!p.get("severity") || f.severity === p.get("severity")) &&
      (!p.get("status") || f.status === p.get("status")) &&
      (!p.get("priority") || f.priority === p.get("priority")) &&
      (p.get("unresolved") !== "true" || UNRESOLVED.includes(f.status)) &&
      (!q || [f.title, f.cwe, f.cve, f.endpoint, f.target_hostname].some((v) => v.toLowerCase().includes(q))),
  );
  const json = { "content-type": "application/json" };
  if (pathname === "/api/findings/summary") {
    const by_severity = Object.fromEntries(SEVERITIES.map((s) => [s, matches.filter((f) => f.severity === s).length]));
    return new Response(JSON.stringify({ total: matches.length, by_severity, by_status: {} }), { headers: json });
  }
  const key: Record<string, (f: FindingRow) => string | number> = {
    priority: (f) => f.priority ?? "p9",
    severity: (f) => SEVERITIES.indexOf(f.severity),
    title: (f) => f.title,
  };
  const get = key[p.get("sort") ?? "priority"]!;
  const sign = p.get("dir") === "desc" ? -1 : 1;
  const sorted = [...matches].sort((a, b) => (get(a) < get(b) ? -sign : get(a) > get(b) ? sign : 0));
  const offset = Number(p.get("offset") ?? 0);
  const page = sorted.slice(offset, offset + Number(p.get("limit") ?? 200));
  return new Response(JSON.stringify(page), { headers: { ...json, "X-Total-Count": String(matches.length) } });
}

describe("FindingsPage", () => {
  let all = FINDINGS;
  const requests: string[] = [];

  beforeEach(() => {
    all = FINDINGS;
    requests.length = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        requests.push(url);
        // The list and its counts, or (for an opened finding) a detail lookup this test doesn't serve.
        return url.startsWith("/api/findings?") || url.startsWith("/api/findings/summary")
          ? serve(all, url)
          : new Response(JSON.stringify({ detail: "Not found" }), {
              status: 404,
              headers: { "content-type": "application/json" },
            });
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
    await vi.waitFor(() => expect(titles()).toEqual(["Known-vulnerable Apache"]));
    expect(screen.getByTestId("where")).toHaveTextContent("?q=cve-2021");
    // The server ran the search, once the typing had paused.
    expect(requests.filter((u) => u.startsWith("/api/findings?") && u.includes("q="))).toHaveLength(1);

    await userEvent.clear(search);
    await userEvent.type(search, "api.example");
    await vi.waitFor(() => expect(titles()).toEqual(["Missing security header"]));
  });

  it("offers to clear filters when nothing matches", async () => {
    renderPage();
    await screen.findByText("Known-vulnerable Apache");
    await userEvent.type(screen.getByRole("searchbox", { name: "Search findings" }), "zzz");
    expect(await screen.findByText("No findings match")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    await vi.waitFor(() => expect(titles()).toHaveLength(3));
  });

  it("sorts by a column header", async () => {
    renderPage();
    await screen.findByText("Known-vulnerable Apache");
    await userEvent.click(screen.getByRole("button", { name: "Finding" }));
    await vi.waitFor(() =>
      expect(titles()).toEqual(["Known-vulnerable Apache", "Missing security header", "Sensitive file exposed"]),
    );
    expect(requests.at(-1)).toContain("sort=title&dir=asc");
  });

  it("asks the server for one page at a time", async () => {
    all = Array.from({ length: 60 }, (_, i) =>
      row({ id: `n${i}`, title: `Finding ${String(i).padStart(2, "0")}`, priority: "p3", severity: i < 7 ? "high" : "low" }),
    );
    renderPage("/findings?status=unresolved");
    expect(await screen.findByText("Finding 00")).toBeInTheDocument();
    expect(titles()).toHaveLength(25);
    expect(requests.find((u) => u.startsWith("/api/findings?"))).toBe(
      "/api/findings?unresolved=true&sort=priority&dir=asc&limit=25&offset=0",
    );
    // The severity tabs count every match, not the rows on the page.
    expect(screen.getByRole("radio", { name: /High/ })).toHaveTextContent("7");
    expect(screen.getByText("1–25 of 60")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Next page" }));
    await vi.waitFor(() => expect(screen.getByText("26–50 of 60")).toBeInTheDocument());
    expect(requests.at(-1)).toContain("limit=25&offset=25");
  });

  it("asks for the leads alone, or for what is established", async () => {
    renderPage("/findings?status=leads");
    await screen.findByText("Known-vulnerable Apache");
    expect(requests.find((u) => u.startsWith("/api/findings?"))).toContain("lead=true");
    expect(requests.find((u) => u.startsWith("/api/findings/summary?"))).toContain("lead=true");
  });

  it("puts an opened finding in the URL so it can be linked", async () => {
    renderPage();
    await userEvent.click(await screen.findByText("Sensitive file exposed"));
    expect(screen.getByTestId("where")).toHaveTextContent("?finding=b");
  });
});
