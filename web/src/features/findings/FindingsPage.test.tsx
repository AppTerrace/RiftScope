import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { FindingRow, FindingStatus, Me } from "@/lib/types";
import { renderApp } from "@/test/harness";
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

const ME = "u-me";
const UNRESOLVED: FindingStatus[] = ["open", "confirmed", "assigned", "in_progress", "fix_claimed", "retest", "reopened"];
const VIEW: Record<string, (f: FindingRow) => boolean> = {
  open: (f) => UNRESOLVED.includes(f.status),
  triage: (f) => f.status === "open" || f.status === "reopened",
  retest: (f) => f.status === "fix_claimed" || f.status === "retest",
  developers: (f) => f.status === "assigned" || f.status === "in_progress",
  mine: (f) => UNRESOLVED.includes(f.status) && f.assignee_id === ME,
  not_retested: (f) => UNRESOLVED.includes(f.status) && f.latest_run === "not_checked",
  closed: (f) => ["closed", "remediated", "false_positive", "risk_accepted"].includes(f.status),
};
const SEVERITIES = ["info", "low", "medium", "high", "critical"];
const json = { "content-type": "application/json" };

/** GET /findings, /findings/summary and /findings/views as the API answers
 *  them: filtered by view, sorted and cut into a page there, with the number
 *  of matches in a header. */
function serve(all: FindingRow[], url: string): Response {
  const { pathname, searchParams: p } = new URL(url, "http://localhost");
  if (pathname === "/api/findings/views") {
    const counts = Object.fromEntries(Object.entries(VIEW).map(([v, keep]) => [v, all.filter(keep).length]));
    return new Response(JSON.stringify({ ...counts, all: all.length }), { headers: json });
  }
  const q = (p.get("q") ?? "").toLowerCase();
  const inView = VIEW[p.get("view") ?? ""] ?? (() => true);
  const matches = all.filter(
    (f) =>
      inView(f) &&
      (!p.get("severity") || f.severity === p.get("severity")) &&
      (!p.get("status") || f.status === p.get("status")) &&
      (!p.get("priority") || f.priority === p.get("priority")) &&
      (p.get("lead") !== "true" || f.lead) &&
      (!q || [f.title, f.cwe, f.cve, f.endpoint, f.target_hostname].some((v) => v.toLowerCase().includes(q))),
  );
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

function Where() {
  const { pathname, search } = useLocation();
  return <output data-testid="where">{pathname + search}</output>;
}

const ALL = ["findings:read", "findings:write", "findings:triage", "targets:read"];

function renderPage(url = "/findings", { permissions = ALL, user = null }: { permissions?: string[]; user?: Me | null } = {}) {
  return renderApp(
    <>
      <FindingsPage />
      <Where />
    </>,
    { url, permissions, user },
  );
}

const titles = () =>
  within(screen.getByRole("table"))
    .getAllByRole("row", { name: /^Open finding: / })
    .map((r) => r.getAttribute("aria-label")!.replace("Open finding: ", ""));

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
        return url.startsWith("/api/findings?") || url.startsWith("/api/findings/summary") || url === "/api/findings/views"
          ? serve(all, url)
          : new Response(JSON.stringify({ detail: "Not found" }), { status: 404, headers: json });
      }),
    );
  });
  afterEach(() => vi.unstubAllGlobals());

  it("opens on Open work, most urgent first", async () => {
    renderPage();
    expect(await screen.findByText("Known-vulnerable Apache")).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "Findings" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Open work/ })).toHaveAttribute("aria-selected", "true");
    // What is closed is not work.
    expect(titles()).toEqual(["Known-vulnerable Apache", "Missing security header"]);
    expect(requests.find((u) => u.startsWith("/api/findings?"))).toContain("view=open");
  });

  it("says how much is open and how much waits for triage", async () => {
    all = [...FINDINGS, row({ id: "d", status: "confirmed" }), row({ id: "e", status: "reopened" })];
    renderPage();
    expect(await screen.findByText("4 open · 3 waiting for triage")).toBeInTheDocument();
  });

  it("starts from the filters in the URL", async () => {
    renderPage("/findings?status=unresolved&sev=critical");
    expect(await screen.findByText("Known-vulnerable Apache")).toBeInTheDocument();
    expect(titles()).toEqual(["Known-vulnerable Apache"]);
    // An address from before the saved views: "unresolved" is Open work.
    expect(screen.getByRole("tab", { name: /Open work/ })).toHaveAttribute("aria-selected", "true");
  });

  it("ignores a filter value it doesn't know", async () => {
    renderPage("/findings?sev=bogus&view=bogus");
    expect(await screen.findByText("Known-vulnerable Apache")).toBeInTheDocument();
    expect(titles()).toHaveLength(2);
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
    await vi.waitFor(() => expect(titles()).toHaveLength(2));
  });

  it("sorts by a column header", async () => {
    renderPage("/findings?view=all");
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
      "/api/findings?view=open&sort=priority&dir=asc&limit=25&offset=0",
    );
    expect(screen.getByText("1–25 of 60")).toBeInTheDocument();
    // The severity filter counts every match, not the rows on the page.
    await userEvent.click(screen.getByRole("combobox", { name: "Filter by severity" }));
    expect(await screen.findByRole("option", { name: /^High/ })).toHaveTextContent("7");
    await userEvent.keyboard("{Escape}");

    await userEvent.click(screen.getByRole("button", { name: "Next page" }));
    await vi.waitFor(() => expect(screen.getByText("26–50 of 60")).toBeInTheDocument());
    expect(requests.at(-1)).toContain("limit=25&offset=25");
  });

  it("asks for the leads alone when a link says so, and lets that filter go", async () => {
    all = [...FINDINGS, row({ id: "l", title: "Possible SQL injection", confidence: "medium", lead: true })];
    renderPage("/findings?status=leads");
    expect(await screen.findByText("Possible SQL injection")).toBeInTheDocument();
    expect(requests.find((u) => u.startsWith("/api/findings?"))).toContain("lead=true");
    expect(requests.find((u) => u.startsWith("/api/findings/summary?"))).toContain("lead=true");
    expect(screen.getByRole("tab", { name: /To triage/ })).toHaveAttribute("aria-selected", "true");

    await userEvent.click(screen.getByRole("button", { name: "Remove the filter: Unconfirmed only" }));
    await vi.waitFor(() => expect(titles()).toEqual(["Known-vulnerable Apache", "Missing security header", "Possible SQL injection"]));
    expect(requests.at(-1)).not.toContain("lead=");
    // Still the view the link opened.
    expect(screen.getByTestId("where")).toHaveTextContent("/findings?view=triage");
  });

  it("keeps a link to a status exact, on the view that holds it", async () => {
    all = [...FINDINGS, row({ id: "r", title: "Being retested", status: "retest" }), row({ id: "x", title: "Fix waiting", status: "fix_claimed" })];
    renderPage("/findings?status=fix_claimed");
    expect(await screen.findByText("Fix waiting")).toBeInTheDocument();
    expect(titles()).toEqual(["Fix waiting"]);
    expect(screen.getByRole("tab", { name: /Fix to verify/ })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("button", { name: "Remove the filter: Fix claimed only" })).toBeInTheDocument();
  });

  it("opens a finding's own page, and an old link to one leads there", async () => {
    const page = renderPage();
    await userEvent.click(await screen.findByText("Missing security header"));
    expect(screen.getByTestId("where")).toHaveTextContent("/findings/c");
    page.unmount();

    renderPage("/findings?finding=b");
    expect(screen.getByTestId("where")).toHaveTextContent("/findings/b");
  });
});

describe("FindingsPage · saved views", () => {
  let all: FindingRow[] = [];
  const requests: string[] = [];
  beforeEach(() => {
    requests.length = 0;
    all = [
      row({ id: "o", title: "Open one", status: "open" }),
      row({ id: "c", title: "Confirmed one", status: "confirmed", priority: "p1" }),
      row({ id: "f", title: "Fix claimed one", status: "fix_claimed", priority: "p2" }),
      row({ id: "w", title: "Being fixed", status: "in_progress", assignee_id: ME, assignee_name: "Me" }),
      row({ id: "n", title: "Not looked at again", status: "confirmed", latest_run: "not_checked" }),
      row({ id: "x", title: "Closed one", status: "closed" }),
    ];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        requests.push(url);
        return serve(all, url);
      }),
    );
  });
  afterEach(() => vi.unstubAllGlobals());

  it("counts each view and keeps the one chosen in the URL", async () => {
    renderPage();
    await screen.findByText("Open one");
    const tab = (name: RegExp) => screen.getByRole("tab", { name });
    await vi.waitFor(() => expect(tab(/Open work/)).toHaveTextContent("5"));
    expect(tab(/To triage/)).toHaveTextContent("1");
    expect(tab(/Fix to verify/)).toHaveTextContent("1");
    expect(tab(/Not checked by latest run/)).toHaveTextContent("1");
    expect(tab(/With developers/)).toHaveTextContent("1");
    expect(tab(/Closed/)).toHaveTextContent("1");
    expect(tab(/^All/)).toHaveTextContent("6");

    await userEvent.click(tab(/Fix to verify/));
    await vi.waitFor(() => expect(titles()).toEqual(["Fix claimed one"]));
    expect(screen.getByTestId("where")).toHaveTextContent("/findings?view=retest");
    expect(requests.at(-1)).toContain("view=retest");

    await userEvent.click(tab(/Open work/));
    await vi.waitFor(() => expect(titles()).toHaveLength(5));
    expect(screen.getByTestId("where")).toHaveTextContent(/^\/findings$/);
  });

  it("opens on the view a link names", async () => {
    renderPage("/findings?view=closed");
    expect(await screen.findByText("Closed one")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Closed/ })).toHaveAttribute("aria-selected", "true");
    expect(requests.find((u) => u.startsWith("/api/findings?"))).toContain("view=closed");
  });

  it("asks for everything on All", async () => {
    renderPage("/findings?view=all");
    await screen.findByText("Closed one");
    expect(titles()).toHaveLength(6);
    expect(requests.find((u) => u.startsWith("/api/findings?"))).not.toContain("view=");
  });

  it("shows Assigned to me to those findings are given to, or who have some", async () => {
    const admin = { id: "u-admin", role: "Admin" } as Me;
    const { unmount } = renderPage("/findings", { user: admin });
    await screen.findByText("Open one");
    await vi.waitFor(() => expect(screen.getByRole("tab", { name: /^All/ })).toHaveTextContent("6"));
    // An admin with something assigned sees it.
    expect(screen.getByRole("tab", { name: /Assigned to me/ })).toHaveTextContent("1");
    unmount();

    all = all.map((f) => ({ ...f, assignee_id: null }));
    const second = renderPage("/findings", { user: admin });
    await screen.findByText("Open one");
    await vi.waitFor(() => expect(screen.getByRole("tab", { name: /^All/ })).toHaveTextContent("6"));
    expect(screen.queryByRole("tab", { name: /Assigned to me/ })).not.toBeInTheDocument();
    second.unmount();

    // A developer is who findings are given to: the view is there, empty or not.
    renderPage("/findings", { user: { id: "u-dev", role: "Developer" } as Me });
    await screen.findByText("Open one");
    expect(await screen.findByRole("tab", { name: /Assigned to me/ })).toBeInTheDocument();
  });

  it("offers the rules and New finding to those who may use them", async () => {
    const { unmount } = renderPage();
    await screen.findByText("Open one");
    expect(screen.getByRole("link", { name: "Rules for false positives" })).toHaveAttribute("href", "/findings/rules");
    expect(screen.getByRole("button", { name: "New finding" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export CSV/ })).toBeInTheDocument();
    unmount();

    // A client viewer reads.
    renderPage("/findings", { permissions: ["findings:read"] });
    await screen.findByText("Open one");
    expect(screen.queryByRole("link", { name: "Rules for false positives" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New finding" })).not.toBeInTheDocument();
    // Nothing to tick: changing findings together is triage's.
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  });
});

describe("FindingsPage · a finding written down by hand", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens the new finding's page once it is recorded", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === "/api/targets") {
          return new Response(JSON.stringify([{ id: "t1", hostname: "shop.example", project_name: "Q4" }]), { headers: json });
        }
        if (init?.method === "POST" && url === "/api/targets/t1/findings") {
          return new Response(JSON.stringify(row({ id: "new1", is_manual: true })), { status: 201, headers: json });
        }
        return serve(FINDINGS, url);
      }),
    );
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "New finding" }));
    const dialog = within(await screen.findByRole("dialog", { name: "New finding" }));
    await userEvent.click(dialog.getByRole("combobox", { name: "Target" }));
    await userEvent.click(await screen.findByRole("option", { name: /shop\.example/ }));
    await userEvent.type(dialog.getByLabelText("Title"), "IDOR on invoice export");
    await userEvent.click(dialog.getByRole("button", { name: "Add finding" }));
    await vi.waitFor(() => expect(screen.getByTestId("where")).toHaveTextContent("/findings/new1"));
  });
});

describe("FindingsPage · changing many findings at once", () => {
  let all: FindingRow[] = [];
  const patches: { id: string; body: Record<string, unknown> }[] = [];
  let refuse: Set<string>;

  beforeEach(() => {
    patches.length = 0;
    refuse = new Set();
    all = [
      row({ id: "o", title: "Open one", status: "open", priority: "p3" }),
      row({ id: "c", title: "Confirmed one", status: "confirmed", priority: "p2" }),
      row({ id: "i", title: "Being fixed", status: "in_progress", priority: "p4", assignee_id: "u-sam", assignee_name: "Sam Developer" }),
    ];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        const method = init?.method ?? "GET";
        const one = /^\/api\/findings\/([^/?]+)$/.exec(url);
        if (method === "PATCH" && one) {
          const id = one[1]!;
          const body = JSON.parse(init!.body as string) as Record<string, unknown>;
          patches.push({ id, body });
          if (refuse.has(id)) {
            return new Response(JSON.stringify({ detail: "Cannot move a finding from open to fix_claimed" }), {
              status: 409,
              headers: json,
            });
          }
          all = all.map((f) => (f.id === id ? ({ ...f, ...body } as FindingRow) : f));
          return new Response(JSON.stringify(all.find((f) => f.id === id)), { headers: json });
        }
        if (url === "/api/assignees") {
          return new Response(
            JSON.stringify([{ id: "u-sam", name: "Sam Developer", email: "sam@acme.test", role: "Developer" }]),
            { headers: json },
          );
        }
        return serve(all, url);
      }),
    );
  });
  afterEach(() => vi.unstubAllGlobals());

  const lastToast = () => toastStore.getSnapshot().at(-1);
  const tick = async (...titles: string[]) => {
    for (const t of titles) await userEvent.click(await screen.findByRole("checkbox", { name: `Select ${t}` }));
  };

  it("moves the ones that may move, skips and counts the rest, in one toast", async () => {
    renderPage();
    await tick("Open one", "Confirmed one", "Being fixed");
    const bar = within(screen.getByRole("region", { name: "Selected findings" }));
    expect(bar.getByText("3 selected")).toBeInTheDocument();

    await userEvent.click(bar.getByRole("button", { name: /Change status/ }));
    // How many of the selection each step is open to.
    expect(await screen.findByRole("menuitem", { name: /Confirmed\s*1 of 3/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("menuitem", { name: /Confirmed/ }));

    await vi.waitFor(() => expect(lastToast()?.title).toBe("Moved 1 finding to Confirmed"));
    expect(lastToast()?.description).toBe("2 skipped: not possible from their status.");
    // Only the open one was sent: a confirmed finding is already there, and one
    // being fixed cannot go back that far.
    expect(patches).toEqual([{ id: "o", body: { status: "confirmed" } }]);
    // Done: nothing is ticked any more.
    await vi.waitFor(() => expect(screen.queryByRole("region", { name: "Selected findings" })).not.toBeInTheDocument());
  });

  it("counts a step the server refuses as skipped", async () => {
    refuse = new Set(["i"]);
    renderPage();
    await tick("Being fixed");
    await userEvent.click(screen.getByRole("button", { name: /Change status/ }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Fix claimed/ }));
    await vi.waitFor(() => expect(lastToast()?.title).toBe("Nothing changed"));
    expect(lastToast()?.description).toBe("1 skipped: not possible from their status.");
    expect(patches).toEqual([{ id: "i", body: { status: "fix_claimed" } }]);
  });

  it("assigns the selection, moving a confirmed finding to Assigned with it", async () => {
    renderPage();
    await tick("Open one", "Confirmed one");
    await userEvent.click(screen.getByRole("button", { name: /Assign/ }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Sam Developer/ }));
    await vi.waitFor(() => expect(lastToast()?.title).toBe("Assigned 2 findings to Sam Developer"));
    expect(patches).toEqual(
      expect.arrayContaining([
        { id: "o", body: { assignee_id: "u-sam" } },
        { id: "c", body: { assignee_id: "u-sam", status: "assigned" } },
      ]),
    );
    expect(patches).toHaveLength(2);
  });

  it("sets the priority of the selection", async () => {
    renderPage();
    await userEvent.click(await screen.findByRole("checkbox", { name: "Select every finding on this page" }));
    expect(screen.getByText("3 selected")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Set priority/ }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /P1/ }));
    await vi.waitFor(() => expect(lastToast()?.title).toBe("Set 3 findings to P1"));
    expect(patches.map((p) => p.body)).toEqual([{ priority: "p1" }, { priority: "p1" }, { priority: "p1" }]);
  });

  it("clears the selection on request and when the view changes", async () => {
    renderPage();
    await tick("Open one");
    await userEvent.click(screen.getByRole("button", { name: "Clear selection" }));
    expect(screen.queryByRole("region", { name: "Selected findings" })).not.toBeInTheDocument();

    await tick("Open one");
    await userEvent.click(screen.getByRole("tab", { name: /To triage/ }));
    await vi.waitFor(() => expect(screen.queryByRole("region", { name: "Selected findings" })).not.toBeInTheDocument());
    expect(screen.getByRole("checkbox", { name: "Select Open one" })).not.toBeChecked();
  });
});
