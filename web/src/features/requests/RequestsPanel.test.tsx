/* The Requests tab of a target: what its scans sent and held back, filtered
   by what the address says, counted, paged by cursor, and exported. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { apiError, renderApp, stubApi } from "@/test/harness";
import { RequestsPanel } from "./RequestsPanel";
import {
  filterParams,
  REQUEST_DEFAULTS,
  shownAddress,
  statusTone,
  statusWords,
  type RequestLogPage,
  type RequestRow,
} from "./requestLog";

class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const PT = "11111111-1111-4111-8111-111111111111";
const S1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const S2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

const row = (over: Partial<RequestRow>): RequestRow => ({
  scan_id: S1,
  round: null,
  seq: 1,
  check: "input_reflection",
  method: "GET",
  url: "https://shop.example/api/items?id=1",
  allowed: true,
  status: 200,
  why: [],
  elapsed_ms: 12,
  created_at: "2026-11-12T13:05:09Z",
  findings: [],
  ...over,
});

const ROWS: RequestRow[] = [
  row({ seq: 3, url: "https://shop.example/admin?token=[REDACTED:credential]", status: 403 }),
  row({
    seq: 2,
    method: "POST",
    url: "https://pay.example/charge",
    allowed: false,
    status: null,
    elapsed_ms: null,
    why: [{ code: "out_of_scope", label: "Out of scope" }],
  }),
  row({
    scan_id: S2,
    round: 2,
    seq: 7,
    check: "open_redirect",
    findings: [{ id: "f1", title: "Reflected XSS in search", severity: "high", role: "proof" }],
  }),
];

const page = (over: Partial<RequestLogPage> = {}): RequestLogPage => ({
  rows: ROWS,
  next_cursor: null,
  counts: {
    total: 3,
    refused: 1,
    bands: { "2xx": 1, "3xx": 0, "4xx": 1, "5xx": 0, none: 0, other: 0 },
    refused_why: [{ code: "out_of_scope", label: "Out of scope", count: 1 }],
    scans: { [S1]: 2, [S2]: 1 },
    checks: { input_reflection: 2, open_redirect: 1 },
    methods: { GET: 2, POST: 1 },
  },
  scans: [
    {
      id: S2,
      pentest_id: PT,
      round: 2,
      profile: "full",
      intensity: "active",
      status: "completed",
      created_at: "2026-11-12T12:00:00Z",
      started_at: "2026-11-12T12:01:00Z",
      finished_at: "2026-11-12T12:30:00Z",
    },
    {
      id: S1,
      pentest_id: null,
      round: null,
      profile: "full",
      intensity: "active",
      status: "completed",
      created_at: "2026-11-10T12:00:00Z",
      started_at: "2026-11-10T12:01:00Z",
      finished_at: "2026-11-10T12:30:00Z",
    },
  ],
  export_cap: 50000,
  kept_days: 180,
  ...over,
});

function Where() {
  const at = useLocation();
  return <div data-testid="where">{at.pathname + at.search}</div>;
}

function serve(url = "/targets/t1?tab=requests", answer: (path: string) => unknown = () => undefined) {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const calls = stubApi((method, path) => {
    if (method !== "GET") return undefined;
    const custom = answer(path);
    if (custom !== undefined) return custom;
    if (path === "/targets/t1/pentests") {
      return [{ id: PT, target_id: "t1", status: "closed", created_at: "2026-11-12T12:00:00Z", rounds: [{}, {}] }];
    }
    if (/^\/(targets\/t1|pentests\/[0-9a-f-]+)\/requests\?/.test(path)) return page();
    return undefined;
  });
  renderApp(
    <>
      <Where />
      <RequestsPanel targetId="t1" />
    </>,
    { permissions: ["targets:read", "findings:read"], url },
  );
  return calls;
}

/** The reads of the log made so far, as their query strings. */
const reads = (calls: string[]) =>
  calls.filter((c) => /\/requests\?/.test(c)).map((c) => new URLSearchParams(c.split("?")[1]));

describe("the Requests tab", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists what the target's scans sent and held back, newest first", async () => {
    const calls = serve();
    const table = within(await screen.findByRole("table"));
    expect(calls).toContain("GET /targets/t1/requests?order=newest&limit=100");
    const lines = table.getAllByRole("row").slice(1);
    expect(lines).toHaveLength(3);
    // A masked address is shown as the API sent it; nothing here unmasks one.
    expect(lines[0]).toHaveTextContent("GET /admin?token=[REDACTED:credential]");
    expect(lines[0]).toHaveTextContent("403");
    expect(within(lines[0]!).getByRole("link", { name: "Full scan" })).toHaveAttribute("href", `/scans/${S1}`);
    // A refused request says so, and why, as a label.
    expect(lines[1]).toHaveTextContent("Refused");
    expect(lines[1]).toHaveTextContent("Out of scope");
    expect(within(lines[2]!).getByRole("link", { name: "Pentest round 2" })).toHaveAttribute("href", `/scans/${S2}`);
    expect(screen.getByRole("navigation", { name: "Pagination" })).toHaveTextContent("1–3 of 3 requests");
  });

  it("links a request that is a finding's proof to the finding", async () => {
    serve();
    const link = await screen.findByRole("link", { name: "Finding: Reflected XSS in search" });
    expect(link).toHaveAttribute("href", "/findings/f1");
  });

  it("offers refused requests as a filter with their count, and keeps the choice in the address", async () => {
    const calls = serve();
    await screen.findByRole("table");
    const outcome = within(screen.getByRole("radiogroup", { name: "Sent or refused" }));
    const refused = outcome.getByRole("radio", { name: "Refused 1" });
    await userEvent.click(refused);
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=requests&outcome=refused");
    await vi.waitFor(() => expect(reads(calls).some((q) => q.get("allowed") === "false")).toBe(true));
    // Why they were held back, as counts; a refused request has no status to filter by.
    const why = within(await screen.findByRole("list", { name: "Why requests were refused" }));
    expect(why.getByRole("listitem")).toHaveTextContent("Out of scope1");
    expect(screen.queryByRole("radiogroup", { name: "Filter by status" })).not.toBeInTheDocument();
  });

  it("asks for what the address says: check, method, status, path, scan and order", async () => {
    const calls = serve(`/targets/t1?tab=requests&check=input_reflection&method=GET&band=4xx&path=%2Fapi&run=${S1}&order=oldest&outcome=sent`);
    await screen.findByRole("table");
    const asked = reads(calls)[0]!;
    expect(Object.fromEntries(asked)).toEqual({
      scan: S1,
      check: "input_reflection",
      method: "GET",
      allowed: "true",
      band: "4xx",
      path: "/api",
      order: "oldest",
      limit: "100",
    });
    expect(screen.getByRole("combobox", { name: "Filter by check" })).toHaveTextContent("Input reflection");
    expect(screen.getByRole("textbox", { name: "Path starts with" })).toHaveValue("/api");
    expect(screen.getByRole("radio", { name: /^4xx/ })).toHaveAttribute("aria-checked", "true");
  });

  it("filters by status band and by check from the page", async () => {
    const calls = serve();
    await userEvent.click(await screen.findByRole("radio", { name: "4xx 1" }));
    expect(screen.getByTestId("where")).toHaveTextContent("band=4xx");
    await userEvent.click(screen.getByRole("combobox", { name: "Filter by check" }));
    await userEvent.click(await screen.findByRole("option", { name: /^Open redirect/ }));
    expect(screen.getByTestId("where")).toHaveTextContent("check=open_redirect");
    await vi.waitFor(() =>
      expect(reads(calls).some((q) => q.get("band") === "4xx" && q.get("check") === "open_redirect")).toBe(true),
    );
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=requests");
    expect(screen.getByTestId("where")).not.toHaveTextContent("band");
  });

  it("reads one pentest's rounds when the address names it", async () => {
    const calls = serve(`/targets/t1?tab=requests&pentest=${PT}`);
    await screen.findByRole("table");
    expect(calls).toContain(`GET /pentests/${PT}/requests?order=newest&limit=100`);
    expect(calls.some((c) => c.startsWith("GET /targets/t1/requests"))).toBe(false);
    expect(screen.getByRole("columnheader", { name: "Round" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Export CSV/ })).toHaveAttribute("href", `/api/pentests/${PT}/requests.csv`);
    // Back to every scan of the target.
    await userEvent.click(screen.getByRole("combobox", { name: "Scans or one pentest" }));
    await userEvent.click(await screen.findByRole("option", { name: "Every scan of this target" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=requests");
    await vi.waitFor(() => expect(calls).toContain("GET /targets/t1/requests?order=newest&limit=100"));
  });

  it("pages by the cursor the API hands back, counting once", async () => {
    const calls = serve(undefined, (path) => {
      if (!path.startsWith("/targets/t1/requests?")) return undefined;
      const q = new URLSearchParams(path.split("?")[1]);
      if (q.get("cursor") === `${S1}.2`) return page({ rows: [row({ seq: 1 })], next_cursor: null, counts: null });
      return page({ rows: ROWS.slice(0, 2), next_cursor: `${S1}.2`, counts: { ...page().counts!, total: 101 } });
    });
    const nav = within(await screen.findByRole("navigation", { name: "Pagination" }));
    expect(nav.getByText("1–2 of 101 requests")).toBeInTheDocument();
    expect(nav.getByRole("button", { name: "Previous page" })).toBeDisabled();
    await userEvent.click(nav.getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("101–101 of 101 requests")).toBeInTheDocument();
    const second = reads(calls).find((q) => q.get("cursor"))!;
    expect(second.get("cursor")).toBe(`${S1}.2`);
    expect(second.get("counts")).toBe("false");
    expect(screen.getByRole("button", { name: "Next page" })).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Previous page" }));
    expect(await screen.findByText("1–2 of 101 requests")).toBeInTheDocument();
  });

  it("turns the order round from the Time column", async () => {
    const calls = serve();
    await userEvent.click(await screen.findByRole("button", { name: "Time" }));
    expect(screen.getByTestId("where")).toHaveTextContent("order=oldest");
    await vi.waitFor(() => expect(reads(calls).some((q) => q.get("order") === "oldest")).toBe(true));
  });

  it("exports the list as it is filtered, and says where the file is cut", async () => {
    serve("/targets/t1?tab=requests&outcome=refused&path=%2Fapi", (path) =>
      path.startsWith("/targets/t1/requests?")
        ? page({ counts: { ...page().counts!, total: 60210 } })
        : undefined,
    );
    const link = await screen.findByRole("link", { name: /Export CSV/ });
    expect(link).toHaveAttribute("href", "/api/targets/t1/requests.csv?allowed=false&path=%2Fapi");
    expect(link).toHaveAttribute("download");
    expect(screen.getByText("CSV: first 50,000 of 60,210")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About the export" }));
    expect(await screen.findByText(/up to 50,000 rows/)).toBeInTheDocument();
    expect(screen.getByText(/written to the audit log/)).toBeInTheDocument();
  });

  it("says how long the log is kept behind the panel's tip, not on the page", async () => {
    serve();
    await screen.findByRole("table");
    expect(screen.queryByText(/180 days/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About Requests" }));
    expect(await screen.findByText(/removed 180 days after it ended/)).toBeInTheDocument();
  });

  it("says so when nothing is on record, and offers no export", async () => {
    serve(undefined, (path) =>
      path.startsWith("/targets/t1/requests?")
        ? page({ rows: [], counts: { total: 0, refused: 0, bands: {}, refused_why: [], scans: {}, checks: {}, methods: {} }, scans: [] })
        : undefined,
    );
    expect(await screen.findByText("No requests on record")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export CSV/ })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Clear filters" })).not.toBeInTheDocument();
  });

  it("offers to clear the filters when none of the requests match them", async () => {
    serve("/targets/t1?tab=requests&band=5xx", (path) =>
      path.startsWith("/targets/t1/requests?")
        ? page({ rows: [], counts: { ...page().counts!, total: 0 } })
        : undefined,
    );
    expect(await screen.findByText("No requests match")).toBeInTheDocument();
    await userEvent.click(screen.getAllByRole("button", { name: "Clear filters" })[0]!);
    expect(screen.getByTestId("where")).toHaveTextContent("/targets/t1?tab=requests");
    expect(screen.getByTestId("where")).not.toHaveTextContent("band");
  });

  it("says what went wrong when the log cannot be read, and reads again on Retry", async () => {
    let fail = true;
    serve(undefined, (path) =>
      path.startsWith("/targets/t1/requests?") && fail ? apiError(500, "Internal error") : undefined,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load the requests");
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("table")).toBeInTheDocument();
  });
});

describe("the words of a request", () => {
  it("shows a path for a request and a host for a connection", () => {
    expect(shownAddress({ url: "https://shop.example/a%20b?q=1", method: "GET" })).toBe("/a b?q=1");
    expect(shownAddress({ url: "tcp://10.0.0.5:22", method: "TCP" })).toBe("10.0.0.5:22");
    // An SSH server's algorithm lists, read for the cryptographic inventory.
    expect(shownAddress({ url: "tcp://10.0.0.5:22", method: "SSH" })).toBe("10.0.0.5:22");
    // A row some engines write has no scheme: shown as it is.
    expect(shownAddress({ url: "shop.example:443", method: "CONNECT" })).toBe("shop.example:443");
  });

  it("puts a word where a connection has no HTTP status", () => {
    expect(statusWords({ allowed: false, status: null, method: "GET" })).toBe("Refused");
    expect(statusWords({ allowed: true, status: 0, method: "TCP" })).toBe("open");
    expect(statusWords({ allowed: true, status: 0, method: "TLSv1.0" })).toBe("ok");
    expect(statusWords({ allowed: true, status: 0, method: "SSH" })).toBe("read");
    // A server that waits for the client's line was not read: an answer, not an error.
    expect(statusWords({ allowed: true, status: null, method: "SSH" })).toBe("not read");
    expect(statusTone({ allowed: true, status: null, method: "SSH" })).toBe("text-fg-muted");
    expect(statusTone({ allowed: false, status: null, method: "SSH" })).toBe("text-danger");
    expect(statusWords({ allowed: true, status: null, method: "GET" })).toBe("—");
    expect(statusWords({ allowed: true, status: 404, method: "GET" })).toBe("404");
  });

  it("asks for no status band of refused requests, and for no id that is not one", () => {
    const q = filterParams({ ...REQUEST_DEFAULTS, outcome: "refused", band: "4xx", run: "nonsense" });
    expect(q.toString()).toBe("allowed=false");
  });
});
