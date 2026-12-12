import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { FindingRow, Scan, ScanRequest } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { ScanDetailDialog } from "./ScanDetailDialog";

const SCAN = {
  id: "s1",
  project_id: "p1",
  target_id: "t1",
  status: "running",
  profile: "full",
  intensity: "active",
  severity_floor: "info",
  test_classes: ["security_headers"],
  destructive: false,
  plan: {},
  engines: {},
  requests_made: 0,
  requests_blocked: 0,
  findings_new: 0,
  findings_total: 0,
  findings_reopened: 0,
  blocked_reasons: [],
  error: "",
  partial_reason: "",
  approved_at: "2026-10-27T12:00:00Z",
  decision_note: "",
  started_at: "2026-10-27T12:00:01Z",
  finished_at: null,
  created_at: "2026-10-27T12:00:00Z",
} as unknown as Scan;

const request = (seq: number): ScanRequest => ({
  seq,
  check: "security_headers",
  method: "GET",
  url: `https://shop.example/p/${seq}`,
  allowed: true,
  status: 200,
  reasons: [],
  elapsed_ms: 12,
  created_at: "2026-10-27T12:00:02Z",
});

/** The log endpoint as the server answers it: what came after `after`, in order, `limit` at most. */
function serve(log: ScanRequest[], path: string): ScanRequest[] {
  const q = new URLSearchParams(path.split("?")[1]);
  const after = Number(q.get("after") ?? 0);
  return log.filter((r) => r.seq > after).slice(0, Number(q.get("limit") ?? 500));
}

describe("scan detail · the request log of a long scan", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("follows the log past the server's page size, reads only what is new, and stops when the scan has ended", async () => {
    const log = Array.from({ length: 4100 }, (_, i) => request(i + 1));
    let scan = SCAN;
    const calls = stubApi((_method, path) => {
      if (path === "/scans/s1") return scan;
      if (path.startsWith("/scans/s1/requests")) return serve(log, path);
      if (path === "/scans/s1/findings") return [];
      return undefined;
    });
    const reads = () => calls.filter((c) => c.includes("/scans/s1/requests")).map((c) => c.split("?")[1]);
    renderApp(<ScanDetailDialog scan={SCAN} open onOpenChange={() => {}} />, { permissions: ["targets:read"] });
    const dialog = await screen.findByRole("dialog");

    // Three reads bring the whole log, each from where the last one ended.
    // Generous waits: each read renders 2,000 rows, which a busy machine takes its time over.
    expect(await within(dialog).findByText("4,100 requests so far", undefined, { timeout: 20_000 })).toBeInTheDocument();
    expect(reads().slice(0, 3)).toEqual(["after=0&limit=2000", "after=2000&limit=2000", "after=4000&limit=2000"]);
    expect(within(dialog).getByText(/Requests · 4,100/)).toHaveTextContent(/showing the last 2.000 of 4.100/);
    expect(within(dialog).getByTitle("https://shop.example/p/4100")).toBeInTheDocument();
    expect(within(dialog).queryByTitle("https://shop.example/p/2100")).not.toBeInTheDocument();

    // A request sent since then arrives on the next look, asked for by its place in the log.
    log.push(request(4101));
    expect(await within(dialog).findByText("4,101 requests so far", undefined, { timeout: 15_000 })).toBeInTheDocument();
    expect(reads()).toContain("after=4100&limit=2000");

    // The scan ends: one last read, then no more.
    scan = { ...SCAN, status: "completed", finished_at: "2026-10-27T12:05:00Z", requests_made: 4101 };
    await vi.waitFor(() => expect(reads().filter((r) => r === "after=4101&limit=2000").length).toBeGreaterThan(0), {
      timeout: 15_000,
    });
    await within(dialog).findByText(/Requests · 4,101/);
    const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
    await wait(1500); // the read that was under way when it ended
    const settled = reads().length;
    await wait(1500);
    expect(reads().length).toBe(settled);
  }, 90_000);
});

const finding = (n: number): FindingRow =>
  ({
    id: `f${n}`,
    project_id: "p1",
    target_id: "t1",
    title: `Finding ${n}`,
    severity: "low",
    cwe: "CWE-693",
    cve: "",
    endpoint: "/",
    param: "",
  }) as unknown as FindingRow;

describe("scan detail · an engine's own counters", () => {
  afterEach(() => vi.unstubAllGlobals());

  function open(progress: Scan["progress"]) {
    const scan = { ...SCAN, progress } as Scan;
    stubApi((_method, path) => {
      if (path === "/scans/s1") return scan;
      if (path.startsWith("/scans/s1/requests")) return [];
      return undefined;
    });
    renderApp(<ScanDetailDialog scan={scan} open onOpenChange={() => {}} />, { permissions: ["targets:read"] });
    return screen.findByRole("dialog");
  }

  it("shows how far Nuclei is through the requests it estimated", async () => {
    const dialog = within(
      await open({ phase: "nuclei", requests: 7784, total: 15568, percent: 50, templates: 9904, sent: 125 }),
    );
    expect(await dialog.findByText(/7,784 of about 15,568 requests · 9,904 templates · 50%/)).toBeInTheDocument();
    expect(dialog.queryByText(/can no longer say how far along/)).not.toBeInTheDocument();
  });

  it("does not show more requests than the total, or 100%, while Nuclei is still running", async () => {
    // Nuclei's total is an estimate made before the run; it has sent more.
    const dialog = within(
      await open({ phase: "nuclei", requests: 15602, total: 15568, percent: 100, templates: 9904, sent: 125 }),
    );
    const line = await dialog.findByText(/15,602 requests · 9,904 templates/);
    expect(line).not.toHaveTextContent("15,568");
    expect(line).not.toHaveTextContent("%");
    expect(dialog.getByText(/estimated 15,568 requests before it started and has sent more/)).toHaveTextContent(
      "It is still running.",
    );
  });

  it("shows the engine's own count on its row of the stage list, and the run's stages once", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const at = "2026-10-27T12:00:02Z";
    const stages = [
      { key: "security_headers", kind: "check", state: "done", started_at: at, seconds: 0.4, requests: 1, detail: "" },
      { key: "nuclei", kind: "engine", state: "running", started_at: at, seconds: null, requests: 0, detail: "" },
    ];
    const dialog = within(
      await open({ phase: "nuclei", requests: 15602, total: 15568, templates: 9904, sent: 1, stages } as Scan["progress"]),
    );
    const row = (await dialog.findByText("· Running")).closest("div.grid")!;
    expect(row).toHaveTextContent(/15,602$/);
    expect(dialog.getAllByRole("list", { name: "Stages of this run" })).toHaveLength(1);
    // The stage list and the findings below it are both keyed by the scan: one key each.
    expect(errors.mock.calls.filter((c) => /same key/.test(String(c[0])))).toEqual([]);
    errors.mockRestore();
  });

  it("never calls a running engine 100% done", async () => {
    const dialog = within(
      await open({ phase: "nuclei", requests: 15560, total: 15568, percent: 100, templates: 9904, sent: 125 }),
    );
    expect(await dialog.findByText(/15,560 of about 15,568 requests · 9,904 templates · 99%/)).toBeInTheDocument();
  });
});

describe("scan detail · the findings of a run", () => {
  afterEach(() => vi.unstubAllGlobals());

  const DONE = {
    ...SCAN,
    status: "completed",
    finished_at: "2026-10-27T12:05:00Z",
    findings_total: 23,
  } as unknown as Scan;

  function open(findings: FindingRow[]) {
    stubApi((_method, path) => {
      if (path === "/scans/s1") return DONE;
      if (path.startsWith("/scans/s1/requests")) return [];
      if (path === "/scans/s1/findings") return findings;
      return undefined;
    });
    renderApp(<ScanDetailDialog scan={DONE} open onOpenChange={() => {}} />, { permissions: ["targets:read"] });
    return screen.findByRole("dialog");
  }

  it("shows ten at a time and pages through the rest", async () => {
    const dialog = await open(Array.from({ length: 23 }, (_, i) => finding(i + 1)));
    const user = userEvent.setup();

    expect(await within(dialog).findByText("Finding 1")).toBeInTheDocument();
    expect(within(dialog).getByText("Finding 10")).toBeInTheDocument();
    expect(within(dialog).queryByText("Finding 11")).not.toBeInTheDocument();
    const pager = within(dialog).getByRole("navigation", { name: "Pagination" });
    expect(pager).toHaveTextContent("1–10 of 23");
    expect(pager).toHaveTextContent("Page 1 of 3");

    await user.click(within(pager).getByRole("button", { name: "Next page" }));
    expect(within(dialog).getByText("Finding 11")).toBeInTheDocument();
    expect(within(dialog).queryByText("Finding 10")).not.toBeInTheDocument();
    expect(pager).toHaveTextContent("11–20 of 23");

    await user.click(within(pager).getByRole("button", { name: "Last page" }));
    expect(within(dialog).getByText("Finding 23")).toBeInTheDocument();
    expect(within(dialog).queryByText("Finding 20")).not.toBeInTheDocument();
    expect(pager).toHaveTextContent("21–23 of 23");
    expect(within(pager).getByRole("button", { name: "Next page" })).toBeDisabled();
  });

  it("offers no paging when the findings fit on one page", async () => {
    const dialog = await open(Array.from({ length: 10 }, (_, i) => finding(i + 1)));
    expect(await within(dialog).findByText("Finding 10")).toBeInTheDocument();
    expect(within(dialog).queryByRole("navigation", { name: "Pagination" })).not.toBeInTheDocument();
  });
});

describe("scan detail · a network range's scan", () => {
  afterEach(() => vi.unstubAllGlobals());

  const tcp = (seq: number, port: number, over: Partial<ScanRequest>): ScanRequest => ({
    ...request(seq),
    check: "host_discovery",
    method: "TCP",
    url: `tcp://10.0.0.5:${port}`,
    ...over,
  });
  const LOG = [
    tcp(1, 22, { status: 0, reasons: [] }),
    tcp(2, 80, { status: null, reasons: ["closed"] }),
    tcp(3, 443, { status: null, reasons: ["no answer"] }),
    tcp(4, 445, { allowed: false, status: null, reasons: ["10.0.0.5 is outside the authorized scope"] }),
    // The algorithm lists of the SSH servers found, for the cryptographic inventory.
    tcp(5, 2022, { check: "network_services", method: "SSH", status: 0, reasons: [] }),
    tcp(6, 2222, {
      check: "network_services",
      method: "SSH",
      status: null,
      reasons: ["the server lists its algorithms only after the client's identification line, and a port scan sends nothing"],
    }),
  ];
  const RANGE_SCAN = {
    ...SCAN,
    status: "completed",
    finished_at: "2026-10-27T12:05:00Z",
    findings_total: 2,
    plan: { test_classes: ["host_discovery", "network_services"], ports: [22, 80, 443] },
    engines: {
      host_discovery: { available: true, requests: 1524, findings: 1, detail: "", complete: true, hosts: ["10.0.0.5", "10.0.0.9"] },
      // No host answered on a listed port: nothing was reused, nothing fetched.
      network_services: { available: true, requests: 0, findings: 1, detail: "", complete: true, hosts: ["10.0.0.5", "10.0.0.9"] },
    },
  } as unknown as Scan;

  function open() {
    stubApi((_method, path) => {
      if (path === "/scans/s1") return RANGE_SCAN;
      if (path.startsWith("/scans/s1/requests")) return serve(LOG, path);
      if (path === "/scans/s1/findings")
        return [
          { ...finding(1), title: "Telnet is reachable", endpoint: "10.0.0.5:23/tcp", param: "tcp/23:telnet" },
          { ...finding(2), title: "2 host(s) answer in 10.0.0.0/24", endpoint: "10.0.0.0/24", param: "hosts" },
        ];
      return undefined;
    });
    renderApp(<ScanDetailDialog scan={RANGE_SCAN} open onOpenChange={() => {}} />, { permissions: ["targets:read"] });
    return screen.findByRole("dialog");
  }

  it("names its two checks and says how many hosts were found and asked", async () => {
    const dialog = within(await open());
    const discovery = (await dialog.findByRole("button", { name: /^Host discovery/ })).closest("div")!;
    expect(discovery).toHaveTextContent("2 hosts found");
    expect(within(discovery).getByTitle("10.0.0.5, 10.0.0.9")).toBeInTheDocument();
    const services = dialog.getByRole("button", { name: /^Network services/ }).closest("div")!;
    expect(services).toHaveTextContent("2 hosts asked");
    // That is about a page a web check shares; a port scan fetches none.
    expect(services).not.toHaveTextContent("reused the page already fetched");
  });

  it("logs a connection attempt by its host and port, and how it ended, not as a failed request", async () => {
    const dialog = within(await open());
    const row = async (port: number) => (await dialog.findByTitle(`tcp://10.0.0.5:${port}`)).parentElement!;

    const accepted = await row(22);
    expect(accepted).toHaveTextContent("TCP 10.0.0.5:22");
    expect(within(accepted).getByText("open")).toHaveClass("text-fg");
    // A refused connection is an answer: said once, and not in the colour of an error.
    const refused = await row(80);
    expect(within(refused).getByText("closed")).toHaveClass("text-fg-muted");
    expect(within(refused).getAllByText("closed")).toHaveLength(1);
    const silent = await row(443);
    expect(within(silent).getByText("no answer")).toHaveClass("text-fg-subtle");
    expect(silent).not.toHaveTextContent("error");
    // One the scope refused is still a refusal.
    const blocked = await row(445);
    expect(within(blocked).getByText("blocked")).toHaveClass("text-danger");
    expect(within(blocked).getByText(/outside the authorized scope/)).toHaveClass("text-danger");
  });

  it("logs an SSH server's algorithm lists by its host and port, read or not, not as a failed request", async () => {
    const dialog = within(await open());
    const row = async (port: number) => (await dialog.findByTitle(`tcp://10.0.0.5:${port}`)).parentElement!;

    const read = await row(2022);
    expect(read).toHaveTextContent("SSH 10.0.0.5:2022");
    expect(within(read).getByText("read")).toHaveClass("text-fg");
    // A server that waits for the client's line: said why, in no colour of an error.
    const waits = await row(2222);
    expect(within(waits).getByText("not read")).toHaveClass("text-fg-muted");
    expect(within(waits).getByText(/identification line/)).toHaveClass("text-fg-subtle");
    expect(waits).not.toHaveTextContent("error");
  });

  it("lists its findings at a host, a port or the range, as written, each a link to its page", async () => {
    const dialog = within(await open());
    expect(await dialog.findByText("10.0.0.5:23/tcp")).toBeInTheDocument();
    expect(dialog.getByText("10.0.0.0/24")).toBeInTheDocument();
    expect(dialog.queryByText(/\?tcp\/|\?hosts/)).not.toBeInTheDocument();
    // A finding opens on its own page, not as a second dialog on top of this one.
    expect(dialog.getByRole("link", { name: /Telnet is reachable/ })).toHaveAttribute("href", "/findings/f1");
  });
});
