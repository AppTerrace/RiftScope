import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { Me, Scan, ScanRow } from "@/lib/types";
import type { ScanPreset, ScanSummary } from "@/lib/types_scans";
import { PresetPicker } from "./PresetPicker";
import { approvedToast, orderForCompare, scanPollInterval, scanStatusLabel } from "./queue";
import { isPortPreset, portsFrom, portsSpec } from "./ports";
import {
  draftFrom,
  draftPorts,
  RANGE_RECIPE,
  recipeBody,
  recipeProblem,
  recipeSummary,
  withPortScan,
} from "./recipe";
import { loadScanPages } from "./scanPages";
import { PlanAgainButton, ScanActions } from "./ScanActions";
import { ScanChangeSummary } from "./ScanChangeSummary";
import { ScanCompareDialog } from "./ScanCompareDialog";

const SCAN = {
  id: "s1",
  project_id: "p1",
  target_id: "t1",
  requested_by: "u1",
  status: "queued",
  profile: "full",
  intensity: "passive",
  plan: {},
  engines: {},
  findings_total: 0,
  created_at: "2026-11-10T10:00:00Z",
  finished_at: null,
  queue_position: 2,
} as unknown as ScanRow;

function json(body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), { headers: { "content-type": "application/json", ...headers } });
}

function wrap(ui: ReactNode, can: (p: string) => boolean = () => true, userId = "u1") {
  const auth: AuthValue = {
    user: { id: userId } as Me,
    isLoading: false,
    can,
    refetch: vi.fn(),
    logout: vi.fn(),
  };
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <MemoryRouter>{ui}</MemoryRouter>
      </AuthContext>
    </QueryClientProvider>,
  );
}

afterEach(() => vi.unstubAllGlobals());

describe("queue helpers", () => {
  it("reads a list of scans again quickly only while one is in flight", () => {
    const list = (...statuses: Scan["status"][]) => statuses.map((status) => ({ status }));
    for (const status of ["approved", "queued", "running"] as const) {
      expect(scanPollInterval(list("completed", status))).toBe(2000);
    }
    // A plan waiting for an approver can wait for hours: a slow look is enough.
    expect(scanPollInterval(list("completed", "awaiting_approval"))).toBe(15_000);
    expect(scanPollInterval(list("awaiting_approval", "running"))).toBe(2000);
    expect(scanPollInterval(list("completed", "failed", "blocked"))).toBe(false);
    expect(scanPollInterval(undefined)).toBe(false);
    // The dashboard, which looks every 8 s anyway.
    const dashboard = { inFlight: 1500, idle: 8000 };
    expect(scanPollInterval(list("running"), dashboard)).toBe(1500);
    expect(scanPollInterval(list("awaiting_approval"), dashboard)).toBe(8000);
    expect(scanPollInterval(list("completed"), dashboard)).toBe(8000);
  });

  it("says where a queued scan stands in line", () => {
    expect(scanStatusLabel(SCAN)).toBe("Queued · #2 in line");
    expect(scanStatusLabel({ status: "queued", queue_position: null })).toBe("Queued");
    expect(scanStatusLabel({ status: "running", queue_position: null })).toBe("Running");
  });

  it("tells the approver whether the scan started or queued", () => {
    expect(approvedToast({ status: "running" }).title).toBe("Scan approved — running");
    const queued = approvedToast({ status: "queued", queue_position: 3 });
    expect(queued.title).toBe("Scan approved — queued");
    expect(queued.description).toContain("Number 3 in line");
  });

  it("orders a comparison earlier scan first", () => {
    const older = { created_at: "2026-11-01T00:00:00Z" };
    const newer = { created_at: "2026-11-09T00:00:00Z" };
    expect(orderForCompare([newer, older])).toEqual([older, newer]);
    expect(orderForCompare([older, newer])).toEqual([older, newer]);
  });
});

describe("loadScanPages", () => {
  it("reads further pages on demand and reports the server's total", async () => {
    const urls: string[] = [];
    const row = (id: string) => ({ ...SCAN, id });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        urls.push(url);
        const offset = Number(new URL(url, "http://x").searchParams.get("offset"));
        // Page two repeats "b": a scan that shifted between the two requests.
        const page = offset === 0 ? [row("a"), row("b")] : [row("b"), row("c")];
        return json(page, { "X-Total-Count": "5" });
      }),
    );
    const one = await loadScanPages(1, 2);
    expect(one.items.map((s) => s.id)).toEqual(["a", "b"]);
    expect(one.total).toBe(5);
    expect(urls).toEqual(["/api/scans?limit=2&offset=0"]);

    const two = await loadScanPages(2, 2);
    expect(two.items.map((s) => s.id)).toEqual(["a", "b", "c"]);
    expect(urls.at(-1)).toBe("/api/scans?limit=2&offset=2");
  });

  it("reads one kind of run, the scans that stand alone or the rounds of pentests", async () => {
    const urls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        urls.push(url);
        return json([{ ...SCAN, id: "p1", pentest_id: "pt", round: 1 }], { "X-Total-Count": "7" });
      }),
    );
    const rounds = await loadScanPages(1, 2, "pentest");
    expect(urls).toEqual(["/api/scans?limit=2&offset=0&kind=pentest"]);
    expect(rounds).toEqual({ items: [{ ...SCAN, id: "p1", pentest_id: "pt", round: 1 }], total: 7 });
    // A server that does not know the filter sends both kinds: only what is kept is counted.
    vi.stubGlobal("fetch", vi.fn(async () => json([{ ...SCAN, id: "a" }, { ...SCAN, id: "r", pentest_id: "pt" }], { "X-Total-Count": "9" })));
    expect(await loadScanPages(1, 5, "scan")).toEqual({ items: [{ ...SCAN, id: "a" }], total: 1 });
  });

  it("stops at a short page and works without the header", async () => {
    const fetchMock = vi.fn(async () => json([{ ...SCAN, id: "only" }]));
    vi.stubGlobal("fetch", fetchMock);
    const page = await loadScanPages(3, 2);
    expect(page).toEqual({ items: [{ ...SCAN, id: "only" }], total: 1 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe("recipes", () => {
  const preset = {
    id: "p1",
    name: "Weekly light",
    description: "",
    profile: "full",
    intensity: "passive",
    checks: ["security_headers", "insecure_cookies"],
    rate_per_second: 1,
    use_nuclei: true,
    options: { crawl: true },
  } as unknown as ScanPreset;
  const labels = {
    profile: { quick: { label: "Quick" }, full: { label: "Full" }, focus: { label: "Focus" } },
    intensity: {
      passive: { label: "Passive" },
      active: { label: "Active" },
      thorough: { label: "Thorough" },
      safe: { label: "Active" },
    },
  };

  it("round-trips through the form, keeping options the form does not edit", () => {
    const draft = draftFrom(preset);
    expect(draft.rate).toBe("1");
    expect(recipeBody(draft)).toEqual({
      profile: "full",
      intensity: "passive",
      checks: ["security_headers", "insecure_cookies"],
      rate_per_second: 1,
      use_nuclei: true,
      options: { crawl: true },
    });
    expect(recipeBody({ ...draft, rate: " " }).rate_per_second).toBeNull();
  });

  it("refuses an out-of-range rate and an empty selection", () => {
    const draft = draftFrom(preset);
    expect(recipeProblem(draft)).toBe("");
    expect(recipeProblem({ ...draft, rate: "0" })).toMatch(/between 0.1 and 50/i);
    expect(recipeProblem({ ...draft, checks: [], useNuclei: false })).toMatch(/at least one check/);
    expect(recipeProblem({ ...draft, checks: [], useNuclei: true })).toBe("");
    // ZAP alone is something to run, like Nuclei alone.
    expect(recipeProblem({ ...draft, checks: [], useNuclei: false, options: { zap: true } })).toBe("");
  });

  it("summarises a recipe in one line", () => {
    expect(recipeSummary(preset, labels)).toBe("Full · Passive · 2 checks · 1 req/s · Nuclei · crawl");
    expect(recipeSummary({ ...preset, options: { zap: true, crawl: true, later: 1 } }, labels)).toBe(
      "Full · Passive · 2 checks · 1 req/s · Nuclei · ZAP · crawl · + later",
    );
  });

  it("carries a port scan and its ports as options, like the crawl", () => {
    const withScan = { ...preset, options: { crawl: true, port_scan: true, ports: "22,80,8000-8100" } } as ScanPreset;
    const draft = draftFrom(withScan);
    expect(draftPorts(draft.options)).toBe("22,80,8000-8100");
    expect(recipeBody(draft).options).toEqual({ crawl: true, port_scan: true, ports: "22,80,8000-8100" });
    // Switched off, neither key is stored; what the form does not edit stays.
    expect(withPortScan(draft.options, null)).toEqual({ crawl: true });
    expect(withPortScan({ crawl: true }, "extended")).toEqual({ crawl: true, port_scan: true, ports: "extended" });
    // What is typed is sent without the spaces around it.
    expect(recipeBody({ ...draft, options: withPortScan({}, " 22,80 ") }).options).toEqual({
      port_scan: true,
      ports: "22,80",
    });
  });

  it("reads stored ports that say nothing as the common preset", () => {
    expect(draftPorts(draftFrom({ ...preset, options: { port_scan: true } } as ScanPreset).options)).toBe("common");
    expect(draftFrom({ ...preset, options: { port_scan: true, ports: "" } } as ScanPreset).options.ports).toBe("common");
    expect(draftFrom({ ...preset, options: { port_scan: true, ports: "Extended" } } as ScanPreset).options.ports).toBe(
      "extended",
    );
  });

  it("refuses a port scan with no ports listed, and counts one as something to run", () => {
    const draft = draftFrom(preset);
    expect(recipeProblem({ ...draft, options: withPortScan({}, "") })).toMatch(/List the ports/);
    expect(recipeProblem({ ...draft, options: withPortScan({}, "22,80") })).toBe("");
    // Ports left behind by a port scan that is off are not asked about.
    expect(recipeProblem({ ...draft, options: { ports: "" } })).toBe("");
    // A port scan alone is something to run, like Nuclei alone.
    expect(recipeProblem({ ...draft, checks: [], useNuclei: false, options: withPortScan({}, "common") })).toBe("");
    expect(recipeProblem(RANGE_RECIPE)).toBe("");
  });

  it("names a port scan in the summary, with its ports when they are not the common ones", () => {
    const base = { ...preset, checks: null, rate_per_second: null, use_nuclei: false };
    expect(recipeSummary({ ...base, options: { port_scan: true } }, labels)).toBe("Full · Passive · Port scan");
    expect(recipeSummary({ ...base, options: { port_scan: true, ports: "common" } }, labels)).toBe(
      "Full · Passive · Port scan",
    );
    expect(recipeSummary({ ...base, options: { crawl: true, port_scan: true, ports: "extended" } }, labels)).toBe(
      "Full · Passive · crawl · Port scan (extended)",
    );
    expect(recipeSummary({ ...base, options: { port_scan: true, ports: "22,80,8000-8100" } }, labels)).toBe(
      "Full · Passive · Port scan (custom ports)",
    );
    // Not listed as options the form does not know, and not named while off.
    expect(recipeSummary({ ...base, options: { ports: "extended", later: 1 } }, labels)).toBe(
      "Full · Passive · + later",
    );
  });
});

describe("the ports of a port scan", () => {
  it("writes a plan's ports as a list the API reads back, runs as ranges", () => {
    expect(portsSpec([22, 80, 81, 82, 443])).toBe("22,80-82,443");
    expect(portsSpec([443, 22, 22, 23])).toBe("22-23,443");
    expect(portsSpec(Array.from({ length: 1024 }, (_, i) => i + 1))).toBe("1-1024");
    expect(portsSpec([])).toBe("");
  });

  it("knows a preset by its name and nothing else", () => {
    expect(isPortPreset("common")).toBe(true);
    expect(isPortPreset("extended")).toBe(true);
    expect(isPortPreset("22,80")).toBe(false);
    expect(isPortPreset("toString")).toBe(false);
    expect(portsFrom(undefined)).toBe("common");
    expect(portsFrom("  ")).toBe("common");
    expect(portsFrom(" 22,80 ")).toBe("22,80");
  });
});

describe("PlanAgainButton", () => {
  const ENDED_SCAN = {
    ...SCAN,
    status: "completed",
    profile: "full",
    intensity: "active",
    target_id: "t1",
    plan: { test_classes: ["host_discovery", "network_services"], ports: [22, 80, 81, 82, 443] },
  } as unknown as Scan;

  function plansAgain(scan: Scan) {
    const bodies: Record<string, unknown>[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        bodies.push(JSON.parse(String(init?.body)));
        return json({ ...scan, id: "s2", status: "awaiting_approval" });
      }),
    );
    wrap(<PlanAgainButton scan={scan} />);
    return bodies;
  }

  it("asks the same ports again, which for a network range are the whole plan", async () => {
    const bodies = plansAgain(ENDED_SCAN);
    await userEvent.click(screen.getByRole("button", { name: /Plan again/ }));
    await vi.waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({ profile: "full", port_scan: true, ports: "22,80-82,443" });
  });

  it("asks for no port scan where the scan had none", async () => {
    const bodies = plansAgain({ ...ENDED_SCAN, plan: { test_classes: ["security_headers", "nuclei"] } } as unknown as Scan);
    await userEvent.click(screen.getByRole("button", { name: /Plan again/ }));
    await vi.waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({ port_scan: false, use_nuclei: true });
    expect(bodies[0]).not.toHaveProperty("ports");
  });
});

describe("ScanActions", () => {
  it("offers Stop on a queued scan and takes it out of the queue", async () => {
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push(`${init?.method ?? "GET"} ${url}`);
        return json({ ...SCAN, status: "cancelled" });
      }),
    );
    wrap(<ScanActions scan={SCAN} />);
    const stop = screen.getByRole("button", { name: /stop/i });
    expect(stop).toHaveAttribute("title", expect.stringContaining("out of the queue"));
    await userEvent.click(stop);
    await vi.waitFor(() => expect(calls).toContain("POST /api/scans/s1/stop"));
  });

  it("shows a running scan as stopping once a stop was asked for", () => {
    wrap(<ScanActions scan={{ ...SCAN, status: "running", stop_requested: true } as Scan} />);
    expect(screen.getByRole("button", { name: /stopping/i })).toBeDisabled();
  });

  it("offers nothing to someone who cannot run scans", () => {
    const { container } = wrap(<ScanActions scan={SCAN} />, () => false);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("ScanChangeSummary", () => {
  const finding = (id: string, title: string) => ({
    id,
    title,
    severity: "high" as const,
    status: "open" as const,
    endpoint: "/login",
    cwe: "CWE-601",
  });
  const summary: ScanSummary = {
    previous_scan_id: "s0",
    previous_finished_at: "2026-11-09T10:00:00Z",
    counts: { new: 1, reopened: 0, no_longer_observed: 2, unchanged: 4, not_checked: 3 },
    new: [finding("f1", "New thing")],
    reopened: [],
    no_longer_observed: [finding("f2", "Gone one")],
  };

  it("shows the counts and lists a group on demand", async () => {
    wrap(<ScanChangeSummary summary={summary} />);
    const region = screen.getByRole("region", { name: "What changed" });
    const gone = within(region).getByRole("button", { name: /No longer observed/ });
    expect(gone).toHaveTextContent("2");
    // Nothing reopened: its tile is not a control.
    expect(within(region).getByRole("button", { name: /Reopened/ })).toBeDisabled();
    expect(within(region).getByText(/4 seen again unchanged/)).toBeInTheDocument();
    // What the run did not look for is said, not silently counted as gone.
    expect(within(region).getByText(/3 from the previous scan were outside what this run looked at/)).toBeInTheDocument();

    expect(within(region).queryByText("Gone one")).not.toBeInTheDocument();
    await userEvent.click(gone);
    expect(within(region).getByText("Gone one")).toBeInTheDocument();
    // A finding opens on its own page, never as a dialog over the scan.
    expect(within(region).getByRole("link", { name: /Gone one/ })).toHaveAttribute("href", "/findings/f2");
    // The list is capped; the count is not.
    expect(within(region).getByText(/and 1 more/)).toBeInTheDocument();
  });

  it("says so when it is the target's first completed scan", () => {
    wrap(<ScanChangeSummary summary={{ ...summary, previous_scan_id: null, previous_finished_at: null }} />);
    expect(screen.getByText(/First completed scan of this target/)).toBeInTheDocument();
  });
});

describe("ScanCompareDialog", () => {
  it("asks for the earlier scan first and shows the three groups", async () => {
    const urls: string[] = [];
    const brief = (title: string) => ({
      id: title,
      title,
      severity: "low",
      status: "open",
      endpoint: "/",
      cwe: "CWE-16",
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        urls.push(url);
        return json({ a: {}, b: {}, only_a: [brief("Was there")], only_b: [brief("Appeared")], both: [] });
      }),
    );
    const newer = { ...SCAN, id: "new", status: "completed", created_at: "2026-11-10T00:00:00Z" } as ScanRow;
    const older = { ...SCAN, id: "old", status: "completed", created_at: "2026-11-01T00:00:00Z" } as ScanRow;
    wrap(<ScanCompareDialog scans={[newer, older]} open onOpenChange={() => {}} />);

    const later = await screen.findByRole("region", { name: "Only in the later scan" });
    expect(within(later).getByText("Appeared")).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "Only in the earlier scan" })).getByText("Was there")).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "In both" })).getByText("None.")).toBeInTheDocument();
    expect(urls).toEqual(["/api/scans/old/compare/new"]);
    // Each finding and each scan opens on its own page.
    expect(within(later).getByRole("link", { name: /Appeared/ })).toHaveAttribute("href", "/findings/Appeared");
    expect(screen.getAllByRole("link", { name: /^Full · Passive/ }).map((a) => a.getAttribute("href"))).toEqual([
      "/scans/old",
      "/scans/new",
    ]);
  });
});

describe("PresetPicker", () => {
  const presets = [
    { id: "p1", name: "Weekly light", description: "Gentle", profile: "full", intensity: "passive", checks: null, rate_per_second: 1, use_nuclei: false, options: {} },
    { id: "p2", name: "Pre-release full", description: "", profile: "full", intensity: "thorough", checks: null, rate_per_second: null, use_nuclei: true, options: {} },
  ];

  it("hands the picked preset to the form", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => json(presets)));
    const onPick = vi.fn();
    wrap(<PresetPicker onPick={onPick} />);
    await userEvent.click(await screen.findByRole("combobox", { name: "Start from a preset" }));
    await userEvent.click(await screen.findByRole("option", { name: "Pre-release full" }));
    expect(onPick).toHaveBeenCalledWith(expect.objectContaining({ id: "p2", intensity: "thorough" }));
    expect(screen.getByText(/Full · Thorough · Nuclei/)).toBeInTheDocument();
  });

  it("stays out of the way when there are no presets", async () => {
    const fetchMock = vi.fn(async () => json([]));
    vi.stubGlobal("fetch", fetchMock);
    const { container } = wrap(<PresetPicker onPick={vi.fn()} />);
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(container.querySelector("[role=combobox]")).toBeNull();
  });
});
