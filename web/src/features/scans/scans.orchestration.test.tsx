import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { Me, Scan, ScanRow } from "@/lib/types";
import type { ScanPreset, ScanSummary } from "@/lib/types_scans";
import { PresetPicker } from "./PresetPicker";
import { approvedToast, orderForCompare, scanPollInterval, scanStatusLabel } from "./queue";
import { recipeBody, recipeProblem, recipeSummary, draftFrom } from "./recipe";
import { loadScanPages } from "./scanPages";
import { ScanActions } from "./ScanActions";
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
      <AuthContext value={auth}>{ui}</AuthContext>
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
