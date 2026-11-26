import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Scan } from "@/lib/types";
import type { ScanMonitor, ScanStage } from "@/lib/types_scans";
import { renderApp, stubApi } from "@/test/harness";
import { scanStatusLabel } from "./queue";
import { ScanDetailDialog } from "./ScanDetailDialog";
import { RunningNowPanel } from "./RunningNowPanel";
import { ScanStages } from "./ScanStages";
import {
  clockTime,
  countStages,
  formatStageTime,
  groupStages,
  plannedStages,
  progressBrief,
  progressTitle,
  stageLabel,
  stageSeconds,
  summarizeStages,
} from "./stages";

const stage = (key: string, state: ScanStage["state"], over: Partial<ScanStage> = {}): ScanStage => ({
  key,
  kind: key === "store" ? "store" : key === "nuclei" ? "engine" : "check",
  state,
  started_at: state === "pending" || state === "skipped" ? null : "2026-11-12T10:00:00Z",
  seconds: state === "pending" || state === "running" || state === "skipped" ? null : 1.25,
  requests: 0,
  detail: "",
  ...over,
});

const RUN: ScanStage[] = [
  stage("security_headers", "done", { seconds: 0.42, requests: 1 }),
  stage("cors_misconfig", "partial", { seconds: 14.2, requests: 6, detail: "Incomplete — 2 of 6 request(s) got no answer" }),
  stage("nuclei", "failed", { seconds: 3, detail: "nuclei did not finish (OSError: no space left on device)" }),
  stage("store", "done", { seconds: 0.1, detail: "4 finding(s) stored, 4 new" }),
];

describe("the stages of a run", () => {
  it("times a stage that is still running from when it began", () => {
    const running = stage("security_headers", "running");
    expect(stageSeconds(running, Date.parse("2026-11-12T10:00:07Z"))).toBe(7);
    expect(stageSeconds(stage("store", "pending"), Date.now())).toBeNull();
    expect(stageSeconds(RUN[1]!, Date.now())).toBe(14.2);
    expect([0.42, 9.94, 14.2, 59.4, 134, null].map(formatStageTime)).toEqual([
      "0.4 s",
      "9.9 s",
      "14 s",
      "59 s",
      "2 min 14 s",
      "—",
    ]);
  });

  it("sums a run up: how many ended, how many not cleanly, the slowest", () => {
    const sum = summarizeStages([...RUN, stage("zap", "skipped")]);
    expect(sum).toMatchObject({ total: 5, ended: 5, problems: 2, skipped: 1 });
    expect(sum.slowest?.key).toBe("cors_misconfig");
    expect(sum.seconds).toBeCloseTo(17.72);
  });

  it("groups a run's stages by the part of the run they belong to, in the order it reaches them", () => {
    const run = [
      stage("auth.login", "done", { kind: "auth" }),
      stage("security_headers", "done"),
      stage("nuclei", "running"),
      stage("store", "pending"),
      // A stage the plan did not list is added where it happens: it still reads as a check.
      stage("cors_misconfig", "pending"),
    ];
    expect(groupStages(run).map((g) => [g.group, g.stages.map((s) => s.key)])).toEqual([
      ["prepare", ["auth.login"]],
      ["checks", ["security_headers", "cors_misconfig"]],
      ["engines", ["nuclei"]],
      ["finish", ["store"]],
    ]);
    expect(countStages([...RUN, stage("zap", "skipped"), stage("open_redirect", "running"), stage("http_methods", "pending")])).toEqual({
      total: 7,
      done: 2,
      running: 1,
      waiting: 1,
      ended: 5,
      others: [
        { state: "partial", n: 1 },
        { state: "failed", n: 1 },
        { state: "skipped", n: 1 },
      ],
    });
  });

  it("reads the stages a plan will go through before the run begins", () => {
    const planned = plannedStages({
      crawl: true,
      test_classes: ["nuclei", "security_headers", "zap", "cors_misconfig"],
      destructive_classes: ["active_sql_injection"],
    });
    expect(planned.map((s) => `${s.kind}:${s.key}`)).toEqual([
      "crawl:crawl",
      "check:security_headers",
      "check:cors_misconfig",
      "engine:nuclei",
      "engine:zap",
      "destructive:active_sql_injection",
      "store:store",
    ]);
    expect(planned.every((s) => s.state === "pending")).toBe(true);
    // A destructive test is named as its approver knew it.
    expect(stageLabel("active_sql_injection")).toBe("SQL injection");
    expect([0, 59_400, 255_000, 3_729_000].map(clockTime)).toEqual(["0:00", "0:59", "4:15", "1:02:09"]);
  });

  it("says what a running scan is doing, and where it is for a list row", () => {
    expect(progressTitle(null)).toBe("Scanning…");
    expect(progressTitle({ phase: "auth", check: "login" })).toBe("Logging in");
    expect(progressTitle({ phase: "crawl", pages: 1 })).toBe("Crawling the site · 1 page read");
    expect(progressTitle({ phase: "checks", check: "security_headers" })).toBe("Running Security headers");
    expect(progressTitle({ phase: "store" })).toBe("Storing what was found");
    const live = { phase: "checks", step: 2, steps: 4, stages: [RUN[0]!, stage("cors_misconfig", "running")] };
    expect(progressBrief(live)).toBe("2/4 · CORS policy");
    expect(progressBrief({ phase: "checks" })).toBeNull();
    expect(scanStatusLabel({ status: "running", queue_position: null, progress: live })).toBe(
      "Running · 2/4 · CORS policy",
    );
    expect(scanStatusLabel({ status: "running", queue_position: null, progress: null })).toBe("Running");
    expect(scanStatusLabel({ status: "queued", queue_position: 3 })).toBe("Queued · #3 in line");
  });

  it("opens by itself when a finished run did not end cleanly, and leads from a stage to its requests", async () => {
    const onSelect = vi.fn();
    renderApp(<ScanStages stages={RUN} selected={null} onSelect={onSelect} />);
    expect(screen.getByText(/4 stages · 18 s/)).toHaveTextContent("2 did not finish cleanly");
    const outline = screen.getByRole("list", { name: "Stages of this run" });
    expect(within(outline).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Security headers: Done",
      "CORS policy: Incomplete",
      "Nuclei: Failed",
      "Store findings: Done",
    ]);
    // The state is said in words beside the stage; why is not on the page.
    expect(screen.getByText("· Incomplete")).toBeInTheDocument();
    expect(screen.queryByText(/no space left on device/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Details of/ })).not.toBeInTheDocument();
    // A built-in stage filters the request log; an engine's requests are not in it.
    await userEvent.click(screen.getByRole("button", { name: /CORS policy/ }));
    expect(onSelect).toHaveBeenCalledWith("cors_misconfig");
    expect(screen.queryByRole("button", { name: /Nuclei/ })).not.toBeInTheDocument();
  });

  describe("a long run", () => {
    const CHECKS = ["security_headers", "banner_disclosure", "insecure_cookies", "cors_misconfig", "open_redirect"];
    /** Five checks done, Nuclei at work, three stages still to come. */
    const LONG: ScanStage[] = [
      ...CHECKS.map((key, i) => stage(key, "done", { seconds: 0.5, requests: i + 1 })),
      stage("nuclei", "running"),
      stage("zap", "pending"),
      stage("http_methods", "pending"),
      stage("store", "pending"),
    ];
    const rows = () => screen.getAllByRole("button").map((b) => b.textContent);

    it("folds what is done and what is waiting, and keeps the stage at work and the next in view", async () => {
      renderApp(<ScanStages stages={LONG} live sent={15} selected={null} onSelect={() => {}} />);
      // Nine stages, four lines: the five that are done as one, with their time and requests summed.
      const done = screen.getByRole("button", { name: /5 stages done/ });
      expect(done).toHaveTextContent(/2\.5 s\s*15$/);
      expect(screen.getByText("· Running")).toBeInTheDocument();
      expect(screen.getByText("· Next").parentElement).toHaveTextContent("ZAP baseline");
      expect(screen.getByRole("button", { name: /2 more waiting/ })).toBeInTheDocument();
      expect(screen.queryByText("Security headers")).not.toBeInTheDocument();
      expect(screen.queryByText("Store findings")).not.toBeInTheDocument();
      // The outline above still has every stage.
      expect(within(screen.getByRole("list", { name: "Stages of this run" })).getAllByRole("listitem")).toHaveLength(9);

      // The folded line opens the whole list; the button beside the heading folds it again.
      await userEvent.click(done);
      expect(screen.getByText("Security headers")).toBeInTheDocument();
      expect(screen.getByText("Store findings")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /stages done/ })).not.toBeInTheDocument();
      await userEvent.click(screen.getByRole("button", { name: "Show fewer stages" }));
      expect(screen.queryByText("Security headers")).not.toBeInTheDocument();
      await userEvent.click(screen.getByRole("button", { name: "Show all stages" }));
      expect(screen.getByText("Security headers")).toBeInTheDocument();
    });

    it("never folds a stage that did not end cleanly, or the one the request log is filtered to", () => {
      const broken = LONG.map((s) =>
        s.key === "cors_misconfig" ? stage(s.key, "partial", { detail: "Incomplete — 2 of 6 request(s) got no answer" }) : s,
      );
      renderApp(<ScanStages stages={broken} live selected="insecure_cookies" onSelect={() => {}} />);
      expect(screen.getByRole("button", { name: /3 stages done/ })).toBeInTheDocument();
      expect(screen.getByText("· Incomplete")).toBeInTheDocument();
      expect(screen.queryByText(/got no answer/)).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: /Cookie flags/ })).toHaveAttribute("aria-pressed", "true");
      // In the order they ran: the fold stands where its first stage stood.
      expect(rows().slice(1, 4)).toEqual([
        expect.stringContaining("3 stages done"),
        expect.stringContaining("Cookie flags"),
        expect.stringContaining("CORS policy"),
      ]);
    });

    it("folds a finished run that broke off, around the stage that broke", () => {
      const ended: ScanStage[] = [
        ...CHECKS.map((key) => stage(key, "done", { seconds: 0.5, requests: 2 })),
        stage("nuclei", "failed", { seconds: 3, detail: "nuclei did not finish (OSError: no space left on device)" }),
        stage("zap", "skipped"),
        stage("store", "done", { seconds: 0.1 }),
      ];
      renderApp(<ScanStages stages={ended} />);
      expect(screen.getByRole("button", { name: /6 stages done · 1 not run/ })).toHaveTextContent(/2\.6 s\s*10$/);
      expect(screen.getByText("· Failed")).toBeInTheDocument();
      expect(screen.queryByText(/no space left on device/)).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Show all stages" })).toBeInTheDocument();
    });
  });

  it("keeps a clean finished run to its outline until asked", async () => {
    const clean = [RUN[0]!, RUN[3]!];
    renderApp(<ScanStages stages={clean} />);
    expect(screen.getByText("Longest: Security headers, 0.4 s")).toBeInTheDocument();
    expect(screen.queryByText("Stage")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Show stages" }));
    expect(screen.getByText("Store findings")).toBeInTheDocument();
    expect(screen.queryByText("4 finding(s) stored, 4 new")).not.toBeInTheDocument();
  });

  it("opens what a stage said of itself on a click, for whoever runs the installation", async () => {
    const onSelect = vi.fn();
    renderApp(<ScanStages stages={RUN} selected={null} onSelect={onSelect} />, { permissions: ["system:manage"] });
    expect(screen.queryByText(/no space left on device/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Details of Nuclei" }));
    expect(await screen.findByText("nuclei did not finish (OSError: no space left on device)")).toBeInTheDocument();
    expect(onSelect).not.toHaveBeenCalled();
  });
});

const SCAN = {
  id: "s1",
  project_id: "p1",
  target_id: "t1",
  status: "running",
  profile: "full",
  intensity: "active",
  severity_floor: "info",
  test_classes: ["security_headers", "cors_misconfig"],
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
  approved_at: "2026-11-12T10:00:00Z",
  decision_note: "",
  started_at: "2026-11-12T10:00:00Z",
  finished_at: null,
  created_at: "2026-11-12T10:00:00Z",
} as unknown as Scan;

describe("scan detail · the run as it happens", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows every stage while the scan runs, and what an interrupted run kept", async () => {
    let scan: Scan = {
      ...SCAN,
      progress: {
        phase: "checks",
        check: "cors_misconfig",
        step: 2,
        steps: 3,
        sent: 5,
        budget: 2000,
        stages: [
          stage("security_headers", "done", { requests: 1 }),
          stage("cors_misconfig", "running"),
          stage("store", "pending"),
        ],
      },
    };
    stubApi((_method, path) => {
      if (path === "/scans/s1") return scan;
      if (path.startsWith("/scans/s1/requests")) return [];
      if (path === "/scans/s1/findings") return [];
      return undefined;
    });
    renderApp(<ScanDetailDialog scan={scan} open onOpenChange={() => {}} />, { permissions: ["targets:read"] });
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Running CORS policy")).toBeInTheDocument();
    expect(within(dialog).getByText("5 requests so far of at most 2,000")).toBeInTheDocument();
    expect(within(dialog).getByText(/Run · stage 2 of 3/)).toBeInTheDocument();
    expect(within(dialog).getByText("· Running")).toBeInTheDocument();
    // The stage at work shows what it has sent so far: 5 in all, 1 by the stage before it.
    expect(within(dialog).getByRole("button", { name: /CORS policy/ }).closest("div")).toHaveTextContent(/4$/);

    // The executor was shut down mid-run: failed, but what it found is kept and shown.
    scan = {
      ...SCAN,
      status: "failed",
      finished_at: "2026-11-12T10:00:09Z",
      error: "Interrupted: the scan executor was shut down; what it had found is kept. Plan the scan again.",
      partial_reason: "the scan executor was shut down",
      findings_total: 2,
      requests_made: 5,
      engines: {
        security_headers: { available: true, findings: 2, detail: "", requests: 1, complete: true },
        cors_misconfig: { available: true, findings: 0, detail: "stopped before it finished", requests: 4, complete: false },
      },
      plan: { test_classes: ["security_headers", "cors_misconfig"] },
      timeline: [
        stage("security_headers", "done", { requests: 1 }),
        stage("cors_misconfig", "stopped", { requests: 4, detail: "stopped before it finished" }),
        stage("store", "done", { detail: "2 finding(s) stored, 2 new" }),
      ],
    } as unknown as Scan;
    expect(await within(dialog).findByText("This scan did not finish", undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(within(dialog).getByText(/the scan executor was shut down; what it had found is kept/)).toBeInTheDocument();
    expect(within(dialog).getByText(/Run · 3 stages/)).toHaveTextContent("1 did not finish cleanly");
    // Said by the stage, and by the check in Coverage: a word each, and no account of why.
    expect(within(dialog).getAllByText("· Stopped")).toHaveLength(2);
    expect(within(dialog).getByText(/Coverage · 2 checks · 1 done/)).toHaveTextContent("1 stopped");
    expect(within(dialog).queryByText("stopped before it finished")).not.toBeInTheDocument();
  }, 15_000);
});

const MONITOR: ScanMonitor = {
  generated_at: "2026-11-12T10:00:00Z",
  ok: true,
  mode: "external",
  halted: false,
  concurrency: { limit: 2, running: 1 },
  executors: [
    {
      owner: "worker-1",
      kind: "worker",
      hostname: "scan-1",
      pid: 7,
      started_at: "2026-11-12T08:00:00Z",
      last_seen_at: "2026-11-12T10:00:00Z",
      silent_seconds: 1.2,
      poll_seconds: 2,
      running: 1,
      state: "alive",
    },
  ],
  queue: { waiting: 3, oldest_wait_seconds: 252, awaiting_approval: 1 },
  running: [],
  recent: { hours: 24, partial: 1, completed: 12, failed: 1 },
  alerts: [],
};

// The scan monitor (GET /system/scan-monitor) is read into the head of the
// Scans page's Running now panel: who executes the scans, the slots in use,
// how the day went, and anything that needs attention.
describe("Running now · the scan monitor", () => {
  afterEach(() => vi.unstubAllGlobals());
  const nobody = () => ({ name: "", project: "" });

  it("says who runs the scans, how many slots are in use, and how the day went", async () => {
    stubApi((_method, path) => (path === "/system/scan-monitor" ? MONITOR : undefined));
    renderApp(<RunningNowPanel live={[]} targetOf={nobody} />, { permissions: ["scans:run"] });
    const panel = await screen.findByRole("region", { name: "Running now" });
    expect(await within(panel).findByText("worker-1")).toHaveAttribute("title", "scan-1 · pid 7");
    expect(within(panel).getByText("reporting")).toBeInTheDocument();
    expect(within(panel).getByText("just now")).toBeInTheDocument();
    expect(within(panel).getByText("1 of 2 slots in use")).toBeInTheDocument();
    expect(within(panel).getByText("Nothing is running.")).toBeInTheDocument();
    expect(
      within(panel).getByText("Last 24 h: 12 completed · 1 partial · 1 failed · oldest in line 4 min 12 s"),
    ).toBeInTheDocument();
    expect(within(panel).queryByRole("alert")).not.toBeInTheDocument();
  });

  it("spells out what needs attention and leads to the scan it is about", async () => {
    const onOpenScan = vi.fn();
    stubApi((_method, path) =>
      path === "/system/scan-monitor"
        ? {
            ...MONITOR,
            ok: false,
            executors: [{ ...MONITOR.executors[0]!, state: "lost", silent_seconds: 420 }],
            alerts: [
              {
                level: "danger",
                code: "executor_lost",
                executor: "worker-1",
                message: "Executor 'worker-1' stopped responding 7 min ago; its 1 running scan(s) are being closed out as interrupted",
              },
              {
                level: "warning",
                code: "scan_stalled",
                scan_id: "s9",
                message: "The scan of shop.example has done nothing for 5 min (in cors_misconfig)",
              },
            ],
          }
        : undefined,
    );
    renderApp(<RunningNowPanel live={[]} targetOf={nobody} onOpenScan={onOpenScan} />, { permissions: ["scans:run"] });
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Needs attention: Executor 'worker-1' stopped responding 7 min ago");
    expect(screen.getByText("not responding")).toBeInTheDocument();
    expect(screen.getByText("7 min 00 s ago")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Open the scan" }));
    expect(onOpenScan).toHaveBeenCalledWith("s9");
  });

  it("is not asked for by someone who does not run scans, who still sees what runs", async () => {
    const calls = stubApi(() => MONITOR);
    renderApp(<RunningNowPanel live={[]} targetOf={nobody} />, { permissions: ["targets:read"] });
    expect(await screen.findByText("Nothing is running.")).toBeInTheDocument();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(calls).toEqual([]);
    expect(screen.queryByText(/slots in use/)).not.toBeInTheDocument();
  });
});
