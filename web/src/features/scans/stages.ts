import { TEST_CLASS } from "@/lib/labels";
import { ATTACK_LABEL } from "./planFacts";
import type { ScanProgress, TestClass } from "@/lib/types";
import type { ScanStage, ScanStageState } from "@/lib/types_scans";

// Stages of a run that are not checks, as the request log, coverage and the
// timeline name them.
const PHASE_LABEL: Record<string, string> = {
  crawl: "Crawl",
  "auth.login": "Login",
  store: "Store findings",
};

/** A stage, check, engine or destructive test by the name a person knows it by. */
export const stageLabel = (key: string) =>
  TEST_CLASS[key as TestClass]?.label ?? PHASE_LABEL[key] ?? ATTACK_LABEL[key] ?? key;

/** How a stage stands, in words (never colour alone). */
export const STAGE_STATE: Record<ScanStageState, string> = {
  pending: "Waiting",
  running: "Running",
  done: "Done",
  partial: "Incomplete",
  failed: "Failed",
  stopped: "Stopped",
  skipped: "Not run",
};

// One segment per stage. Ink for what is done, the accent for the stage at
// work, and a hue only where something did not go as planned.
export const STAGE_SEGMENT: Record<ScanStageState, string> = {
  pending: "bg-surface-active",
  running: "bg-accent-line animate-[rs-pulse_1.6s_ease-in-out_infinite]",
  done: "bg-fg-muted",
  partial: "bg-sev-medium",
  failed: "bg-danger",
  stopped: "bg-sev-medium",
  skipped: "border border-border bg-transparent",
};

export const STAGE_TONE: Record<ScanStageState, string> = {
  pending: "text-fg-subtle",
  running: "text-fg",
  done: "text-fg",
  partial: "text-sev-medium",
  failed: "text-danger",
  stopped: "text-sev-medium",
  skipped: "text-fg-subtle",
};

const ENDED_BADLY: ReadonlySet<ScanStageState> = new Set<ScanStageState>(["partial", "failed", "stopped"]);

/** How long a stage has taken: its recorded time, or — while it runs — since it began. */
export function stageSeconds(stage: ScanStage, now: number): number | null {
  if (stage.seconds !== null) return stage.seconds;
  if (stage.state !== "running" || !stage.started_at) return null;
  return Math.max(0, (now - Date.parse(stage.started_at)) / 1000);
}

/** "0.4 s", "12 s", "2 min 14 s": tenths only where a whole second would say nothing. */
export function formatStageTime(seconds: number | null): string {
  if (seconds === null) return "—";
  if (seconds < 10) return `${seconds.toFixed(1)} s`;
  const s = Math.round(seconds);
  if (s < 60) return `${s} s`;
  return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
}

/** A run's stages in one line: how many ended, how many not cleanly, the slowest. */
export function summarizeStages(stages: readonly ScanStage[]) {
  const ran = stages.filter((s) => s.seconds !== null);
  const slowest = ran.reduce<ScanStage | null>((a, s) => (a === null || s.seconds! > a.seconds! ? s : a), null);
  return {
    total: stages.length,
    ended: stages.filter((s) => s.state !== "pending" && s.state !== "running").length,
    problems: stages.filter((s) => ENDED_BADLY.has(s.state)).length,
    skipped: stages.filter((s) => s.state === "skipped").length,
    seconds: ran.reduce((n, s) => n + s.seconds!, 0),
    slowest,
  };
}

const ENGINES: ReadonlySet<string> = new Set(["nuclei", "zap"]);

/** What part of a run a stage belongs to. A run reaches them in this order:
 *  it logs in and crawls, runs its own checks, then the engines and the
 *  destructive tests, and stores what it found. */
export type StageGroup = "prepare" | "checks" | "engines" | "destructive" | "finish";

export const STAGE_GROUP: Record<StageGroup, string> = {
  prepare: "Prepare",
  checks: "Built-in checks",
  engines: "Engines",
  destructive: "Destructive tests",
  finish: "Finish",
};

const GROUP_OF: Record<ScanStage["kind"], StageGroup> = {
  auth: "prepare",
  crawl: "prepare",
  check: "checks",
  engine: "engines",
  destructive: "destructive",
  store: "finish",
};

/** A run's stages by the part of the run they belong to, in the order the run
 *  reaches each part; within a part, in the order they run. */
export function groupStages(stages: readonly ScanStage[]): { group: StageGroup; stages: ScanStage[] }[] {
  const groups: { group: StageGroup; stages: ScanStage[] }[] = [];
  for (const s of stages) {
    const group = GROUP_OF[s.kind] ?? "checks";
    const into = groups.find((g) => g.group === group);
    if (into) into.stages.push(s);
    else groups.push({ group, stages: [s] });
  }
  return groups;
}

/** The stages a plan will go through, all still to come: what a run that has
 *  not started yet shows. A login is not in a plan (it comes with the
 *  target), so it shows up once the run begins. */
export function plannedStages(plan: { test_classes?: string[]; destructive_classes?: string[]; crawl?: boolean }): ScanStage[] {
  const waiting = (key: string, kind: ScanStage["kind"]): ScanStage => ({
    key,
    kind,
    state: "pending",
    started_at: null,
    seconds: null,
    requests: 0,
    detail: "",
  });
  const checks = plan.test_classes ?? [];
  return [
    ...(plan.crawl ? [waiting("crawl", "crawl")] : []),
    ...checks.filter((tc) => !ENGINES.has(tc)).map((tc) => waiting(tc, "check")),
    ...checks.filter((tc) => ENGINES.has(tc)).map((tc) => waiting(tc, "engine")),
    ...(plan.destructive_classes ?? []).map((dc) => waiting(dc, "destructive")),
    waiting("store", "store"),
  ];
}

/** How a run's stages stand, counted: what is done, at work and still to
 *  come, and how many ended otherwise, by state. */
export function countStages(stages: readonly ScanStage[]) {
  const count = (state: ScanStageState) => stages.filter((s) => s.state === state).length;
  return {
    total: stages.length,
    done: count("done"),
    running: count("running"),
    waiting: count("pending"),
    /** Ended, cleanly or not: how far along the run is. */
    ended: stages.filter((s) => s.state !== "pending" && s.state !== "running").length,
    /** Ended otherwise than done, each state with its count (never zero). */
    others: (["partial", "failed", "stopped", "skipped"] as const)
      .map((state) => ({ state, n: count(state) }))
      .filter((x) => x.n > 0),
  };
}

/** "4:15", "1:02:09": a run's time on a stopwatch. */
export function clockTime(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = String(s % 60).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${sec}` : `${m}:${sec}`;
}


/** The engine at work, when the run is in one (they report their own counters). */
export const engineAtWork = (progress: ScanProgress | null | undefined) =>
  progress && ENGINES.has(progress.phase) ? progress : null;

/** Whether a running scan says its sign-in waits for a code a person types
 *  on the scan's page (SignInCodePrompt). */
export const waitsForCode = (progress: ScanProgress | null | undefined): boolean =>
  progress?.waiting_for === "code";

/** What a running scan is doing, in a few words. */
export function progressTitle(progress: ScanProgress | null | undefined): string {
  if (!progress) return "Scanning…";
  if (waitsForCode(progress)) return "Waiting for a sign-in code";
  switch (progress.phase) {
    case "starting":
      return "Starting";
    case "auth":
      return "Logging in";
    case "crawl":
      return `Crawling the site · ${progress.pages ?? 0} page${progress.pages === 1 ? "" : "s"} read`;
    case "store":
      return "Storing what was found";
    case "checks":
    case "destructive":
      return progress.check ? `Running ${stageLabel(progress.check)}` : "Scanning…";
    default:
      return ENGINES.has(progress.phase) ? `Running ${stageLabel(progress.phase)}` : "Scanning…";
  }
}

/** For a list row: "3/12 · Security headers" while a scan runs and says where it is. */
export function progressBrief(progress: ScanProgress | null | undefined): string | null {
  if (!progress?.step || !progress.steps) return null;
  const at = progress.stages?.find((s) => s.state === "running");
  return `${progress.step}/${progress.steps}${at ? ` · ${stageLabel(at.key)}` : ""}`;
}
