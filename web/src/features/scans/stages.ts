import { TEST_CLASS } from "@/lib/labels";
import type { ScanProgress, TestClass } from "@/lib/types";
import type { ScanStage, ScanStageState } from "@/lib/types_scans";

// Stages of a run that are not checks, as the request log, coverage and the
// timeline name them.
const PHASE_LABEL: Record<string, string> = {
  crawl: "Crawl",
  "auth.login": "Login",
  store: "Store findings",
};

/** A stage, check or engine by the name a person knows it by. */
export const stageLabel = (key: string) => TEST_CLASS[key as TestClass]?.label ?? PHASE_LABEL[key] ?? key;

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

/** The engine at work, when the run is in one (they report their own counters). */
export const engineAtWork = (progress: ScanProgress | null | undefined) =>
  progress && ENGINES.has(progress.phase) ? progress : null;

/** What a running scan is doing, in a few words. */
export function progressTitle(progress: ScanProgress | null | undefined): string {
  if (!progress) return "Scanning…";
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
