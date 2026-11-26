import { Check, Minus, Square, TriangleAlert, X } from "lucide-react";
import { useState } from "react";

import { Spinner } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { ScanStage, ScanStageState } from "@/lib/types_scans";
import { useNow } from "@/lib/useNow";
import { RunDetails } from "./RunDetails";
import { formatStageTime, STAGE_STATE, stageLabel, stageSeconds, summarizeStages } from "./stages";

// One segment per stage. Ink for what is done, the accent for the stage at
// work, and a hue only where something did not go as planned.
const SEGMENT: Record<ScanStageState, string> = {
  pending: "bg-surface-active",
  running: "bg-accent-line animate-[rs-pulse_1.6s_ease-in-out_infinite]",
  done: "bg-fg-muted",
  partial: "bg-sev-medium",
  failed: "bg-danger",
  stopped: "bg-sev-medium",
  skipped: "border border-border bg-transparent",
};

const TONE: Record<ScanStageState, string> = {
  pending: "text-fg-subtle",
  running: "text-fg",
  done: "text-fg",
  partial: "text-sev-medium",
  failed: "text-danger",
  stopped: "text-sev-medium",
  skipped: "text-fg-subtle",
};

function Marker({ state }: { state: ScanStageState }) {
  const cls = cn("size-3.5 shrink-0", TONE[state]);
  switch (state) {
    case "running":
      return <Spinner className="size-3.5 shrink-0" />;
    case "done":
      return <Check aria-hidden className={cn(cls, "text-fg-muted")} />;
    case "partial":
      return <TriangleAlert aria-hidden className={cls} />;
    case "failed":
      return <X aria-hidden className={cls} />;
    case "stopped":
      return <Square aria-hidden className={cls} />;
    case "skipped":
      return <Minus aria-hidden className={cls} />;
    default:
      return <span aria-hidden className="mx-[5px] size-1 shrink-0 rounded-full bg-border-strong" />;
  }
}

const ROW = "grid w-full grid-cols-[1rem_minmax(0,1fr)_5.5rem_4rem] items-start gap-2 px-3 py-1.5 text-left";
const FOLD = cn(ROW, "bg-bg-subtle text-fg-muted hover:text-fg");

// A group of stages folds into one line once it is this long: folding two
// rows into one saves nothing and hides something.
const FOLD_FROM = 3;

/** How much of the list is shown: nothing but the outline, the stages worth
 *  watching with the rest folded, or every stage. */
type View = "outline" | "folded" | "all";

/** The run as a sequence: every stage it goes through, how each stands, how
 *  long it took and what it sent. Live while the scan runs (the stage at work
 *  counts up); afterwards it says where the time went and where a run that
 *  did not finish broke off. Choosing a stage filters the request log to it.
 *
 *  A full scan has two dozen stages and most of them say "done, 0.1 s". So the
 *  list opens folded: the stage at work, the one after it, and every stage
 *  that did not end cleanly have a row; the ones that are done fold into one
 *  line with their time and requests summed, the ones still waiting into
 *  another. Either line, or "Show all stages", opens the whole list. */
export function ScanStages({
  stages,
  live = false,
  sent,
  engineRequests,
  selected,
  onSelect,
}: {
  stages: readonly ScanStage[];
  live?: boolean;
  /** Requests the built-in stages have sent so far, while the scan runs: a
   *  stage's own count is recorded when it ends, so the one at work shows
   *  what the earlier ones leave over. */
  sent?: number;
  /** What the engine at work says it has sent so far: its own count, which
   *  is recorded on its stage only when it ends. */
  engineRequests?: number;
  selected?: string | null;
  onSelect?: (key: string | null) => void;
}) {
  const now = useNow(live);
  // A run in progress is what the reader came to watch; a finished one shows
  // its outline and opens on request (or by itself when it did not end well).
  const sum = summarizeStages(stages);
  const [chosen, setChosen] = useState<View | null>(null);
  const view: View = chosen ?? (live || sum.problems > 0 ? "folded" : "outline");
  if (stages.length === 0) return null;
  const at = stages.findIndex((s) => s.state === "running");
  // An engine's traffic goes through the scope proxy and is counted by the engine.
  const sentBefore = stages.reduce((n, s) => n + (s.kind !== "engine" && s.state !== "running" ? s.requests : 0), 0);
  const requestsOf = (s: ScanStage) =>
    s.state !== "running"
      ? s.requests
      : s.kind === "engine"
        ? (engineRequests ?? s.requests)
        : sent !== undefined
          ? Math.max(0, sent - sentBefore)
          : s.requests;

  // What folds: stages that ended as planned (or were not run), and the ones
  // waiting past the next. The stage the request log is filtered to keeps its row.
  const quiet = stages.filter((s) => (s.state === "done" || s.state === "skipped") && s.key !== selected);
  const next = stages.find((s) => s.state === "pending");
  const later = stages.filter((s) => s.state === "pending" && s !== next && s.key !== selected);
  const canFold = quiet.length >= FOLD_FROM || later.length >= FOLD_FROM - 1;
  const foldQuiet = view === "folded" && quiet.length >= FOLD_FROM;
  const foldLater = view === "folded" && later.length >= FOLD_FROM - 1;
  const done = quiet.filter((s) => s.state === "done").length;
  const notRun = quiet.length - done;
  // The button beside the heading: more when something is folded, less otherwise.
  const toggle: { label: string; to: View } =
    view === "outline"
      ? { label: "Show stages", to: "all" }
      : view === "folded" && canFold
        ? { label: "Show all stages", to: "all" }
        : live && canFold
          ? { label: "Show fewer stages", to: "folded" }
          : { label: "Hide stages", to: "outline" };

  return (
    <div>
      <div className="mb-1.5 flex items-baseline justify-between gap-3">
        <div className="label-mono">
          Run ·{" "}
          {live
            ? at >= 0
              ? `stage ${at + 1} of ${sum.total}`
              : `${sum.ended} of ${sum.total} stages`
            : `${sum.total} stage${sum.total === 1 ? "" : "s"} · ${formatStageTime(sum.seconds)}`}
          {!live && sum.problems > 0 && (
            <span className="text-danger"> · {sum.problems} did not finish cleanly</span>
          )}
        </div>
        <button
          type="button"
          className="text-xs text-fg-muted hover:text-fg"
          aria-expanded={view !== "outline"}
          onClick={() => setChosen(toggle.to)}
        >
          {toggle.label}
        </button>
      </div>
      {/* The outline: one segment per stage, in order. */}
      <ol aria-label="Stages of this run" className="flex gap-px">
        {stages.map((s) => (
          <li
            key={s.key}
            title={`${stageLabel(s.key)} — ${STAGE_STATE[s.state]}`}
            className={cn("h-1.5 min-w-0 flex-1 first:rounded-l-full last:rounded-r-full", SEGMENT[s.state])}
          >
            <span className="sr-only">
              {stageLabel(s.key)}: {STAGE_STATE[s.state]}
            </span>
          </li>
        ))}
      </ol>
      {view === "outline" && !live && sum.slowest && (
        <p className="mt-1.5 text-xs text-fg-muted">
          Longest: {stageLabel(sum.slowest.key)}, {formatStageTime(sum.slowest.seconds)}
          {sum.skipped > 0 && ` · ${sum.skipped} not run`}
        </p>
      )}
      {view !== "outline" && (
        <div className="mt-2 divide-y divide-border overflow-hidden rounded-[var(--radius-md)] border border-border text-xs">
          <div className={cn(ROW, "py-1.5 text-fg-subtle")}>
            <span />
            <span>Stage</span>
            <span className="text-right">Time</span>
            <span className="text-right">Requests</span>
          </div>
          {stages.map((s) => {
            if (foldQuiet && quiet.includes(s)) {
              // One line for all of them, where the first one stood.
              return s !== quiet[0] ? null : (
                <button
                  type="button"
                  key="done"
                  aria-expanded={false}
                  title="Show every stage"
                  onClick={() => setChosen("all")}
                  className={FOLD}
                >
                  <span className="flex h-4 items-center">
                    <Marker state={done > 0 ? "done" : "skipped"} />
                  </span>
                  <span>
                    {done > 0 && `${done} stage${done === 1 ? "" : "s"} done`}
                    {done > 0 && notRun > 0 && " · "}
                    {notRun > 0 && `${notRun} not run`}
                    <span className="text-fg-subtle"> · show</span>
                  </span>
                  <span className="text-right font-mono tabular-nums">
                    {formatStageTime(quiet.reduce((n, q) => n + (q.seconds ?? 0), 0))}
                  </span>
                  <span className="text-right font-mono tabular-nums">
                    {quiet.reduce((n, q) => n + q.requests, 0).toLocaleString()}
                  </span>
                </button>
              );
            }
            if (foldLater && later.includes(s)) {
              return s !== later[0] ? null : (
                <button
                  type="button"
                  key="waiting"
                  aria-expanded={false}
                  title="Show every stage"
                  onClick={() => setChosen("all")}
                  className={FOLD}
                >
                  <span className="flex h-4 items-center">
                    <Marker state="pending" />
                  </span>
                  <span>
                    {later.length} more waiting<span className="text-fg-subtle"> · show</span>
                  </span>
                  <span className="text-right font-mono">—</span>
                  <span className="text-right font-mono">—</span>
                </button>
              );
            }
            const began = s.state !== "pending" && s.state !== "skipped";
            // A stage that sent something leads to its requests in the log.
            const opens = onSelect && began && s.kind !== "store" && s.kind !== "engine";
            const name = cn(s.state === "pending" || s.state === "skipped" ? "text-fg-subtle" : "text-fg");
            return (
              // Where the row opens the log, its button is stretched under the
              // whole of it, so the details beside the name can be a button too.
              <div
                key={s.key}
                className={cn(ROW, opens && "relative hover:bg-bg-subtle", opens && selected === s.key && "bg-bg-subtle")}
              >
                <span className="flex h-4 items-center">
                  <Marker state={s.state} />
                </span>
                <span className="min-w-0">
                  {opens ? (
                    <button
                      type="button"
                      title="Show this stage's requests"
                      aria-pressed={selected === s.key}
                      onClick={() => onSelect(selected === s.key ? null : s.key)}
                      className={cn(name, "text-left after:absolute after:inset-0 after:content-['']")}
                    >
                      {stageLabel(s.key)}
                    </button>
                  ) : (
                    <span className={name}>{stageLabel(s.key)}</span>
                  )}
                  {s.state !== "done" && s.state !== "pending" && (
                    <span className={cn("ml-1.5", TONE[s.state])}>· {STAGE_STATE[s.state]}</span>
                  )}
                  {foldLater && s === next && <span className="ml-1.5 text-fg-subtle">· Next</span>}
                  {/* What the stage said of itself is not on the page: see RunDetails. */}
                  <RunDetails about={stageLabel(s.key)} notes={s.detail ? [s.detail] : []} />
                </span>
                <span className="text-right font-mono tabular-nums text-fg-muted">
                  {formatStageTime(stageSeconds(s, now))}
                </span>
                <span className="text-right font-mono tabular-nums text-fg-muted">
                  {began ? requestsOf(s).toLocaleString() : "—"}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
