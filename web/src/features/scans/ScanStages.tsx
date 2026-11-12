import { Check, Minus, Square, TriangleAlert, X } from "lucide-react";
import { useState } from "react";

import { Spinner } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { ScanStage, ScanStageState } from "@/lib/types_scans";
import { useNow } from "@/lib/useNow";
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

/** The run as a sequence: every stage it goes through, how each stands, how
 *  long it took and what it sent. Live while the scan runs (the stage at work
 *  counts up); afterwards it says where the time went and where a run that
 *  did not finish broke off. Choosing a stage filters the request log to it. */
export function ScanStages({
  stages,
  live = false,
  sent,
  selected,
  onSelect,
}: {
  stages: readonly ScanStage[];
  live?: boolean;
  /** Requests the built-in stages have sent so far, while the scan runs: a
   *  stage's own count is recorded when it ends, so the one at work shows
   *  what the earlier ones leave over. */
  sent?: number;
  selected?: string | null;
  onSelect?: (key: string | null) => void;
}) {
  const now = useNow(live);
  // A run in progress is what the reader came to watch; a finished one shows
  // its outline and opens on request (or by itself when it did not end well).
  const sum = summarizeStages(stages);
  const [open, setOpen] = useState<boolean | null>(null);
  const expanded = open ?? (live || sum.problems > 0);
  if (stages.length === 0) return null;
  const at = stages.findIndex((s) => s.state === "running");
  // An engine's traffic goes through the scope proxy and is counted by the engine.
  const sentBefore = stages.reduce((n, s) => n + (s.kind !== "engine" && s.state !== "running" ? s.requests : 0), 0);
  const requestsOf = (s: ScanStage) =>
    s.state === "running" && s.kind !== "engine" && sent !== undefined ? Math.max(0, sent - sentBefore) : s.requests;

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
          aria-expanded={expanded}
          onClick={() => setOpen(!expanded)}
        >
          {expanded ? "Hide stages" : "Show stages"}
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
      {!expanded && !live && sum.slowest && (
        <p className="mt-1.5 text-xs text-fg-muted">
          Longest: {stageLabel(sum.slowest.key)}, {formatStageTime(sum.slowest.seconds)}
          {sum.skipped > 0 && ` · ${sum.skipped} not run`}
        </p>
      )}
      {expanded && (
        <div className="mt-2 divide-y divide-border rounded-[var(--radius-md)] border border-border text-xs">
          <div className={cn(ROW, "py-1.5 text-fg-subtle")}>
            <span />
            <span>Stage</span>
            <span className="text-right">Time</span>
            <span className="text-right">Requests</span>
          </div>
          {stages.map((s) => {
            const began = s.state !== "pending" && s.state !== "skipped";
            const body = (
              <>
                <span className="flex h-4 items-center">
                  <Marker state={s.state} />
                </span>
                <span className="min-w-0">
                  <span className={cn(s.state === "pending" || s.state === "skipped" ? "text-fg-subtle" : "text-fg")}>
                    {stageLabel(s.key)}
                  </span>
                  {s.state !== "done" && s.state !== "pending" && (
                    <span className={cn("ml-1.5", TONE[s.state])}>· {STAGE_STATE[s.state]}</span>
                  )}
                  {s.detail && (
                    <span className="block text-fg-muted [overflow-wrap:anywhere]">{s.detail}</span>
                  )}
                </span>
                <span className="text-right font-mono tabular-nums text-fg-muted">
                  {formatStageTime(stageSeconds(s, now))}
                </span>
                <span className="text-right font-mono tabular-nums text-fg-muted">{began ? requestsOf(s) : "—"}</span>
              </>
            );
            // A stage that sent something leads to its requests in the log.
            return onSelect && began && s.kind !== "store" && s.kind !== "engine" ? (
              <button
                type="button"
                key={s.key}
                title="Show this stage's requests"
                aria-pressed={selected === s.key}
                onClick={() => onSelect(selected === s.key ? null : s.key)}
                className={cn(ROW, "hover:bg-bg-subtle", selected === s.key && "bg-bg-subtle")}
              >
                {body}
              </button>
            ) : (
              <div key={s.key} className={ROW}>
                {body}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
