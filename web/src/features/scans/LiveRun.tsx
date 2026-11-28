/* A run as it happens, on the scan's page. First what it is doing now and how
   far the whole run has come, with its time and its requests; then every
   stage of it, by the part of the run it belongs to (prepare, built-in
   checks, engines, finish), each with its state in a word. A scan that waits
   in the queue shows the stages its plan will go through. What a stage said
   of itself stays off the page (RunDetails). */
import { InfoTip, Panel, PanelHeader, Spinner } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { Scan, ScanProgress } from "@/lib/types";
import type { ScanStage, ScanStageState } from "@/lib/types_scans";
import { useNow } from "@/lib/useNow";
import { checkNames, notInPlan } from "./planFacts";
import { RunDetails } from "./RunDetails";
import { StageMarker } from "./ScanStages";

import {
  clockTime,
  countStages,
  engineAtWork,
  formatStageTime,
  groupStages,
  plannedStages,
  STAGE_GROUP,
  STAGE_SEGMENT,
  STAGE_STATE,
  STAGE_TONE,
  stageLabel,
  stageSeconds,
  waitsForCode,
} from "./stages";

/* ── What it is doing now ───────────────────────────────────────────────── */

/** The stage at work by the name a person knows it by; the parts of a run
 *  that are not a check say what they do. */
function nowTitle(progress: ScanProgress | null | undefined, current: ScanStage | undefined): string {
  // A sign-in that waits for a person: nothing is sent until the code comes.
  if (waitsForCode(progress)) return "Waiting for a sign-in code";
  switch (progress?.phase) {
    case undefined:
    case "starting":
      return "Starting";
    case "auth":
      return "Logging in";
    case "crawl":
      return "Crawling the site";
    case "store":
      return "Storing what was found";
  }
  if (engineAtWork(progress)) return stageLabel(progress!.phase);
  const key = progress?.check ?? current?.key;
  return key ? stageLabel(key) : "Scanning";
}

/** One figure of the run, as the finished run's numbers are drawn (ScanStats). */
function Figure({ label, value, sub, className }: { label: string; value: string; sub?: string; className?: string }) {
  return (
    <div className={cn("min-w-0 bg-surface px-4 py-2.5", className)}>
      <div className="label-mono truncate">{label}</div>
      <div className="mt-0.5 text-xl font-medium text-fg tabular-nums">{value}</div>
      {sub && <div className="truncate text-xs text-fg-subtle">{sub}</div>}
    </div>
  );
}

/** An engine's own counters and how far it is through the requests it
 *  estimated before it began. Past that estimate it can no longer say, so the
 *  bar stops claiming a share and only the count goes on. */
function EngineWork({ engine, now }: { engine: ScanProgress; now: number }) {
  const name = stageLabel(engine.phase);
  const estimate = engine.total || undefined;
  const past = engine.requests !== undefined && estimate !== undefined && engine.requests >= estimate;
  // Never 100% while it still runs.
  const percent = past || engine.percent === undefined ? undefined : Math.min(99, engine.percent);
  const counters = [
    engine.requests !== undefined
      ? `${engine.requests.toLocaleString()}${estimate && !past ? ` of about ${estimate.toLocaleString()}` : ""} requests`
      : "Starting",
    engine.templates !== undefined ? `${engine.templates.toLocaleString()} templates` : "",
    engine.started_at ? clockTime(now - Date.parse(engine.started_at)) : "",
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3">
        <p className="min-w-0 font-mono text-xs text-fg-muted tabular-nums">{counters}</p>
        {percent !== undefined && <span className="font-mono text-sm text-fg tabular-nums">{percent}%</span>}
      </div>
      <div
        role="progressbar"
        aria-label={`${name} progress`}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
        className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-active"
      >
        {percent !== undefined ? (
          <div
            className="h-full rounded-full bg-accent-line transition-[width] duration-[var(--dur-page)]"
            // A sliver from the first percent, so a started bar never reads as empty.
            style={{ width: `${Math.max(percent, 1)}%` }}
          />
        ) : (
          <div className="h-full w-full animate-[rs-shimmer_1.4s_linear_infinite] bg-[linear-gradient(90deg,transparent,var(--accent-line),transparent)] bg-[length:200%_100%]" />
        )}
      </div>
      {past && (
        <p className="mt-1.5 text-xs text-fg-subtle">
          Sent more than the {estimate.toLocaleString()} requests it estimated, so how far along it is can't be told.
          Still running.
        </p>
      )}
    </div>
  );
}

/** A run as one segment per stage, in order: ink for what is done, the
 *  accent for the stage at work, a hue where one did not end well. For the
 *  eye only; where it stands is said in words beside it. */
export function StageTrack({ stages, className }: { stages: readonly ScanStage[]; className?: string }) {
  return (
    <ol aria-hidden className={cn("flex gap-[3px]", className)}>
      {stages.map((s) => (
        <li
          key={s.key}
          title={`${stageLabel(s.key)} — ${STAGE_STATE[s.state]}`}
          className={cn("h-2 min-w-0 flex-1 rounded-[2px]", STAGE_SEGMENT[s.state])}
        />
      ))}
    </ol>
  );
}

/** How far the whole run has come: one segment per stage, in order, and the
 *  stages counted by how they stand. */
function WholeRun({ stages }: { stages: readonly ScanStage[] }) {
  const count = countStages(stages);
  const parts: { key: string; text: string; tone?: string }[] = [
    { key: "done", text: `${count.done} done` },
    ...count.others.map(({ state, n }) => ({
      key: state,
      text: `${n} ${STAGE_STATE[state].toLowerCase()}`,
      tone: STAGE_TONE[state],
    })),
    ...(count.running > 0 ? [{ key: "running", text: `${count.running} running` }] : []),
    ...(count.waiting > 0 ? [{ key: "waiting", text: `${count.waiting} waiting` }] : []),
  ];
  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <span className="label-mono">Whole run</span>
        <span className="text-xs text-fg-muted tabular-nums">
          {stages.length === 0
            ? "Getting ready"
            : parts.map((p, i) => (
                <span key={p.key} className={p.tone}>
                  {i > 0 && " · "}
                  {p.text}
                </span>
              ))}
        </span>
      </div>
      {stages.length > 0 ? (
        // Its stages are listed, in words, under Stages: the outline is for the eye.
        <StageTrack stages={stages} className="mt-1.5" />
      ) : (
        <div aria-hidden className="mt-1.5 h-2 overflow-hidden rounded-full bg-surface-active">
          <div className="h-full w-full animate-[rs-shimmer_1.4s_linear_infinite] bg-[linear-gradient(90deg,transparent,var(--accent-line),transparent)] bg-[length:200%_100%]" />
        </div>
      )}
    </div>
  );
}

/** What the run is doing now, what comes next, how far the whole of it has
 *  come, and its time and requests so far. `sent` is what the built-in
 *  checks have sent: the run's request count, as its finished numbers have it
 *  (an engine counts its own, beside its name). */
export function LiveRun({ scan, sent }: { scan: Scan; sent: number }) {
  const now = useNow();
  const progress = scan.progress;
  const stages = progress?.stages ?? [];
  const at = stages.findIndex((s) => s.state === "running");
  const current = at >= 0 ? stages[at] : undefined;
  // A run that is stopping goes on to nothing.
  const next = scan.stop_requested ? undefined : stages.find((s, i) => i > at && s.state === "pending");
  const engine = engineAtWork(progress);
  const step = progress?.step ?? (at >= 0 ? at + 1 : 0);
  const steps = progress?.steps ?? stages.length;
  // The run says what budget it holds to (0: none); before it says anything, the plan does.
  const budget = progress?.budget ?? scan.plan.max_requests ?? 0;
  const elapsed = scan.started_at ? now - Date.parse(scan.started_at) : null;
  const where = step > 0 && steps > 0 ? `Stage ${step} of ${steps}` : "";
  const eyebrow = [scan.stop_requested ? "Stopping" : "Now", where].filter(Boolean).join(" · ");
  const pages = progress?.phase === "crawl" ? (progress.pages ?? 0) : null;
  const stageTime = current ? stageSeconds(current, now) : null;

  return (
    <Panel aria-label="Run progress" className="overflow-hidden">
      <div className="space-y-4 p-4">
        <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
          <div className="min-w-0">
            <div className="label-mono">{eyebrow}</div>
            <div className="mt-1 flex items-center gap-2">
              <Spinner className="size-4 shrink-0" />
              <p className="truncate text-xl font-medium tracking-[-0.01em] text-fg">{nowTitle(progress, current)}</p>
              {engine && (
                <InfoTip label={`About ${stageLabel(engine.phase)}`}>
                  {stageLabel(engine.phase)} can take several minutes; Stop ends this scan at its next request.
                </InfoTip>
              )}
            </div>
          </div>
          {next && (
            <div className="min-w-0 sm:text-right">
              <div className="label-mono">Next</div>
              <p className="mt-1 truncate text-sm text-fg-muted">{stageLabel(next.key)}</p>
            </div>
          )}
        </div>
        {engine ? (
          <EngineWork engine={engine} now={now} />
        ) : pages !== null ? (
          <p className="font-mono text-xs text-fg-muted tabular-nums">
            {pages.toLocaleString()} page{pages === 1 ? "" : "s"} read
            {stageTime !== null && ` · ${clockTime(stageTime * 1000)}`}
          </p>
        ) : null}
        <WholeRun stages={stages} />
      </div>
      <div
        role="group"
        aria-label="This run so far"
        className="grid grid-cols-2 gap-px border-t border-border bg-border sm:grid-cols-3"
      >
        <Figure label="Elapsed" value={elapsed === null ? "—" : clockTime(elapsed)} />
        <Figure
          label="Built-in requests"
          value={sent.toLocaleString()}
          sub={budget ? `of ${budget.toLocaleString()} budget` : undefined}
        />
        <Figure label="Findings" value="—" sub="Listed when the run ends" className="col-span-2 sm:col-span-1" />
      </div>
    </Panel>
  );
}

/* ── Every stage of it ──────────────────────────────────────────────────── */

// A stage as a chip: ink for what is done, the accent for the one at work,
// a dashed outline for what is still to come, a hue where one did not end well.
const CHIP: Record<ScanStageState, string> = {
  done: "border-border bg-surface text-fg",
  running: "border-accent-line bg-accent-weak text-fg",
  pending: "border-dashed border-border-strong/50 text-fg-subtle",
  partial: "border-[color-mix(in_srgb,var(--sev-medium)_45%,var(--border))] text-sev-medium",
  failed: "border-[color-mix(in_srgb,var(--danger)_45%,var(--border))] bg-danger-weak text-danger",
  stopped: "border-[color-mix(in_srgb,var(--sev-medium)_45%,var(--border))] text-sev-medium",
  skipped: "border-dashed border-border text-fg-subtle",
};

/** One stage: a mark, its name, and a word where it is not simply done or
 *  waiting. How long it took and what it sent are in its tooltip. */
function StageChip({ stage, next }: { stage: ScanStage; next: boolean }) {
  const name = stageLabel(stage.key);
  const ended = stage.state !== "pending" && stage.state !== "running";
  const word =
    stage.state === "running"
      ? "Running"
      : next
        ? "Next"
        : stage.state !== "done" && stage.state !== "pending"
          ? STAGE_STATE[stage.state]
          : "";
  const title = [
    `${name} — ${STAGE_STATE[stage.state]}`,
    ended && stage.seconds !== null ? formatStageTime(stage.seconds) : "",
    ended && stage.state !== "skipped" ? `${stage.requests.toLocaleString()} request${stage.requests === 1 ? "" : "s"}` : "",
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <span
      title={title}
      className={cn(
        "inline-flex h-7 max-w-full items-center gap-1.5 rounded-[var(--radius-md)] border px-2 text-xs",
        CHIP[stage.state],
        next && "border-border-strong text-fg-muted",
      )}
    >
      <StageMarker state={stage.state} />
      <span className="truncate">{name}</span>
      {word && <span className="shrink-0 whitespace-nowrap">· {word}</span>}
      {/* What the stage said of itself is not on the page: see RunDetails. */}
      <RunDetails about={name} notes={stage.detail ? [stage.detail] : []} />
    </span>
  );
}

/** How a part of the run stands, in a few words: running, waiting, or how
 *  many of its stages are done — and, on a line of their own, how many ended
 *  otherwise. */
function GroupState({ stages }: { stages: readonly ScanStage[] }) {
  const c = countStages(stages);
  const words = c.running > 0 ? "Running" : c.waiting === c.total ? "Waiting" : `${c.done} of ${c.total} done`;
  return (
    <div className="text-xs text-fg-muted tabular-nums">
      <p>{words}</p>
      {c.others.length > 0 && (
        <p>
          {c.others.map(({ state, n }, i) => (
            <span key={state} className={STAGE_TONE[state]}>
              {i > 0 && " · "}
              {n} {STAGE_STATE[state].toLowerCase()}
            </span>
          ))}
        </p>
      )}
    </div>
  );
}

/** Every stage of the run by the part of the run it belongs to, each with
 *  its state in a word: what it has done, what it is doing, what is to come.
 *  A run that has not begun shows what its plan will go through. Below them,
 *  what the plan left out. */
export function LiveStages({ scan }: { scan: Scan }) {
  const begun = scan.progress?.stages ?? [];
  const stages = begun.length > 0 ? begun : plannedStages(scan.plan);
  const at = stages.findIndex((s) => s.state === "running");
  const next =
    begun.length > 0 && !scan.stop_requested ? stages.find((s, i) => i > at && s.state === "pending") : undefined;
  const count = countStages(stages);
  const left = notInPlan(scan);
  const off = scan.plan.skipped_checks ?? [];
  return (
    <Panel aria-label="Stages" className="overflow-hidden">
      <PanelHeader
        title="Stages"
        info="Every stage of the run, by the part of the run it belongs to: done, at work, or still to come. Point at a stage for how long it took; its requests are on the Requests tab."
        actions={
          <span className="font-mono text-xs text-fg-muted tabular-nums">
            {begun.length > 0 ? `${count.done} of ${count.total} done` : `${count.total} planned`}
          </span>
        }
      />
      <div className="divide-y divide-border">
        {groupStages(stages).map(({ group, stages: own }) => (
          <div key={group} className="grid gap-x-4 gap-y-2 px-3.5 py-3 sm:grid-cols-[10rem_minmax(0,1fr)]">
            <div className="flex items-baseline justify-between gap-3 sm:block sm:pt-1">
              <h3 className="text-sm font-medium text-fg">{STAGE_GROUP[group]}</h3>
              <GroupState stages={own} />
            </div>
            <ul aria-label={STAGE_GROUP[group]} className="flex flex-wrap content-start gap-1.5">
              {own.map((s) => (
                <li key={s.key} className="max-w-full">
                  <StageChip stage={s} next={s === next} />
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <p className="border-t border-border px-3.5 py-2.5 text-xs text-fg-muted">
        Severity floor: <span className="capitalize">{scan.severity_floor}</span>
        {left.length > 0 && ` · Not in this plan: ${left.join(", ")}`}
        {off.length > 0 && ` · Switched off in Scan configuration: ${checkNames(off).join(", ")}`}
      </p>
    </Panel>
  );
}
