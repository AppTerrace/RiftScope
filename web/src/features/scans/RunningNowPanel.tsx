/* What runs now, above the Scans page's lists. A card for each run at work
   (a scan, or a round of a pentest): its stage and where that is in the run,
   the run as one segment per stage, an engine's own count, its time, and the
   ways to watch or stop it. Under the cards, the runs waiting in line. For
   those who run scans, its header says how many slots are in use and which
   workers execute the scans, and anything that needs attention follows it
   (what the scan monitor said: GET /system/scan-monitor). */
import { useQuery } from "@tanstack/react-query";
import { TriangleAlert } from "lucide-react";
import { Link } from "react-router-dom";

import { Button, Spinner, StatusDot } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatDuration } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import { scanPath } from "@/lib/nav";
import type { ScanProgress, ScanRow } from "@/lib/types";
import type { ScanExecutor, ScanExecutorState, ScanMonitor } from "@/lib/types_scans";
import { useNow } from "@/lib/useNow";
import { StageTrack } from "./LiveRun";
import { RowActions } from "./RowActions";
import { runWords } from "./liveScans";
import { LiveDot, RunStatusChip } from "./RunStatus";
import { clockTime, engineAtWork, progressTitle, stageLabel } from "./stages";

const EXECUTOR: Record<ScanExecutorState, { label: string; tone: "accent" | "neutral" | "danger" | "pending" }> = {
  alive: { label: "reporting", tone: "accent" },
  late: { label: "late", tone: "pending" },
  lost: { label: "not responding", tone: "danger" },
  stopped: { label: "stopped", tone: "neutral" },
};

const ago = (seconds: number) => (seconds < 5 ? "just now" : `${formatDuration(seconds * 1000)} ago`);

/** A target as a card names it: its name and the project it belongs to. */
export interface RunTarget {
  name: string;
  project: string;
}

/** Who executes the scans and when each last reported, in a line. */
function Executors({ monitor }: { monitor: ScanMonitor }) {
  if (monitor.executors.length === 0) {
    return (
      <span className="text-xs text-danger">
        {monitor.mode === "external" ? "No scan worker has reported" : "Not reporting yet"}
      </span>
    );
  }
  return (
    <ul className="flex flex-wrap items-center gap-x-4 gap-y-1">
      {monitor.executors.map((e: ScanExecutor) => (
        <li key={e.owner} className="flex min-w-0 items-center gap-x-2">
          <span className="truncate font-mono text-xs text-fg" title={`${e.hostname} · pid ${e.pid}`}>
            {e.kind === "embedded" ? "API (built in)" : e.owner}
          </span>
          <StatusDot tone={EXECUTOR[e.state].tone} label={EXECUTOR[e.state].label} />
          <span className="font-mono text-2xs text-fg-subtle tabular-nums">{ago(e.silent_seconds)}</span>
        </li>
      ))}
    </ul>
  );
}

/** What the stage at work is called: an engine or a check by its name, the
 *  other parts of a run by what they do. */
function nowWords(p: ScanProgress | null | undefined): string {
  if (engineAtWork(p)) return stageLabel(p!.phase);
  if (p?.phase === "checks" || p?.phase === "destructive") {
    const at = p.check ?? p.stages?.find((s) => s.state === "running")?.key;
    if (at) return stageLabel(at);
  }
  return progressTitle(p);
}

/** One run at work, as a card: what runs, how far it has come, its time, and
 *  the ways to watch it and stop it. */
function LiveCard({ scan, target, now }: { scan: ScanRow; target: RunTarget; now: number }) {
  const p = scan.progress;
  const engine = engineAtWork(p);
  const stages = p?.stages ?? [];
  const sent = p?.sent ?? 0;
  // An engine's total is its own estimate: past it, only the count is known.
  const estimate = engine?.total || undefined;
  const past = engine?.requests !== undefined && estimate !== undefined && engine.requests >= estimate;
  const percent = !engine || past || engine.percent === undefined ? undefined : Math.min(99, engine.percent);
  const where = p?.step && p.steps ? `stage ${p.step} of ${p.steps}` : "";
  const counters = engine
    ? [
        engine.requests !== undefined
          ? `${engine.requests.toLocaleString()}${estimate && !past ? ` of about ${estimate.toLocaleString()}` : ""} requests`
          : "",
        `${sent.toLocaleString()} by built-in checks`,
      ]
        .filter(Boolean)
        .join(" · ")
    : `${sent.toLocaleString()} request${sent === 1 ? "" : "s"} so far`;
  const kind = [
    scan.round ? `Round ${scan.round}` : "",
    SCAN_PROFILE[scan.profile].label,
    SCAN_INTENSITY[scan.intensity].label,
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <article
      aria-label={`${target.name}: running${where ? `, ${where}` : ""}`}
      className="flex flex-wrap items-center gap-x-7 gap-y-3 px-3.5 py-3"
    >
      <div className="min-w-0 flex-[1_1_15rem]">
        <div className="flex min-w-0 items-center gap-2">
          <Spinner className="text-accent-text" />
          <Link to={scanPath(scan.id)} className="truncate text-sm font-medium text-fg hover:underline">
            {target.name}
          </Link>
        </div>
        {target.project && <div className="mt-0.5 ml-[22px] truncate text-xs text-fg-subtle">{target.project}</div>}
        <div className="mt-1.5 ml-[22px] flex min-w-0 items-center gap-1.5">
          <span className="inline-flex h-5 items-center rounded-[var(--radius-sm)] border border-border px-1.5 font-mono text-2xs tracking-[0.02em] text-fg-muted uppercase">
            {scan.pentest_id ? "Pentest" : "Scan"}
          </span>
          <span className="truncate text-xs text-fg-muted">{kind}</span>
        </div>
      </div>
      <div className="min-w-0 flex-[3_1_22rem]">
        <div className="flex items-baseline justify-between gap-3 text-xs text-fg-muted">
          <span className="min-w-0 truncate">
            <span className="font-medium text-fg">{nowWords(p)}</span>
            {where && ` · ${where}`}
          </span>
          <span className="shrink-0 font-mono text-2xs text-fg-subtle tabular-nums">
            {percent !== undefined
              ? `${stageLabel(engine!.phase)} ${percent}%`
              : p?.budget
                ? `${sent.toLocaleString()} of ${p.budget.toLocaleString()} budget`
                : ""}
          </span>
        </div>
        {stages.length > 0 ? (
          <StageTrack stages={stages} className="mt-1.5" />
        ) : (
          <div aria-hidden className="mt-1.5 h-2 overflow-hidden rounded-full bg-surface-active">
            <div className="h-full w-full animate-[rs-shimmer_1.4s_linear_infinite] bg-[linear-gradient(90deg,transparent,var(--accent-line),transparent)] bg-[length:200%_100%]" />
          </div>
        )}
        <div className="mt-1.5 truncate font-mono text-2xs text-fg-subtle tabular-nums">{counters}</div>
      </div>
      <div className="flex shrink-0 items-center gap-4">
        <div className="text-right">
          <div className="label-mono">Elapsed</div>
          <div className="font-mono text-lg font-medium text-fg tabular-nums">
            {scan.started_at ? clockTime(now - Date.parse(scan.started_at)) : "—"}
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          <Button asChild size="sm">
            <Link to={scanPath(scan.id)}>Open</Link>
          </Button>
          <RowActions scan={scan} target={{ name: target.name }} />
        </div>
      </div>
    </article>
  );
}

/** A run waiting in line: its place, what it is, who asked, and Stop (which
 *  takes it out of the line). */
function WaitingLine({ scan, target }: { scan: ScanRow; target: RunTarget }) {
  const asked = new Date(scan.created_at).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3.5 py-2 text-xs text-fg-muted">
      <RunStatusChip status={scan.status} label={runWords(scan)} />
      <Link to={scanPath(scan.id)} className="font-medium text-fg hover:underline">
        {target.name}
      </Link>
      <span className="min-w-0">
        {scan.pentest_id ? `Pentest round ${scan.round ?? "?"}` : "Scan"} · {SCAN_PROFILE[scan.profile].label} ·{" "}
        {SCAN_INTENSITY[scan.intensity].label}
        {scan.requested_by_name ? ` · asked by ${scan.requested_by_name}` : ""} at {asked} · starts when a slot is free
      </span>
      <span className="ml-auto">
        <RowActions scan={scan} target={{ name: target.name }} />
      </span>
    </li>
  );
}

/** The runs at work and in line, above the lists. `live` is what is under
 *  way (useLiveScans); `targetOf` names a run's target. */
export function RunningNowPanel({
  live,
  targetOf,
  onOpenScan,
}: {
  live: readonly ScanRow[];
  targetOf: (scan: ScanRow) => RunTarget;
  onOpenScan?: (scanId: string) => void;
}) {
  const { can } = useAuth();
  const operator = can("scans:run");
  const monitor = useQuery({
    queryKey: ["scan-monitor"],
    queryFn: () => api.get<ScanMonitor>("/system/scan-monitor"),
    enabled: operator,
    // Quick while something runs or waits; a glance now and then otherwise.
    refetchInterval: (q) => {
      const m = q.state.data;
      return m && (m.running.length > 0 || m.queue.waiting > 0 || m.alerts.length > 0) ? 3000 : 15_000;
    },
  });
  const m = monitor.data;
  const running = live
    .filter((s) => s.status === "running")
    .sort((a, b) => Date.parse(a.started_at ?? a.created_at) - Date.parse(b.started_at ?? b.created_at));
  const waiting = live
    .filter((s) => s.status === "queued" || s.status === "approved")
    .sort((a, b) => (a.queue_position ?? Infinity) - (b.queue_position ?? Infinity));
  const now = useNow(running.length > 0);
  const busy = running.length > 0;
  const slots = m
    ? // The count is read less often than the list: it never says fewer than the list shows.
      `${Math.max(m.concurrency.running, running.length)} of ${m.concurrency.limit} slot${m.concurrency.limit === 1 ? "" : "s"} in use`
    : busy
      ? `${running.length} running`
      : "";
  const recent = m?.recent;
  const ended = recent
    ? [
        recent.completed ? `${recent.completed} completed` : null,
        recent.partial ? `${recent.partial} partial` : null,
        recent.failed ? `${recent.failed} failed` : null,
        recent.cancelled ? `${recent.cancelled} stopped` : null,
        recent.killed ? `${recent.killed} killed` : null,
        recent.blocked ? `${recent.blocked} blocked` : null,
      ].filter(Boolean)
    : [];

  return (
    <section
      aria-label="Running now"
      className={cn(
        "overflow-hidden rounded-[var(--radius-lg)] border bg-surface",
        busy ? "border-accent-line/50" : "border-border",
      )}
    >
      <header
        className={cn(
          "flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 border-b px-3.5 py-2",
          busy ? "border-accent-line/50 bg-accent-weak" : "border-border",
        )}
      >
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          {busy && <LiveDot />}
          <h2 className={cn("text-sm font-medium", busy ? "text-accent-text" : "text-fg")}>Running now</h2>
          {slots && <span className={cn("text-xs tabular-nums", busy ? "text-accent-text" : "text-fg-muted")}>{slots}</span>}
          {m?.halted && <span className="text-xs font-medium text-danger">Scanning is halted</span>}
        </div>
        {m && <Executors monitor={m} />}
      </header>
      {m && m.alerts.length > 0 && (
        <ul className="divide-y divide-border border-b border-border">
          {m.alerts.map((a) => (
            <li
              key={`${a.code}:${a.executor ?? a.scan_id ?? ""}`}
              role={a.level === "danger" ? "alert" : "status"}
              className={cn("flex items-start gap-2 px-3.5 py-2 text-xs", a.level === "danger" && "bg-danger-weak")}
            >
              <TriangleAlert
                aria-hidden
                className={cn("mt-px size-3.5 shrink-0", a.level === "danger" ? "text-danger" : "text-sev-medium")}
              />
              <span className="min-w-0 text-fg [overflow-wrap:anywhere]">
                <span className="sr-only">{a.level === "danger" ? "Needs attention: " : "Note: "}</span>
                {a.message}
                {a.scan_id && onOpenScan && (
                  <button
                    type="button"
                    className="ml-2 text-fg-muted underline hover:text-fg"
                    onClick={() => onOpenScan(a.scan_id!)}
                  >
                    Open the scan
                  </button>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      {busy ? (
        <div className="divide-y divide-border">
          {running.map((s) => (
            <LiveCard key={s.id} scan={s} target={targetOf(s)} now={now} />
          ))}
        </div>
      ) : (
        <p className="px-3.5 py-2.5 text-sm text-fg-muted">Nothing is running.</p>
      )}
      {waiting.length > 0 && (
        <ul aria-label="Waiting in line" className="divide-y divide-border border-t border-border bg-bg-subtle">
          {waiting.map((s) => (
            <WaitingLine key={s.id} scan={s} target={targetOf(s)} />
          ))}
        </ul>
      )}
      {m && (
        <p className="border-t border-border px-3.5 py-1.5 text-xs text-fg-muted">
          Last {m.recent.hours} h: {ended.length > 0 ? ended.join(" · ") : "no scan ended"}
          {m.queue.waiting > 0 && m.queue.oldest_wait_seconds !== null
            ? ` · oldest in line ${formatDuration(m.queue.oldest_wait_seconds * 1000)}`
            : ""}
        </p>
      )}
    </section>
  );
}
