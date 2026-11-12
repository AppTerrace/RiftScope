import { useQuery } from "@tanstack/react-query";
import { TriangleAlert } from "lucide-react";

import { Panel, StatusDot } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatDuration } from "@/lib/format";
import type { ScanExecutor, ScanExecutorState, ScanMonitor } from "@/lib/types_scans";

const EXECUTOR: Record<ScanExecutorState, { label: string; tone: "accent" | "neutral" | "danger" | "pending" }> = {
  alive: { label: "reporting", tone: "accent" },
  late: { label: "late", tone: "pending" },
  lost: { label: "not responding", tone: "danger" },
  stopped: { label: "stopped", tone: "neutral" },
};

const ago = (seconds: number) => (seconds < 5 ? "just now" : `${formatDuration(seconds * 1000)} ago`);

function Cell({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0 bg-surface px-3 py-2.5">
      <div className="label-mono mb-1">{label}</div>
      <div className="text-sm text-fg">{children}</div>
    </div>
  );
}

function Executors({ monitor }: { monitor: ScanMonitor }) {
  if (monitor.executors.length === 0) {
    return (
      <span className="text-fg-muted">
        {monitor.mode === "external" ? "No scan worker has reported" : "Not reporting yet"}
      </span>
    );
  }
  return (
    <ul className="space-y-0.5">
      {monitor.executors.map((e: ScanExecutor) => (
        <li key={e.owner} className="flex min-w-0 flex-wrap items-center gap-x-2">
          <span className="truncate font-mono text-xs" title={`${e.hostname} · pid ${e.pid}`}>
            {e.kind === "embedded" ? "API (built in)" : e.owner}
          </span>
          <StatusDot tone={EXECUTOR[e.state].tone} label={EXECUTOR[e.state].label} pulse={e.state === "alive" && e.running > 0} />
          <span className="font-mono text-2xs text-fg-subtle tabular-nums">{ago(e.silent_seconds)}</span>
        </li>
      ))}
    </ul>
  );
}

/** Whether scanning is healthy right now, above the list of scans: who
 *  executes them and when each last reported, how many run and wait, how the
 *  last day's runs ended — and, spelled out, anything that needs attention
 *  (no worker to run what is waiting, a worker that stopped responding, a
 *  scan that has gone quiet). For those who run scans. */
export function ScanMonitorPanel({ onOpenScan }: { onOpenScan?: (scanId: string) => void }) {
  const { can } = useAuth();
  const allowed = can("scans:run");
  const query = useQuery({
    queryKey: ["scan-monitor"],
    queryFn: () => api.get<ScanMonitor>("/system/scan-monitor"),
    enabled: allowed,
    // Quick while something runs or waits; a glance now and then otherwise.
    refetchInterval: (q) => {
      const m = q.state.data;
      return m && (m.running.length > 0 || m.queue.waiting > 0 || m.alerts.length > 0) ? 3000 : 15_000;
    },
  });
  const m = query.data;
  if (!allowed || !m) return null;

  const recent = m.recent;
  const ended = [
    recent.completed ? `${recent.completed} completed` : null,
    recent.partial ? `${recent.partial} partial` : null,
    recent.failed ? `${recent.failed} failed` : null,
    recent.cancelled ? `${recent.cancelled} stopped` : null,
    recent.killed ? `${recent.killed} killed` : null,
    recent.blocked ? `${recent.blocked} blocked` : null,
  ].filter(Boolean);

  return (
    <Panel className="@container overflow-hidden" aria-label="Scan monitor">
      <div className="grid grid-cols-2 gap-px bg-border @2xl:grid-cols-4">
        <Cell label={m.mode === "external" ? "Scan workers" : "Executor"}>
          <Executors monitor={m} />
        </Cell>
        <Cell label="Running">
          <span className="font-mono tabular-nums">
            {m.concurrency.running} <span className="text-fg-subtle">of {m.concurrency.limit}</span>
          </span>
          {m.halted && <span className="ml-2 text-xs text-danger">halted</span>}
        </Cell>
        <Cell label="Queue">
          <span className="font-mono tabular-nums">{m.queue.waiting}</span>
          <span className="ml-1.5 text-xs text-fg-muted">
            waiting
            {m.queue.waiting > 0 && m.queue.oldest_wait_seconds !== null
              ? ` · oldest ${formatDuration(m.queue.oldest_wait_seconds * 1000)}`
              : ""}
            {m.queue.awaiting_approval > 0 ? ` · ${m.queue.awaiting_approval} to approve` : ""}
          </span>
        </Cell>
        <Cell label={`Last ${recent.hours} h`}>
          <span className={cn("text-xs", ended.length ? "text-fg" : "text-fg-muted")}>
            {ended.length ? ended.join(" · ") : "No scan ended"}
          </span>
        </Cell>
      </div>
      {m.alerts.length > 0 && (
        <ul className="divide-y divide-border border-t border-border">
          {m.alerts.map((a) => (
            <li
              key={`${a.code}:${a.executor ?? a.scan_id ?? ""}`}
              role={a.level === "danger" ? "alert" : "status"}
              className={cn("flex items-start gap-2 px-3 py-2 text-xs", a.level === "danger" && "bg-danger-weak")}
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
    </Panel>
  );
}
