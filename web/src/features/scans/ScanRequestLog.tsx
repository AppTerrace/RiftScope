import { ChevronRight } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { Spinner } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { ScanRequest } from "@/lib/types";
import { stageLabel } from "./stages";

/** A TLS handshake the TLS check made: logged like a request, without an HTTP status. */
const isTlsProbe = (r: ScanRequest) => r.method.startsWith("TLS");

function statusText(r: ScanRequest): string | number {
  if (!r.allowed) return "blocked";
  if (isTlsProbe(r)) return r.status === null ? "refused" : "ok";
  return r.status ?? "error";
}

function statusTone(r: ScanRequest): string {
  // A server refusing a legacy protocol version is the good outcome, not an error.
  if (isTlsProbe(r) && r.allowed) return r.status === null ? "text-fg-muted" : "text-fg";
  if (!r.allowed || r.status === null || r.status >= 500) return "text-danger";
  if (r.status >= 400) return "text-fg-subtle";
  if (r.status >= 300) return "text-fg-muted";
  return "text-fg";
}

// Probes are percent-encoded on the wire; show them the way a person would type them.
const readable = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};

const LOG_COLS = "grid grid-cols-[2rem_minmax(0,1fr)_3.5rem_2.5rem] gap-2 px-2 py-1";

// Rows on screen at once; a longer log shows its newest.
const LOG_ROWS = 2000;

/** What one stage of the run sent. */
interface StageRequests {
  key: string;
  total: number;
  blocked: number;
  /** Let through, and nothing came back. */
  unanswered: number;
  /** Those of its requests that are on screen (the log shows its newest). */
  rows: ScanRequest[];
}

/** The log by stage, in the order the stages first sent something. Every
 *  request is counted; only those from `from` on are kept as rows. */
function byStage(requests: readonly ScanRequest[], from: number): StageRequests[] {
  const stages = new Map<string, StageRequests>();
  requests.forEach((r, i) => {
    let s = stages.get(r.check);
    if (!s) stages.set(r.check, (s = { key: r.check, total: 0, blocked: 0, unanswered: 0, rows: [] }));
    s.total += 1;
    if (!r.allowed) s.blocked += 1;
    else if (r.status === null && !isTlsProbe(r)) s.unanswered += 1;
    if (i >= from) s.rows.push(r);
  });
  return [...stages.values()];
}

/** Which stages are open: each as the reader left it, else as "open/fold
 *  every stage" left them all, else as the log opens them by itself. */
interface Fold {
  all: boolean | null;
  per: Record<string, boolean>;
}

/** Every request the scan sent, stage by stage — follows along live while it
 *  runs.
 *
 *  A scan sends hundreds of requests and a flat list of them says little, so
 *  each stage has one line (its name, how many it sent, how many were blocked
 *  or went unanswered) that opens onto its requests. While the scan runs the
 *  stage at work is open and the ones before it fold as it moves on; a
 *  finished run shows its stages folded. A log of one stage (or filtered to
 *  one) is open. */
export function RequestLog({
  requests,
  live,
  filter,
  onClearFilter,
}: {
  requests: ScanRequest[] | undefined;
  live: boolean;
  filter: string | null;
  onClearFilter: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  // Whether the reader is at the end of the log (and so wants to stay there).
  const atEnd = useRef(true);
  const [fold, setFold] = useState<Fold>({ all: null, per: {} });
  const matching = (requests ?? []).filter((r) => !filter || r.check === filter);
  const shown = Math.min(matching.length, LOG_ROWS);
  const stages = byStage(matching, matching.length - shown);
  const atWork = live ? stages.at(-1)?.key : undefined;
  const isOpen = (key: string) => fold.per[key] ?? fold.all ?? (stages.length === 1 || key === atWork);
  const allOpen = stages.every((s) => isOpen(s.key));
  // Keep the newest request in view while the scan is running, unless the
  // reader has scrolled back to look at something.
  useEffect(() => {
    if (live && atEnd.current && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [live, matching.length, atWork]);

  return (
    <div>
      <div className="mb-1.5 flex items-center justify-between gap-3">
        <div className="label-mono flex items-center gap-1.5">
          Requests · {matching.length}
          {live && <Spinner />}
          {shown < matching.length && (
            <span className="font-sans tracking-normal normal-case">
              · showing the last {shown.toLocaleString()} of {matching.length.toLocaleString()}
            </span>
          )}
        </div>
        {filter ? (
          <button type="button" className="text-xs text-fg-muted hover:text-fg" onClick={onClearFilter}>
            {stageLabel(filter)} only · show all
          </button>
        ) : (
          stages.length > 1 && (
            <button
              type="button"
              className="text-xs text-fg-muted hover:text-fg"
              onClick={() => setFold({ all: !allOpen, per: {} })}
            >
              {allOpen ? "Fold every stage" : "Open every stage"}
            </button>
          )
        )}
      </div>
      {requests === undefined ? (
        <div className="flex items-center gap-2 py-2 text-xs text-fg-muted">
          <Spinner /> Loading requests…
        </div>
      ) : stages.length === 0 ? (
        <p className="text-xs text-fg-muted">
          {live ? "Waiting for the first request…" : "No requests were recorded for this run."}
        </p>
      ) : (
        <div className="overflow-hidden rounded-[var(--radius-md)] border border-border text-xs">
          <div className={cn(LOG_COLS, "border-b border-border bg-bg-subtle text-fg-subtle")}>
            <span>#</span>
            <span>Request</span>
            <span className="text-right">Status</span>
            <span className="text-right">ms</span>
          </div>
          <div
            ref={box}
            className="max-h-80 divide-y divide-border overflow-auto overscroll-contain"
            onScroll={(e) => {
              const el = e.currentTarget;
              atEnd.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
            }}
          >
            {stages.map((s) => {
              const open = isOpen(s.key);
              const label = stageLabel(s.key);
              return (
                <section key={s.key} aria-label={`Requests of ${label}`}>
                  {/* Stays at the top of the list while its requests scroll under it. */}
                  <button
                    type="button"
                    aria-expanded={open}
                    onClick={() => setFold((f) => ({ ...f, per: { ...f.per, [s.key]: !open } }))}
                    className={cn(
                      "sticky top-0 flex w-full items-center gap-1.5 bg-surface px-2 py-1.5 text-left hover:bg-bg-subtle",
                      open && "border-b border-border",
                    )}
                  >
                    <ChevronRight
                      aria-hidden
                      className={cn("size-3.5 shrink-0 text-fg-subtle transition-transform", open && "rotate-90")}
                    />
                    <span className="min-w-0 truncate text-fg">{label}</span>
                    {s.key === atWork && <span className="text-fg-subtle">· now</span>}
                    {s.blocked > 0 && <span className="shrink-0 text-danger">· {s.blocked} blocked</span>}
                    {s.unanswered > 0 && <span className="shrink-0 text-danger">· {s.unanswered} unanswered</span>}
                    <span className="ml-auto shrink-0 font-mono tabular-nums text-fg-muted">
                      {s.total.toLocaleString()} request{s.total === 1 ? "" : "s"}
                    </span>
                  </button>
                  {open && (
                    <div className="divide-y divide-border">
                      {s.rows.length < s.total && (
                        <p className="px-2 py-1 text-fg-subtle">
                          {s.rows.length === 0
                            ? "Its requests are older than the ones shown."
                            : `Its first ${(s.total - s.rows.length).toLocaleString()} are older than the ones shown.`}
                        </p>
                      )}
                      {s.rows.map((r) => {
                        const u = new URL(r.url);
                        return (
                          <div key={r.seq} className={LOG_COLS}>
                            <span className="font-mono tabular-nums text-fg-subtle">{r.seq}</span>
                            <span className="min-w-0 font-mono break-all text-fg" title={r.url}>
                              <span className="text-fg-subtle">{r.method} </span>
                              {readable(u.pathname + u.search)}
                              {r.reasons.length > 0 && (
                                <span
                                  className={cn("block", isTlsProbe(r) && r.allowed ? "text-fg-subtle" : "text-danger")}
                                >
                                  {r.reasons.join("; ")}
                                </span>
                              )}
                            </span>
                            <span className={cn("text-right font-mono tabular-nums", statusTone(r))}>
                              {statusText(r)}
                            </span>
                            <span className="text-right font-mono tabular-nums text-fg-subtle">
                              {r.elapsed_ms ?? "—"}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
