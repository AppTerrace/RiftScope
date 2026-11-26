import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import { Badge, Dialog, DialogContent, InfoTip, Pagination, SeverityBadge, Spinner, StatusDot } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { FindingDetailDialog } from "@/features/findings/FindingDetailDialog";
import { absoluteTime, isNetworkFinding, relativeTime } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS, TEST_CLASS } from "@/lib/labels";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import type { FindingRow, Project, Scan, ScanPlan, ScanProgress, ScanRequest, ScanRow, TestClass } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { usePagination } from "@/lib/usePagination";
import { isInFlight, scanStatusLabel } from "./queue";
import { PlanNotesSection, PlanSummary } from "./PlanSummary";
import { PlanAgainButton, PlanDecisionFooter, ScanActions } from "./ScanActions";
import { ScanChangeSummary } from "./ScanChangeSummary";
import { FoundSpecification, SeenApi, InputTestResults, PlannedInputTests, ScanInputs } from "./ScanInputs";
import { ScanStages } from "./ScanStages";
import { engineAtWork, progressTitle, stageLabel } from "./stages";

function Stat({ label, value, tone }: { label: string; value: number; tone?: "danger" }) {
  return (
    <div className="bg-surface px-3 py-2.5">
      <div className={`text-xl font-medium tabular-nums ${tone === "danger" ? "text-danger" : "text-fg"}`}>
        {value.toLocaleString()}
      </div>
      <div className="label-mono mt-0.5">{label}</div>
    </div>
  );
}

const checkLabel = stageLabel;

const elapsed = (from: string, now: number) => {
  const s = Math.max(0, Math.floor((now - new Date(from).getTime()) / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
};

/** What the run is doing right now: the stage at work, or an engine with its
 *  own counters (Nuclei can take minutes, so it shows how far along it is). */
function Running({ progress, sent }: { progress: ScanProgress | null | undefined; sent: number }) {
  const now = useNow();
  const engine = engineAtWork(progress);
  const title = progressTitle(progress);
  // The built-in checks count against the plan's request budget, when it has one.
  const budget = progress?.budget ? ` of at most ${progress.budget.toLocaleString()}` : "";
  // An engine's total is its own estimate, made before the run: templates that
  // build requests from earlier answers send more. Once it has sent as many as
  // it estimated and is still running, "N of total" and a full bar would say it
  // is done; from then on only the count is known.
  const estimate = engine?.total || undefined;
  const past = engine?.requests !== undefined && estimate !== undefined && engine.requests >= estimate;
  const percent = past || engine?.percent === undefined ? undefined : Math.min(99, engine.percent);
  return (
    // One line while it runs: what it is doing on the left, how far on the
    // right. The stages below it are what a reader scrolls for.
    <div className="rounded-[var(--radius-md)] border border-border px-3.5 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
        <div className="flex items-center gap-2 text-sm text-fg">
          <Spinner /> {title}
        </div>
        {engine ? (
          <p className="font-mono text-xs text-fg-muted tabular-nums">
            {engine.requests !== undefined
              ? `${engine.requests.toLocaleString()}${estimate && !past ? ` of about ${estimate.toLocaleString()}` : ""} requests`
              : "Starting"}
            {engine.templates !== undefined && ` · ${engine.templates.toLocaleString()} templates`}
            {percent !== undefined && ` · ${percent}%`}
            {engine.started_at && ` · ${elapsed(engine.started_at, now)}`}
          </p>
        ) : (
          <p className="text-xs text-fg-muted tabular-nums">
            {sent.toLocaleString()} request{sent === 1 ? "" : "s"} so far{budget}
          </p>
        )}
      </div>
      {engine && (
        <>
          <div aria-hidden className="mt-2 h-1 overflow-hidden rounded-full bg-surface-active">
            {percent !== undefined ? (
              <div
                className="h-full bg-accent-line transition-[width] duration-[var(--dur-page)]"
                style={{ width: `${percent}%` }}
              />
            ) : (
              <div className="h-full w-full animate-[rs-shimmer_1.4s_linear_infinite] bg-[linear-gradient(90deg,transparent,var(--accent-line),transparent)] bg-[length:200%_100%]" />
            )}
          </div>
          <p className="mt-1.5 text-xs text-fg-subtle">
            Built-in checks done ({sent.toLocaleString()} requests). {checkLabel(engine.phase)} can take several
            minutes; Stop ends this scan at its next request.
          </p>
          {past && estimate !== undefined && (
            <p className="mt-1 text-xs text-fg-subtle">
              {checkLabel(engine.phase)} estimated {estimate.toLocaleString()} requests before it started and has
              sent more, so it can no longer say how far along it is. It is still running.
            </p>
          )}
        </>
      )}
    </div>
  );
}

/** What each check did: requests sent, findings kept, findings the profile filtered out.
 *  Clicking a check filters the request log to it. */
function Coverage({
  scan,
  selected,
  onSelect,
}: {
  scan: Scan;
  selected: string | null;
  onSelect: (tc: string | null) => void;
}) {
  // The crawl (when the plan had one) ran before the checks and has its own
  // entry; the destructive classes ran after them, and have one each once run.
  const rows = [
    ...(scan.engines.crawl ? ["crawl"] : []),
    ...(scan.plan.test_classes ?? []),
    ...(scan.plan.destructive_classes ?? []).filter((dc) => scan.engines[dc]),
  ].map((tc) => ({
    tc,
    c: scan.engines[tc],
  }));
  const filtered = rows.reduce((n, r) => n + (r.c?.below_floor ?? 0), 0);
  return (
    <div>
      <div className="label-mono mb-1.5">Coverage</div>
      <div className="divide-y divide-border rounded-[var(--radius-md)] border border-border text-xs">
        <div className="grid grid-cols-[1fr_4.5rem_4.5rem_4.5rem] gap-2 px-3 py-1.5 text-fg-subtle">
          <span>Check</span>
          <span className="text-right">Requests</span>
          <span className="text-right">Findings</span>
          <span className="text-right">Filtered</span>
        </div>
        {rows.map(({ tc, c }) => (
          <button
            type="button"
            key={tc}
            title="Show this check's requests"
            onClick={() => onSelect(selected === tc ? null : tc)}
            className={cn(
              "grid w-full grid-cols-[1fr_4.5rem_4.5rem_4.5rem] gap-2 px-3 py-1.5 text-left hover:bg-bg-subtle",
              selected === tc && "bg-bg-subtle",
            )}
          >
            <span className="text-fg">
              {checkLabel(tc)}
              {/* Engines report what happened here: unavailable, failed, stopped, or templates run. */}
              {c && (c.detail || !c.available) && (
                <span
                  className={cn(
                    "ml-1.5",
                    // A time limit reached with findings kept is a partial result, not a failure.
                    c.available && c.partial && !c.failed
                      ? "text-sev-medium"
                      : c.available && !c.failed && c.complete !== false
                        ? "text-fg-subtle"
                        : "text-danger",
                  )}
                >
                  · {c.partial ? "partial: " : ""}
                  {c.detail || "unavailable"}
                </span>
              )}
              {/* The scope proxy doing its job: worth knowing, but not an engine error. */}
              {c && (c.refused ?? 0) > 0 && (
                <span className="ml-1.5 text-fg-subtle" title={c.refused_example}>
                  · {c.refused?.toLocaleString()} out-of-scope connection{c.refused === 1 ? "" : "s"} blocked by the
                  scope proxy
                  {c.refused_example ? ` (${c.refused_example})` : ""}
                </span>
              )}
              {/* What a destructive class says beside its findings: a file it left, a form it left alone. */}
              {c?.said && <span className="ml-1.5 text-fg-subtle">· {c.said}</span>}
              {/* Left out on purpose, before the engine started: not a run cut short. */}
              {c?.held_back && <span className="ml-1.5 text-fg-subtle">· {c.held_back}</span>}
              {/* Said by the engine and not filed: information, or a claim that did not hold. */}
              {c?.noted && c.noted.length > 0 && (
                <span className="ml-1.5 text-fg-subtle" title={c.noted.join("\n")}>
                  · noted, not filed as findings: {c.noted.slice(0, 4).join("; ")}
                  {c.noted.length > 4 ? ` … and ${c.noted.length - 4} more` : ""}
                </span>
              )}
              {tc === "crawl" && c?.pages && !c.detail && (
                <span className="ml-1.5 text-fg-subtle">
                  · {c.pages.length} page{c.pages.length === 1 ? "" : "s"} found for the per-page checks
                  {c.truncated ? " (page cap reached)" : ""}
                </span>
              )}
              {/* A range's scan: the hosts discovery found, whose services were then asked. */}
              {c?.hosts && (
                <span className="ml-1.5 text-fg-subtle" title={c.hosts.join(", ")}>
                  · {c.hosts.length} host{c.hosts.length === 1 ? "" : "s"}{" "}
                  {tc === "host_discovery" ? "found" : "asked"}
                </span>
              )}
              {/* The header-reading checks share one fetch of the page. */}
              {tc !== "crawl" && !isNetworkCheck(tc) && c && c.complete !== false && !c.detail && c.requests === 0 && (
                <span className="ml-1.5 text-fg-subtle">· reused the page already fetched</span>
              )}
            </span>
            <span className="text-right font-mono tabular-nums text-fg-muted">{c?.requests?.toLocaleString() ?? "—"}</span>
            <span className="text-right font-mono tabular-nums text-fg">{c ? c.findings.toLocaleString() : "—"}</span>
            <span className="text-right font-mono tabular-nums text-fg-subtle">{c?.below_floor?.toLocaleString() ?? "—"}</span>
          </button>
        ))}
      </div>
      {filtered > 0 && (
        <p className="mt-1.5 text-xs text-fg-muted">
          {filtered.toLocaleString()} issue{filtered !== 1 ? "s" : ""} below the <span className="font-mono">{scan.severity_floor}</span>{" "}
          severity floor {filtered !== 1 ? "were" : "was"} detected but not reported. Run a Full profile to keep them.
        </p>
      )}
    </div>
  );
}

/** Host discovery and the port scan: they open TCP connections, they request no page. */
const isNetworkCheck = (tc: string) => TEST_CLASS[tc as TestClass]?.network === true;

/** A TLS handshake the TLS check made: logged like a request, without an HTTP status. */
const isTlsProbe = (r: ScanRequest) => r.method.startsWith("TLS");

/** A TCP connection a port scan tried: logged like a request, as tcp://host:port,
 *  without an HTTP status. One that was accepted logs status 0; a refused one
 *  says "closed", and one with no answer says why. */
const isTcpProbe = (r: ScanRequest) => r.method === "TCP";
const tcpClosed = (r: ScanRequest) => r.status === null && r.reasons[0] === "closed";

function statusText(r: ScanRequest): string | number {
  if (!r.allowed) return "blocked";
  if (isTlsProbe(r)) return r.status === null ? "refused" : "ok";
  if (isTcpProbe(r)) return r.status !== null ? "open" : tcpClosed(r) ? "closed" : "—";
  return r.status ?? "error";
}

function statusTone(r: ScanRequest): string {
  // A server refusing a legacy protocol version is the good outcome, not an error.
  if (isTlsProbe(r) && r.allowed) return r.status === null ? "text-fg-muted" : "text-fg";
  // A closed or silent port is what a port scan mostly finds: an answer, not an error.
  if (isTcpProbe(r) && r.allowed) return r.status === null ? "text-fg-muted" : "text-fg";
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

// On narrow screens the check moves under the request so the URL keeps the width.
const LOG_COLS =
  "grid grid-cols-[1.75rem_minmax(0,1fr)_3.25rem_2.5rem] gap-2 px-2 py-1 sm:grid-cols-[2rem_7.5rem_minmax(0,1fr)_3.5rem_2.5rem]";

// The server's largest page of the request log (api/app/routers/scans.py).
const LOG_PAGE = 2000;
// Rows on screen at once; a longer log shows its newest.
const LOG_ROWS = 2000;

/** The request log as far as it has been read: `more` while the last read
 *  came back full, so there is more on the server already. */
interface RequestLogData {
  rows: ScanRequest[];
  more: boolean;
}

/** Every request the scan sent, in order — follows along live while it runs. */
function RequestLog({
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
  const matching = (requests ?? []).filter((r) => !filter || r.check === filter);
  const rows = matching.length > LOG_ROWS ? matching.slice(-LOG_ROWS) : matching;
  // Keep the newest request in view while the scan is running.
  useEffect(() => {
    if (live && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [live, matching.length]);

  return (
    <div>
      <div className="mb-1.5 flex items-center justify-between">
        <div className="label-mono flex items-center gap-1.5">
          Requests · {matching.length.toLocaleString()}
          {live && <Spinner />}
          {rows.length < matching.length && (
            <span className="font-sans tracking-normal normal-case">
              · showing the last {rows.length.toLocaleString()} of {matching.length.toLocaleString()}
            </span>
          )}
        </div>
        {filter && (
          <button type="button" className="text-xs text-fg-muted hover:text-fg" onClick={onClearFilter}>
            {checkLabel(filter)} only · show all
          </button>
        )}
      </div>
      {requests === undefined ? (
        <div className="flex items-center gap-2 py-2 text-xs text-fg-muted">
          <Spinner /> Loading requests…
        </div>
      ) : rows.length === 0 ? (
        <p className="text-xs text-fg-muted">
          {live ? "Waiting for the first request…" : "No requests were recorded for this run."}
        </p>
      ) : (
        <div className="overflow-hidden rounded-[var(--radius-md)] border border-border text-xs">
          <div className={cn(LOG_COLS, "border-b border-border bg-bg-subtle text-fg-subtle")}>
            <span>#</span>
            <span className="hidden sm:block">Check</span>
            <span>Request</span>
            <span className="text-right">Status</span>
            <span className="text-right">ms</span>
          </div>
          <div ref={box} className="max-h-80 divide-y divide-border overflow-auto overscroll-contain">
            {rows.map((r) => {
              const u = new URL(r.url);
              return (
                <div key={r.seq} className={LOG_COLS}>
                  <span className="font-mono tabular-nums text-fg-subtle">{r.seq}</span>
                  <span className="hidden truncate text-fg-muted sm:block">{checkLabel(r.check)}</span>
                  <span className="min-w-0 font-mono break-all text-fg" title={r.url}>
                    <span className="block font-sans text-fg-muted sm:hidden">{checkLabel(r.check)}</span>
                    <span className="text-fg-subtle">{r.method} </span>
                    {/* A connection attempt has a host and a port, no path. */}
                    {isTcpProbe(r) ? u.host : readable(u.pathname + u.search)}
                    {r.reasons.length > 0 && !tcpClosed(r) && (
                      <span
                        className={cn(
                          "block",
                          (isTlsProbe(r) || isTcpProbe(r)) && r.allowed ? "text-fg-subtle" : "text-danger",
                        )}
                      >
                        {r.reasons.join("; ")}
                      </span>
                    )}
                  </span>
                  <span className={cn("text-right font-mono tabular-nums", statusTone(r))}>
                    {statusText(r)}
                  </span>
                  <span className="text-right font-mono tabular-nums text-fg-subtle">{r.elapsed_ms ?? "—"}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

const FINDINGS_PAGE_SIZE = 10;
const NO_FINDINGS: FindingRow[] = [];

/** The findings this run produced or re-observed, a page at a time. */
function ScanFindings({ scan }: { scan: Scan }) {
  const [openId, setOpenId] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["scan-findings", scan.id, scan.findings_total],
    queryFn: () => api.get<FindingRow[]>(`/scans/${scan.id}/findings`),
  });
  const paging = usePagination(query.data ?? NO_FINDINGS, FINDINGS_PAGE_SIZE);
  return (
    <div>
      <div className="label-mono mb-1.5">Findings</div>
      {query.isPending ? (
        <div className="flex items-center gap-2 py-2 text-xs text-fg-muted">
          <Spinner /> Loading findings…
        </div>
      ) : query.isError ? (
        <p className="text-xs text-danger">{(query.error as Error).message}</p>
      ) : query.data.length === 0 ? (
        <p className="text-xs text-fg-muted">This run reported no findings.</p>
      ) : (
        <div className="overflow-hidden rounded-[var(--radius-md)] border border-border">
          <ul className="divide-y divide-border">
            {paging.pageItems.map((f) => (
              <li key={f.id}>
                <button
                  type="button"
                  className="flex w-full items-start gap-2.5 px-3 py-2 text-left hover:bg-bg-subtle"
                  onClick={() => setOpenId(f.id)}
                >
                  <SeverityBadge severity={f.severity} />
                  <span className="min-w-0">
                    <span className="block text-sm text-fg">{f.title}</span>
                    <span className="block truncate font-mono text-xs text-fg-subtle">
                      {f.cwe}
                      {f.cve && ` · ${f.cve}`}
                      {f.endpoint &&
                        ` · ${f.endpoint}${f.param && f.param !== f.cve && !isNetworkFinding(f) ? `?${f.param}` : ""}`}
                    </span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
          <Pagination {...paging} className="px-3" />
        </div>
      )}
      <FindingDetailDialog findingId={openId} open={!!openId} onOpenChange={(o) => !o && setOpenId(null)} />
    </div>
  );
}

/** The target a scan was run against, as a dialog names it: by its name,
 *  with a link to its page where the dialog is opened from elsewhere. */
export interface ScanDialogTarget {
  name: string;
  href?: string;
}

/** One scan: its plan, how the run went and what it found. A plan that
 *  waits for approval opens as its review — the summary first, the decision
 *  at the foot of the dialog.
 *
 *  `target` names the target in the dialog's subtitle (the Scans page and
 *  the Approvals page pass it; a target's own page need not). Without it a
 *  scan row's host name is used. */
export function ScanDetailDialog({
  scan: initial,
  open,
  onOpenChange,
  target,
}: {
  scan: Scan | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  target?: ScanDialogTarget;
}) {
  const qc = useQueryClient();
  const { can, user } = useAuth();
  // Keep the detail fresh (and live while running) from the id of the selected row.
  const live = useQuery({
    queryKey: ["scan", initial?.id],
    queryFn: () => api.get<Scan>(`/scans/${initial!.id}`),
    enabled: open && !!initial,
    initialData: initial ?? undefined,
    // A queued scan is followed too, so the dialog turns live when it starts.
    refetchInterval: (q) => (isInFlight(q.state.data as Scan | undefined) ? 1200 : false),
  });
  const scan = live.data ?? initial;
  const review = scan?.status === "awaiting_approval";
  // A plan under review stops where the project's window closes: say when.
  const project = useQuery({
    queryKey: ["project", scan?.project_id],
    queryFn: () => api.get<Project>(`/projects/${scan!.project_id}`),
    enabled: open && review,
  });
  // The filter belongs to one scan; switching scans drops it.
  const [filterState, setFilterState] = useState<{ scanId: string; check: string } | null>(null);
  const checkFilter = filterState && filterState.scanId === scan?.id ? filterState.check : null;
  const setCheckFilter = (check: string | null) =>
    setFilterState(check && scan ? { scanId: scan.id, check } : null);
  const running = ["approved", "running"].includes(scan?.status ?? "");
  const queued = scan?.status === "queued";
  // The log is followed, not re-read: each read asks for what came after the
  // last request it holds and adds it to them.
  const requests = useQuery({
    queryKey: ["scan-requests", scan?.id],
    queryFn: async ({ queryKey }): Promise<RequestLogData> => {
      const seen = qc.getQueryData<RequestLogData>(queryKey)?.rows ?? [];
      const after = seen.at(-1)?.seq ?? 0;
      const page = await api.get<ScanRequest[]>(`/scans/${scan!.id}/requests?after=${after}&limit=${LOG_PAGE}`);
      const fresh = page.filter((r) => r.seq > after);
      return { rows: fresh.length > 0 ? [...seen, ...fresh] : seen, more: page.length >= LOG_PAGE };
    },
    enabled: open && !!scan && !["awaiting_approval", "blocked", "rejected", "queued"].includes(scan.status),
    // A full page means more is waiting: read on at once. Otherwise look again
    // every second while the scan runs, and not at all once it has ended.
    refetchInterval: (q) => (q.state.data?.more ? 100 : running ? 1000 : false),
  });
  // One last read once the run finishes, so the log matches the final counts.
  useEffect(() => {
    if (!running) void requests.refetch();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);
  if (!scan) return null;

  const st = SCAN_STATUS[scan.status];
  const blocked = scan.status === "blocked";
  // A run that was halted, stopped or interrupted keeps what it found before that.
  const ran =
    scan.status === "completed" ||
    (["killed", "cancelled", "failed"].includes(scan.status) && Object.keys(scan.engines).length > 0);
  // The run as a sequence of stages: live from its progress, stored once it ends.
  const stages = (running ? scan.progress?.stages : scan.timeline) ?? [];
  const ended = ["failed", "killed", "cancelled"].includes(scan.status);
  const sent = ran || running || ended;
  const incomplete = ran ? Object.values(scan.engines).filter((c) => c.failed).length : 0;
  const plan = scan.plan;
  const planChecks = plan.test_classes ?? [];
  const scopedEndpoints = plan.scoped_endpoints ?? [];
  // A row of a list carries the host name; the scan read afresh does not.
  const name =
    target?.name ||
    (scan as Partial<ScanRow>).target_hostname ||
    (initial as Partial<ScanRow> | null)?.target_hostname ||
    null;
  const targetName = name && (target?.href ? (
    <Link to={target.href} className="text-fg underline-offset-2 hover:underline">
      {name}
    </Link>
  ) : (
    <span className="text-fg">{name}</span>
  ));
  // A range's plan has no intensity: it is host discovery and its ports.
  const kind = planChecks.includes("host_discovery")
    ? SCAN_PROFILE[scan.profile].label
    : `${SCAN_PROFILE[scan.profile].label} · ${SCAN_INTENSITY[scan.intensity].label}`;
  const scheduled = plan.schedule && (
    <Badge tone="outline" mono title={`Created by the schedule “${plan.schedule.name}”`}>
      scheduled
    </Badge>
  );

  if (review) {
    const asked = relativeTime(scan.created_at);
    return (
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent
          style={{ maxWidth: "48rem" }}
          title="Review scan plan"
          description={
            <span className="flex flex-col gap-1">
              <span className="flex flex-wrap items-center gap-x-1.5">
                {targetName}
                {targetName && <span aria-hidden>·</span>}
                <span>{kind}</span>
                <span aria-hidden>·</span>
                <span>
                  asked{" "}
                  {scan.requested_by === user?.id
                    ? "by you "
                    : (scan as Partial<ScanRow>).requested_by_name
                      ? `by ${(scan as Partial<ScanRow>).requested_by_name} `
                      : ""}
                  {asked.charAt(0).toLowerCase() + asked.slice(1)}
                </span>
                {scheduled}
              </span>
              <StatusDot tone="pending" label="Nothing has been sent yet" />
            </span>
          }
          footer={can("scans:run") ? <PlanDecisionFooter scan={scan} /> : undefined}
        >
          <div className="space-y-4">
            <PlanSummary plan={plan} destructive={scan.destructive} windowEnd={project.data?.window_end} />
            {scopedEndpoints.length > 0 && (
              <div className="rounded-[var(--radius-md)] border border-border px-3 py-2">
                <FocusScope endpoints={scopedEndpoints} />
              </div>
            )}
            {((plan.input_tests?.forms?.length ?? 0) > 0 || (plan.input_tests?.left_out?.length ?? 0) > 0) && (
              // The planned tests draw their own top rule, for the plan block below; none is wanted here.
              <div className="overflow-hidden rounded-[var(--radius-md)] border border-border [&>div]:border-t-0">
                <PlannedInputTests plan={plan} />
              </div>
            )}
            <PlanNotesSection notes={plan.notes ?? []} />
            {scan.error && (
              <p className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5 font-mono text-xs text-danger">
                {scan.error}
              </p>
            )}
          </div>
        </DialogContent>
      </Dialog>
    );
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        style={{ maxWidth: "48rem" }}
        title="Scan detail"
        description={
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            {targetName}
            {targetName && <span aria-hidden>·</span>}
            <StatusDot tone={st.tone} label={scanStatusLabel(scan)} pulse={scan.status === "running"} />
            <span className="font-mono text-xs">· {kind}</span>
            {scheduled}
          </span>
        }
      >
        <div className="space-y-4">
          {(running || queued) && (
            <div className="flex justify-end">
              <ScanActions scan={scan} />
            </div>
          )}

          {/* What this run changed comes first: it is what a returning reader wants. */}
          {scan.status === "completed" && scan.summary && <ScanChangeSummary summary={scan.summary} />}

          {queued && (
            <div role="status" className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
              <div className="flex items-center gap-1.5 text-sm font-medium text-fg">
                Waiting in the queue
                {scan.queue_position ? ` — number ${scan.queue_position} in line` : ""}
                <InfoTip label="About the queue">
                  It starts when a slot is free and no other scan is running on this target. The gate and
                  the kill switch are checked again at that moment. Stop takes it out of the queue; it
                  will not run.
                </InfoTip>
              </div>
            </div>
          )}

          {/* A run that ended early says so first: its numbers are not a clean result. */}
          {ended && (
            <div
              role="status"
              className="flex flex-wrap items-start justify-between gap-3 rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3"
            >
              <div className="min-w-0">
                <div className="text-sm font-medium text-fg">
                  {scan.status === "cancelled"
                    ? "This scan was stopped"
                    : scan.status === "killed"
                      ? "The kill switch halted this scan"
                      : "This scan did not finish"}
                </div>
                {scan.error && <p className="mt-1 text-xs text-fg-muted [overflow-wrap:anywhere]">{scan.error}</p>}
                {ran && scan.status !== "cancelled" && (
                  <p className="mt-1 text-xs text-fg-muted">
                    What it found before that is kept below; checks that did not finish are marked in
                    Coverage.
                  </p>
                )}
              </div>
              <PlanAgainButton scan={scan} />
            </div>
          )}
          {incomplete > 0 && !scan.partial_reason && (
            <p role="status" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-xs text-fg">
              {incomplete} check{incomplete !== 1 ? "s" : ""} did not finish, so this result is incomplete. See
              Coverage below.
            </p>
          )}

          {blocked ? (
            <div className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
              <div className="text-sm font-medium text-fg">The gate refused this scan</div>
              <ul className="mt-1.5 space-y-1">
                {scan.blocked_reasons.map((r) => (
                  <li key={r} className="text-xs text-fg-muted">— {r}</li>
                ))}
              </ul>
            </div>
          ) : ran ? (
            <>
              {scan.partial_reason && !ended && (
                <div className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
                  <div className="flex items-center gap-1.5 text-sm font-medium text-fg">
                    Partial results
                    <InfoTip label="About partial results">
                      What it found is kept below; checks that did not finish are marked in Coverage, and
                      their earlier findings are not treated as fixed.
                    </InfoTip>
                  </div>
                  <p className="mt-1 text-xs text-fg-muted">This run did not finish its plan: {scan.partial_reason}.</p>
                </div>
              )}
              <div className="grid grid-cols-5 gap-px overflow-hidden rounded-[var(--radius-md)] border border-border bg-border">
                <Stat label="Findings" value={scan.findings_total} />
                <Stat label="New" value={scan.findings_new} />
                <Stat
                  label="Reopened"
                  value={scan.findings_reopened ?? 0}
                  tone={(scan.findings_reopened ?? 0) > 0 ? "danger" : undefined}
                />
                <Stat label="Requests" value={scan.requests_made} />
                <Stat label="Blocked" value={scan.requests_blocked} tone={scan.requests_blocked > 0 ? "danger" : undefined} />
              </div>
            </>
          ) : scan.status === "running" || scan.status === "approved" ? (
            <Running
              progress={scan.progress}
              sent={Math.max(scan.progress?.sent ?? 0, requests.data?.rows.length ?? 0)}
            />
          ) : null}

          {/* The run itself: every stage, how it stands, how long it took. */}
          {stages.length > 0 && (
            <ScanStages
              // Its own key: the findings below are keyed by the scan too, and
              // two siblings with one key are drawn twice when the scan is re-read.
              key={`stages-${scan.id}`}
              stages={stages}
              live={running}
              engineRequests={running ? scan.progress?.requests : undefined}
              sent={running ? Math.max(scan.progress?.sent ?? 0, requests.data?.rows.length ?? 0) : undefined}
              selected={checkFilter}
              onSelect={setCheckFilter}
            />
          )}

          {ran && <ScanFindings key={scan.id} scan={scan} />}
          {ran && <InputTestResults key={`input-tests-${scan.id}`} scan={scan} />}
          {ran && <FoundSpecification key={`found-spec-${scan.id}`} scan={scan} />}
          {ran && <SeenApi key={`seen-api-${scan.id}`} scan={scan} />}
          {ran && Object.keys(scan.engines).length > 0 && (
            <Coverage scan={scan} selected={checkFilter} onSelect={setCheckFilter} />
          )}
          {ran && <ScanInputs key={`inputs-${scan.id}`} scan={scan} />}
          {sent && (
            <RequestLog
              requests={requests.data?.rows}
              live={running}
              filter={checkFilter}
              onClearFilter={() => setCheckFilter(null)}
            />
          )}

          {/* The plan the human approved (a gate-blocked scan never got one) */}
          {planChecks.length > 0 && (
            <div>
              <div className="label-mono mb-1.5">Plan</div>
              <div className="rounded-[var(--radius-md)] border border-border">
                <div className="flex items-center justify-between border-b border-border px-3 py-2 text-xs">
                  <span className="text-fg-muted">Severity floor</span>
                  <Badge tone="outline" mono>{scan.severity_floor}</Badge>
                </div>
                <div className="flex items-center justify-between border-b border-border px-3 py-2 text-xs">
                  <span className="text-fg-muted">Estimated requests</span>
                  <span className="font-mono text-fg tabular-nums">
                    {plan.estimated_requests?.toLocaleString() ?? "—"}
                    {plan.max_requests ? ` · budget ${plan.max_requests.toLocaleString()}` : ""}
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-border px-3 py-2 text-xs">
                  <span className="text-fg-muted">Rate · timeout</span>
                  <span className="font-mono text-fg tabular-nums">
                    {plan.rate_per_second?.toLocaleString() ?? "—"} req/s
                    {plan.timeout_seconds ? ` · ${plan.timeout_seconds.toLocaleString()}s` : ""}
                  </span>
                </div>
                <div className="px-3 py-2">
                  <div className="flex flex-wrap gap-1">
                    {planChecks.map((tc) => (
                      <Badge key={tc} tone="outline" mono>
                        {TEST_CLASS[tc as TestClass]?.label ?? tc}
                      </Badge>
                    ))}
                    {(plan.skipped_checks ?? []).map((tc) => (
                      <Badge key={tc} tone="outline" mono className="line-through opacity-50" title="Switched off in Scan configuration">
                        {TEST_CLASS[tc as TestClass]?.label ?? tc}
                      </Badge>
                    ))}
                  </div>
                </div>
                {scopedEndpoints.length > 0 && (
                  <div className="border-t border-border px-3 py-2">
                    <FocusScope endpoints={scopedEndpoints} />
                  </div>
                )}
                <PlannedInputTests plan={plan} />
              </div>
            </div>
          )}

          {scan.approved_at && (
            <p className="text-xs text-fg-muted">
              Approved {absoluteTime(scan.approved_at)}
              {scan.decision_note && ` — "${scan.decision_note}"`}
            </p>
          )}
          {scan.error && !ended && (
            <p className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5 font-mono text-xs text-danger">
              {scan.error}
            </p>
          )}
          {ran && (
            <div className="flex justify-end">
              <PlanAgainButton scan={scan} />
            </div>
          )}

          <dl className="divide-y divide-border border-t border-border text-xs">
            <div className="flex justify-between py-1.5">
              <dt className="text-fg-muted">Started</dt>
              <dd className="font-mono text-fg-muted">{scan.started_at ? absoluteTime(scan.started_at) : "—"}</dd>
            </div>
            <div className="flex justify-between py-1.5">
              <dt className="text-fg-muted">Finished</dt>
              <dd className="font-mono text-fg-muted">{scan.finished_at ? absoluteTime(scan.finished_at) : "—"}</dd>
            </div>
          </dl>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** The approved functions a Focus scan is scoped to. */
function FocusScope({ endpoints }: { endpoints: NonNullable<ScanPlan["scoped_endpoints"]> }) {
  return (
    <>
      <div className="label-mono mb-1.5">
        Focus scope · {endpoints.length.toLocaleString()} function{endpoints.length !== 1 ? "s" : ""}
      </div>
      <ul className="space-y-1">
        {endpoints.map((ep) => (
          <li key={ep.function_id} className="flex items-center gap-1.5 text-xs">
            <Badge tone="outline" mono>{ep.method}</Badge>
            <span className="font-mono text-fg">{ep.path}</span>
          </li>
        ))}
      </ul>
    </>
  );
}
