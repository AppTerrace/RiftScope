/* The parts a scan is shown with — its page (/scans/:id) and the review
   dialog compose the same ones: the live scan and its request log, how it
   runs now, the notices of a run that did not end cleanly, its numbers, the
   findings it reported, what each check did, the requests it sent, and the
   plan it ran under. */
import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  InfoTip,
  Pagination,
  Segmented,
  SeverityBadge,
  Spinner,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { cn } from "@/lib/cn";
import { isNetworkFinding } from "@/lib/format";
import { ENGINE_LABEL, FINDING_STATUS, TEST_CLASS } from "@/lib/labels";
import type { FindingRow, Scan, ScanPlan, ScanProgress, ScanRequest, TestClass } from "@/lib/types";
import type { ScanSummary } from "@/lib/types_scans";
import { useNow } from "@/lib/useNow";
import { usePagination } from "@/lib/usePagination";
import {
  CHECK_STATE,
  RUN_DETAILS_PERMISSION,
  checkState,
  coverageNotes,
  coverageRows,
  summarizeCoverage,
  type CheckState,
} from "./coverage";
import { IMPACT_LABEL, sentByImpact, WRITES } from "./impact";
import { ImpactTip } from "./PlanSummary";
import { RunDetails } from "./RunDetails";
import { PlanAgainButton } from "./ScanActions";
import { PlannedInputTests } from "./ScanInputs";
import { findingMarks, hasRun, useScanFindings, type FindingFilter } from "./scanRun";
import { engineAtWork, progressTitle, stageLabel } from "./stages";

const checkLabel = stageLabel;

/* ── How it runs now ────────────────────────────────────────────────────── */

const elapsed = (from: string, now: number) => {
  const s = Math.max(0, Math.floor((now - new Date(from).getTime()) / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
};

/** What the run is doing right now: the stage at work, or an engine with its
 *  own counters (Nuclei can take minutes, so it shows how far along it is). */
export function RunningNow({ progress, sent }: { progress: ScanProgress | null | undefined; sent: number }) {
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
          <p className="mt-1.5 flex items-center gap-1.5 text-xs text-fg-subtle">
            Built-in checks done ({sent.toLocaleString()} requests).
            <InfoTip label={`About ${checkLabel(engine.phase)}`}>
              {checkLabel(engine.phase)} can take several minutes; Stop ends this scan at its next request.
            </InfoTip>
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

/* ── Notices: a run that waits, ended early, or did not finish ──────────── */

const DANGER_BOX =
  "rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3";

/** Waiting for a free slot, with its place in line. */
export function QueuedNotice({ scan }: { scan: Scan }) {
  return (
    <div role="status" className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
      <div className="flex items-center gap-1.5 text-sm font-medium text-fg">
        Waiting in the queue
        {scan.queue_position ? ` — number ${scan.queue_position} in line` : ""}
        <InfoTip label="About the queue">
          It starts when a slot is free and no other scan is running on this target. The gate and the kill switch
          are checked again at that moment. Stop takes it out of the queue; it will not run.
        </InfoTip>
      </div>
    </div>
  );
}

/** A run that ended early says so first: its numbers are not a clean result. */
export function EndedNotice({ scan, again = true }: { scan: Scan; again?: boolean }) {
  return (
    <div role="status" className={cn("flex flex-wrap items-start justify-between gap-3", DANGER_BOX)}>
      <div className="min-w-0">
        <div className="text-sm font-medium text-fg">
          {scan.status === "cancelled"
            ? "This scan was stopped"
            : scan.status === "killed"
              ? "The kill switch halted this scan"
              : "This scan did not finish"}
        </div>
        {scan.error && <p className="mt-1 text-xs text-fg-muted [overflow-wrap:anywhere]">{scan.error}</p>}
        {hasRun(scan) && scan.status !== "cancelled" && (
          <p className="mt-1 text-xs text-fg-muted">
            What it found before that is kept; checks that did not finish are marked in Coverage.
          </p>
        )}
      </div>
      {again && <PlanAgainButton scan={scan} />}
    </div>
  );
}

/** Checks that broke off, where the run gives no reason of its own. */
export function IncompleteNotice({ count, scanId }: { count: number; scanId: string }) {
  return (
    <p role="status" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-xs text-fg">
      {count} check{count !== 1 ? "s" : ""} did not finish, so this result is incomplete. See{" "}
      <CoverageLink scanId={scanId} />.
    </p>
  );
}

/** Coverage is a tab of the scan's page: the notices that send a reader
 *  there link to it rather than name a place to find. */
function CoverageLink({ scanId }: { scanId: string }) {
  return (
    <Link to={`/scans/${scanId}?tab=coverage`} className="font-medium underline underline-offset-2">
      Coverage
    </Link>
  );
}

/** The run did not finish its plan (a budget, a time limit, a check that
 *  broke off). It says how many checks finished; which ones did not is in
 *  Coverage. Why, in the run's own words, is in the tip, for whoever may
 *  read that (RunDetails). */
export function PartialNotice({ scan }: { scan: Scan }) {
  const { can } = useAuth();
  const sum = summarizeCoverage(coverageRows(scan).map((r) => checkState(r.c)));
  return (
    <div className={DANGER_BOX}>
      <div className="flex items-center gap-1.5 text-sm font-medium text-fg">
        Partial results
        <InfoTip label="About partial results">
          <p>
            What it found is kept; checks that did not finish are marked in Coverage, and their earlier findings are
            not treated as fixed.
          </p>
          {can(RUN_DETAILS_PERMISSION) && scan.partial_reason && (
            <p className="[overflow-wrap:anywhere]">What the run recorded: {scan.partial_reason}.</p>
          )}
        </InfoTip>
      </div>
      <p className="mt-1 text-xs text-fg-muted">
        {sum.total > 0 && sum.done < sum.total ? (
          <>
            {sum.done.toLocaleString()} of {sum.total.toLocaleString()} checks finished. The others are marked in{" "}
            <CoverageLink scanId={scan.id} />.
          </>
        ) : sum.total > 0 ? (
          // Every check ran to its end, so Coverage has nothing to mark: what
          // was left undone is around the checks (pages not read or drawn, a
          // sign-in that did not hold). Why is the administrator's to read.
          <>
            All {sum.total.toLocaleString()} checks finished, but the run could not do everything its plan set out
            around them, so it may have seen less of the target.{" "}
            {can(RUN_DETAILS_PERMISSION) ? "The ⓘ says what the run recorded." : "An administrator can see why."}
          </>
        ) : (
          <>
            This run did not finish its plan. See <CoverageLink scanId={scan.id} />.
          </>
        )}
      </p>
    </div>
  );
}

/** The gate refused the scan before a plan was made. */
export function BlockedNotice({ reasons }: { reasons: readonly string[] }) {
  return (
    <div className={DANGER_BOX}>
      <div className="text-sm font-medium text-fg">The gate refused this scan</div>
      <ul className="mt-1.5 space-y-1">
        {reasons.map((r) => (
          <li key={r} className="text-xs text-fg-muted">
            — {r}
          </li>
        ))}
      </ul>
    </div>
  );
}

/* ── Its numbers, once ──────────────────────────────────────────────────── */

function Stat({ label, value, tone, sub }: { label: string; value: number; tone?: "danger"; sub?: string }) {
  return (
    <div className="min-w-0 bg-surface px-3 py-2.5">
      <div className="label-mono">{label}</div>
      <div className={cn("mt-0.5 text-xl font-medium tabular-nums", tone === "danger" ? "text-danger" : "text-fg")}>
        {value.toLocaleString()}
      </div>
      {sub && <div className="text-xs text-fg-subtle">{sub}</div>}
    </div>
  );
}

/** What a run that ran came to: its findings, the new and the reopened among
 *  them, the requests it sent (of its budget) and the ones the scope refused. */
export function ScanStats({ scan }: { scan: Scan }) {
  const budget = scan.plan.max_requests;
  const reopened = scan.findings_reopened ?? 0;
  return (
    <div
      role="group"
      aria-label="This run in numbers"
      // Five numbers in two columns: the fifth takes the whole last row.
      className="grid grid-cols-2 gap-px overflow-hidden rounded-[var(--radius-md)] border border-border bg-border sm:grid-cols-5 [&>*:last-child]:col-span-2 sm:[&>*:last-child]:col-span-1"
    >
      <Stat label="Findings" value={scan.findings_total} />
      <Stat label="New" value={scan.findings_new} tone={scan.findings_new > 0 ? "danger" : undefined} />
      <Stat label="Reopened" value={reopened} tone={reopened > 0 ? "danger" : undefined} />
      <Stat label="Requests" value={scan.requests_made} sub={budget ? `of ${budget.toLocaleString()}` : undefined} />
      <Stat
        label="Blocked"
        value={scan.requests_blocked}
        tone={scan.requests_blocked > 0 ? "danger" : undefined}
        sub="out of scope"
      />
    </div>
  );
}

/** What the run sent under each impact class, as its stages recorded it:
 *  counts, with what the classes mean behind the tip. Nothing for a run from
 *  before stages recorded it. */
export function ImpactSent({ scan }: { scan: Scan }) {
  const rows = sentByImpact(scan.timeline);
  if (rows.length === 0) return null;
  return (
    <div
      role="group"
      aria-label="Requests sent, by impact class"
      className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm"
    >
      <span className="label-mono">Sent as</span>
      {rows.map((r) => (
        <span key={r.impact} className="whitespace-nowrap">
          <span className={cn("font-medium tabular-nums", WRITES.has(r.impact) ? "text-danger" : "text-fg")}>
            {r.sent.toLocaleString()}
          </span>{" "}
          <span className="text-fg-muted">{IMPACT_LABEL[r.impact]}</span>
        </span>
      ))}
      <ImpactTip classes={rows.map((r) => r.impact)} />
    </div>
  );
}

/* ── The findings it reported ───────────────────────────────────────────── */

const NO_FINDINGS: FindingRow[] = [];

/** A finding by what found it: the engine, and its CVE or CWE. */
const foundBy = (f: FindingRow) =>
  [ENGINE_LABEL[f.engine] ?? f.engine, f.cve || f.cwe].filter(Boolean).join(" · ");

/** The findings a run reported, most severe first, each a link to its own
 *  page — never a dialog over the scan. Filterable to what this run reported
 *  first and what it saw again after a fix. */
export function ScanFindings({
  scan,
  summary,
  filter = "all",
  onFilter,
  pageSize = 10,
  limit,
  onAll,
}: {
  scan: Scan;
  summary?: ScanSummary | null;
  filter?: FindingFilter;
  onFilter?: (f: FindingFilter) => void;
  pageSize?: number;
  /** Show this many and a link to all of them instead of pages. */
  limit?: number;
  onAll?: () => void;
}) {
  const query = useScanFindings(scan);
  const all = query.data ?? NO_FINDINGS;
  const marks = findingMarks(scan, summary);
  const counts = {
    all: all.length,
    new: all.filter(marks.isNew).length,
    reopened: all.filter(marks.isReopened).length,
  };
  const shown = all.filter((f) => filter === "all" || (filter === "new" ? marks.isNew(f) : marks.isReopened(f)));
  const paging = usePagination(limit ? shown.slice(0, limit) : shown, limit ?? pageSize);

  return (
    <section aria-label="Findings from this scan">
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
        <h2 className="label-mono">Findings from this scan</h2>
        {onFilter && all.length > 0 && (
          <Segmented<FindingFilter>
            label="Show findings"
            value={filter}
            onChange={onFilter}
            options={[
              { value: "all", label: "All", count: counts.all },
              { value: "new", label: "New", count: counts.new },
              { value: "reopened", label: "Reopened", count: counts.reopened },
            ]}
          />
        )}
      </div>
      {query.isPending ? (
        <div className="flex items-center gap-2 py-2 text-xs text-fg-muted">
          <Spinner /> Loading findings…
        </div>
      ) : query.isError ? (
        <p className="text-xs text-danger">{(query.error as Error).message}</p>
      ) : all.length === 0 ? (
        <p className="text-xs text-fg-muted">This run reported no findings.</p>
      ) : shown.length === 0 ? (
        <p className="text-xs text-fg-muted">None {filter === "new" ? "reported first by this run" : "reopened by this run"}.</p>
      ) : (
        <div className="overflow-hidden rounded-[var(--radius-md)] border border-border">
          <ul className="divide-y divide-border">
            {paging.pageItems.map((f) => (
              <li key={f.id}>
                <Link
                  to={`/findings/${f.id}`}
                  className="grid grid-cols-[4.75rem_minmax(0,1fr)] items-start gap-x-2.5 gap-y-0.5 px-3 py-2 hover:bg-bg-subtle sm:grid-cols-[4.75rem_minmax(0,1fr)_9rem_minmax(0,11rem)]"
                >
                  <span>
                    <SeverityBadge severity={f.severity} />
                  </span>
                  <span className="min-w-0">
                    <span className="text-sm text-fg">{f.title}</span>
                    {marks.isReopened(f) ? (
                      <Badge tone="danger" className="ml-1.5">
                        Reopened
                      </Badge>
                    ) : marks.isNew(f) ? (
                      <Badge tone="outline" className="ml-1.5">
                        New
                      </Badge>
                    ) : null}
                    <span className="block truncate font-mono text-xs text-fg-subtle">
                      {f.endpoint}
                      {f.endpoint && f.param && f.param !== f.cve && !isNetworkFinding(f) ? `?${f.param}` : ""}
                    </span>
                  </span>
                  <span className="col-start-2 text-xs text-fg-muted sm:col-start-auto sm:pt-0.5">
                    {FINDING_STATUS[f.status]?.label ?? f.status}
                    {f.assignee_name ? ` · ${f.assignee_name}` : ""}
                  </span>
                  <span className="col-start-2 truncate font-mono text-xs text-fg-subtle sm:col-start-auto sm:pt-0.5">
                    {foundBy(f)}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
          {limit && shown.length > limit ? (
            <div className="border-t border-border px-3 py-2">
              <button type="button" className="text-xs text-fg underline underline-offset-2" onClick={onAll}>
                All {shown.length.toLocaleString()} findings
              </button>
            </div>
          ) : (
            <Pagination {...paging} className="px-3" />
          )}
        </div>
      )}
    </section>
  );
}

/* ── What each check did ────────────────────────────────────────────────── */

/** Host discovery and the port scan: they open TCP connections, they request no page. */
const isNetworkCheck = (tc: string) => TEST_CLASS[tc as TestClass]?.network === true;

// A hue only where a check did not go as planned, as the stages have it.
const CHECK_TONE: Record<CheckState, string> = {
  done: "text-fg-subtle",
  partial: "text-sev-medium",
  stopped: "text-sev-medium",
  incomplete: "text-danger",
  failed: "text-danger",
  unavailable: "text-danger",
  not_run: "text-fg-subtle",
};

const COVERAGE_ROW = "grid grid-cols-[1fr_4.5rem_4.5rem_4.5rem] gap-2 px-3 py-1.5";

/** What each check did: how it ended, requests sent, findings kept, findings
 *  the profile filtered out — and, above them, how many checks finished.
 *  Clicking a check filters the request log to it. What a check said of itself
 *  in words (an engine's error, what it left out) is not on the page: see
 *  RunDetails. */
export function Coverage({
  scan,
  selected,
  onSelect,
}: {
  scan: Scan;
  /** The check whose requests are listed beside this table; left out where
   *  choosing one goes to its requests elsewhere. */
  selected?: string | null;
  onSelect: (tc: string | null) => void;
}) {
  const rows = coverageRows(scan).map((r) => ({ ...r, state: checkState(r.c) }));
  const sum = summarizeCoverage(rows.map((r) => r.state));
  const filtered = rows.reduce((n, r) => n + (r.c?.below_floor ?? 0), 0);
  return (
    <div>
      <div className="label-mono mb-1.5">
        Coverage · {sum.total} check{sum.total === 1 ? "" : "s"} · {sum.done} done
        {sum.others.map(({ state, n }) => (
          <span key={state} className={CHECK_TONE[state]}>
            {" "}
            · {n} {CHECK_STATE[state].toLowerCase()}
          </span>
        ))}
      </div>
      <div className="divide-y divide-border rounded-[var(--radius-md)] border border-border text-xs">
        <div className={cn(COVERAGE_ROW, "text-fg-subtle")}>
          <span>Check</span>
          <span className="text-right">Requests</span>
          <span className="text-right">Findings</span>
          <span className="text-right">Filtered</span>
        </div>
        {rows.map(({ tc, c, state }) => (
          // The row is the button's: it is stretched under the whole of it, so
          // the details beside the name can be a button of their own.
          <div key={tc} className={cn(COVERAGE_ROW, "relative hover:bg-bg-subtle", selected === tc && "bg-bg-subtle")}>
            <span className="text-fg">
              <button
                type="button"
                title="Show this check's requests"
                aria-pressed={selected === undefined ? undefined : selected === tc}
                onClick={() => onSelect(selected === tc ? null : tc)}
                className="text-left after:absolute after:inset-0 after:content-['']"
              >
                {checkLabel(tc)}
              </button>
              {state !== "done" && <span className={cn("ml-1.5", CHECK_TONE[state])}>· {CHECK_STATE[state]}</span>}
              {tc === "crawl" && c?.pages && (
                <span className="ml-1.5 text-fg-subtle">
                  · {c.pages.length} page{c.pages.length === 1 ? "" : "s"} found
                  {c.truncated ? " (page cap reached)" : ""}
                </span>
              )}
              {/* A range's scan: the hosts discovery found, whose services were then asked. */}
              {c?.hosts && (
                <span className="relative z-10 ml-1.5 text-fg-subtle" title={c.hosts.join(", ")}>
                  · {c.hosts.length} host{c.hosts.length === 1 ? "" : "s"} {tc === "host_discovery" ? "found" : "asked"}
                </span>
              )}
              {/* The header-reading checks share one fetch of the page. */}
              {tc !== "crawl" && !isNetworkCheck(tc) && state === "done" && !c?.detail && c?.requests === 0 && (
                <span className="ml-1.5 text-fg-subtle">· reused the page already fetched</span>
              )}
              <RunDetails about={checkLabel(tc)} notes={coverageNotes(c)} />
            </span>
            <span className="text-right font-mono tabular-nums text-fg-muted">{c?.requests?.toLocaleString() ?? "—"}</span>
            <span className="text-right font-mono tabular-nums text-fg">{c ? c.findings.toLocaleString() : "—"}</span>
            <span className="text-right font-mono tabular-nums text-fg-subtle">{c?.below_floor?.toLocaleString() ?? "—"}</span>
          </div>
        ))}
      </div>
      {filtered > 0 && (
        <p className="mt-1.5 text-xs text-fg-muted">
          {filtered.toLocaleString()} issue{filtered !== 1 ? "s" : ""} below the{" "}
          <span className="font-mono">{scan.severity_floor}</span> severity floor {filtered !== 1 ? "were" : "was"}{" "}
          detected but not reported. Run a Full profile to keep them.
        </p>
      )}
    </div>
  );
}

/* ── The requests it sent ───────────────────────────────────────────────── */

// Rows on screen at once; a longer log shows its newest.
const LOG_ROWS = 2000;

/** A TLS handshake the TLS check made: logged like a request, without an HTTP status. */
const isTlsProbe = (r: ScanRequest) => r.method.startsWith("TLS");

/** A TCP connection a port scan tried: logged like a request, as tcp://host:port,
 *  without an HTTP status. One that was accepted logs status 0; a refused one
 *  says "closed", and one with no answer says why. */
const isTcpProbe = (r: ScanRequest) => r.method === "TCP";
/** An SSH server's algorithm lists, read for the cryptographic inventory: logged
 *  as tcp://host:port, status 0 when they were read; one that was not read says
 *  why, which is an answer, not an error. */
const isSshRead = (r: ScanRequest) => r.method === "SSH";
const tcpClosed = (r: ScanRequest) => r.status === null && r.reasons[0] === "closed";

function statusText(r: ScanRequest): string | number {
  if (!r.allowed) return "blocked";
  if (isTlsProbe(r)) return r.status === null ? "refused" : "ok";
  if (isTcpProbe(r)) return r.status !== null ? "open" : tcpClosed(r) ? "closed" : "—";
  if (isSshRead(r)) return r.status !== null ? "read" : "not read";
  return r.status ?? "error";
}

function statusTone(r: ScanRequest): string {
  // A server refusing a legacy protocol version is the good outcome, not an error.
  if (isTlsProbe(r) && r.allowed) return r.status === null ? "text-fg-muted" : "text-fg";
  // A closed or silent port is what a port scan mostly finds: an answer, not an error.
  if (isTcpProbe(r) && r.allowed) return r.status === null ? "text-fg-muted" : "text-fg";
  if (isSshRead(r) && r.allowed) return r.status === null ? "text-fg-muted" : "text-fg";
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

/** Every request the scan sent, in order — follows along live while it runs. */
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
          <div
            ref={box}
            // A scroll box takes the keyboard's focus, so its rows can be read without a mouse.
            // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
            tabIndex={0}
            role="group"
            aria-label="Requests sent"
            className="max-h-80 divide-y divide-border overflow-auto overscroll-contain focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[var(--ring)]"
          >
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
                    {isTcpProbe(r) || isSshRead(r) ? u.host : readable(u.pathname + u.search)}
                    {r.reasons.length > 0 && !tcpClosed(r) && (
                      <span
                        className={cn(
                          "block",
                          (isTlsProbe(r) || isTcpProbe(r) || isSshRead(r)) && r.allowed
                            ? "text-fg-subtle"
                            : "text-danger",
                        )}
                      >
                        {r.reasons.join("; ")}
                      </span>
                    )}
                  </span>
                  <span className={cn("text-right font-mono tabular-nums", statusTone(r))}>{statusText(r)}</span>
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

/* ── The plan it ran under ──────────────────────────────────────────────── */

/** The approved functions a Focus scan is scoped to. */
export function FocusScope({ endpoints }: { endpoints: NonNullable<ScanPlan["scoped_endpoints"]> }) {
  return (
    <>
      <div className="label-mono mb-1.5">
        Focus scope · {endpoints.length.toLocaleString()} function{endpoints.length !== 1 ? "s" : ""}
      </div>
      <ul className="space-y-1">
        {endpoints.map((ep) => (
          <li key={ep.function_id} className="flex items-center gap-1.5 text-xs">
            <Badge tone="outline" mono>
              {ep.method}
            </Badge>
            <span className="font-mono text-fg">{ep.path}</span>
          </li>
        ))}
      </ul>
    </>
  );
}

/** The plan the person approved (a gate-blocked scan never got one): its
 *  floor, estimate and budget, rate and timeout, checks, scope and input tests. */
export function PlanDetails({ scan }: { scan: Scan }) {
  const plan = scan.plan;
  const planChecks = plan.test_classes ?? [];
  const scopedEndpoints = plan.scoped_endpoints ?? [];
  if (planChecks.length === 0) return null;
  return (
    <div>
      <div className="label-mono mb-1.5">Plan</div>
      <div className="rounded-[var(--radius-md)] border border-border">
        <div className="flex items-center justify-between border-b border-border px-3 py-2 text-xs">
          <span className="text-fg-muted">Severity floor</span>
          <Badge tone="outline" mono>
            {scan.severity_floor}
          </Badge>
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
              <Badge
                key={tc}
                tone="outline"
                mono
                className="line-through opacity-50"
                title="Switched off in Scan configuration"
              >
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
  );
}
