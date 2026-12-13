import { useQuery } from "@tanstack/react-query";
import { Check, Clock, Info, Radar, X } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  InfoTip,
  Panel,
  PanelHeader,
  Popover,
  PopoverContent,
  PopoverTrigger,
  Skeleton,
  StatusDot,
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { ApkBuildsPanel } from "@/features/apk/ApkBuildsPanel";
import { versionLabel } from "@/features/apk/version";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { relativeTime, windowPhase } from "@/lib/format";
import { PRIORITY, SCAN_STATUS, SEVERITY_ORDER, VERIFICATION_METHOD } from "@/lib/labels";
import { scanPath } from "@/lib/nav";
import type { FindingRow, Project, ScanRow } from "@/lib/types";
import type { ApkAnalysis } from "@/lib/types_apk";
import type { MethodologyMatrix, Pentest, RoeNeed, TargetRow } from "@/lib/types_ext";
import { SeverityBar } from "./SeverityBar";
import { severityColor } from "./severity";
import {
  byUrgency,
  currentPentest,
  foundBy,
  foundByNote,
  isOpen,
  latestCompleted,
  notRunYet,
  openByLatestRun,
  pentestFacts,
  plural,
  recipe,
  runAction,
  runNote,
  runTitle,
  runWhat,
  severityCounts,
  shortDate,
  shortDateTime,
  statusWords,
  waitingOn,
  type PentestFacts,
  type TargetTab,
} from "./targetOverview";

export type { TargetTab } from "./targetOverview";

const LINK = "text-xs font-medium text-accent-text underline-offset-2 hover:text-fg hover:underline";

/** A link to another tab of this page: a real link, so it opens in a new tab too. */
function TabLink({ tab, children, className }: { tab: TargetTab; children: ReactNode; className?: string }) {
  return (
    <Link to={`?tab=${tab}`} className={cn(LINK, className)}>
      {children}
    </Link>
  );
}

/** A finding's own page. */
const findingPath = (id: string) => `/findings/${id}`;

export interface OverviewData {
  findings: FindingRow[];
  findingsPending: boolean;
  scans: ScanRow[];
  /** How many runs the target has in all (the list holds the newest). */
  runs: number;
  scansPending: boolean;
  project: Project | null;
  /** Its project is being asked for (false when the reader may not read it). */
  projectLoading?: boolean;
}

/** A target's Overview, results first: how much is open and the newest run of
 *  any kind, side by side; whether it can be tested now, line by line, with
 *  what is missing and who can lift it (first, on a phone); the most urgent
 *  findings and the latest runs. Beside them what to do next and coverage. */
export function TargetOverview({ target: t, data }: { target: TargetRow; data: OverviewData }) {
  const { can } = useAuth();
  const app = t.type === "mobile_app";
  const range = t.type === "network_range";
  const web = !app && !range;
  const canFindings = can("findings:read");

  const pentests = useQuery({
    queryKey: ["pentests", t.id],
    queryFn: () => api.get<Pentest[]>(`/targets/${t.id}/pentests`),
    enabled: web && can("targets:read"),
  });
  const coverage = useQuery({
    queryKey: ["methodology", t.id],
    queryFn: () => api.get<MethodologyMatrix>(`/targets/${t.id}/methodology`),
    enabled: web && can("targets:read"),
  });
  // An app's builds: its runs. The Builds panel reads the same.
  const builds = useQuery({
    queryKey: ["target", t.id, "apk"],
    queryFn: () => api.get<ApkAnalysis[]>(`/targets/${t.id}/apk`),
    enabled: app && can("targets:read"),
  });

  const { findings: rows, scans } = data;
  const pentest = currentPentest(pentests.data ?? []);
  const facts = pentest ? pentestFacts(pentest, rows, scans) : null;
  const canRun = can("scans:run") && t.project_status !== "closed";

  return (
    <PageBody className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1fr)_300px] xl:grid-cols-[minmax(0,1fr)_340px]">
      <div className="flex min-w-0 flex-col gap-5">
        <div className="grid grid-cols-[minmax(0,1fr)] gap-5 md:grid-cols-2">
          {canFindings && <RiskNow rows={rows} scans={scans} pending={data.findingsPending} />}
          {app ? (
            can("targets:read") && <LatestBuild builds={builds.data ?? []} pending={builds.isPending} />
          ) : (
            <LatestRun rows={rows} scans={scans} runs={data.runs} pending={data.scansPending} canRun={canRun} />
          )}
        </div>
        {/* What testing needs: first on a phone, after the results on a wider screen. */}
        {!app && (
          <CanItBeTested
            target={t}
            project={data.project}
            loading={!!data.projectLoading}
            className="order-first lg:order-none"
          />
        )}
        {!app && !data.scansPending && <NoFullScan target={t} scans={scans} canRun={canRun} />}
        {canFindings && <UrgentFindings rows={rows} scans={scans} pending={data.findingsPending} />}
        {app
          ? // Keyed: an upload under way on one app's page is not another's.
            can("targets:read") && <ApkBuildsPanel key={t.id} target={t} />
          : can("targets:read") && <RecentRuns scans={scans} runs={data.runs} pending={data.scansPending} />}
      </div>

      <aside className="min-w-0 space-y-5" aria-label="About this target">
        {app ? (
          <AppPanel ios={t.base_url.startsWith("ios://")} />
        ) : (
          <>
            <NextSteps target={t} rows={rows} scans={scans} facts={facts} />
            {range && <RangePanel />}
            {web && coverage.data?.applies && <CoverageLine matrix={coverage.data} />}
          </>
        )}
      </aside>
    </PageBody>
  );
}

/* ── Risk now ─────────────────────────────────────────────────────────── */

function Count({ n, children, tab = "findings" }: { n: number; children: ReactNode; tab?: TargetTab }) {
  // Nothing to open behind a zero.
  if (n === 0) {
    return (
      <li className="text-sm text-fg-muted">
        <strong className="font-semibold tabular-nums">0</strong> {children}
      </li>
    );
  }
  return (
    <li>
      <Link to={`?tab=${tab}`} className="text-sm text-fg underline-offset-2 hover:underline">
        <strong className="font-semibold tabular-nums">{n.toLocaleString()}</strong> {children}
      </Link>
    </li>
  );
}

function RiskNow({ rows, scans, pending }: { rows: FindingRow[]; scans: ScanRow[]; pending: boolean }) {
  const open = rows.filter(isOpen);
  const counts = severityCounts(open);
  const wait = waitingOn(rows);
  const nobody = wait.triage.length + wait.retest.length + wait.assigned.length === 0;
  return (
    <Panel aria-labelledby="risk-now" className="flex min-w-0 flex-col gap-2.5 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="risk-now" className="text-sm font-medium text-fg">
          Risk now
        </h2>
        {!pending && <AddUp rows={rows} scans={scans} />}
      </div>
      {pending ? (
        <Skeleton className="h-9 w-40" />
      ) : (
        <>
          <p className="flex items-baseline gap-2">
            <span className="text-3xl leading-none font-semibold tracking-[-0.02em] text-fg tabular-nums">
              {open.length.toLocaleString()}
            </span>
            <span className="text-sm text-fg-muted">open {open.length === 1 ? "finding" : "findings"}</span>
          </p>
          <SeverityBar counts={counts} className="h-2" />
          {open.length > 0 && (
            <ul aria-label="Open findings by severity" className="flex flex-wrap gap-x-3.5 gap-y-1 text-sm font-medium">
              {SEVERITY_ORDER.filter((s) => counts[s] > 0).map((s) => (
                <li key={s} style={{ color: severityColor(s) }}>
                  {counts[s].toLocaleString()} {s}
                </li>
              ))}
            </ul>
          )}
          {!nobody && (
            <div className="mt-1 flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <h3 className="text-xs font-medium text-fg-muted">Waiting on someone</h3>
              <ul className="flex flex-wrap gap-x-3 gap-y-1">
                {wait.triage.length > 0 && <Count n={wait.triage.length}>to triage</Count>}
                {wait.retest.length > 0 && (
                  <Count n={wait.retest.length}>{wait.retest.length === 1 ? "fix to retest" : "fixes to retest"}</Count>
                )}
                {wait.assigned.length > 0 && (
                  <Count n={wait.assigned.length}>
                    {wait.assignees.length === 1 ? `assigned to ${wait.assignees[0]}` : "assigned"}
                  </Count>
                )}
              </ul>
            </div>
          )}
        </>
      )}
    </Panel>
  );
}

/** "How the 19 open add up": the open findings by how the latest run saw them. */
function AddUp({ rows, scans }: { rows: FindingRow[]; scans: ScanRow[] }) {
  const open = rows.filter(isOpen).length;
  if (open === 0) return null;
  const by = openByLatestRun(rows);
  const latest = latestCompleted(scans);
  const when = latest?.finished_at ? ` (${shortDate(latest.finished_at)})` : "";
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button size="sm" variant="ghost">
          <Info /> How the {open.toLocaleString()} open add up
        </Button>
      </PopoverTrigger>
      <PopoverContent
        align="end"
        aria-label={`How the ${open.toLocaleString()} open add up`}
        className="w-max max-w-[min(22rem,calc(100vw-2rem))] space-y-2 text-sm/[1.45] text-fg-muted"
      >
        <ul className="space-y-1">
          <li>
            <span className="font-medium text-fg">{by.reported.toLocaleString()}</span> reported by the latest run{when}.
          </li>
          {by.notChecked > 0 && (
            <li>
              <span className="font-medium text-fg">{by.notChecked.toLocaleString()}</span> it did not re-test: its
              checks did not cover them, so they are not taken as fixed.
            </li>
          )}
          {by.gone > 0 && (
            <li>
              <span className="font-medium text-fg">{by.gone.toLocaleString()}</span> it no longer saw: they stay open
              until someone confirms the fix and closes them.
            </li>
          )}
          {by.manual > 0 && (
            <li>
              <span className="font-medium text-fg">{by.manual.toLocaleString()}</span> added by hand.
            </li>
          )}
        </ul>
        <p>Closed findings, false positives and accepted risks are not counted.</p>
      </PopoverContent>
    </Popover>
  );
}

/* ── Latest run ───────────────────────────────────────────────────────── */

const UNFINISHED = new Set<ScanRow["status"]>(["awaiting_approval", "approved", "queued", "running"]);

function LatestRunHead() {
  return (
    <div className="flex items-center gap-1.5">
      <h2 id="latest-run" className="text-sm font-medium text-fg">
        Latest run
      </h2>
      <InfoTip label="About Latest run">
        The newest run that finished, of any kind: a full scan, a round of a pentest or a build of an app. What it
        reported is counted against the runs before it.
      </InfoTip>
    </div>
  );
}

/** The newest run that finished, whatever ran — a scan or a round of a
 *  pentest — with what it changed; and a newer one still under way. */
function LatestRun({
  rows,
  scans,
  runs,
  pending,
  canRun,
}: {
  rows: FindingRow[];
  scans: ScanRow[];
  runs: number;
  pending: boolean;
  canRun: boolean;
}) {
  const latest = latestCompleted(scans);
  const ended = latest ? Date.parse(latest.finished_at ?? latest.created_at) : null;
  // Newest first, as the API lists them: a plan or a run under way after it.
  const under = scans.find(
    (s) => UNFINISHED.has(s.status) && (ended === null || Date.parse(s.created_at) > ended),
  );
  // As the findings stand now: those it reported that are still open, and
  // those it no longer saw (only the newest run's rows say so).
  const gone = rows.filter((f) => isOpen(f) && f.latest_run === "no_longer_observed").length;
  return (
    <Panel aria-labelledby="latest-run" className="flex min-w-0 flex-col gap-2 p-4">
      <LatestRunHead />
      {pending ? (
        <Skeleton className="h-12 w-full" />
      ) : latest ? (
        <>
          <Link to={scanPath(latest.id)} className="text-sm font-medium text-fg underline-offset-2 hover:underline">
            {runTitle(latest)} · {shortDateTime(latest.finished_at ?? latest.created_at)}
          </Link>
          <p className="text-xs text-fg-muted">{recipe(latest)}</p>
          <ul aria-label="What it changed" className="flex flex-wrap gap-x-3.5 gap-y-1">
            <li className="text-sm text-fg">
              <strong className="font-semibold tabular-nums">{latest.findings_total.toLocaleString()}</strong>{" "}
              {latest.findings_total === 1 ? "finding" : "findings"}
            </li>
            <Count n={latest.findings_new}>new</Count>
            <Count n={latest.findings_reopened}>reopened</Count>
            {gone > 0 && <Count n={gone}>no longer seen</Count>}
          </ul>
          {latest.partial_reason && (
            <p className="text-xs text-fg-muted">Partial results: this run did not finish its plan.</p>
          )}
        </>
      ) : (
        <p className="text-sm text-fg-muted">Nothing has finished yet.</p>
      )}
      {!pending && under && (
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-fg-muted">
          <StatusDot tone={SCAN_STATUS[under.status].tone} label={`${runTitle(under)}: ${SCAN_STATUS[under.status].label}`} />
          <Link to={scanPath(under.id)} className={LINK}>
            {runAction(under, canRun)}
          </Link>
        </p>
      )}
      {!pending && runs > 0 && (
        <TabLink tab="runs" className="mt-auto self-start">
          All {plural(runs, "run")}
        </TabLink>
      )}
    </Panel>
  );
}

/** An app's newest build, where another target has its newest run. */
function LatestBuild({ builds, pending }: { builds: ApkAnalysis[]; pending: boolean }) {
  const latest = builds.reduce<ApkAnalysis | null>(
    (a, b) => (a === null || Date.parse(b.created_at) > Date.parse(a.created_at) ? b : a),
    null,
  );
  return (
    <Panel aria-labelledby="latest-run" className="flex min-w-0 flex-col gap-2 p-4">
      <LatestRunHead />
      {pending ? (
        <Skeleton className="h-12 w-full" />
      ) : latest ? (
        <>
          <p className="text-sm font-medium text-fg">
            Build {versionLabel(latest)} · {shortDateTime(latest.created_at)}
          </p>
          <ul aria-label="What it changed" className="flex flex-wrap gap-x-3.5 gap-y-1">
            <li className="text-sm text-fg">
              <strong className="font-semibold tabular-nums">{latest.findings_total.toLocaleString()}</strong>{" "}
              {latest.findings_total === 1 ? "finding" : "findings"}
            </li>
            <Count n={latest.findings_new}>new</Count>
            <Count n={latest.findings_reopened}>reopened</Count>
          </ul>
          {builds.length > 1 && <p className="text-xs text-fg-muted">{plural(builds.length, "build")} analysed</p>}
        </>
      ) : (
        <p className="text-sm text-fg-muted">No build analysed yet.</p>
      )}
    </Panel>
  );
}

/** "No full scan of this target yet": one quiet line, where only pentest
 *  rounds or narrower scans ran, or nothing did. */
function NoFullScan({ target: t, scans, canRun }: { target: TargetRow; scans: ScanRow[]; canRun: boolean }) {
  const full = scans.some((s) => !s.pentest_id && s.profile === "full" && s.status === "completed");
  if (full) return null;
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-[var(--radius-lg)] border border-dashed border-border px-4 py-2.5 text-sm text-fg-muted">
      <Radar aria-hidden className="size-4 shrink-0 text-fg-subtle" />
      <span className="flex items-center gap-1.5">
        No full scan of this target yet.
        <InfoTip label="About a full scan">
          Pentest rounds test what they plan; a full scan runs every check that applies to the target and reports
          findings of every severity.
        </InfoTip>
      </span>
      {canRun && t.actionable && (
        <Button asChild size="sm" className="ml-auto">
          <Link to={`/scans?new=1&target=${t.id}`}>Plan a full scan</Link>
        </Button>
      )}
    </div>
  );
}

/* ── Can it be tested now? ────────────────────────────────────────────── */

type Mark = "ok" | "missing" | "later";

interface Line {
  key: string;
  mark: Mark;
  title: string;
  detail: string;
  /** Who lifts it, when it is missing. */
  who?: string;
  action?: { label: string; to: string };
}

/** "Lead or Admin" covers both roles that hold what each fix needs. */
const LEAD = "a Lead or Admin";

const NEED_WORDS: Record<RoeNeed, string> = {
  port_scans: "port scans",
  private_addresses: "private addresses",
  metadata_address: "the cloud metadata address",
};

/** What the target needs its RoE to cover, from the API or, for an answer
 *  without it, from the project: a range is always port scans. */
function roeNeeds(t: TargetRow, p: Project): { needs: RoeNeed[]; gaps: RoeNeed[] } {
  const needs = t.roe_needs ?? (t.type === "network_range" ? (["port_scans"] as RoeNeed[]) : []);
  const covered: Record<RoeNeed, boolean> = {
    port_scans: p.allow_port_scan,
    private_addresses: p.allow_private_ips,
    // Not in the project's answer to the web: the API's gaps say it.
    metadata_address: !(t.roe_gaps ?? []).includes("metadata_address"),
  };
  return { needs, gaps: t.roe_gaps ?? needs.filter((n) => !covered[n]) };
}

function testLines(t: TargetRow, p: Project, can: (permission: string) => boolean): Line[] {
  const settings = "?tab=settings";
  const project = `/projects/${p.id}`;
  const lines: Line[] = [];

  // Ownership.
  const vs = t.verification_status;
  if (vs === "verified") {
    lines.push({
      key: "ownership",
      mark: "ok",
      title: "Ownership",
      detail: `verified by ${t.verification_method ? VERIFICATION_METHOD[t.verification_method].toLowerCase() : "a check"}${
        t.verified_at ? ` · ${shortDate(t.verified_at)}` : ""
      }`,
    });
  } else if (vs === "pending_review") {
    lines.push({
      key: "ownership",
      mark: "missing",
      title: "Ownership",
      detail: `letter in review${t.letter_uploaded_by_name ? ` · uploaded by ${t.letter_uploaded_by_name}` : ""}`,
      who: `a second Lead or Admin approves it`,
      action: t.can_approve_letter ? { label: "Review the letter", to: settings } : undefined,
    });
  } else {
    lines.push({
      key: "ownership",
      mark: "missing",
      title: "Ownership",
      detail: vs === "pending" ? "not verified: the last check failed" : vs === "revoked" ? "verification revoked" : "not verified yet",
      who: `${LEAD} verifies it`,
      action: can("targets:verify") ? { label: "Verify", to: settings } : undefined,
    });
  }

  // The Rules of Engagement, and the project they authorize.
  if (p.is_sample) {
    lines.push({ key: "roe", mark: "ok", title: "Rules of Engagement", detail: "not needed: a practice target" });
  } else if (!p.roe_document) {
    lines.push({
      key: "roe",
      mark: "missing",
      title: "Rules of Engagement",
      detail: "not on file",
      who: `${LEAD} uploads the signed RoE to the project`,
      action: can("projects:manage") ? { label: "Open the project", to: project } : undefined,
    });
  } else {
    const signed = [
      p.roe_signed_on ? `signed ${shortDate(`${p.roe_signed_on}T12:00:00`)}` : "",
      p.roe_signed_by ? `by ${p.roe_signed_by}` : "",
    ]
      .filter(Boolean)
      .join(" ");
    lines.push({ key: "roe", mark: "ok", title: "Rules of Engagement", detail: signed ? `on file, ${signed}` : "on file" });
  }
  if (p.status === "draft") {
    lines.push({
      key: "project",
      mark: "missing",
      title: "Project",
      detail: "a draft",
      who: `${LEAD} activates it`,
      action: can("projects:manage") ? { label: "Open the project", to: project } : undefined,
    });
  }

  // The window.
  const w = windowPhase(p.window_start, p.window_end);
  lines.push(
    w.phase === "open"
      ? { key: "window", mark: "ok", title: "Window", detail: `open until ${shortDateTime(p.window_end)}` }
      : w.phase === "upcoming"
        ? { key: "window", mark: "later", title: "Window", detail: `opens ${shortDateTime(p.window_start)}` }
        : {
            key: "window",
            mark: "missing",
            title: "Window",
            detail: `closed ${shortDate(p.window_end)}`,
            who: `${LEAD} moves it`,
            action: can("projects:manage") ? { label: "Open the project", to: project } : undefined,
          },
  );

  // What the RoE covers for this target.
  const { needs, gaps } = roeNeeds(t, p);
  if (gaps.length > 0) {
    lines.push({
      key: "covers",
      mark: "missing",
      title: "Rules of Engagement covers",
      detail: gaps.map((g) => `no ${NEED_WORDS[g]}`).join(", "),
      who: `if the signed RoE does, ${LEAD} records it on the project`,
      action: can("projects:manage") ? { label: "Project settings", to: `${project}?tab=settings` } : undefined,
    });
  } else {
    const allows = [p.allow_destructive ? "destructive tests" : "non-destructive tests only", ...needs.map((n) => NEED_WORDS[n])];
    lines.push({ key: "covers", mark: "ok", title: "Project allows", detail: allows.join(", ") });
  }

  // Marked ready.
  lines.push(
    t.status === "ready"
      ? { key: "ready", mark: "ok", title: "Marked ready", detail: "" }
      : {
          key: "ready",
          mark: "missing",
          title: "Marked ready",
          detail: "not yet",
          who: vs === "verified" ? `${LEAD} marks it ready` : `once it is verified, ${LEAD} marks it ready`,
          action: vs === "verified" && can("targets:manage") ? { label: "Mark ready", to: settings } : undefined,
        },
  );
  return lines;
}

const MARK: Record<Mark, { icon: typeof Check; className: string; label: string }> = {
  ok: { icon: Check, className: "text-accent-text", label: "Done" },
  missing: { icon: X, className: "text-danger", label: "Missing" },
  later: { icon: Clock, className: "text-[var(--sev-low)]", label: "Not yet" },
};

/** Whether the target can be tested now, as one answer and its lines:
 *  ownership, the Rules of Engagement, the project, the window, what the RoE
 *  covers for this target, and marked ready — each missing one saying who
 *  lifts it, and the reader's way to do it when they may. */
function CanItBeTested({
  target: t,
  project: p,
  loading,
  className,
}: {
  target: TargetRow;
  project: Project | null;
  loading: boolean;
  className?: string;
}) {
  const { can } = useAuth();
  const lines = p ? testLines(t, p, can) : [];
  const missing = lines.filter((l) => l.mark === "missing");
  const later = lines.find((l) => l.mark === "later");
  const closed = t.project_status === "closed" || p?.status === "closed";
  const answer: { mark: Mark; text: string } = t.actionable
    ? { mark: "ok", text: "Yes, any scan the RoE allows" }
    : closed
      ? { mark: "missing", text: "No: the project is closed" }
      : t.status === "retired"
        ? { mark: "missing", text: "No: the target is retired" }
        : missing.length > 0
          ? {
              mark: "missing",
              text: `Not yet: ${missing.length === 1 ? "1 thing is" : `${missing.length.toLocaleString()} things are`} missing`,
            }
          : later
            ? { mark: "later", text: `Not yet: the window ${later.detail}` }
            : { mark: "missing", text: "Not yet" };
  // What the gate says that no line does: shown as it says it.
  const unexplained = !t.actionable && !closed && missing.length === 0 && !later ? t.gate_reasons : [];
  const Icon = MARK[answer.mark].icon;
  return (
    <Panel aria-labelledby="can-it-be-tested" className={cn("flex min-w-0 flex-col gap-3 p-4", className)}>
      <div className="flex items-center gap-1.5">
        <h2 id="can-it-be-tested" className="text-sm font-medium text-fg">
          Can it be tested now?
        </h2>
        <InfoTip label="About Can it be tested now?">
          <p>
            Testing needs all of these: ownership proven, the signed Rules of Engagement on file, the project active and
            inside its window, the RoE covering what this target takes (port scans for a network range, private
            addresses for a target at one), and the target marked ready.
          </p>
          <p>Every request a scan sends is checked against them again.</p>
        </InfoTip>
      </div>
      {!p && loading ? (
        <Skeleton className="h-24 w-full" />
      ) : (
        <>
          <p className={cn("flex items-center gap-2 text-sm font-medium", MARK[answer.mark].className)}>
            <Icon aria-hidden className="size-4 shrink-0" />
            {answer.text}
          </p>
          {unexplained.length > 0 && (
            <ul className="list-disc space-y-0.5 pl-6 text-sm text-fg-muted">
              {unexplained.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          )}
          {lines.length > 0 && (
            <ul aria-label="What testing needs" className="space-y-2">
              {lines.map((l) => {
                const LineIcon = MARK[l.mark].icon;
                return (
                  <li key={l.key} className="flex items-start gap-2.5 text-sm">
                    <LineIcon aria-label={MARK[l.mark].label} className={cn("mt-0.5 size-4 shrink-0", MARK[l.mark].className)} />
                    <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                      <span className="font-medium text-fg">{l.title}</span>
                      {l.detail && <span className="text-fg-muted"> {l.detail}</span>}
                      {l.who && <span className="text-fg-muted"> · {l.who}</span>}
                    </span>
                    {l.action && (
                      <Link to={l.action.to} className={cn(LINK, "shrink-0 pt-0.5")}>
                        {l.action.label}
                      </Link>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
    </Panel>
  );
}

/* ── Open findings, most urgent first ─────────────────────────────────── */

function UrgentFindings({ rows, scans, pending }: { rows: FindingRow[]; scans: ScanRow[]; pending: boolean }) {
  const open = rows.filter(isOpen).sort(byUrgency);
  const top = open.slice(0, 5);
  const latest = latestCompleted(scans);
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Open findings, most urgent first"
        actions={open.length > 0 && <TabLink tab="findings">All {open.length.toLocaleString()} open</TabLink>}
      />
      {pending ? (
        <div className="space-y-2 p-3.5">
          <Skeleton className="h-5 w-2/3" />
          <Skeleton className="h-5 w-1/2" />
        </div>
      ) : top.length === 0 ? (
        <p className="px-3.5 py-3 text-sm text-fg-muted">No finding is open.</p>
      ) : (
        // Narrower, in this order: Found by, then Priority (said over the title instead).
        <Table framed={false} className="@max-xl:[&_tr>*:nth-child(3)]:hidden @max-md:[&_tr>*:nth-child(1)]:hidden">
          <Thead>
            <Tr>
              <Th className="w-32">Priority</Th>
              <Th>Finding</Th>
              <Th>Found by</Th>
              <Th>Status</Th>
            </Tr>
          </Thead>
          <Tbody>
            {top.map((f) => {
              const note = foundByNote(f, latest);
              return (
                <Tr key={f.id}>
                  <Td className="align-top whitespace-nowrap">
                    <Urgency f={f} />
                  </Td>
                  <Td className="align-top">
                    {/* The Priority column folds in here when the table is narrow. */}
                    <Urgency f={f} className="mb-0.5 @md:hidden" />
                    <Link to={findingPath(f.id)} className="block font-medium text-fg underline-offset-2 hover:underline">
                      {f.title}
                    </Link>
                    <div className="font-mono text-2xs text-fg-subtle [overflow-wrap:anywhere]">
                      {[f.endpoint, f.param && !f.endpoint.includes(`${f.param}=`) ? f.param : "", f.cwe]
                        .filter(Boolean)
                        .join(" · ")}
                    </div>
                  </Td>
                  <Td className="align-top">
                    <div className="text-sm text-fg">{foundBy(f)}</div>
                    {note && <div className="text-xs text-fg-muted">{note}</div>}
                  </Td>
                  <Td className="align-top">
                    <FindingStatusCell f={f} />
                  </Td>
                </Tr>
              );
            })}
          </Tbody>
        </Table>
      )}
    </Panel>
  );
}

/** "P1 Critical": a finding's priority, then its severity in its colour. */
function Urgency({ f, className }: { f: FindingRow; className?: string }) {
  return (
    <span className={cn("flex items-center gap-1.5", className)}>
      {f.priority ? (
        <Badge tone={PRIORITY[f.priority].tone === "danger" ? "danger" : "outline"} mono>
          {PRIORITY[f.priority].label}
        </Badge>
      ) : (
        <span className="text-fg-subtle">—</span>
      )}
      <span className="text-xs font-medium capitalize" style={{ color: severityColor(f.severity) }}>
        {f.severity}
      </span>
    </span>
  );
}

/** A finding's status, and the one thing to do about it for someone who may:
 *  retest a claimed fix, or confirm the fix of one no longer seen. */
function FindingStatusCell({ f }: { f: FindingRow }) {
  const { can } = useAuth();
  const action =
    f.status === "fix_claimed" && can("scans:run")
      ? "Retest"
      : f.latest_run === "no_longer_observed" && can("findings:triage")
        ? "Confirm fixed"
        : null;
  return (
    <span className="inline-flex flex-wrap items-baseline gap-x-2 text-sm">
      <span className={f.status === "reopened" ? "font-medium text-danger" : "text-fg"}>{statusWords(f)}</span>
      {action && (
        <Link to={findingPath(f.id)} className={LINK}>
          {action}
        </Link>
      )}
    </span>
  );
}

/* ── Recent runs ──────────────────────────────────────────────────────── */

function RecentRuns({ scans, runs, pending }: { scans: ScanRow[]; runs: number; pending: boolean }) {
  const canRun = useAuth().can("scans:run");
  const recent = scans.slice(0, 4);
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Recent runs"
        actions={runs > 0 && <TabLink tab="runs">All {plural(runs, "run")}</TabLink>}
      />
      {pending ? (
        <div className="space-y-2 p-3.5">
          <Skeleton className="h-5 w-2/3" />
          <Skeleton className="h-5 w-1/2" />
        </div>
      ) : recent.length === 0 ? (
        <p className="px-3.5 py-3 text-sm text-fg-muted">Nothing has run yet.</p>
      ) : (
        <ul className="divide-y divide-border">
          {recent.map((s) => {
            const st = SCAN_STATUS[s.status];
            return (
              <li key={s.id} className="flex flex-wrap items-center gap-x-4 gap-y-1.5 px-3.5 py-2.5">
                <span className="w-36 shrink-0">
                  <StatusDot tone={st.tone} label={st.label} pulse={s.status === "running"} />
                </span>
                <span className="min-w-0 flex-[1_1_14rem]">
                  <span className="block text-sm text-fg">{runWhat(s)}</span>
                  <span
                    className={cn(
                      "block text-xs [overflow-wrap:anywhere]",
                      s.status === "failed" || s.status === "killed" || s.status === "blocked" ? "text-danger" : "text-fg-muted",
                    )}
                  >
                    {runNote(s)}
                  </span>
                </span>
                <span className="font-mono text-2xs text-fg-subtle tabular-nums">
                  {shortDateTime(s.started_at ?? s.created_at)}
                </span>
                {/* A run is a page of its own. */}
                <Button asChild size="sm" variant="ghost">
                  <Link to={scanPath(s.id)}>{runAction(s, canRun)}</Link>
                </Button>
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}

/* ── Next steps ───────────────────────────────────────────────────────── */

interface Step {
  key: string;
  title: string;
  detail?: string;
  action: ReactNode;
}

/** What the reader can do next about the findings and runs. What testing
 *  still needs is in "Can it be tested now?"; with nothing to do, no panel. */
function NextSteps({
  target: t,
  rows,
  scans,
  facts,
}: {
  target: TargetRow;
  rows: FindingRow[];
  scans: ScanRow[];
  facts: PentestFacts | null;
}) {
  const { can, user } = useAuth();
  const steps: Step[] = [];

  // What is assigned to whoever reads the page: the fixes they are to make.
  const mine = user
    ? rows.filter((f) => f.assignee_id === user.id && (f.status === "assigned" || f.status === "in_progress"))
    : [];
  if (mine.length > 0) {
    steps.push({
      key: "mine",
      title: `Fix ${plural(mine.length, "finding")} assigned to you`,
      detail: mine.length === 1 ? mine[0]!.title : `${mine[0]!.title}, and ${(mine.length - 1).toLocaleString()} more`,
      action:
        mine.length === 1 ? (
          <Link to={findingPath(mine[0]!.id)} className={LINK}>
            Open the finding
          </Link>
        ) : (
          <TabLink tab="findings">Open the findings</TabLink>
        ),
    });
  }
  if (can("scans:run")) {
    const waiting = scans.filter((s) => s.status === "awaiting_approval");
    if (waiting.length > 0) {
      const first = waiting[0]!;
      steps.push({
        key: "approve",
        title: waiting.length === 1 ? "Review the waiting plan" : `Review ${waiting.length} waiting plans`,
        detail: `${first.pentest_id ? `Pentest round ${first.round} · ` : ""}${recipe(first)} · asked ${relativeTime(first.created_at)}`,
        action: (
          <Link to={scanPath(first.id)} className={LINK}>
            Review plan
          </Link>
        ),
      });
    }
    const claimed = rows.filter((f) => f.status === "fix_claimed");
    if (claimed.length > 0) {
      steps.push({
        key: "retest",
        title: `Retest ${plural(claimed.length, "claimed fix", "claimed fixes")}`,
        detail: claimed.length === 1 ? claimed[0]!.title : `${claimed[0]!.title}, and ${(claimed.length - 1).toLocaleString()} more`,
        action:
          claimed.length === 1 ? (
            <Link to={findingPath(claimed[0]!.id)} className={LINK}>
              Retest
            </Link>
          ) : (
            <TabLink tab="findings">Open the findings</TabLink>
          ),
      });
    }
    if (facts && facts.next !== null && t.project_status !== "closed") {
      steps.push({
        key: "round",
        title: `Plan pentest round ${facts.next}`,
        detail: notRunYet(facts.suggested),
        action: <TabLink tab="runs">Plan round</TabLink>,
      });
    } else if (facts?.pentest.proposal && !facts.waiting) {
      steps.push({
        key: "proposal",
        title: "Read the proposed pentest round",
        detail: facts.pentest.proposal.title,
        action: <TabLink tab="runs">Read the plan</TabLink>,
      });
    }
  }

  if (steps.length === 0) return null;
  return (
    <Panel>
      <PanelHeader title="Next steps" />
      <ul className="divide-y divide-border">
        {steps.map((s) => (
          <li key={s.key} className="flex flex-col gap-1 px-3.5 py-3">
            <span className="text-sm font-medium text-fg">{s.title}</span>
            {s.detail && <span className="text-sm text-fg-muted [overflow-wrap:anywhere]">{s.detail}</span>}
            <span>{s.action}</span>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

/* ── Coverage ─────────────────────────────────────────────────────────── */

function CoverageLine({ matrix }: { matrix: MethodologyMatrix }) {
  const s = matrix.summary;
  const method = Object.values(matrix.frameworks)[0] ?? "Method";
  return (
    <Panel className="flex flex-col gap-1.5 px-3.5 py-3">
      <h2 className="text-sm font-medium text-fg">Test coverage</h2>
      <p className="text-sm text-fg-muted">
        {method}: {(s.tested + s.by_hand).toLocaleString()} of {s.total.toLocaleString()} cases tested,{" "}
        {s.finding.toLocaleString()} with findings
      </p>
      <TabLink tab="coverage" className="self-start">
        Open coverage
      </TabLink>
    </Panel>
  );
}

/* ── What an app or a range is ────────────────────────────────────────── */

/** What a mobile app target is, where another target says whether it can be tested. */
function AppPanel({ ios }: { ios: boolean }) {
  return (
    <Panel>
      <PanelHeader
        eyebrow="Mobile app"
        title="How it is tested"
        info={
          <>
            <p>
              Each build uploaded is analysed here, never installed or run, and what is found is filed with this
              target&apos;s findings.{" "}
              {ios
                ? "Where MobSF and the AI review are set up, they follow the built-in checks in the background."
                : "Where MobSF, the decompilers and the AI review are set up, they follow the built-in checks in the background."}
            </p>
            {ios && (
              <p>
                An iOS app is not decompiled: an executable still encrypted by the App Store cannot be read, so
                upload the build your team made.
              </p>
            )}
            <p>
              Nothing is sent over the network for it, so there is no ownership check, authorization gate, scan or
              schedule. Its backends are tested as the project&apos;s web and API targets: the paths the app names
              can be sent to their Function Catalog from a build&apos;s analysis.
            </p>
          </>
        }
      />
      <dl className="divide-y divide-border px-3.5 text-sm">
        <div className="flex items-baseline justify-between gap-3 py-2">
          <dt className="text-fg-muted">Platform</dt>
          <dd className="text-fg">{ios ? "iOS" : "Android"}</dd>
        </div>
        <div className="flex items-baseline justify-between gap-3 py-2">
          <dt className="text-fg-muted">Tested by</dt>
          <dd className="text-fg">Static analysis only</dd>
        </div>
      </dl>
    </Panel>
  );
}

/** What a network range target is, and why it has no login or catalog. */
function RangePanel() {
  return (
    <Panel>
      <PanelHeader
        eyebrow="Network range"
        title="How it is tested"
        info={
          <>
            <p>
              A scan finds the hosts in it, then asks each host found on a list of TCP ports and a short list of UDP
              services: a connection is opened and what the service says first is read, and a service that says
              nothing is sent a short greeting to learn what it is. A service that announces itself as SSH is
              connected to once more, to read the algorithms it offers for the report&apos;s cryptographic inventory.
              No login is tried, unless the scan was asked
              through the API with the destructive authorization: then a short fixed list of default credentials is
              tried at the services found, and the plan says so before it is approved.
            </p>
            <p>
              A range has no application, so there is no login, function catalog, Focus scan, crawl or external
              engine for it. Scanning it needs the Rules of Engagement to cover port scans, and private addresses
              when the range is inside a private network.
            </p>
          </>
        }
      />
      <dl className="divide-y divide-border px-3.5 text-sm">
        <div className="flex items-baseline justify-between gap-3 py-2">
          <dt className="text-fg-muted">Tested by</dt>
          <dd className="text-fg">Host discovery and port scans</dd>
        </div>
      </dl>
    </Panel>
  );
}
