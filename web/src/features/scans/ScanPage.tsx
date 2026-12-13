import { useQuery } from "@tanstack/react-query";
import { Crosshair, Download, FolderOpen, GitCompareArrows, Gauge, MoreHorizontal, RotateCw, UserCheck } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  ErrorState,
  InfoTip,
  LoadingState,
  Panel,
  PanelHeader,
  StatusDot,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, type ApiError } from "@/lib/api";
import { formatDuration } from "@/lib/format";
import { scanLabel, SCAN_STATUS } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import type { Project, Scan } from "@/lib/types";
import type { ScanPageData, ScanSummary } from "@/lib/types_scans";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { useNow } from "@/lib/useNow";
import { LiveRun, LiveStages } from "./LiveRun";
import { SignInCodePrompt } from "./SignInCodePrompt";
import { checkState, coverageRows, summarizeCoverage } from "./coverage";
import { checkNames, notInPlan, planFacts } from "./planFacts";
import { PlanNotesSection, PlanSummary } from "./PlanSummary";
import { scanPollInterval, scanStatusLabel } from "./queue";
import { ResumeButton } from "./ResumeButton";
import { PlanAgainButton, PlanDecisionFooter, ScanActions } from "./ScanActions";
import { NewOnTarget } from "./ScanChangeSummary";
import { ScanCompareDialog } from "./ScanCompareDialog";
import { FoundSpecification, InputTestResults, PlannedInputTests, ScanInputs, SeenApi } from "./ScanInputs";
import {
  BlockedNotice,
  Coverage,
  EndedNotice,
  FocusScope,
  ImpactSent,
  IncompleteNotice,
  PartialNotice,
  PlanDetails,
  QueuedNotice,
  RequestLog,
  ScanFindings,
  ScanStats,
} from "./ScanParts";
import { endedEarly, type FindingFilter, hasRun, isLive, useRequestLog } from "./scanRun";
import { ScanStages } from "./ScanStages";
import { fullDate, hostAndPort, nameOf, requestNote, shortDay } from "./scanWords";
import { scanDurationMs } from "./timing";

const TABS = ["summary", "findings", "coverage", "requests", "plan"] as const;
type Tab = (typeof TABS)[number];

/** One scan, at its own address (/scans/:id), so it can be linked and shared:
 *  what changed since the last run first, its numbers once, the findings it
 *  reported (each a link to its page), how it ran and what it tested; the
 *  requests and the plan behind tabs. A plan that waits for approval leads
 *  with its facts and the decision; a run under way, across the page, with
 *  what it is doing now and every stage of it (LiveRun). */
export function ScanPage() {
  const { scanId = "" } = useParams();
  // `check`: the check whose requests the Requests tab shows, chosen in Coverage.
  const [state, setState] = useQueryState({ tab: "summary", show: "all", check: "" });
  const tab = oneOf<Tab>(state.tab, TABS, "summary");
  const filter = oneOf<FindingFilter>(state.show, ["all", "new", "reopened"], "all");
  const query = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.get<ScanPageData>(`/scans/${scanId}`),
    // Live while it runs or waits in the queue; now and then while it waits
    // for a decision, which someone may take elsewhere.
    refetchInterval: (q) => scanPollInterval(q.state.data ? [q.state.data] : undefined, { inFlight: 1200 }),
  });
  const scan = query.data;
  // The window a plan under review must run in.
  const project = useQuery({
    queryKey: ["project", scan?.project_id],
    queryFn: () => api.get<Project>(`/projects/${scan!.project_id}`),
    enabled: !!scan && scan.status === "awaiting_approval",
  });
  // The run this one is compared with: the target's previous completed scan.
  const previousId = scan?.summary?.previous_scan_id ?? null;
  const previous = useQuery({
    queryKey: ["scan", previousId],
    queryFn: () => api.get<ScanPageData>(`/scans/${previousId}`),
    enabled: !!previousId,
  });
  const [comparing, setComparing] = useState(false);
  const requests = useRequestLog(scan);

  if (query.isPending) {
    return (
      <PageBody>
        <LoadingState label="Loading scan" />
      </PageBody>
    );
  }
  if (query.isError || !scan) {
    return (
      <PageBody>
        <ErrorState
          title={(query.error as ApiError | null)?.status === 404 || !query.isError ? "Scan not found" : "Couldn't open this scan"}
          message={(query.error as ApiError | null)?.message}
          onRetry={() => void query.refetch()}
        />
        <div className="mt-4 text-center">
          <Button asChild variant="secondary" size="sm">
            <Link to="/scans">Back to Scans</Link>
          </Button>
        </div>
      </PageBody>
    );
  }

  const ran = hasRun(scan);
  const review = scan.status === "awaiting_approval";
  // Under way, or about to be: nothing to report yet, the run itself to watch.
  const underWay = isLive(scan) || scan.status === "queued";
  const sent = ran || isLive(scan) || endedEarly(scan);
  const canCompare = !!previous.data && ran;
  // Which of the plan's checks ran to their end: the answer to "did it test everything?".
  const covered =
    ran && Object.keys(scan.engines).length > 0
      ? summarizeCoverage(coverageRows(scan).map((r) => checkState(r.c)))
      : null;

  return (
    <Tabs value={tab} onValueChange={(v) => setState({ tab: v })}>
      <div className="border-b border-border bg-surface px-4 pt-4 sm:px-6">
        <div className="flex flex-col gap-3 pb-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
          <div className="min-w-0 flex-1">
            <h1 className="text-2xl font-semibold tracking-[-0.02em] text-fg">{scanLabel(scan)}</h1>
            <div className="mt-1.5">
              <StatusLine scan={scan} />
            </div>
            <Chips scan={scan} />
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            {canCompare && (
              <Button size="sm" onClick={() => setComparing(true)}>
                <GitCompareArrows /> Compare with {shortDay(previous.data!.finished_at ?? previous.data!.created_at)}
              </Button>
            )}
            <ScanActions scan={scan} />
            <ResumeButton scan={scan} />
            <PlanAgainButton scan={scan} />
            {(scan.status === "rejected" || scan.status === "blocked") && <PlanAgainLink scan={scan} />}
            <MoreActions scan={scan} />
          </div>
        </div>
        <TabsList aria-label="Scan sections">
          <TabsTrigger value="summary">Summary</TabsTrigger>
          <TabsTrigger value="findings" count={ran ? scan.findings_total : undefined}>
            Findings
          </TabsTrigger>
          <TabsTrigger
            value="coverage"
            count={covered ? `${covered.done}/${covered.total}` : undefined}
            countLabel={covered ? `${covered.done} of ${covered.total} checks done` : undefined}
          >
            Coverage
          </TabsTrigger>
          <TabsTrigger value="requests" count={sent && !isLive(scan) ? scan.requests_made : undefined}>
            Requests
          </TabsTrigger>
          <TabsTrigger value="plan">Plan</TabsTrigger>
        </TabsList>
      </div>

      <TabsContent value="summary">
        <PageBody className="space-y-4">
          {review ? (
            <PlanUnderReview scan={scan} windowEnd={project.data?.window_end} />
          ) : underWay ? (
            <>
              {/* A sign-in that waits for a person comes first: the run stands still for it. */}
              <SignInCodePrompt scan={scan} />
              {scan.status === "queued" ? (
                <QueuedNotice scan={scan} />
              ) : (
                <LiveRun scan={scan} sent={Math.max(scan.progress?.sent ?? 0, requests.data?.rows.length ?? 0)} />
              )}
              <LiveStages scan={scan} />
            </>
          ) : (
            <>
              {scan.status === "completed" && scan.summary && (
                <ChangeLine
                  summary={scan.summary}
                  previous={previous.data}
                  onCompare={canCompare ? () => setComparing(true) : undefined}
                />
              )}
              <RunState scan={scan} />
              <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
                <div className="min-w-0 space-y-4">
                  {ran ? (
                    <Panel className="p-3.5">
                      <ScanFindings
                        scan={scan}
                        summary={scan.summary}
                        filter={filter}
                        onFilter={(f) => setState({ show: f })}
                        limit={10}
                        onAll={() => setState({ tab: "findings" })}
                      />
                    </Panel>
                  ) : null}
                  {ran && <InputTestResults key={`input-tests-${scan.id}`} scan={scan} />}
                  {ran && <FoundSpecification key={`found-spec-${scan.id}`} scan={scan} />}
                  {ran && <SeenApi key={`seen-api-${scan.id}`} scan={scan} />}
                </div>
                <div className="min-w-0 space-y-4">
                  <HowItRan scan={scan} />
                  <WhatItTested scan={scan} />
                </div>
              </div>
            </>
          )}
        </PageBody>
      </TabsContent>

      <TabsContent value="findings">
        <PageBody>
          {ran ? (
            <ScanFindings
              scan={scan}
              summary={scan.summary}
              filter={filter}
              onFilter={(f) => setState({ show: f })}
              pageSize={25}
            />
          ) : (
            <p className="text-sm text-fg-muted">{nothingYet(scan, "findings")}</p>
          )}
        </PageBody>
      </TabsContent>

      <TabsContent value="coverage">
        <PageBody>
          {covered ? (
            // A check's requests are on the Requests tab: choosing one goes there.
            <Coverage scan={scan} onSelect={(tc) => setState({ tab: "requests", check: tc ?? "" })} />
          ) : (
            <p className="text-sm text-fg-muted">{nothingYet(scan, "coverage")}</p>
          )}
        </PageBody>
      </TabsContent>

      <TabsContent value="requests">
        <RequestsTab
          scan={scan}
          rows={requests.data?.rows}
          sent={sent}
          check={state.check || null}
          onCheck={(tc) => setState({ check: tc ?? "" })}
        />
      </TabsContent>

      <TabsContent value="plan">
        <PageBody className="space-y-4">
          <PlanTab scan={scan} windowEnd={project.data?.window_end} />
        </PageBody>
      </TabsContent>

      {canCompare && (
        <ScanCompareDialog
          scans={comparing ? [previous.data!, scan] : null}
          open={comparing}
          onOpenChange={setComparing}
        />
      )}
    </Tabs>
  );
}

/** Why a scan has nothing to list yet: no findings (`what` "findings"), no
 *  requests ("requests"), or no account of which checks ran ("coverage"). */
function nothingYet(scan: Scan, what: "findings" | "requests" | "coverage"): string {
  if (scan.status === "awaiting_approval") return "Nothing has been sent yet: the plan waits for approval.";
  if (scan.status === "rejected") return "The plan was rejected; nothing was sent.";
  if (scan.status === "blocked") return "The gate refused this scan; nothing was sent.";
  if (scan.status === "queued" || scan.status === "approved") return "Nothing has been sent yet: it waits for a free slot.";
  if (what === "coverage") {
    return isLive(scan) ? "Which checks ran is listed when the run ends." : "This run did not record which checks ran.";
  }
  if (isLive(scan)) return `Its ${what} are listed ${what === "findings" ? "when the run ends" : "as it runs"}.`;
  return what === "findings" ? "This run reported no findings." : "No requests were recorded for this run.";
}

/* ── The header ─────────────────────────────────────────────────────────── */

/** How the scan stands, in a line: "Finished 26 Nov 2026, 04:43 · ran 38 min". */
function StatusLine({ scan }: { scan: ScanPageData }) {
  const now = useNow(scan.status === "running");
  const st = SCAN_STATUS[scan.status];
  const took = scanDurationMs(scan, now);
  const ran = took !== null ? `ran ${formatDuration(took)}` : "";
  let words: string;
  switch (scan.status) {
    case "completed":
      words = [`Finished ${fullDate(scan.finished_at)}`, ran].filter(Boolean).join(" · ");
      break;
    case "failed":
    case "killed":
    case "cancelled":
      words = [`${st.label} ${fullDate(scan.finished_at)}`, ran].filter(Boolean).join(" · ");
      break;
    case "running":
      words = [scanStatusLabel(scan), took !== null ? `for ${formatDuration(took)}` : ""].filter(Boolean).join(" · ");
      break;
    case "awaiting_approval":
      words = `Waits for approval · asked ${fullDate(scan.created_at)}`;
      break;
    case "rejected":
      words = `Rejected${scan.decided_by_name ? ` by ${scan.decided_by_name}` : ""} · ${fullDate(scan.finished_at ?? scan.created_at)}`;
      break;
    case "blocked":
      words = `Refused by the gate · ${fullDate(scan.created_at)}`;
      break;
    default:
      words = scanStatusLabel(scan);
  }
  return <StatusDot tone={st.tone} label={words} pulse={scan.status === "running"} />;
}

function Chip({ icon, children, to }: { icon: ReactNode; children: ReactNode; to?: string }) {
  const cls =
    "inline-flex max-w-full items-center gap-1.5 rounded-[var(--radius-md)] border border-border px-2 py-0.5 text-xs text-fg [&_svg]:size-3.5 [&_svg]:shrink-0 [&_svg]:text-fg-subtle";
  return to ? (
    <Link to={to} className={`${cls} hover:border-border-strong hover:bg-surface-hover`}>
      {icon}
      <span className="min-w-0 truncate">{children}</span>
    </Link>
  ) : (
    <span className={cls}>
      {icon}
      <span className="min-w-0 truncate">{children}</span>
    </span>
  );
}

/** The target (by name and port), the project, who asked and who approved,
 *  and the request budget (where the plan sends requests). */
function Chips({ scan }: { scan: ScanPageData }) {
  const { user } = useAuth();
  const target = nameOf({ label: scan.target_label, hostname: scan.target_hostname });
  const address = hostAndPort(scan.target_base_url);
  const asker = scan.requested_by === user?.id ? "you" : scan.requested_by_name;
  const approver = scan.approved_by && scan.approved_by === user?.id ? "you" : scan.approved_by_name;
  const people = [
    asker ? `Asked by ${asker}` : "",
    approver ? `approved by ${approver}` : scan.plan.schedule ? `run by the schedule “${scan.plan.schedule.name}”` : "",
  ]
    .filter(Boolean)
    .join(" · ");
  // A plan that sends TCP connections and nothing else has no request budget
  // to speak of: its limit is the connection attempts its facts give.
  const budget = planFacts(scan.plan, false).range ? null : scan.plan.max_requests;
  return (
    <div className="mt-2 flex flex-wrap items-center gap-1.5">
      <Chip icon={<Crosshair />} to={targetPath(scan.project_id, scan.target_id)}>
        {target}
        {address && address !== target && <span className="ml-1.5 font-mono text-fg-muted">{address}</span>}
      </Chip>
      {scan.project_name && (
        <Chip icon={<FolderOpen />} to={`/projects/${scan.project_id}`}>
          {scan.project_name}
          {scan.organization_name && <span className="ml-1.5 text-fg-muted">{scan.organization_name}</span>}
        </Chip>
      )}
      {people && <Chip icon={<UserCheck />}>{people.charAt(0).toUpperCase() + people.slice(1)}</Chip>}
      {budget ? <Chip icon={<Gauge />}>Request budget {budget.toLocaleString()}</Chip> : null}
    </div>
  );
}

/** A rejected or refused plan is planned afresh in the New scan flow, its
 *  target already chosen: it needs approval again. */
function PlanAgainLink({ scan }: { scan: Scan }) {
  const { can } = useAuth();
  if (!can("scans:run")) return null;
  return (
    <Button asChild size="sm">
      <Link to={`/scans?new=1&target=${scan.target_id}`}>
        <RotateCw /> Plan again
      </Link>
    </Button>
  );
}

/** Saves what the API serves at `href` as a file, as a link with `download` would. */
function download(href: string) {
  const a = document.createElement("a");
  a.href = href;
  a.download = "";
  document.body.append(a);
  a.click();
  a.remove();
}

function MoreActions({ scan }: { scan: Scan }) {
  const navigate = useNavigate();
  const ran = hasRun(scan);
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button size="icon" aria-label="More actions">
          <MoreHorizontal />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem onSelect={() => navigate(targetPath(scan.project_id, scan.target_id))}>
          <Crosshair /> Open the target
        </DropdownMenuItem>
        {ran && scan.findings_total > 0 && (
          <DropdownMenuItem onSelect={() => download(`/api/scans/${scan.id}/findings.sarif`)}>
            <Download /> Download findings (SARIF)
          </DropdownMenuItem>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/* ── Summary ────────────────────────────────────────────────────────────── */

/** What changed since the target's previous completed scan, in one line,
 *  with the full comparison a click away. */
function ChangeLine({
  summary,
  previous,
  onCompare,
}: {
  summary: ScanSummary;
  previous: ScanPageData | undefined;
  onCompare?: () => void;
}) {
  const c = summary.counts;
  if (summary.previous_scan_id === null) {
    return (
      <Panel className="px-3.5 py-2.5 text-sm text-fg">
        First completed scan of this target: everything it found is new.
      </Panel>
    );
  }
  const kind = previous ? `${previous.round ? `pentest round ${previous.round}` : `${previous.profile} scan`}` : "scan";
  const when = shortDay(summary.previous_finished_at ?? previous?.finished_at);
  return (
    <Panel aria-label="What changed">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3.5 py-2.5">
        <span className="text-sm font-medium text-fg">
          Since the {kind}
          {when ? ` of ${when}` : ""}
        </span>
        <span className="flex flex-wrap items-center gap-1.5">
          <Badge tone={c.new > 0 ? "danger" : "outline"}>{c.new.toLocaleString()} new</Badge>
          <Badge tone={c.reopened > 0 ? "danger" : "outline"}>{c.reopened.toLocaleString()} reopened</Badge>
          <Badge tone={c.no_longer_observed > 0 ? "accent" : "outline"}>
            {c.no_longer_observed.toLocaleString()} no longer seen
          </Badge>
        </span>
        {c.not_checked > 0 && (
          <span className="flex items-center gap-1 text-xs text-fg-muted">
            {c.not_checked.toLocaleString()} not checked by this run
            <InfoTip label="About findings not checked by this run">
              Reported by the previous run but outside what this one looked at (a narrower profile, selection or
              scope), so they are not counted as gone.
            </InfoTip>
          </span>
        )}
        {onCompare && (
          <button type="button" onClick={onCompare} className="ml-auto text-sm text-fg underline underline-offset-2">
            See what changed
          </button>
        )}
      </div>
      {summary.appeared && <NewOnTarget appeared={summary.appeared} pad="px-3.5" />}
    </Panel>
  );
}

/** How a run that is over stands beyond its numbers: ended early, refused by
 *  the gate, rejected — then its numbers, once. (A run under way is LiveRun's.) */
function RunState({ scan }: { scan: ScanPageData }) {
  const ran = hasRun(scan);
  const ended = endedEarly(scan);
  const incomplete = ran ? Object.values(scan.engines).filter((c) => c.failed).length : 0;
  return (
    <>
      {ended && <EndedNotice scan={scan} again={false} />}
      {incomplete > 0 && !scan.partial_reason && <IncompleteNotice count={incomplete} scanId={scan.id} />}
      {scan.status === "blocked" && <BlockedNotice reasons={scan.blocked_reasons} />}
      {scan.status === "rejected" && (
        <div role="status" className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
          <div className="text-sm font-medium text-fg">
            Rejected{scan.decided_by_name ? ` by ${scan.decided_by_name}` : ""}; nothing was sent
          </div>
          {scan.decision_note && <p className="mt-1 text-xs text-fg-muted">“{scan.decision_note}”</p>}
        </div>
      )}
      {ran && scan.partial_reason && !ended && <PartialNotice scan={scan} />}
      {ran && <ScanStats scan={scan} />}
      {ran && <ImpactSent scan={scan} />}
    </>
  );
}

/** The stages it went through, how each ended and how long it took. */
function HowItRan({ scan }: { scan: Scan }) {
  const stages = scan.timeline ?? [];
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="How it ran"
        info="Each stage of the run in order: how it ended, how long it took and the requests it sent. Its requests are on the Requests tab."
      />
      <div className="p-3.5">
        {stages.length > 0 ? (
          <ScanStages key={`stages-${scan.id}`} stages={stages} />
        ) : (
          <p className="text-xs text-fg-muted">No stages were recorded for this run.</p>
        )}
      </div>
    </Panel>
  );
}

/** What the plan tested: its checks, the severity floor, and what was left out. */
function WhatItTested({ scan }: { scan: Scan }) {
  const plan = scan.plan;
  const checks = plan.test_classes ?? [];
  if (checks.length === 0) return null;
  const names = checkNames(checks);
  const left = notInPlan(scan);
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="What it tested"
        info="The checks of the plan the run was approved for. A check switched off in Scan configuration was not run."
      />
      <div className="space-y-2 p-3.5">
        <ul aria-label="Checks" className="flex flex-wrap gap-1">
          {names.map((n) => (
            <li key={n}>
              <Badge tone="neutral">{n}</Badge>
            </li>
          ))}
        </ul>
        <p className="text-xs text-fg-muted">
          Severity floor: <span className="capitalize">{scan.severity_floor}</span>
          {left.length > 0 && `. Not in this plan: ${left.join(", ")}.`}
        </p>
        {(plan.skipped_checks ?? []).length > 0 && (
          <p className="text-xs text-fg-subtle">Switched off in Scan configuration: {checkNames(plan.skipped_checks!).join(", ")}</p>
        )}
      </div>
    </Panel>
  );
}

/** A plan waiting for approval, as its approver reads it: the note from the
 *  person who asked, its facts, then the decision. */
function PlanUnderReview({ scan, windowEnd }: { scan: ScanPageData; windowEnd?: string | null }) {
  const { can } = useAuth();
  const note = requestNote(scan.plan);
  const target = nameOf({ label: scan.target_label, hostname: scan.target_hostname });
  const address = hostAndPort(scan.target_base_url);
  return (
    <div className="space-y-4">
      <StatusDot tone="pending" label="Nothing has been sent yet" />
      {note && (
        <blockquote className="border-l-2 border-border-strong px-3 py-1 text-sm text-fg">
          <span className="block text-xs text-fg-muted">Note from {scan.requested_by_name || "the person who asked"}</span>
          {note}
        </blockquote>
      )}
      <PlanSummary plan={scan.plan} destructive={scan.destructive} windowEnd={windowEnd} />
      <PlanExtras scan={scan} />
      {can("scans:run") && (
        <Panel className="px-3.5 py-2.5">
          <PlanDecisionFooter
            scan={scan}
            inDialog={false}
            context={{
              target: [target, address !== target ? address : ""].filter(Boolean).join(" · "),
              project: scan.project_name,
              windowEnd,
            }}
          />
        </Panel>
      )}
    </div>
  );
}

/** A plan's Focus scope, its planned input tests and what each part does. */
function PlanExtras({ scan }: { scan: Scan }) {
  const plan = scan.plan;
  const scoped = plan.scoped_endpoints ?? [];
  return (
    <>
      {scoped.length > 0 && (
        <div className="rounded-[var(--radius-md)] border border-border px-3 py-2">
          <FocusScope endpoints={scoped} />
        </div>
      )}
      {((plan.input_tests?.forms?.length ?? 0) > 0 || (plan.input_tests?.left_out?.length ?? 0) > 0) && (
        <div className="overflow-hidden rounded-[var(--radius-md)] border border-border [&>div]:border-t-0">
          <PlannedInputTests plan={plan} />
        </div>
      )}
      <PlanNotesSection notes={plan.notes ?? []} />
    </>
  );
}

/* ── Requests and Plan ──────────────────────────────────────────────────── */

function RequestsTab({
  scan,
  rows,
  sent,
  check,
  onCheck,
}: {
  scan: Scan;
  rows: import("@/lib/types").ScanRequest[] | undefined;
  sent: boolean;
  /** The check whose requests are shown, chosen on the Coverage tab. */
  check: string | null;
  onCheck: (tc: string | null) => void;
}) {
  const ran = hasRun(scan);
  if (!sent) {
    return (
      <PageBody>
        <p className="text-sm text-fg-muted">{nothingYet(scan, "requests")}</p>
      </PageBody>
    );
  }
  return (
    <PageBody className="space-y-4">
      <RequestLog requests={rows} live={isLive(scan)} filter={check} onClearFilter={() => onCheck(null)} />
      {ran && <ScanInputs key={`inputs-${scan.id}`} scan={scan} />}
    </PageBody>
  );
}

function PlanTab({ scan, windowEnd }: { scan: ScanPageData; windowEnd?: string | null }) {
  const note = requestNote(scan.plan);
  if ((scan.plan.test_classes ?? []).length === 0) {
    return <p className="text-sm text-fg-muted">The gate refused this scan before a plan was made.</p>;
  }
  return (
    <>
      {note && (
        <blockquote className="border-l-2 border-border-strong px-3 py-1 text-sm text-fg">
          <span className="block text-xs text-fg-muted">Note from {scan.requested_by_name || "the person who asked"}</span>
          {note}
        </blockquote>
      )}
      <h2 className="sr-only">The plan</h2>
      <PlanSummary plan={scan.plan} destructive={scan.destructive} windowEnd={windowEnd} />
      <PlanDetails scan={scan} />
      <PlanNotesSection notes={scan.plan.notes ?? []} />
      {scan.approved_at && (
        <p className="text-xs text-fg-muted">
          Approved {fullDate(scan.approved_at)}
          {scan.approved_by_name ? ` by ${scan.approved_by_name}` : ""}
          {scan.decision_note && ` — “${scan.decision_note}”`}
        </p>
      )}
    </>
  );
}
