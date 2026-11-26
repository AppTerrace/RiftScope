import { useQuery } from "@tanstack/react-query";
import { Info } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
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
import { useAuth } from "@/features/auth/useAuth";
import { ScanDetailDialog } from "@/features/scans/ScanDetailDialog";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatDuration, relativeTime, windowPhase } from "@/lib/format";
import { PRIORITY, SCAN_STATUS, SEVERITY_ORDER, VERIFICATION_METHOD, VERIFICATION_STATUS } from "@/lib/labels";
import { targetState } from "@/lib/targetState";
import type { FindingRow, Project, ScanRow } from "@/lib/types";
import type { MethodologyMatrix, Pentest, TargetRow } from "@/lib/types_ext";
import { SeverityBar } from "./SeverityBar";
import { severityColor } from "./severity";
import {
  byUrgency,
  currentPentest,
  foundBy,
  foundByNote,
  isOpen,
  latestCompleted,
  latestScan,
  notRunYet,
  openByLatestRun,
  pentestFacts,
  plural,
  recipe,
  runAction,
  runNote,
  runWhat,
  scanNoun,
  severityCounts,
  shortDate,
  shortDateTime,
  sinceLatestScan,
  span,
  statusWords,
  took,
  waitingOn,
  type PentestFacts,
  type SinceScan,
} from "./targetOverview";

/** The tabs of a target's page the Overview links to. */
export type TargetTab = "overview" | "findings" | "runs" | "coverage" | "settings" | "activity";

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
}

/** A target's Overview, results first: how much is open and what changed,
 *  the latest scan and pentest, the most urgent findings and the latest runs;
 *  beside them what to do next, whether it may be tested, and its coverage. */
export function TargetOverview({ target: t, data }: { target: TargetRow; data: OverviewData }) {
  const { can } = useAuth();
  const app = t.type === "mobile_app";
  const range = t.type === "network_range";
  const web = !app && !range;
  const canFindings = can("findings:read");
  const [opened, setOpened] = useState<ScanRow | null>(null);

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

  const { findings: rows, scans } = data;
  const since = app ? null : sinceLatestScan(rows, scans);
  const pentest = currentPentest(pentests.data ?? []);
  const facts = pentest ? pentestFacts(pentest, rows, scans) : null;

  return (
    <PageBody className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1fr)_300px] xl:grid-cols-[minmax(0,1fr)_340px]">
      <div className="min-w-0 space-y-5">
        {canFindings && <RiskNow rows={rows} pending={data.findingsPending} since={since} app={app} />}
        {!app && (
          <LatestResults
            rows={rows}
            scans={scans}
            since={since}
            facts={facts}
            pending={data.scansPending}
            canRun={can("scans:run") && t.project_status !== "closed"}
            onOpen={setOpened}
          />
        )}
        {canFindings && <UrgentFindings rows={rows} scans={scans} pending={data.findingsPending} />}
        {app
          ? // Keyed: an upload under way on one app's page is not another's.
            can("targets:read") && <ApkBuildsPanel key={t.id} target={t} />
          : can("targets:read") && (
              <RecentRuns scans={scans} runs={data.runs} pending={data.scansPending} onOpen={setOpened} />
            )}
      </div>

      <aside className="min-w-0 space-y-5" aria-label="About this target">
        {app ? (
          <AppPanel ios={t.base_url.startsWith("ios://")} />
        ) : (
          <>
            <NextSteps target={t} rows={rows} scans={scans} facts={facts} project={data.project} onOpen={setOpened} />
            <AuthorizationCard target={t} project={data.project} />
            {range && <RangePanel />}
            {web && coverage.data?.applies && <CoverageLine matrix={coverage.data} />}
          </>
        )}
      </aside>
      <ScanDetailDialog scan={opened} open={!!opened} onOpenChange={(o) => !o && setOpened(null)} />
    </PageBody>
  );
}

/* ── Risk now ─────────────────────────────────────────────────────────── */

function Count({ n, children, tab = "findings" }: { n: number; children: ReactNode; tab?: TargetTab }) {
  return (
    <li>
      <Link to={`?tab=${tab}`} className="text-sm text-fg underline-offset-2 hover:underline">
        <strong className="font-semibold tabular-nums">{n.toLocaleString()}</strong> {children}
      </Link>
    </li>
  );
}

function RiskNow({
  rows,
  pending,
  since,
  app,
}: {
  rows: FindingRow[];
  pending: boolean;
  since: SinceScan | null;
  app: boolean;
}) {
  const open = rows.filter(isOpen);
  const counts = severityCounts(open);
  const wait = waitingOn(rows);
  const changed = since ? since.fresh.length + since.reopened.length + (since.gone ?? 0) : 0;
  const nobody = wait.triage.length + wait.retest.length + wait.assigned.length === 0;
  return (
    <Panel aria-labelledby="risk-now" className="flex flex-wrap gap-x-8 gap-y-5 p-4">
      <div className="flex min-w-0 flex-[1_1_16rem] flex-col gap-2.5">
        <h2 id="risk-now" className="text-sm font-medium text-fg">
          Risk now
        </h2>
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
          </>
        )}
      </div>

      {!app && (
        <div className="flex min-w-0 flex-[1_1_13rem] flex-col gap-2">
          <h3 className="text-xs font-medium text-fg-muted">
            {since ? `Since the previous ${scanNoun(since.scan)}` : "Since the previous scan"}
          </h3>
          {pending ? (
            <Skeleton className="h-4 w-32" />
          ) : !since ? (
            <p className="text-sm text-fg-subtle">No scan has finished yet.</p>
          ) : changed === 0 ? (
            <p className="text-sm text-fg-subtle">Nothing new, reopened or gone.</p>
          ) : (
            <ul className="space-y-1.5">
              {since.fresh.length > 0 && <Count n={since.fresh.length}>new</Count>}
              {since.reopened.length > 0 && <Count n={since.reopened.length}>reopened</Count>}
              {(since.gone ?? 0) > 0 && <Count n={since.gone!}>no longer seen: confirm and close</Count>}
            </ul>
          )}
        </div>
      )}

      <div className="flex min-w-0 flex-[1_1_12rem] flex-col gap-2">
        <h3 className="text-xs font-medium text-fg-muted">Waiting on someone</h3>
        {pending ? (
          <Skeleton className="h-4 w-32" />
        ) : nobody ? (
          <p className="text-sm text-fg-subtle">Nothing is waiting.</p>
        ) : (
          <ul className="space-y-1.5">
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
        )}
      </div>
    </Panel>
  );
}

/* ── Latest results ───────────────────────────────────────────────────── */

function LatestResults({
  rows,
  scans,
  since,
  facts,
  pending,
  canRun,
  onOpen,
}: {
  rows: FindingRow[];
  scans: ScanRow[];
  since: SinceScan | null;
  facts: PentestFacts | null;
  pending: boolean;
  canRun: boolean;
  onOpen: (s: ScanRow) => void;
}) {
  const latest = latestScan(scans);
  return (
    <section aria-labelledby="latest-results" className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="latest-results" className="text-sm font-medium text-fg">
          Latest results
        </h2>
        <AddUp rows={rows} scans={scans} />
      </div>
      <div className="flex flex-wrap gap-3.5">
        <Card>
          {pending ? (
            <Skeleton className="h-16 w-full" />
          ) : latest ? (
            <>
              <CardHead title={`Latest ${scanNoun(latest)}`} status={latest} />
              <p className="font-mono text-xs text-fg-muted">
                {recipe(latest)} · {shortDateTime(latest.started_at ?? latest.created_at)}
                {took(latest) !== null && ` · ${formatDuration(took(latest)!)}`}
              </p>
              <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm text-fg">
                <span>
                  <strong className="font-semibold tabular-nums">{latest.findings_total.toLocaleString()}</strong> reported
                </span>
                <span>
                  <strong className="font-semibold tabular-nums">{latest.findings_new.toLocaleString()}</strong> new
                </span>
                {since?.gone != null && (
                  <span>
                    <strong className="font-semibold tabular-nums">{since.gone.toLocaleString()}</strong> no longer seen
                  </span>
                )}
              </p>
              {latest.partial_reason && (
                <p className="text-xs text-fg-muted [overflow-wrap:anywhere]">Incomplete: {latest.partial_reason}</p>
              )}
              <button type="button" className={cn(LINK, "self-start")} onClick={() => onOpen(latest)}>
                Open this run
              </button>
            </>
          ) : (
            <>
              <h3 className="text-sm font-medium text-fg">Latest scan</h3>
              <p className="text-sm text-fg-muted">No scan has finished yet.</p>
            </>
          )}
        </Card>
        {facts && <PentestCard facts={facts} scans={scans} canRun={canRun} onOpen={onOpen} />}
      </div>
    </section>
  );
}

function Card({ children }: { children: ReactNode }) {
  return (
    <article className="flex min-w-0 flex-[1_1_17.5rem] flex-col gap-2.5 rounded-[var(--radius-lg)] border border-border bg-surface px-4 py-3.5">
      {children}
    </article>
  );
}

type Shown = { label: string; tone: "accent" | "neutral" | "danger" | "pending" };

/** A card's title, and how its run stands: a scan's status, or words of its own. */
function CardHead({ title, status }: { title: string; status: Pick<ScanRow, "status"> | Shown }) {
  const st = "status" in status ? SCAN_STATUS[status.status] : status;
  return (
    <div className="flex items-center justify-between gap-2">
      <h3 className="text-sm font-medium text-fg">{title}</h3>
      <StatusDot tone={st.tone} label={st.label} />
    </div>
  );
}

function PentestCard({
  facts,
  scans,
  canRun,
  onOpen,
}: {
  facts: PentestFacts;
  scans: ScanRow[];
  canRun: boolean;
  onOpen: (s: ScanRow) => void;
}) {
  const p = facts.pentest;
  const rounds = p.rounds.length;
  const waitingScan = facts.waiting ? scans.find((s) => s.id === facts.waiting!.scan_id) : undefined;
  const waiting = facts.waiting
    ? (SCAN_STATUS[facts.waiting.status as ScanRow["status"]]?.label.toLowerCase() ?? facts.waiting.status)
    : null;
  const status: Shown =
    p.status === "closed"
      ? { label: "Closed", tone: "neutral" }
      : facts.waiting
        ? { label: `Round ${facts.waiting.round}: ${waiting}`, tone: "pending" }
        : { label: "In progress", tone: "pending" };
  return (
    <Card>
      <CardHead title="Pentest" status={status} />
      <p className="font-mono text-xs text-fg-muted">
        {plural(rounds, "round")}
        {facts.from && ` · ${span(facts.from, facts.to)}`}
      </p>
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm text-fg">
        <span>
          <strong className="font-semibold tabular-nums">{facts.found.toLocaleString()}</strong> found across rounds
        </span>
        {facts.notRetested !== null && facts.laterScan?.finished_at && (
          <span>
            <strong className="font-semibold tabular-nums">{facts.notRetested.toLocaleString()}</strong> not re-tested by
            the {shortDate(facts.laterScan.finished_at)} scan
          </span>
        )}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        {canRun && facts.next !== null && (
          <Button asChild size="sm">
            <Link to="?tab=runs">Plan round {facts.next}</Link>
          </Button>
        )}
        {canRun && p.proposal && !facts.waiting && (
          <Button asChild size="sm">
            <Link to="?tab=runs">Read the proposed round</Link>
          </Button>
        )}
        {waitingScan?.status === "awaiting_approval" && (
          <Button size="sm" onClick={() => onOpen(waitingScan)}>
            Review plan
          </Button>
        )}
        <TabLink tab="runs" className="px-1">
          Open pentest
        </TabLink>
      </div>
    </Card>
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

function RecentRuns({
  scans,
  runs,
  pending,
  onOpen,
}: {
  scans: ScanRow[];
  runs: number;
  pending: boolean;
  onOpen: (s: ScanRow) => void;
}) {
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
                <Button size="sm" variant="ghost" onClick={() => onOpen(s)}>
                  {runAction(s, canRun)}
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

function NextSteps({
  target: t,
  rows,
  scans,
  facts,
  project,
  onOpen,
}: {
  target: TargetRow;
  rows: FindingRow[];
  scans: ScanRow[];
  facts: PentestFacts | null;
  project: Project | null;
  onOpen: (s: ScanRow) => void;
}) {
  const { can, user } = useAuth();
  const state = targetState(t);
  const steps: Step[] = [];
  const settings = (label: string) => <TabLink tab="settings">{label}</TabLink>;

  if (state.key === "needs_verification" && can("targets:verify")) {
    const review = t.verification_status === "pending_review";
    steps.push({
      key: "verify",
      title: review ? "Approve the authorization letter" : "Verify ownership",
      detail: review ? "A signed letter waits for a second reviewer." : "Nothing can be sent to it until then.",
      action: settings(review ? "Review in Settings" : "Verify in Settings"),
    });
  }
  if (state.key === "not_marked_ready" && can("targets:manage")) {
    steps.push({
      key: "ready",
      title: "Mark it ready",
      detail: "Ownership is verified.",
      action: settings("Mark ready in Settings"),
    });
  }
  if (project?.status === "draft" && can("projects:manage")) {
    steps.push({
      key: "activate",
      title: "Activate the project",
      detail: project.name,
      action: (
        <Link to={`/projects/${project.id}`} className={LINK}>
          Open the project
        </Link>
      ),
    });
  }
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
        title: waiting.length === 1 ? "Approve the waiting plan" : `Approve ${waiting.length} waiting plans`,
        detail: `${first.pentest_id ? `Pentest round ${first.round} · ` : ""}${recipe(first)} · asked ${relativeTime(first.created_at)}`,
        action: (
          <button type="button" className={cn(LINK, "self-start")} onClick={() => onOpen(first)}>
            Review plan
          </button>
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

  return (
    <Panel>
      <PanelHeader title="Next steps" />
      {steps.length === 0 ? (
        <p className="px-3.5 py-3 text-sm text-fg-muted">Nothing waits on you here.</p>
      ) : (
        <ul className="divide-y divide-border">
          {steps.map((s) => (
            <li key={s.key} className="flex flex-col gap-1 px-3.5 py-3">
              <span className="text-sm font-medium text-fg">{s.title}</span>
              {s.detail && <span className="text-sm text-fg-muted [overflow-wrap:anywhere]">{s.detail}</span>}
              <span>{s.action}</span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

/* ── Authorization ────────────────────────────────────────────────────── */

/** "signed letter" in a sentence; "DNS TXT" stays as it is. */
const lowerFirst = (w: string) => (/^[A-Z][a-z]/.test(w) ? w[0]!.toLowerCase() + w.slice(1) : w);

function AuthRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-2">
      <dt className="shrink-0 text-fg-muted">{label}</dt>
      <dd className="min-w-0 text-right text-fg">{children}</dd>
    </div>
  );
}

/** Whether the target may be tested, in four lines: who owns it, the Rules of
 *  Engagement, the window, and what a scan may do. Each is changed where it
 *  lives: ownership in this target's Settings, the rest in the project's. */
function AuthorizationCard({ target: t, project }: { target: TargetRow; project: Project | null }) {
  const verified = t.verification_status === "verified";
  const roe = project
    ? !project.roe_document
      ? "Missing"
      : !project.roe_signed_by || !project.roe_signed_on
        ? `On file · no ${!project.roe_signed_by ? "signer" : "signing date"}`
        : "On file"
    : null;
  const win = project ? windowPhase(project.window_start, project.window_end) : null;
  return (
    <Panel>
      <PanelHeader title="Authorization" />
      <dl className="divide-y divide-border px-3.5 pb-1 text-sm">
        <AuthRow label="Ownership">
          {verified ? (
            <>
              Verified
              {t.verification_method && ` · ${lowerFirst(VERIFICATION_METHOD[t.verification_method])}`}
              {t.verified_at && <span className="text-fg-muted"> · {shortDate(t.verified_at)}</span>}
            </>
          ) : (
            <span className="text-[var(--sev-medium)]">{VERIFICATION_STATUS[t.verification_status].label}</span>
          )}
        </AuthRow>
        {project && (
          <>
            <AuthRow label="Rules of Engagement">
              <span className={roe === "On file" ? undefined : "text-[var(--sev-medium)]"}>{roe}</span>
            </AuthRow>
            <AuthRow label="Window">
              {project.status === "closed"
                ? "Project closed"
                : win!.phase === "open"
                  ? `Open until ${shortDate(project.window_end)}`
                  : win!.phase === "upcoming"
                    ? `Opens ${shortDate(project.window_start)}`
                    : `Closed ${shortDate(project.window_end)}`}
            </AuthRow>
            <AuthRow label="Allowed">{project.allow_destructive ? "Destructive tests" : "Non-destructive"}</AuthRow>
          </>
        )}
      </dl>
      <div className="flex flex-wrap gap-x-4 gap-y-1 border-t border-border px-3.5 py-2.5">
        <TabLink tab="settings">Change in Settings</TabLink>
        {project && (
          <Link to={`/projects/${project.id}?tab=settings`} className={LINK}>
            Project settings
          </Link>
        )}
      </div>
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

/** What a mobile app target is, where a web target shows its authorization. */
function AppPanel({ ios }: { ios: boolean }) {
  return (
    <Panel>
      <PanelHeader
        eyebrow="Mobile app"
        title="How it is tested"
        info={
          <>
            <p>
              What is found is filed with this target&apos;s findings.{" "}
              {ios
                ? "Where MobSF and the AI review are set up, they follow the built-in checks in the background."
                : "Where MobSF, the decompilers and the AI review are set up, they follow the built-in checks in the background."}
            </p>
            <p>
              Nothing is sent over the network for it, so there is no ownership check, authorization gate,
              scan or schedule. Its backends are tested as the project&apos;s web and API targets: the paths
              the app names can be sent to their Function Catalog from a build&apos;s analysis.
            </p>
          </>
        }
      />
      <div className="px-3.5 py-3 text-xs text-fg-muted">
        <p>
          This target is an {ios ? "iOS" : "Android"} app. Each build you upload is analysed here — never
          installed or run.
          {ios &&
            " An iOS app is not decompiled: an executable still encrypted by the App Store cannot be read, so upload the build your team made."}
        </p>
      </div>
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
              A scan finds the hosts in it, then asks each host found on a list of TCP ports: a connection
              is opened, what the service says first is read for a moment, and it is closed. Nothing is
              sent and no login is tried.
            </p>
            <p>
              A range has no application, so there is no login, function catalog, Focus scan, crawl or
              external engine for it.
            </p>
          </>
        }
      />
      <div className="px-3.5 py-3 text-xs text-fg-muted">
        <p>
          Scanning it needs <span className="font-medium text-fg">Allow port scans</span> on the project, and{" "}
          <span className="font-medium text-fg">Allow private and internal addresses</span> when the range is
          inside a private network.
        </p>
      </div>
    </Panel>
  );
}
