import { useQueries, useQuery } from "@tanstack/react-query";
import { Download, FolderClosed } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Badge, Button, EmptyState, ErrorState, InfoTip, Panel, PanelHeader, Skeleton } from "@/components/ui";
import { useProjects } from "@/features/approvals/queries";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { absoluteTime, windowPhase } from "@/lib/format";
import { REPORT_FORMAT, REPORT_KIND } from "@/lib/labels";
import type { FindingRow, FindingStatus, FindingSummary, Project, Report, Severity } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { daySpan, firstName, fmt, greeting, inWords, plural, severityWords, shortDate, SEVERITIES } from "./format";
import { SeverityBar } from "./SeverityBar";
import { draftMissing, nearestClosing } from "./windows";

/** Still to be fixed, and reviewed by a tester: every open status but "open". */
const CONFIRMED_OPEN: ReadonlySet<FindingStatus> = new Set([
  "confirmed",
  "assigned",
  "in_progress",
  "fix_claimed",
  "retest",
  "reopened",
]);
const FIXED: ReadonlySet<FindingStatus> = new Set(["closed", "remediated"]);

type Counts = Partial<Record<Severity, number>>;

const ORDER: Record<Project["status"], number> = { active: 0, draft: 1, closed: 2 };

/** By severity, what `a` holds beyond `b`. */
function minus(a: Counts, b: Counts): Counts {
  const out: Counts = {};
  for (const s of SEVERITIES) out[s] = Math.max(0, (a[s] ?? 0) - (b[s] ?? 0));
  return out;
}

const sum = (c: Counts) => SEVERITIES.reduce((n, s) => n + (c[s] ?? 0), 0);

interface ProjectStanding {
  confirmed: Counts;
  awaiting: number;
  fixed: number;
}

/** Where one project's findings stand, from its findings. */
function standing(rows: readonly Pick<FindingRow, "status" | "severity">[]): ProjectStanding {
  const confirmed: Counts = {};
  let awaiting = 0;
  let fixed = 0;
  for (const f of rows) {
    if (CONFIRMED_OPEN.has(f.status)) confirmed[f.severity] = (confirmed[f.severity] ?? 0) + 1;
    else if (f.status === "open") awaiting += 1;
    else if (FIXED.has(f.status)) fixed += 1;
  }
  return { confirmed, awaiting, fixed };
}

/** What a draft waits for, in the client's words: often their own signature. */
function draftWaits(p: Project): string {
  const missing = draftMissing(p);
  if (!missing) return "Ready: waits for its lead to start it";
  return missing.startsWith("Rules of Engagement")
    ? "Rules of Engagement not signed yet"
    : "Who signed the Rules of Engagement is not recorded yet";
}

/** A client viewer's Home: their confirmed findings counted apart from those
 *  the testers have not reviewed yet (which stay in view, by severity, so an
 *  unreviewed critical is never hidden), what was fixed and what was accepted
 *  as a risk; then one row per project, with its window, its lead, its
 *  findings and its latest report. */
export function ClientHome() {
  const { user, can } = useAuth();
  const now = useNow(true, 60_000);
  const reads = can("findings:read");
  const projects = useProjects(can("projects:read"));
  const summary = (key: string, path: string) => ({
    queryKey: ["findings", "summary", { client: key }],
    queryFn: () => api.get<FindingSummary>(path),
    enabled: reads,
  });
  const open = useQuery(summary("unresolved", "/findings/summary?unresolved=true"));
  const awaiting = useQuery(summary("awaiting", "/findings/summary?status=open"));
  const closed = useQuery(summary("closed", "/findings/summary?view=closed"));
  const reports = useQuery({
    queryKey: ["reports", "all", { limit: 100 }],
    queryFn: () => api.get<Report[]>("/reports?limit=100"),
    enabled: can("reports:read"),
  });
  // Under way first, closing soonest first; then drafts, then what is closed, latest first.
  const list = [...(projects.data ?? [])].sort(
    (a, b) =>
      ORDER[a.status] - ORDER[b.status] ||
      (a.status === "closed"
        ? Date.parse(b.window_end) - Date.parse(a.window_end)
        : a.status === "draft"
          ? Date.parse(a.window_start) - Date.parse(b.window_start)
          : Date.parse(a.window_end) - Date.parse(b.window_end)),
  );
  const perProject = useQueries({
    queries: list.map((p) => ({
      queryKey: ["findings", "project", p.id],
      queryFn: () => api.get<FindingRow[]>(`/projects/${p.id}/findings`),
      enabled: reads,
    })),
  });

  if (!user) return null;

  const counted = open.data && awaiting.data;
  const confirmed = counted ? minus(open.data.by_severity, awaiting.data.by_severity) : {};
  const nConfirmed = sum(confirmed);
  const nAwaiting = awaiting.data?.total ?? 0;
  const fixed = closed.data ? closed.data.by_status.closed + closed.data.by_status.remediated : undefined;
  const accepted = closed.data?.by_status.risk_accepted;
  const closing = projects.data ? nearestClosing(projects.data, now) : null;

  let line: ReactNode;
  if (!reads) line = closing ?? undefined;
  else if (open.isError || awaiting.isError) line = closing ?? "";
  else if (!counted) line = <Skeleton className="mt-1 h-4 w-72" />;
  else {
    const findings =
      nConfirmed === 0 && nAwaiting === 0
        ? "No finding is open."
        : nConfirmed === 0
          ? `No confirmed finding is open; ${fmt(nAwaiting)} ${nAwaiting === 1 ? "is" : "are"} awaiting the testers' review.`
          : `${plural(nConfirmed, "confirmed finding")} ${nConfirmed === 1 ? "is" : "are"} open${
              nAwaiting > 0 ? `; ${fmt(nAwaiting)} more ${nAwaiting === 1 ? "is" : "are"} awaiting the testers' review` : ""
            }.`;
    line = [closing, findings].filter(Boolean).join(" ");
  }

  const latestReport = new Map<string, Report>();
  for (const r of reports.data ?? []) {
    const seen = latestReport.get(r.project_id);
    if (!seen || Date.parse(r.created_at) > Date.parse(seen.created_at)) latestReport.set(r.project_id, r);
  }

  return (
    <div>
      <PageHeader title={`${greeting(new Date(now).getHours())}, ${firstName(user)}`} description={line} />
      <PageBody className="space-y-5">
        {reads && (
          <ul aria-label="Your findings" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Tile title="Confirmed and open" value={counted ? nConfirmed : undefined} to="/findings">
              {nConfirmed > 0 && (
                <>
                  <span className="block">{severityWords(confirmed)}</span>
                  <SeverityBar counts={confirmed} className="mt-1.5" />
                </>
              )}
            </Tile>
            <Tile
              title="Awaiting the testers' review"
              info="A scan reported these; a tester has not looked at them yet. Some will be confirmed, some dismissed as false positives. They are counted here, by severity, until then."
              value={awaiting.data ? nAwaiting : undefined}
            >
              {nAwaiting > 0 && <span className="block">{severityWords(awaiting.data?.by_severity ?? {})}</span>}
            </Tile>
            <Tile title="Fixed" value={fixed}>
              {fixed !== undefined && fixed > 0 && <span className="block">Closed as fixed</span>}
            </Tile>
            <Tile
              title="Accepted as a risk"
              info="Findings whose risk your team accepted for a time. Each comes back when its acceptance ends."
              value={accepted}
            />
          </ul>
        )}

        <Panel className="overflow-hidden">
          <PanelHeader
            title="Where your projects stand"
            info="One row per project: its authorization window and lead, the confirmed findings still open by severity, what awaits the testers' review, what was fixed, and its latest report."
            actions={
              <Link to="/reports" className="text-xs text-fg-muted hover:text-fg hover:underline">
                All reports
              </Link>
            }
          />
          {projects.isPending ? (
            <div role="status" aria-label="Loading" className="space-y-3 p-3.5">
              <Skeleton className="w-64" />
              <Skeleton className="w-56" />
            </div>
          ) : projects.isError ? (
            <ErrorState message={(projects.error as Error).message} onRetry={() => void projects.refetch()} />
          ) : list.length === 0 ? (
            <EmptyState icon={FolderClosed} title="No project yet" className="py-10" />
          ) : (
            <ul aria-label="Your projects" className="divide-y divide-border">
              {list.map((p, i) => {
                const rows = perProject[i]?.data;
                const s = rows ? standing(rows) : null;
                const report = latestReport.get(p.id);
                return (
                  <li
                    key={p.id}
                    aria-label={p.name}
                    className="grid gap-x-6 gap-y-3 px-3.5 py-3 md:grid-cols-[minmax(0,1.3fr)_minmax(0,1.1fr)_auto_auto_minmax(0,1.2fr)] md:items-center"
                  >
                    <ProjectCell project={p} now={now} />
                    <div className="min-w-0 text-sm">
                      {!reads ? null : !s ? (
                        <Skeleton className="w-40" />
                      ) : sum(s.confirmed) === 0 ? (
                        <span className="text-fg-muted">No confirmed finding open</span>
                      ) : (
                        <>
                          <span className="text-fg">
                            <span className="font-medium tabular-nums">{fmt(sum(s.confirmed))}</span> open ·{" "}
                            <span className="text-fg-muted">{severityWords(s.confirmed, ["critical", "high"])}</span>
                          </span>
                          <SeverityBar counts={s.confirmed} className="mt-1.5" />
                        </>
                      )}
                    </div>
                    <Figure label="Awaiting review" value={s?.awaiting} draft={p.status === "draft"} />
                    <Figure label="Fixed" value={s?.fixed} draft={p.status === "draft"} />
                    <ReportCell project={p} report={report} now={now} />
                  </li>
                );
              })}
            </ul>
          )}
        </Panel>
      </PageBody>
    </div>
  );
}

function Tile({
  title,
  value,
  info,
  to,
  children,
}: {
  title: string;
  value: number | undefined;
  info?: string;
  to?: string;
  children?: ReactNode;
}) {
  return (
    <li className="min-w-0 space-y-1 rounded-[var(--radius-lg)] border border-border bg-surface px-3.5 py-3">
      <p className="flex items-center gap-1.5">
        <span className="label-mono">{title}</span>
        {info && <InfoTip label={`About ${title}`}>{info}</InfoTip>}
      </p>
      {value === undefined ? (
        <Skeleton className="h-8 w-12" />
      ) : to && value > 0 ? (
        <Link to={to} className="block text-3xl font-medium tracking-[-0.02em] text-fg tabular-nums hover:underline">
          {fmt(value)}
        </Link>
      ) : (
        <p className="text-3xl font-medium tracking-[-0.02em] text-fg tabular-nums">{fmt(value)}</p>
      )}
      <div className="text-sm text-fg-muted">{children}</div>
    </li>
  );
}

const STATUS: Record<Project["status"], { label: string; tone: "accent" | "neutral" | "outline" }> = {
  active: { label: "Active", tone: "accent" },
  closed: { label: "Closed", tone: "neutral" },
  draft: { label: "Draft", tone: "outline" },
};

function ProjectCell({ project: p, now }: { project: Project; now: number }) {
  const status = STATUS[p.status];
  let when: string;
  if (p.status === "draft") when = `opens ${shortDate(p.window_start, now)}`;
  else {
    const span = daySpan(p.window_start, p.window_end, now);
    const w = windowPhase(p.window_start, p.window_end, now);
    when =
      p.status === "closed"
        ? span
        : w.phase === "open"
          ? `${span} · closes ${inWords(p.window_end, now)}`
          : w.phase === "upcoming"
            ? `${span} · opens ${inWords(p.window_start, now)}`
            : `${span} · window closed`;
  }
  return (
    <div className="min-w-0 space-y-0.5">
      <Link to={`/projects/${p.id}`} className="font-medium text-fg hover:underline [overflow-wrap:anywhere]">
        {p.name}
      </Link>
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-fg-muted">
        <Badge tone={status.tone}>{status.label}</Badge>
        <span>{when}</span>
      </p>
      {p.pic && <p className="text-xs text-fg-muted">Lead: {p.pic}</p>}
    </div>
  );
}

function Figure({ label, value, draft }: { label: string; value: number | undefined; draft: boolean }) {
  return (
    <div className="min-w-[6.5rem]">
      <p className="label-mono">{label}</p>
      <p className="text-sm font-medium text-fg tabular-nums">{draft ? "–" : value === undefined ? "…" : fmt(value)}</p>
    </div>
  );
}

function ReportCell({ project: p, report, now }: { project: Project; report: Report | undefined; now: number }) {
  if (p.status === "draft") {
    return (
      <div className="min-w-0">
        <p className="label-mono">Before it starts</p>
        <p className="text-sm text-fg [overflow-wrap:anywhere]">{draftWaits(p)}</p>
      </div>
    );
  }
  if (!report) {
    return (
      <div className="min-w-0">
        <p className="label-mono">Latest report</p>
        <p className="text-sm text-fg-muted">None yet</p>
      </div>
    );
  }
  return (
    <div className="flex min-w-0 items-center justify-between gap-3">
      <div className="min-w-0">
        <p className="label-mono">Latest report</p>
        <p className="text-sm text-fg [overflow-wrap:anywhere]">{report.title || REPORT_KIND[report.kind].label}</p>
        <p className="text-xs text-fg-muted">
          <time dateTime={report.created_at} title={absoluteTime(report.created_at)}>
            {shortDate(report.created_at, now)}
          </time>{" "}
          · {REPORT_FORMAT[report.format]}
        </p>
      </div>
      <Button asChild size="sm">
        <a href={`/api/reports/${report.id}/download`} download={report.filename} aria-label={`Download ${report.filename}`}>
          <Download /> Download
        </a>
      </Button>
    </div>
  );
}
