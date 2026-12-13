import { useQuery } from "@tanstack/react-query";
import { Archive, Check, ChevronDown, Download, Ellipsis, FileText, RotateCw } from "lucide-react";
import { useMemo, useState } from "react";

import {
  Badge,
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  PanelHeader,
  Segmented,
  Skeleton,
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { dayDate, dayTime } from "@/lib/format";
import { REPORT_KIND } from "@/lib/labels";
import type { Report, ReportFormat } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { ExecutiveSummaryProposal } from "./ExecutiveSummaryProposal";
import { GenerateReportMenu } from "./GenerateReportDialog";
import { REPORT_LANGS, REPORT_LANGUAGE } from "./language";
import { MappingDrift } from "./MappingDrift";
import { useRegenerateReport } from "./regenerate";
import { reportLabel } from "./release";
import { ReleaseButton, ReleaseState } from "./ReleaseControls";
import { ReportContent } from "./ReportContent";
import { reportScope } from "./scope";

function fmtBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

const PAGE = 10;

/** The time of day of a moment, "04:04", as {@link dayTime} writes it. */
const timeOf = (iso: string) => dayTime(iso).split(", ")[1] ?? dayTime(iso);
// Reports generated within this long of each other, by one person, are one run.
const RUN_GAP_MS = 10 * 60 * 1000;

/** One deliverable: a kind of report, in one format and language, of one scope. */
const deliverableKey = (r: Report) =>
  [r.kind, r.format, r.lang, r.targets.map((t) => t.id).sort().join(",")].join("|");

/** The newest report of each deliverable; `reports` come newest first. */
function latestOfEach(reports: Report[]): Report[] {
  const seen = new Set<string>();
  return reports.filter((r) => {
    const key = deliverableKey(r);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** A sitting: the reports one person generated within RUN_GAP_MS of each other. */
interface Run {
  /** The run's newest report. */
  id: string;
  at: string;
  by: string;
  files: number;
}

/** The run each report belongs to; `reports` come newest first. */
function runsOf(reports: Report[]): Map<string, Run> {
  const runOf = new Map<string, Run>();
  let prev: Report | null = null;
  let run: Run | null = null;
  for (const r of reports) {
    const gap = prev ? Date.parse(prev.created_at) - Date.parse(r.created_at) : Infinity;
    if (!run || !prev || gap > RUN_GAP_MS || prev.generated_by_name !== r.generated_by_name) {
      run = { id: r.id, at: r.created_at, by: r.generated_by_name, files: 0 };
    }
    run.files += 1;
    runOf.set(r.id, run);
    prev = r;
  }
  return runOf;
}

/** A file's format as a small mono tag. */
function FormatTag({ format }: { format: ReportFormat }) {
  return (
    <span
      aria-hidden
      className="inline-grid h-[18px] min-w-[34px] shrink-0 place-items-center rounded-[3px] border border-border-strong px-1 font-mono text-[9px] leading-none font-medium tracking-wide text-fg-muted uppercase"
    >
      {format}
    </span>
  );
}

/** Which report it is. Where the table is too narrow for its Scope column, a
 *  report narrowed to some targets says which under its name. */
function ReportName({ report: r }: { report: Report }) {
  const scope = reportScope(r);
  return (
    <span className="flex items-center gap-2.5">
      <FormatTag format={r.format} />
      <span className="min-w-0">
        <span className="block font-medium whitespace-nowrap text-fg" title={r.filename}>
          {reportLabel(r)}
          {r.lang !== "en" && <span className="ml-1.5 font-normal text-fg-muted">{REPORT_LANGUAGE[r.lang]}</span>}
        </span>
        {scope && <span className="block font-mono text-2xs text-fg-subtle @5xl:hidden">{scope}</span>}
      </span>
    </span>
  );
}

function Freshness({ report }: { report: Report }) {
  return report.up_to_date ? (
    <Badge tone="accent" title="Lists the findings as they stand now">
      <Check /> Up to date
    </Badge>
  ) : (
    <Badge
      className="border-transparent"
      style={{ color: "var(--sev-medium)", background: "color-mix(in srgb, var(--sev-medium) 14%, var(--surface))" }}
      title="Findings, or their status, severity or priority, changed since it was generated"
    >
      Outdated
    </Badge>
  );
}

/** Downloads `href` as a link with `download` would: the page stays. */
function download(href: string) {
  const a = document.createElement("a");
  a.href = href;
  a.download = "";
  document.body.append(a);
  a.click();
  a.remove();
}

/** One zip an auditor can be handed: that the test was authorized, who
 *  decided each step and when, what was tested, what was found and what
 *  became of it. Built when asked for; making one is in the audit log. It
 *  holds the project's audit entries, so it takes the permission to read them.
 *  Its language is a named choice in the menu, not a bare code beside it. */
function AuditPackMenu({ projectId }: { projectId: string }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button size="sm" variant="secondary">
          <Archive /> Audit pack <ChevronDown />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent className="min-w-40">
        <DropdownMenuLabel>Language</DropdownMenuLabel>
        {REPORT_LANGS.map((lang) => (
          <DropdownMenuItem key={lang} onSelect={() => download(`/api/projects/${projectId}/audit-pack.zip?lang=${lang}`)}>
            {REPORT_LANGUAGE[lang]}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function DownloadLink({ report, label }: { report: Report; label: boolean }) {
  return (
    <Button asChild size={label ? "sm" : "icon-sm"} variant={label ? "secondary" : "ghost"}>
      <a href={`/api/reports/${report.id}/download`} download={report.filename} aria-label={`Download ${report.filename}`}>
        <Download />
        {label && "Download"}
      </a>
    </Button>
  );
}

/** The project's deliverables: the newest of each report with whether it is
 *  still up to date, or every file generated before, run by run. */
export function ReportsPanel({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const canReport = can("reports:read");
  // Generating stores a new deliverable; read-only roles download only.
  const canGenerate = can("reports:generate");
  const query = useQuery({
    queryKey: ["reports", projectId],
    queryFn: () => api.get<Report[]>(`/projects/${projectId}/reports`),
    enabled: canReport,
  });
  const reports = useMemo(() => query.data ?? [], [query.data]);
  const latest = useMemo(() => latestOfEach(reports), [reports]);
  const runOf = useMemo(() => runsOf(reports), [reports]);
  const latestPaging = usePagination(latest, PAGE);
  const historyPaging = usePagination(reports, PAGE);
  const [view, setView] = useState<"latest" | "history">("latest");

  // The same report again, of the findings as they are now.
  const regenerate = useRegenerateReport();

  if (!canReport) return null;

  const upToDate = latest.filter((r) => r.up_to_date).length;
  const newest = reports[0];
  // Older files exist only once a deliverable has been generated more than once.
  const hasHistory = reports.length > latest.length;
  const showing = hasHistory ? view : "latest";

  // The history page's files under a line for each run; a run cut by the page break says so.
  const groups: { run: Run; continued: boolean; files: Report[] }[] = [];
  for (const r of historyPaging.pageItems) {
    const run = runOf.get(r.id)!;
    const last = groups[groups.length - 1];
    if (last?.run === run) last.files.push(r);
    else groups.push({ run, continued: groups.length === 0 && run.id !== r.id, files: [r] });
  }

  return (
    // A size container, so the header drops what it can't fit when the panel is narrow.
    <Panel className="@container overflow-hidden">
      <PanelHeader
        eyebrow="Deliverables"
        title="Reports"
        info="An executive summary, a technical report, a tracker export, a delta or a closure letter — all built from the stored findings. The audit pack is one zip for an auditor: the authorization, who decided each step, what was tested and found; making one is recorded in the audit log. A generated report is a draft: its pages are marked Draft and client viewers do not see it until a person releases it. Generating it again makes the next version, which says what it replaces."
        actions={
          <span className="flex items-center gap-3">
            {newest && (
              <span className="hidden min-w-0 truncate text-xs text-fg-muted @4xl:inline" title="In the newest report">
                <span className="font-medium text-fg tabular-nums">
                  {newest.finding_count} {newest.finding_count === 1 ? "finding" : "findings"}
                </span>
                {" · "}
                <span className="font-mono">{reportScope(newest) ?? "All targets"}</span>
              </span>
            )}
            {latest.length > 0 && (
              <span className="hidden items-center gap-2 text-xs text-fg-muted tabular-nums @2xl:flex">
                {latest.length <= 12 && (
                  <span aria-hidden className="flex gap-0.5">
                    {latest.map((r) => (
                      <span
                        key={r.id}
                        className="h-1.5 w-3 rounded-full"
                        style={{
                          background: r.up_to_date
                            ? "var(--accent-line)"
                            : "color-mix(in srgb, var(--sev-medium) 55%, var(--surface))",
                        }}
                      />
                    ))}
                  </span>
                )}
                <span>
                  <span className="font-medium text-fg">
                    {upToDate} of {latest.length}
                  </span>{" "}
                  up to date
                </span>
              </span>
            )}
            {hasHistory && (
              <Segmented<"latest" | "history">
                label="Reports to show"
                value={showing}
                onChange={setView}
                options={[
                  { value: "latest", label: "Latest", count: latest.length },
                  { value: "history", label: "History", count: reports.length },
                ]}
              />
            )}
            {canGenerate && can("audit:read") && <AuditPackMenu projectId={projectId} />}
            {canGenerate && <GenerateReportMenu projectId={projectId} reports={reports} />}
          </span>
        }
      />
      <MappingDrift projectId={projectId} />
      {query.isPending ? (
        <div className="space-y-2 p-3.5">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-8" />
          ))}
        </div>
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : !newest ? (
        <EmptyState
          icon={FileText}
          title="No reports yet"
          className="px-4 py-10"
          description={
            canGenerate
              ? "Generate one from the stored findings."
              : "Reports generated for this project will appear here to download."
          }
        />
      ) : showing === "latest" ? (
        <>
          <Table
            aria-label="Latest reports"
            framed={false}
            // Spelled out, not computed: Tailwind only generates classes it can read in the source.
            // Narrower, in this order: Scope (then said under the report's name), Size, Findings, Generated.
            className="@max-5xl:[&_tr>*:nth-child(2)]:hidden @max-3xl:[&_tr>*:nth-child(6)]:hidden @max-2xl:[&_tr>*:nth-child(3)]:hidden @max-[40rem]:[&_tr>*:nth-child(5)]:hidden"
          >
            <Thead>
              <Tr>
                <Th>Report</Th>
                <Th>Scope</Th>
                <Th className="text-right">Findings</Th>
                <Th>Status</Th>
                <Th>Generated</Th>
                <Th className="text-right">Size</Th>
                <Th className="w-0">
                  <span className="sr-only">Actions</span>
                </Th>
              </Tr>
            </Thead>
            <Tbody>
              {latestPaging.pageItems.map((r) => {
                const busy = regenerate.isPending && regenerate.variables?.id === r.id;
                return (
                  <Tr key={r.id}>
                    <Td>
                      <ReportName report={r} />
                    </Td>
                    <Td className="font-mono text-xs text-fg-muted">{reportScope(r) ?? "All targets"}</Td>
                    <Td className="text-right font-mono text-xs tabular-nums">{r.finding_count}</Td>
                    <Td>
                      <span className="flex flex-wrap items-center gap-1.5">
                        <ReleaseState report={r} />
                        <Freshness report={r} />
                      </span>
                    </Td>
                    <Td
                      className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums"
                      title={`Generated by ${r.generated_by_name}`}
                    >
                      {dayTime(r.created_at)}
                      <span className="text-fg-subtle @max-5xl:hidden"> · {r.generated_by_name}</span>
                    </Td>
                    <Td className="text-right font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
                      {fmtBytes(r.size)}
                    </Td>
                    <Td className="py-1.5">
                      <span className="flex items-center justify-end gap-1">
                        {!r.up_to_date && canGenerate ? (
                          <>
                            <Button size="sm" loading={busy} onClick={() => regenerate.mutate(r)}>
                              <RotateCw /> Regenerate
                            </Button>
                            <DownloadLink report={r} label={false} />
                          </>
                        ) : (
                          <>
                            {/* An up-to-date draft the reader may release: that is its next step. */}
                            {r.releasable && <ReleaseButton report={r} />}
                            <DownloadLink report={r} label={!r.releasable} />
                            {canGenerate && (
                              <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                  <Button size="icon-sm" variant="ghost" aria-label={`More for ${REPORT_KIND[r.kind].label}`}>
                                    <Ellipsis />
                                  </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end">
                                  <DropdownMenuItem disabled={busy} onSelect={() => regenerate.mutate(r)}>
                                    <RotateCw /> Regenerate
                                  </DropdownMenuItem>
                                </DropdownMenuContent>
                              </DropdownMenu>
                            )}
                          </>
                        )}
                      </span>
                    </Td>
                  </Tr>
                );
              })}
            </Tbody>
          </Table>
          <Pagination {...latestPaging} />
        </>
      ) : (
        <section aria-label="History">
          <Table
            framed={false}
            className="@max-5xl:[&_tr>*:nth-child(3)]:hidden @max-2xl:[&_tr>*:nth-child(5)]:hidden"
          >
            <Thead>
              <Tr>
                <Th className="w-[6rem]">Time</Th>
                <Th>Report</Th>
                <Th>Scope</Th>
                <Th className="text-right">Findings</Th>
                <Th className="text-right">Size</Th>
                <Th className="w-0">
                  <span className="sr-only">Download</span>
                </Th>
              </Tr>
            </Thead>
            {groups.map(({ run, continued, files }) => (
              <Tbody key={`${run.id}:${files[0]!.id}`}>
                <tr className="border-y border-border bg-bg-subtle">
                  <th scope="rowgroup" colSpan={6} className="px-3.5 py-1.5 text-left font-normal">
                    <span className="label-mono">Run</span>
                    <span className="ml-2 font-mono text-2xs text-fg-muted tabular-nums">
                      {dayDate(run.at)} · {run.by} · {run.files} {run.files === 1 ? "file" : "files"}
                      {continued && " · continued"}
                    </span>
                  </th>
                </tr>
                {files.map((r) => (
                  <Tr key={r.id}>
                    <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums" title={dayTime(r.created_at)}>
                      {timeOf(r.created_at)}
                    </Td>
                    <Td>
                      <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                        <ReportName report={r} />
                        <ReleaseState report={r} />
                      </span>
                    </Td>
                    <Td className="font-mono text-xs text-fg-muted">{reportScope(r) ?? "All targets"}</Td>
                    <Td className="text-right font-mono text-xs tabular-nums">{r.finding_count}</Td>
                    <Td className="text-right font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
                      {fmtBytes(r.size)}
                    </Td>
                    <Td className="py-1.5 text-right">
                      <DownloadLink report={r} label={false} />
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            ))}
          </Table>
          <Pagination {...historyPaging} />
        </section>
      )}
      {canGenerate && <ReportContent projectId={projectId} />}
      <ExecutiveSummaryProposal projectId={projectId} />
    </Panel>
  );
}
