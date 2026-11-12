import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Download, Ellipsis, FileText, RotateCw } from "lucide-react";
import { Fragment, useMemo } from "react";

import {
  Badge,
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  PanelHeader,
  Skeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { absoluteTime, dateTime, splitDateTime } from "@/lib/format";
import { REPORT_FORMAT, REPORT_KIND, REPORT_LANG } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Report, ReportFormat } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { GenerateReportDialog } from "./GenerateReportDialog";
import { reportScope } from "./scope";

function fmtBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

const DELIVERABLES_PAGE = 4;
const HISTORY_PAGE = 5;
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

/** How many sittings the reports were generated in. */
function countRuns(reports: Report[]): number {
  let runs = 0;
  let prev: Report | null = null;
  for (const r of reports) {
    const gap = prev ? Date.parse(prev.created_at) - Date.parse(r.created_at) : Infinity;
    if (!prev || gap > RUN_GAP_MS || prev.generated_by_name !== r.generated_by_name) runs += 1;
    prev = r;
  }
  return runs;
}

/** A file's glyph: a page with its format written on it. */
function FormatTile({ format }: { format: ReportFormat }) {
  return (
    <span
      aria-hidden
      className="relative flex h-9 w-7 shrink-0 items-end justify-center rounded-[3px] border border-border-strong bg-surface pb-1 font-mono text-[8px] leading-none font-medium tracking-wide text-fg-muted uppercase"
    >
      <span className="absolute -top-px -right-px size-2 rounded-bl-[2px] border-b border-l border-border-strong bg-bg-subtle" />
      {format === "xlsx" ? "xls" : format}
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
 *  still up to date, and every file generated before, page by page. */
export function ReportsPanel({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const canReport = can("reports:read");
  // Generating stores a new deliverable; read-only roles download only.
  const canGenerate = can("reports:generate");
  const qc = useQueryClient();
  const query = useQuery({
    queryKey: ["reports", projectId],
    queryFn: () => api.get<Report[]>(`/projects/${projectId}/reports`),
    enabled: canReport,
  });
  const reports = useMemo(() => query.data ?? [], [query.data]);
  const latest = useMemo(() => latestOfEach(reports), [reports]);
  const latestPaging = usePagination(latest, DELIVERABLES_PAGE);
  const historyPaging = usePagination(reports, HISTORY_PAGE);

  // The same report again, of the findings as they are now.
  const regenerate = useMutation({
    mutationFn: (r: Report) =>
      api.post<Report>(`/projects/${projectId}/reports`, {
        kind: r.kind,
        format: r.format,
        lang: r.lang,
        base_report_id: r.kind === "delta" ? r.base_report_id : null,
        target_ids: r.targets.length ? r.targets.map((t) => t.id) : null,
      }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["reports", projectId] });
      toast("Report generated", { tone: "success", description: `${REPORT_KIND[r.kind].label} · ${REPORT_FORMAT[r.format]}` });
    },
    onError: (e) => toast("Couldn't regenerate", { tone: "error", description: (e as ApiError).message }),
  });

  if (!canReport) return null;

  const upToDate = latest.filter((r) => r.up_to_date).length;
  const newest = reports[0];

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Deliverables"
        title="Reports"
        actions={canGenerate && <GenerateReportDialog projectId={projectId} reports={reports} />}
      />
      {query.isPending ? (
        <div className="space-y-2 p-3.5">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-10" />
          ))}
        </div>
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : newest ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-b border-border px-3.5 py-2.5">
            <span className="min-w-0 truncate text-xs text-fg-muted" title="In the newest report">
              <span className="font-medium text-fg tabular-nums">
                {newest.finding_count} {newest.finding_count === 1 ? "finding" : "findings"}
              </span>
              {" · "}
              <span className="font-mono">{reportScope(newest) ?? "All targets"}</span>
            </span>
            <span className="flex items-center gap-2 text-xs text-fg-muted tabular-nums">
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
          </div>

          <ul aria-label="Latest reports" className="divide-y divide-border">
            {latestPaging.pageItems.map((r) => {
              const busy = regenerate.isPending && regenerate.variables?.id === r.id;
              const details = [
                r.format.toUpperCase(),
                fmtBytes(r.size),
                dateTime(r.created_at),
                !r.up_to_date && `${r.finding_count} ${r.finding_count === 1 ? "finding" : "findings"}`,
                r.lang !== "en" && REPORT_LANG[r.lang],
                r.base_report_id && "delta",
                reportScope(r),
              ].filter(Boolean);
              return (
                <li key={r.id} className="flex items-center gap-3 px-3.5 py-3">
                  <FormatTile format={r.format} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="text-sm font-medium text-fg">{REPORT_KIND[r.kind].label}</span>
                      <Freshness report={r} />
                    </div>
                    <div
                      className="mt-0.5 font-mono text-2xs text-fg-subtle tabular-nums [overflow-wrap:anywhere]"
                      title={`${r.filename} · generated by ${r.generated_by_name}`}
                    >
                      {/* Each separator stays with the part before it, so a wrapped line never starts with one. */}
                      {details.map((d, i) => (
                        <Fragment key={i}>
                          <span className="whitespace-nowrap">
                            {d}
                            {i < details.length - 1 && " ·"}
                          </span>
                          {i < details.length - 1 && " "}
                        </Fragment>
                      ))}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    {!r.up_to_date && canGenerate ? (
                      <>
                        <Button size="sm" loading={busy} onClick={() => regenerate.mutate(r)}>
                          <RotateCw /> Regenerate
                        </Button>
                        <DownloadLink report={r} label={false} />
                      </>
                    ) : (
                      <>
                        <DownloadLink report={r} label />
                        {canGenerate && (
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button size="icon-sm" variant="ghost" aria-label={`More for ${REPORT_KIND[r.kind].label}`}>
                                <Ellipsis />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent>
                              <DropdownMenuItem disabled={busy} onSelect={() => regenerate.mutate(r)}>
                                <RotateCw /> Regenerate
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        )}
                      </>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
          <Pagination {...latestPaging} />

          {reports.length > latest.length && (
            <section aria-label="History" className="border-t border-border">
              <div className="flex items-center justify-between px-3.5 pt-3 pb-1">
                <span className="label-mono">History</span>
                <span className="text-xs text-fg-subtle tabular-nums">
                  {countRuns(reports)} {countRuns(reports) === 1 ? "run" : "runs"} · {reports.length} files
                </span>
              </div>
              <table className="w-full text-sm">
                <thead>
                  <tr className="label-mono text-left [&>th]:px-1.5 [&>th]:py-1.5 [&>th]:font-medium [&>th:first-child]:pl-3.5 [&>th:last-child]:pr-3.5">
                    <th scope="col">When</th>
                    <th scope="col">File</th>
                    <th scope="col" className="text-right">Findings</th>
                    <th scope="col" className="text-right">Size</th>
                    <th scope="col">
                      <span className="sr-only">Download</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {historyPaging.pageItems.map((r) => (
                    <tr
                      key={r.id}
                      className="border-t border-border [&>td]:px-1.5 [&>td]:py-1.5 [&>td:first-child]:pl-3.5 [&>td:last-child]:pr-2.5"
                    >
                      <td className="w-[5.5rem] font-mono text-2xs text-fg-muted tabular-nums" title={absoluteTime(r.created_at)}>
                        {/* The date over the time, so the column stays narrow. */}
                        {splitDateTime(r.created_at).filter(Boolean).map((part) => (
                          <span key={part} className="block whitespace-nowrap">
                            {part}
                          </span>
                        ))}
                      </td>
                      <td className="min-w-0 text-xs text-fg" title={r.filename}>
                        {REPORT_KIND[r.kind].label}{" "}
                        <span className="font-mono text-2xs text-fg-subtle uppercase">{r.format}</span>
                      </td>
                      <td className="text-right font-mono text-xs text-fg tabular-nums">{r.finding_count}</td>
                      <td className="text-right font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
                        {fmtBytes(r.size)}
                      </td>
                      <td className="w-0 text-right">
                        <DownloadLink report={r} label={false} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <Pagination {...historyPaging} />
            </section>
          )}
        </>
      ) : (
        <EmptyState
          icon={FileText}
          title="No reports yet"
          className="px-4 py-10"
          description={
            canGenerate
              ? "Generate an executive summary, a technical report, a tracker export, a delta or a closure letter — all from the stored findings."
              : "Reports generated for this project will appear here to download."
          }
        />
      )}
    </Panel>
  );
}
