import { useQuery } from "@tanstack/react-query";
import { Download, FilePlus2, FileText, RotateCw } from "lucide-react";
import { useMemo } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  PanelToolbar,
  SearchInput,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { dayTime } from "@/lib/format";
import { REPORT_FORMAT, REPORT_KIND } from "@/lib/labels";
import type { Report, ReportKind } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { GenerateReportDialog } from "./GenerateReportDialog";
import { REPORT_LANGUAGE } from "./language";
import { useRegenerateReport } from "./regenerate";
import { ReleaseState } from "./ReleaseControls";
import { reportScope } from "./scope";

const PAGE = 25;
const ANY = "all";
const KINDS = Object.keys(REPORT_KIND) as ReportKind[];

const numbers = new Intl.NumberFormat();

/** Out of date: the findings it lists, or their status, severity or
 *  priority, are no longer what a report of the same scope would list. */
function OutOfDate() {
  return (
    <span
      className="inline-flex h-5 items-center rounded-[var(--radius-sm)] px-1.5 text-xs font-medium whitespace-nowrap"
      style={{ color: "var(--sev-medium)", background: "color-mix(in srgb, var(--sev-medium) 14%, var(--surface))" }}
    >
      Out of date
    </span>
  );
}

/** "3 reports from 2 projects · 1 out of date": how the reports stand. */
function standing(reports: readonly Report[], projects: number): string | undefined {
  if (reports.length === 0) return undefined;
  const outdated = reports.filter((r) => !r.up_to_date).length;
  return [
    `${numbers.format(reports.length)} report${reports.length === 1 ? "" : "s"} from ${numbers.format(projects)} project${projects === 1 ? "" : "s"}`,
    outdated > 0 && `${numbers.format(outdated)} out of date`,
  ]
    .filter(Boolean)
    .join(" · ");
}

/** The reports of every project the person can see, newest first, to find,
 *  download and generate again; and Generate report, for any project. */
export function ReportsPage() {
  const { can } = useAuth();
  const canGenerate = can("reports:generate");
  const [params, setParams] = useQueryState({ q: "", project: ANY, kind: ANY, new: "" });
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const query = useQuery({
    queryKey: ["reports", "all"],
    queryFn: () => api.get<Report[]>("/reports?limit=500"),
  });
  const reports = useMemo(() => query.data ?? [], [query.data]);

  // The projects that have reports, by name, for the filter.
  const projects = useMemo(() => {
    const byId = new Map<string, string>();
    for (const r of reports) byId.set(r.project_id, r.project_name || "Project");
    return [...byId.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  }, [reports]);
  const project = projects.some(([id]) => id === params.project) ? params.project : ANY;
  const kind = oneOf<ReportKind | typeof ANY>(params.kind, [ANY, ...KINDS], ANY);

  const shown = useMemo(() => {
    const words = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return reports.filter((r) => {
      if (project !== ANY && r.project_id !== project) return false;
      if (kind !== ANY && r.kind !== kind) return false;
      if (words.length === 0) return true;
      const hay = [r.title, r.project_name, r.filename, r.generated_by_name, REPORT_KIND[r.kind].label]
        .join(" ")
        .toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }, [reports, project, kind, search]);
  const paging = usePagination(shown, PAGE);
  const filtered = project !== ANY || kind !== ANY || search.trim() !== "";
  const projectCount = projects.length;
  const regenerate = useRegenerateReport();
  // /reports?new=1 opens Generate report (the N R shortcut, the command palette).
  const generating = canGenerate && params.new === "1";
  const generateButton = (
    <Button variant="primary" onClick={() => setParams({ new: "1" })}>
      <FilePlus2 /> Generate report
    </Button>
  );

  return (
    <div>
      <PageHeader
        title="Reports"
        description={query.data ? standing(reports, projectCount) : undefined}
        info="Every report is built from a project's stored findings: an executive summary, a technical report, a tracker export, a delta or a closure letter. Out of date means the findings, or their status, severity or priority, changed after it was generated; Regenerate makes it again with the same options, as the next version. A report is a draft until a person releases it in its project; client viewers see released reports only."
        actions={canGenerate && generateButton}
      />
      <PageBody>
        <Panel className="@container overflow-hidden">
          {reports.length > 0 && (
            <PanelToolbar>
              <div className="w-full @2xl:w-64">
                <SearchInput value={search} onChange={setSearch} label="Search reports" placeholder="Search reports" />
              </div>
              <Select value={project} onValueChange={(v) => setParams({ project: v })}>
                <SelectTrigger aria-label="Project" className="w-full @2xl:w-56">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ANY}>All projects</SelectItem>
                  {projects.map(([id, name]) => (
                    <SelectItem key={id} value={id}>
                      {name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={kind} onValueChange={(v) => setParams({ kind: v })}>
                <SelectTrigger aria-label="Kind" className="w-full @2xl:w-48">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ANY}>All kinds</SelectItem>
                  {KINDS.map((k) => (
                    <SelectItem key={k} value={k}>
                      {REPORT_KIND[k].label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </PanelToolbar>
          )}
          {query.isPending ? (
            <TableSkeleton rows={4} cols={5} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : reports.length === 0 ? (
            <EmptyState
              icon={FileText}
              title="No reports yet"
              description={
                canGenerate
                  ? "Generate one from a project's stored findings."
                  : "None is ready for you to read. A Lead or Tester generates them from a project."
              }
              action={
                canGenerate ? (
                  generateButton
                ) : can("projects:read") ? (
                  <Button asChild size="sm">
                    <Link to="/projects">Open projects</Link>
                  </Button>
                ) : undefined
              }
            />
          ) : shown.length === 0 ? (
            <EmptyState
              icon={FileText}
              title="No report matches"
              action={
                filtered ? (
                  <Button
                    size="sm"
                    onClick={() => {
                      setSearch("");
                      setParams({ q: "", project: ANY, kind: ANY });
                    }}
                  >
                    Clear filters
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <>
              <Table
                aria-label="Reports"
                framed={false}
                // Narrower, in this order: kind, format and language, then the
                // project, then the count and the date — each then said under
                // the report's name instead.
                className="@max-5xl:[&_tr>*:nth-child(3)]:hidden @max-5xl:[&_tr>*:nth-child(4)]:hidden @max-5xl:[&_tr>*:nth-child(5)]:hidden @max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(6)]:hidden @max-xl:[&_tr>*:nth-child(7)]:hidden"
              >
                <Thead>
                  <Tr>
                    <Th>Report</Th>
                    <Th>Project</Th>
                    <Th>Kind</Th>
                    <Th>Format</Th>
                    <Th>Language</Th>
                    <Th className="text-right">Findings</Th>
                    <Th>Generated</Th>
                    <Th className="w-0">
                      <span className="sr-only">Download</span>
                    </Th>
                  </Tr>
                </Thead>
                <Tbody>
                  {paging.pageItems.map((r) => {
                    const scope = reportScope(r);
                    return (
                      <Tr key={r.id}>
                        <Td className="py-2">
                          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                            <span className="font-medium text-fg [overflow-wrap:anywhere]" title={r.filename}>
                              {r.title || REPORT_KIND[r.kind].label}
                            </span>
                            <ReleaseState report={r} />
                            {!r.up_to_date && <OutOfDate />}
                          </span>
                          {scope && <span className="block font-mono text-2xs text-fg-subtle">{scope}</span>}
                          {/* The columns a narrow table leaves out, said under the name. */}
                          <span className="block text-xs text-fg-muted @5xl:hidden">
                            {[REPORT_KIND[r.kind].label, REPORT_FORMAT[r.format], REPORT_LANGUAGE[r.lang]].join(" · ")}
                          </span>
                          <span className="block text-xs text-fg-muted @2xl:hidden">
                            <Link to={`/projects/${r.project_id}`} className="hover:text-fg hover:underline">
                              {r.project_name}
                            </Link>
                          </span>
                          <span className="block text-xs text-fg-muted @xl:hidden">
                            {numbers.format(r.finding_count)} finding{r.finding_count === 1 ? "" : "s"} · {dayTime(r.created_at)}
                          </span>
                        </Td>
                        <Td className="py-2">
                          <Link to={`/projects/${r.project_id}`} className="text-fg hover:underline [overflow-wrap:anywhere]">
                            {r.project_name}
                          </Link>
                        </Td>
                        <Td className="py-2 text-fg-muted">{REPORT_KIND[r.kind].label}</Td>
                        <Td className="py-2 whitespace-nowrap text-fg-muted">{REPORT_FORMAT[r.format]}</Td>
                        <Td className="py-2 text-fg-muted">{REPORT_LANGUAGE[r.lang]}</Td>
                        <Td className="py-2 text-right font-mono text-xs tabular-nums">{numbers.format(r.finding_count)}</Td>
                        <Td className="py-2 text-xs whitespace-nowrap text-fg-muted">
                          <time dateTime={r.created_at} className="font-mono tabular-nums">
                            {dayTime(r.created_at)}
                          </time>
                          {r.generated_by_name && <span className="block">by {r.generated_by_name}</span>}
                        </Td>
                        <Td className="py-2">
                          <span className="flex items-center justify-end gap-1">
                            {/* Out of date: made again from the findings as they are now, with the same options. */}
                            {!r.up_to_date && canGenerate && (
                              <Button
                                size="sm"
                                loading={regenerate.isPending && regenerate.variables?.id === r.id}
                                onClick={() => regenerate.mutate(r)}
                                aria-label={`Regenerate ${r.title || REPORT_KIND[r.kind].label}`}
                              >
                                <RotateCw />
                                <span className="hidden @xl:inline">Regenerate</span>
                              </Button>
                            )}
                            <Button asChild size="sm">
                              <a
                                href={`/api/reports/${r.id}/download`}
                                download={r.filename}
                                aria-label={`Download ${r.filename}`}
                              >
                                <Download />
                                <span className="hidden @xl:inline">Download</span>
                              </a>
                            </Button>
                          </span>
                        </Td>
                      </Tr>
                    );
                  })}
                </Tbody>
              </Table>
              <Pagination {...paging} />
            </>
          )}
        </Panel>
      </PageBody>
      {canGenerate && (
        <GenerateReportDialog open={generating} onOpenChange={(o) => setParams({ new: o ? "1" : "" })} />
      )}
    </div>
  );
}
