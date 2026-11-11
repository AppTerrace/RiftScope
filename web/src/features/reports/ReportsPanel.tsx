import { useQuery } from "@tanstack/react-query";
import { Download, FileText } from "lucide-react";

import {
  Badge,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  PanelHeader,
  Skeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { REPORT_FORMAT, REPORT_KIND, REPORT_LANG } from "@/lib/labels";
import type { Report } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { GenerateReportDialog } from "./GenerateReportDialog";
import { reportScope } from "./scope";

function fmtBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

const PAGE_SIZE = 5;

/** The project's deliverables, newest first: a compact list sized for the
 *  page's side column. */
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
  const paging = usePagination(query.data ?? [], PAGE_SIZE);

  if (!canReport) return null;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Deliverables"
        title="Reports"
        actions={canGenerate && <GenerateReportDialog projectId={projectId} reports={query.data ?? []} />}
      />
      {query.isPending ? (
        <div className="space-y-2 p-3.5">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-10" />
          ))}
        </div>
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : query.data && query.data.length > 0 ? (
        <>
          <ul className="divide-y divide-border">
            {paging.pageItems.map((r) => (
              <li key={r.id} className="flex items-center gap-3 px-3.5 py-2.5">
                <div className="min-w-0 flex-1">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="truncate text-sm text-fg">{REPORT_KIND[r.kind].label}</span>
                    <Badge tone="outline" mono title={REPORT_FORMAT[r.format]} className="shrink-0">
                      {r.format.toUpperCase()}
                    </Badge>
                  </div>
                  <div
                    className="truncate text-xs text-fg-subtle"
                    title={r.targets.map((t) => t.hostname).join(", ") || undefined}
                  >
                    {REPORT_LANG[r.lang]} · {r.finding_count} {r.finding_count === 1 ? "finding" : "findings"}
                    {r.base_report_id && " · delta"}
                    {reportScope(r) && ` · ${reportScope(r)}`}
                  </div>
                  <div className="truncate text-xs text-fg-subtle">
                    {relativeTime(r.created_at)} · {r.generated_by_name}
                  </div>
                </div>
                <a
                  href={`/api/reports/${r.id}/download`}
                  download={r.filename}
                  aria-label={`Download ${r.filename}`}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-[var(--radius-sm)] border border-border px-2 py-1 font-mono text-xs text-fg tabular-nums hover:border-border-strong hover:bg-surface-hover"
                >
                  <Download className="size-3" /> {fmtBytes(r.size)}
                </a>
              </li>
            ))}
          </ul>
          <Pagination {...paging} />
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
