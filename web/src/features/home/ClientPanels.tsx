import { useQuery } from "@tanstack/react-query";
import { Download, FileText, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";

import { Button, EmptyState, ErrorState, Panel, PanelHeader, Skeleton } from "@/components/ui";
import { REPORT_LANGUAGE } from "@/features/reports/language";
import { api } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import { REPORT_FORMAT, REPORT_KIND } from "@/lib/labels";
import type { FindingSummary, Report } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { fmt, plural, severityWords, shortDate } from "./format";
import { SeverityBar } from "./SeverityBar";

/** For a client: how their projects stand — what is open, by severity, and
 *  what was fixed. Numbers only; the findings are a click away. */
export function RiskSummary() {
  const open = useQuery({
    queryKey: ["findings", "summary", { unresolved: true }],
    queryFn: () => api.get<FindingSummary>("/findings/summary?unresolved=true"),
  });
  const closed = useQuery({
    queryKey: ["findings", "summary", { view: "closed" }],
    queryFn: () => api.get<FindingSummary>("/findings/summary?view=closed"),
  });
  const o = open.data;
  const c = closed.data;
  const fixed = c ? c.by_status.closed + c.by_status.remediated : undefined;
  const accepted = c?.by_status.risk_accepted ?? 0;
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Where your projects stand"
        info="Open findings still need a fix. Fixed means a retest or a later scan no longer saw the issue. A finding whose risk was accepted stays on record until its acceptance ends."
        actions={
          <Link to="/findings?view=open" className="text-xs text-fg-muted hover:text-fg hover:underline">
            Open findings
          </Link>
        }
      />
      {open.isError ? (
        <ErrorState message={(open.error as Error).message} onRetry={() => void open.refetch()} />
      ) : !o ? (
        <div role="status" aria-label="Loading" className="space-y-2 p-3.5">
          <Skeleton className="h-6 w-48" />
          <Skeleton className="w-64" />
        </div>
      ) : o.total === 0 && !fixed && !accepted ? (
        <p className="px-3.5 py-4 text-sm text-fg-muted">No findings yet.</p>
      ) : (
        <div className="flex flex-wrap items-end gap-x-10 gap-y-4 px-3.5 py-4">
          <div className="min-w-0 space-y-1.5">
            <p className="text-sm text-fg">
              <span className="text-2xl font-medium tracking-[-0.02em] tabular-nums">{fmt(o.total)}</span>{" "}
              {o.total === 1 ? "open finding" : "open findings"}
            </p>
            {o.total > 0 && <p className="text-sm text-fg-muted">{severityWords(o.by_severity)}</p>}
            <SeverityBar counts={o.by_severity} className="max-w-[260px]" />
          </div>
          {fixed !== undefined && (
            <p className="flex items-center gap-1.5 text-sm text-fg-muted">
              <ShieldCheck className="size-4 text-accent-text" aria-hidden />
              <Link to="/findings?view=closed" className="hover:text-fg hover:underline">
                {plural(fixed, "finding")} fixed
              </Link>
              {accepted > 0 && <span>· {fmt(accepted)} accepted as a risk</span>}
            </p>
          )}
        </div>
      )}
    </Panel>
  );
}

/** The newest reports, to download. */
export function LatestReports() {
  const now = useNow(true, 60_000);
  const query = useQuery({
    queryKey: ["reports", "all", { limit: 5 }],
    queryFn: () => api.get<Report[]>("/reports?limit=5"),
  });
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Latest reports"
        actions={
          <Link to="/reports" className="text-xs text-fg-muted hover:text-fg hover:underline">
            All reports
          </Link>
        }
      />
      {query.isPending ? (
        <div role="status" aria-label="Loading" className="space-y-3 p-3.5">
          <Skeleton className="w-56" />
          <Skeleton className="w-48" />
        </div>
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : query.data.length === 0 ? (
        <EmptyState
          icon={FileText}
          title="No reports yet"
          description="Reports your assessors generate show up here to download."
          className="py-8"
        />
      ) : (
        <ul className="divide-y divide-border">
          {query.data.map((r) => (
            <li key={r.id} className="flex items-center gap-3 px-3.5 py-2.5">
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium text-fg [overflow-wrap:anywhere]">
                  {r.title || REPORT_KIND[r.kind].label}
                  {!r.up_to_date && <span className="ml-2 text-xs font-normal text-sev-medium">Out of date</span>}
                </p>
                <p className="text-xs text-fg-muted">
                  {[r.project_name, REPORT_FORMAT[r.format], REPORT_LANGUAGE[r.lang]].filter(Boolean).join(" · ")}
                  {" · "}
                  <time dateTime={r.created_at} title={absoluteTime(r.created_at)}>
                    {shortDate(r.created_at, now)}
                  </time>
                </p>
              </div>
              <Button asChild size="sm">
                <a href={`/api/reports/${r.id}/download`} download={r.filename} aria-label={`Download ${r.filename}`}>
                  <Download /> Download
                </a>
              </Button>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
