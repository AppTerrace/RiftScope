import { useQuery } from "@tanstack/react-query";
import { Download, FileText } from "lucide-react";

import {
  Badge,
  EmptyState,
  ErrorState,
  Panel,
  PanelHeader,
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
import { relativeTime } from "@/lib/format";
import { REPORT_FORMAT, REPORT_KIND, REPORT_LANG } from "@/lib/labels";
import type { Report } from "@/lib/types";
import { GenerateReportDialog } from "./GenerateReportDialog";

function fmtBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

export function ReportsPanel({ engagementId }: { engagementId: string }) {
  const { can } = useAuth();
  const canReport = can("reports:read");
  const query = useQuery({
    queryKey: ["reports", engagementId],
    queryFn: () => api.get<Report[]>(`/engagements/${engagementId}/reports`),
    enabled: canReport,
  });

  if (!canReport) return null;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Deliverables"
        title="Reports"
        actions={<GenerateReportDialog engagementId={engagementId} reports={query.data ?? []} />}
      />
      {query.isPending ? (
        <TableSkeleton rows={3} cols={5} />
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : query.data && query.data.length > 0 ? (
        <Table className="@max-3xl:[&_tr>*:nth-child(3)]:hidden @max-2xl:[&_tr>*:nth-child(4)]:hidden @max-xl:[&_tr>*:nth-child(5)]:hidden @max-lg:[&_tr>*:nth-child(2)]:hidden" framed={false}>
          <Thead>
            <Tr>
              <Th>Report</Th>
              <Th>Format</Th>
              <Th>Language</Th>
              <Th>Findings</Th>
              <Th>Generated</Th>
              <Th className="text-right">File</Th>
            </Tr>
          </Thead>
          <Tbody>
            {query.data.map((r) => (
              <Tr key={r.id}>
                <Td>
                  <div className="text-fg">{REPORT_KIND[r.kind].label}</div>
                  {r.base_report_id && <div className="text-xs text-fg-subtle">vs a prior report</div>}
                </Td>
                <Td><Badge tone="outline" mono>{REPORT_FORMAT[r.format]}</Badge></Td>
                <Td className="text-fg-muted">{REPORT_LANG[r.lang]}</Td>
                <Td className="font-mono text-xs tabular-nums text-fg-muted">{r.finding_count}</Td>
                <Td className="text-xs text-fg-muted">
                  {relativeTime(r.created_at)}
                  <span className="text-fg-subtle"> · {r.generated_by_name}</span>
                </Td>
                <Td className="text-right">
                  <a
                    href={`/api/reports/${r.id}/download`}
                    download={r.filename}
                    className="inline-flex items-center gap-1.5 rounded-[var(--radius-sm)] border border-border px-2 py-1 text-xs text-fg hover:border-border-strong hover:bg-surface-hover"
                  >
                    <Download className="size-3" /> {fmtBytes(r.size)}
                  </a>
                </Td>
              </Tr>
            ))}
          </Tbody>
        </Table>
      ) : (
        <EmptyState
          icon={FileText}
          title="No reports yet"
          description="Generate an executive summary, a technical report, a tracker export, a delta or a closure letter — all from the stored findings."
        />
      )}
    </Panel>
  );
}
