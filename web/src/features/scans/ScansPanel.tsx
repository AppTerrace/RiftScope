import { useQuery } from "@tanstack/react-query";
import { Radar } from "lucide-react";
import { useState } from "react";

import {
  Badge,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  PanelHeader,
  StatusDot,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { api } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS } from "@/lib/labels";
import type { Scan, ScanRow } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { ScanActions } from "./ScanActions";
import { ScanDetailDialog } from "./ScanDetailDialog";

export function ScansPanel({ engagementId }: { engagementId: string }) {
  const [selected, setSelected] = useState<Scan | null>(null);
  const query = useQuery({
    queryKey: ["engagement-scans", engagementId],
    queryFn: () => api.get<ScanRow[]>(`/engagements/${engagementId}/scans`),
  });
  const paging = usePagination(query.data ?? [], 10);

  return (
    <Panel className="overflow-hidden">
      <PanelHeader eyebrow="Engine" title="Scans" />
      {query.isPending ? (
        <TableSkeleton rows={3} cols={6} />
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : query.data && query.data.length > 0 ? (
        <>
        <Table className="@max-3xl:[&_tr>*:nth-child(4)]:hidden @max-2xl:[&_tr>*:nth-child(5)]:hidden @max-xl:[&_tr>*:nth-child(3)]:hidden @max-sm:[&_tr>*:nth-child(2)]:hidden" framed={false}>
          <Thead>
            <Tr>
              <Th>Target</Th>
              <Th>Status</Th>
              <Th>Findings</Th>
              <Th>Requests</Th>
              <Th className="text-right">When</Th>
              <Th className="text-right">Action</Th>
            </Tr>
          </Thead>
          <Tbody>
            {paging.pageItems.map((s) => {
              const st = SCAN_STATUS[s.status];
              return (
                <Tr key={s.id} className="cursor-pointer" onClick={() => setSelected(s)}>
                  <Td>
                    <div className="font-mono text-xs text-fg">{s.target_hostname}</div>
                    <div className="text-xs text-fg-subtle">
                      {SCAN_PROFILE[s.profile].label} · {SCAN_INTENSITY[s.intensity].label}
                    </div>
                    {/* The Status column folds in here when the table is narrow. */}
                    <div className="mt-1 @sm:hidden">
                      <StatusDot tone={st.tone} label={st.label} pulse={s.status === "running"} />
                    </div>
                  </Td>
                  <Td>
                    <StatusDot tone={st.tone} label={st.label} pulse={s.status === "running"} />
                  </Td>
                  <Td className="font-mono text-xs tabular-nums text-fg">
                    {s.status === "completed" ? s.findings_total : "—"}
                  </Td>
                  <Td className="font-mono text-xs tabular-nums text-fg-muted">
                    {s.requests_made}
                    {s.requests_blocked > 0 && (
                      <Badge tone="danger" className="ml-1.5">{s.requests_blocked} blocked</Badge>
                    )}
                  </Td>
                  <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">
                    {relativeTime(s.created_at)}
                  </Td>
                  <Td className="text-right">
                    <div className="flex justify-end">
                      <ScanActions scan={s} />
                    </div>
                  </Td>
                </Tr>
              );
            })}
          </Tbody>
        </Table>
        <Pagination {...paging} />
        </>
      ) : (
        <EmptyState
          icon={Radar}
          title="No scans yet"
          description="Open a verified, ready target and run a scan."
        />
      )}
      <ScanDetailDialog scan={selected} open={!!selected} onOpenChange={(o) => !o && setSelected(null)} />
    </Panel>
  );
}
