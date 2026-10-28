import { useQuery } from "@tanstack/react-query";
import { Radar } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  Segmented,
  StatusDot,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { targetPath } from "@/lib/nav";
import { api } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS } from "@/lib/labels";
import type { Scan, ScanRow } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { KillSwitch } from "./KillSwitch";
import { ScanActions } from "./ScanActions";
import { ScanDetailDialog } from "./ScanDetailDialog";

const ACTIVE = new Set(["awaiting_approval", "approved", "running"]);
type Filter = "all" | "active" | "awaiting_approval";

export function ScansDashboardPage() {
  const [filter, setFilter] = useState<Filter>("all");
  const [selected, setSelected] = useState<Scan | null>(null);

  const query = useQuery({
    queryKey: ["scans"],
    queryFn: () => api.get<ScanRow[]>("/scans"),
    // Poll so the dashboard shows live status while scans run.
    refetchInterval: (q) =>
      (q.state.data ?? []).some((s) => ACTIVE.has(s.status)) ? 1500 : 8000,
  });

  const counts = useMemo(() => {
    const data = query.data ?? [];
    return {
      all: data.length,
      active: data.filter((s) => ACTIVE.has(s.status)).length,
      awaiting_approval: data.filter((s) => s.status === "awaiting_approval").length,
    };
  }, [query.data]);

  const rows = (query.data ?? []).filter((s) =>
    filter === "all" ? true : filter === "active" ? ACTIVE.has(s.status) : s.status === "awaiting_approval",
  );
  const paging = usePagination(rows, 15);

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Scans"
        description="Every scan plans first and pauses for human approval before the engine runs. The kill switch halts all traffic at once."
        actions={<KillSwitch />}
      />
      <PageBody className="space-y-3">
        <Segmented<Filter>
          label="Filter scans"
          value={filter}
          onChange={(f) => {
            setFilter(f);
            paging.setPage(1);
          }}
          options={[
            { value: "all", label: "All", count: counts.all },
            { value: "active", label: "In progress", count: counts.active },
            { value: "awaiting_approval", label: "Needs approval", count: counts.awaiting_approval },
          ]}
        />
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={5} cols={6} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : rows.length > 0 ? (
            <>
            <Table className="@max-3xl:[&_tr>*:nth-child(5)]:hidden @max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-sm:[&_tr>*:nth-child(3)]:hidden" framed={false}>
              <Thead>
                <Tr>
                  <Th>Target</Th>
                  <Th>Profile</Th>
                  <Th>Status</Th>
                  <Th>Findings</Th>
                  <Th>Requested</Th>
                  <Th className="text-right">Action</Th>
                </Tr>
              </Thead>
              <Tbody>
                {paging.pageItems.map((s) => {
                  const st = SCAN_STATUS[s.status];
                  const live = ACTIVE.has(s.status);
                  return (
                    <Tr key={s.id} className="cursor-pointer" onClick={() => setSelected(s)}>
                      <Td>
                        <Link
                          to={targetPath(s.project_id, s.target_id)}
                          className="font-mono text-xs text-fg hover:underline"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {s.target_hostname}
                        </Link>
                        {/* The Status column folds in here when the table is narrow. */}
                        <div className="mt-1 @sm:hidden">
                          <StatusDot tone={st.tone} label={st.label} pulse={s.status === "running"} />
                        </div>
                      </Td>
                      <Td>
                        <span className="text-sm text-fg">{SCAN_PROFILE[s.profile].label}</span>
                        <span className="ml-1.5 font-mono text-2xs text-fg-subtle">
                          {SCAN_INTENSITY[s.intensity].label}
                        </span>
                      </Td>
                      <Td>
                        <StatusDot tone={st.tone} label={st.label} pulse={s.status === "running"} />
                      </Td>
                      <Td className="font-mono text-xs tabular-nums text-fg">
                        {s.status === "completed" ? s.findings_total : live ? "…" : "—"}
                      </Td>
                      <Td className="font-mono text-xs text-fg-muted tabular-nums">
                        {relativeTime(s.created_at)}
                      </Td>
                      <Td className="text-right">
                        <div className="flex justify-end">
                          <ScanActions scan={s} />
                          {s.status === "blocked" && <Badge tone="danger">gate</Badge>}
                        </div>
                      </Td>
                    </Tr>
                  );
                })}
              </Tbody>
            </Table>
            <Pagination {...paging} />
            </>
          ) : query.data && query.data.length > 0 ? (
            <EmptyState title="No scans match" description="Try a different filter." />
          ) : (
            <EmptyState
              icon={Radar}
              title="No scans yet"
              description="Open a verified, ready target and plan a scan."
            />
          )}
        </Panel>
      </PageBody>
      <ScanDetailDialog scan={selected} open={!!selected} onOpenChange={(o) => !o && setSelected(null)} />
    </div>
  );
}
