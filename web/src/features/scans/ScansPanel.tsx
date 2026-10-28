import { useQuery } from "@tanstack/react-query";
import { Radar, Search } from "lucide-react";
import { useMemo, useState } from "react";

import {
  Badge,
  EmptyState,
  ErrorState,
  Input,
  Pagination,
  Panel,
  PanelHeader,
  PanelToolbar,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SortTh,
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
import type { Scan, ScanProfile, ScanRow, ScanStatus } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { useSort } from "@/lib/useSort";
import { ScanActions } from "./ScanActions";
import { ScanDetailDialog } from "./ScanDetailDialog";

const PAGE_SIZE = 5;

type SortKey = "target" | "status" | "findings" | "requests" | "when";

const SORT: Record<SortKey, (s: ScanRow) => string | number | null> = {
  target: (s) => s.target_hostname,
  status: (s) => SCAN_STATUS[s.status].label,
  findings: (s) => (s.status === "completed" ? s.findings_total : null),
  requests: (s) => s.requests_made,
  when: (s) => Date.parse(s.created_at),
};

export function ScansPanel({ engagementId }: { engagementId: string }) {
  const [selected, setSelected] = useState<Scan | null>(null);
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState<ScanStatus | "all">("all");
  const [profile, setProfile] = useState<ScanProfile | "all">("all");
  const query = useQuery({
    queryKey: ["engagement-scans", engagementId],
    queryFn: () => api.get<ScanRow[]>(`/engagements/${engagementId}/scans`),
  });

  const all = useMemo(() => query.data ?? [], [query.data]);
  // Offer only the statuses and profiles these scans actually have.
  const statuses = useMemo(() => [...new Set(all.map((s) => s.status))], [all]);
  const profiles = useMemo(() => [...new Set(all.map((s) => s.profile))], [all]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all.filter(
      (s) =>
        (status === "all" || s.status === status) &&
        (profile === "all" || s.profile === profile) &&
        (!q || s.target_hostname.toLowerCase().includes(q)),
    );
  }, [all, search, status, profile]);
  const { sort, toggle, sorted } = useSort(filtered, SORT, { key: "when", dir: "desc" });
  const paging = usePagination(sorted, PAGE_SIZE);
  // A new filter starts from the first page.
  const filter = <T,>(set: (v: T) => void) => (v: T) => {
    set(v);
    paging.setPage(1);
  };

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Engine"
        title="Scans"
        actions={
          all.length > 0 ? (
            <Badge tone="outline" mono>
              {all.length} {all.length === 1 ? "run" : "runs"}
            </Badge>
          ) : undefined
        }
      />
      {query.isPending ? (
        <TableSkeleton rows={3} cols={6} />
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : all.length > 0 ? (
        <>
        <PanelToolbar>
          <div className="min-w-40 flex-1">
            <Input
              leading={<Search />}
              placeholder="Search target"
              aria-label="Search scans by target"
              value={search}
              onChange={(ev) => filter(setSearch)(ev.target.value)}
            />
          </div>
          <div className="w-36 shrink-0">
            <Select value={status} onValueChange={filter((v: string) => setStatus(v as ScanStatus | "all"))}>
              <SelectTrigger aria-label="Filter by status">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Any status</SelectItem>
                {statuses.map((s) => (
                  <SelectItem key={s} value={s}>{SCAN_STATUS[s].label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="w-32 shrink-0">
            <Select value={profile} onValueChange={filter((v: string) => setProfile(v as ScanProfile | "all"))}>
              <SelectTrigger aria-label="Filter by profile">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Any profile</SelectItem>
                {profiles.map((p) => (
                  <SelectItem key={p} value={p}>{SCAN_PROFILE[p].label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </PanelToolbar>
        {filtered.length === 0 ? (
          <EmptyState icon={Radar} title="No scans match" description="Try a different search or filter." />
        ) : (
        <>
        <Table className="@max-3xl:[&_tr>*:nth-child(4)]:hidden @max-2xl:[&_tr>*:nth-child(5)]:hidden @max-xl:[&_tr>*:nth-child(3)]:hidden @max-sm:[&_tr>*:nth-child(2)]:hidden" framed={false}>
          <Thead>
            <Tr>
              <SortTh sortKey="target" sort={sort} onSort={toggle}>Target</SortTh>
              <SortTh sortKey="status" sort={sort} onSort={toggle}>Status</SortTh>
              <SortTh sortKey="findings" sort={sort} onSort={toggle}>Findings</SortTh>
              <SortTh sortKey="requests" sort={sort} onSort={toggle}>Requests</SortTh>
              <SortTh sortKey="when" sort={sort} onSort={toggle} className="text-right">When</SortTh>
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
        )}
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
