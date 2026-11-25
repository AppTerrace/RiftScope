import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Radar } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  SearchInput,
  Segmented,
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
import { targetPath } from "@/lib/nav";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS } from "@/lib/labels";
import type { Scan, ScanRow } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { useNow } from "@/lib/useNow";
import { useSort } from "@/lib/useSort";
import { api } from "@/lib/api";
import { toast } from "@/lib/toast";
import { KillSwitch } from "./KillSwitch";
import { ScanMonitorPanel } from "./ScanMonitorPanel";
import { scanPollInterval, scanStatusLabel } from "./queue";
import { loadScanPages, SCAN_PAGE_SIZE } from "./scanPages";
import { ScanActions } from "./ScanActions";
import { ScanDetailDialog } from "./ScanDetailDialog";
import { ScanWhen } from "./ScanWhen";

const ACTIVE = new Set(["awaiting_approval", "approved", "queued", "running"]);
const FILTERS = ["all", "active", "awaiting_approval"] as const;
type Filter = (typeof FILTERS)[number];

type SortKey = "target" | "profile" | "status" | "findings" | "when";
const SORT: Record<SortKey, (s: ScanRow) => string | number | null> = {
  target: (s) => s.target_hostname,
  profile: (s) => `${SCAN_PROFILE[s.profile].label} ${SCAN_INTENSITY[s.intensity].label}`,
  // Queued scans sort in their order in line.
  status: (s) => `${SCAN_STATUS[s.status].label} ${String(s.queue_position ?? 0).padStart(6, "0")}`,
  findings: (s) => (s.status === "completed" ? s.findings_total : null),
  when: (s) => Date.parse(s.started_at ?? s.created_at),
};

export function ScansDashboardPage() {
  const [params, setParams] = useQueryState({ q: "", filter: "all" });
  const filter = oneOf<Filter>(params.filter, FILTERS, "all");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const [selected, setSelected] = useState<Scan | null>(null);
  // The list arrives newest first, a page at a time; older pages load on demand.
  const [pages, setPages] = useState(1);

  const query = useQuery({
    queryKey: ["scans", "pages", pages],
    queryFn: () => loadScanPages(pages),
    // Keep the rows on screen while a further page loads.
    placeholderData: keepPreviousData,
    // Poll so the dashboard shows live status while scans run. A plan that
    // only awaits approval is not running: it is read at the idle rate.
    refetchInterval: (q) => scanPollInterval(q.state.data?.items, { inFlight: 1500, idle: 8000 }),
  });

  const all = useMemo(() => query.data?.items ?? [], [query.data]);
  const total = query.data?.total ?? all.length;
  const more = Math.max(0, total - all.length);
  // Search first, so the tabs count what each would show.
  const searched = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return all;
    return all.filter((s) =>
      [s.target_hostname, SCAN_PROFILE[s.profile].label, SCAN_INTENSITY[s.intensity].label, SCAN_STATUS[s.status].label]
        .some((v) => v.toLowerCase().includes(q)),
    );
  }, [all, search]);

  const counts = useMemo(() => {
    const data = searched;
    return {
      all: data.length,
      active: data.filter((s) => ACTIVE.has(s.status)).length,
      awaiting_approval: data.filter((s) => s.status === "awaiting_approval").length,
    };
  }, [searched]);

  const rows = useMemo(
    () =>
      searched.filter((s) =>
        filter === "all" ? true : filter === "active" ? ACTIVE.has(s.status) : s.status === "awaiting_approval",
      ),
    [searched, filter],
  );
  // An alert names a scan by id: open it from the rows on screen, or fetch it.
  const openScan = (scanId: string) => {
    const row = all.find((s) => s.id === scanId);
    if (row) return setSelected(row);
    api
      .get<Scan>(`/scans/${scanId}`)
      .then(setSelected)
      .catch((e: Error) => toast("Couldn't open the scan", { tone: "error", description: e.message }));
  };
  const { sort, toggle, sorted } = useSort(rows, SORT, { key: "when", dir: "desc" });
  // A running scan's duration counts up; nothing ticks when none is running.
  const now = useNow(rows.some((s) => s.status === "running"));
  const paging = usePagination(sorted, 15);

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Scans"
        description="Every scan plans first and pauses for human approval before the engine runs."
        info="The kill switch halts all traffic at once."
        actions={<KillSwitch />}
      />
      <PageBody className="space-y-3">
        {/* Is scanning healthy right now: who runs the scans, what runs and waits. */}
        <ScanMonitorPanel onOpenScan={openScan} />
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-full sm:w-64">
            <SearchInput
              label="Search scans"
              placeholder="Search target, profile, status"
              value={search}
              onChange={(q) => {
                setSearch(q);
                paging.setPage(1);
              }}
            />
          </div>
          <Segmented<Filter>
            label="Filter scans"
            value={filter}
            onChange={(f) => {
              setParams({ filter: f });
              paging.setPage(1);
            }}
            options={[
              { value: "all", label: "All", count: counts.all },
              { value: "active", label: "In progress", count: counts.active },
              { value: "awaiting_approval", label: "Needs approval", count: counts.awaiting_approval },
            ]}
          />
        </div>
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
                  <SortTh sortKey="target" sort={sort} onSort={toggle}>Target</SortTh>
                  <SortTh sortKey="profile" sort={sort} onSort={toggle}>Profile</SortTh>
                  <SortTh sortKey="status" sort={sort} onSort={toggle}>Status</SortTh>
                  <SortTh sortKey="findings" sort={sort} onSort={toggle}>Findings</SortTh>
                  <SortTh sortKey="when" sort={sort} onSort={toggle}>When</SortTh>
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
                        {/* A real button, so the scan's details open from the keyboard too. */}
                        <button
                          type="button"
                          className="block text-left text-xs text-fg-subtle hover:text-fg hover:underline"
                          aria-label={`Open scan details: ${s.target_hostname}, ${SCAN_PROFILE[s.profile].label}, ${st.label}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelected(s);
                          }}
                        >
                          Scan details
                        </button>
                        {/* The Status column folds in here when the table is narrow. */}
                        <div className="mt-1 @sm:hidden">
                          <StatusDot tone={st.tone} label={scanStatusLabel(s)} pulse={s.status === "running"} />
                        </div>
                      </Td>
                      <Td>
                        <span className="text-sm text-fg">{SCAN_PROFILE[s.profile].label}</span>
                        <span className="ml-1.5 font-mono text-2xs text-fg-subtle">
                          {SCAN_INTENSITY[s.intensity].label}
                        </span>
                      </Td>
                      <Td>
                        <StatusDot tone={st.tone} label={scanStatusLabel(s)} pulse={s.status === "running"} />
                      </Td>
                      <Td className="font-mono text-xs tabular-nums text-fg">
                        {s.status === "completed" ? s.findings_total : live ? "…" : "—"}
                      </Td>
                      <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
                        <ScanWhen scan={s} now={now} />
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
          ) : all.length > 0 ? (
            <EmptyState
              title="No scans match"
              description={
                more > 0
                  ? "Try a different search or filter, or load older scans below."
                  : "Try a different search or filter."
              }
            />
          ) : (
            <EmptyState
              icon={Radar}
              title="No scans yet"
              description="Open a verified, ready target and plan a scan."
            />
          )}
          {/* Search, filters and counts cover what is loaded; say so and offer the rest. */}
          {more > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2">
              <span className="font-mono text-xs text-fg-muted tabular-nums">
                Newest {all.length.toLocaleString()} of {total.toLocaleString()} scans loaded
              </span>
              <Button size="sm" loading={query.isFetching && query.isPlaceholderData} onClick={() => setPages((p) => p + 1)}>
                Load {Math.min(SCAN_PAGE_SIZE, more).toLocaleString()} older
              </Button>
            </div>
          )}
        </Panel>
      </PageBody>
      <ScanDetailDialog scan={selected} open={!!selected} onOpenChange={(o) => !o && setSelected(null)} />
    </div>
  );
}
