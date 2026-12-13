import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, FlaskConical, Radar } from "lucide-react";
import { useCallback, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Button,
  EmptyState,
  ErrorState,
  InfoTip,
  Pagination,
  Panel,
  SearchInput,
  Segmented,
  SortTh,
  Table,
  TableSkeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { cn } from "@/lib/cn";
import { scanPath } from "@/lib/nav";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS } from "@/lib/labels";
import type { ScanRow, ScanStatus } from "@/lib/types";
import { usePagination, useStoredPageSize } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { useNow } from "@/lib/useNow";
import { useSort } from "@/lib/useSort";
import { partialResults } from "./coverage";
import { KillSwitch } from "./KillSwitch";
import { runWords, useLiveScans } from "./liveScans";
import { NewScanButton, NewScanFromAddress } from "./NewScan";
import { RowActions } from "./RowActions";
import { RunningNowPanel, type RunTarget } from "./RunningNowPanel";
import { RunStatusChip } from "./RunStatus";
import { IN_FLIGHT, scanStatusLabel } from "./queue";
import { loadScanPages, SCAN_PAGE_SIZE, type ScanKind } from "./scanPages";
import { rowClick } from "./scanRun";
import { groupScans, pentestSummary, roundCount, type PentestSummary } from "./scanGroups";
import { SchedulesList } from "./SchedulesList";
import { RoundsWhen, ScanWhen } from "./ScanWhen";
import { fetchTargets, TARGETS_KEY } from "./targets";

const VIEWS = ["scans", "pentests", "schedules"] as const;
type View = (typeof VIEWS)[number];

// The scans that stand alone. A run under way is in Running now, not here.
const SCAN_FILTERS = ["all", "awaiting_approval", "completed", "partial", "failed", "cancelled"] as const;
type ScanFilter = (typeof SCAN_FILTERS)[number];
const SCAN_FILTER_LABEL: Record<ScanFilter, string> = {
  all: "All",
  awaiting_approval: "Needs approval",
  completed: "Completed",
  partial: "Partial",
  failed: "Failed",
  cancelled: "Cancelled",
};

// Pentests: each by its open round, or else by how its rounds came out.
const PENTEST_FILTERS = ["all", "active", "awaiting_approval", "completed", "partial", "unfinished"] as const;
type PentestFilter = (typeof PENTEST_FILTERS)[number];
const PENTEST_FILTER_LABEL: Record<PentestFilter, string> = {
  all: "All",
  active: "In progress",
  awaiting_approval: "Needs approval",
  completed: "Completed",
  partial: "Partial",
  unfinished: "Didn't finish",
};

/** Rows per page on offer; the choice is remembered in this browser. */
const PAGE_SIZES = [10, 25, 50] as const;

/** A run that ran to its end. */
const completed = (s: ScanRow) => s.status === "completed" && !partialResults(s);
/** A run that did not finish: it failed, the kill switch halted it, or the gate refused it. */
const failed = (s: ScanRow) => ["failed", "killed", "blocked"].includes(s.status);

const SCAN_SHOWN: Record<ScanFilter, (s: ScanRow) => boolean> = {
  all: () => true,
  awaiting_approval: (s) => s.status === "awaiting_approval",
  completed,
  partial: partialResults,
  failed,
  cancelled: (s) => s.status === "cancelled",
};

const PENTEST_SHOWN: Record<PentestFilter, (p: PentestSummary) => boolean> = {
  all: () => true,
  active: (p) => !!p.open && IN_FLIGHT.has(p.open.status),
  awaiting_approval: (p) => p.open?.status === "awaiting_approval",
  completed: (p) => !p.open && p.shown.status === "completed" && !p.partial,
  partial: (p) => p.partial,
  unfinished: (p) => !p.open && p.shown.status !== "completed",
};

/** "2 running · 1 queued · 3 waiting for approval": how scanning stands, from
 *  the runs under way. */
function statusLine(live: readonly ScanRow[], approvals: boolean): string {
  const running = live.filter((s) => s.status === "running").length;
  const queued = live.filter((s) => s.status === "queued" || s.status === "approved").length;
  const waiting = live.filter((s) => s.status === "awaiting_approval").length;
  const parts = [
    running > 0 ? `${running.toLocaleString()} running` : queued > 0 ? "" : "Nothing running",
    queued > 0 ? `${queued.toLocaleString()} queued` : "",
    approvals && waiting > 0 ? `${waiting.toLocaleString()} waiting for approval` : "",
  ];
  return parts.filter(Boolean).join(" · ");
}

/** One kind of run, the newest first, a page of the server's at a time; older
 *  pages load on demand. Read now and then: what runs is followed live above. */
function useRunList(kind: ScanKind) {
  const [pages, setPages] = useState(1);
  const query = useQuery({
    queryKey: ["scans", "list", kind, pages],
    queryFn: () => loadScanPages(pages, SCAN_PAGE_SIZE, kind),
    // Keep the rows on screen while a further page loads.
    placeholderData: keepPreviousData,
    refetchInterval: (q) => ((q.state.data?.items ?? []).some((s) => IN_FLIGHT.has(s.status)) ? 5000 : 15_000),
  });
  const items = query.data?.items ?? [];
  const total = query.data?.total ?? items.length;
  return { query, items, total, more: Math.max(0, total - items.length), loadOlder: () => setPages((p) => p + 1) };
}

/** Whether a run, by what a person searches for: its target, project, who
 *  asked, what kind of scan, how it stands. */
function matcher(search: string, targetOf: (s: ScanRow) => RunTarget) {
  const q = search.trim().toLowerCase();
  if (!q) return () => true;
  return (s: ScanRow) =>
    [
      targetOf(s).name,
      targetOf(s).project,
      s.target_hostname,
      s.requested_by_name ?? "",
      SCAN_PROFILE[s.profile].label,
      SCAN_INTENSITY[s.intensity].label,
      SCAN_STATUS[s.status].label,
    ].some((v) => v.toLowerCase().includes(q));
}

export function ScansDashboardPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  // Approving and stopping are for those who run scans; the rest read.
  const operator = can("scans:run");
  const [params, setParams] = useQueryState({ q: "", filter: "all", view: "scans" });
  const view = oneOf<View>(params.view, VIEWS, "scans");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));

  const live = useLiveScans();
  const scans = useRunList("scan");
  const pentests = useRunList("pentest");
  // The targets' names and projects: a scan row carries its host name only.
  const targets = useQuery({ queryKey: TARGETS_KEY, queryFn: fetchTargets });
  const named = useMemo(
    () => new Map((targets.data ?? []).map((t) => [t.id, { name: t.label || t.hostname, project: t.project_name }])),
    [targets.data],
  );
  const targetOf = useCallback(
    (s: ScanRow): RunTarget => named.get(s.target_id) ?? { name: s.target_hostname, project: "" },
    [named],
  );
  const pentestCount = useMemo(() => groupScans(pentests.items).length, [pentests.items]);
  const liveRows = live.data ?? [];
  // The Scans tab counts what its list holds: a scan under way is in Running now instead.
  const scanCount = Math.max(
    0,
    scans.total - liveRows.filter((s) => !s.pentest_id && IN_FLIGHT.has(s.status)).length,
  );

  return (
    <Tabs value={view} onValueChange={(v) => setParams({ view: v, filter: "all" })}>
      <div className="border-b border-border bg-surface px-4 pt-5 sm:px-6">
        <div className="flex flex-col gap-3 pb-3 sm:flex-row sm:items-end sm:justify-between sm:gap-6">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-semibold tracking-[-0.015em] text-fg">Scans</h1>
              <InfoTip label="About Scans" side="bottom" align="start">
                <p>Every scan is planned first and waits for a person&apos;s approval before anything is sent.</p>
                <p>A pentest is a chain of scans, its rounds: each later round is designed from what the earlier ones found.</p>
                <p>A schedule repeats a scan once it is approved; each run goes through the queue and the gate.</p>
                <p>The kill switch halts all traffic at once.</p>
              </InfoTip>
            </div>
            <p className="mt-1 text-sm text-fg-muted">{live.data ? statusLine(liveRows, operator) : " "}</p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <KillSwitch />
            <NewScanButton size="sm" />
          </div>
        </div>
        <TabsList aria-label="Scans, pentests and schedules">
          <TabsTrigger value="scans" count={scans.query.data && live.data ? scanCount : undefined}>
            Scans
          </TabsTrigger>
          <TabsTrigger value="pentests" count={pentests.query.data ? pentestCount : undefined}>
            Pentests
          </TabsTrigger>
          <TabsTrigger value="schedules">Schedules</TabsTrigger>
        </TabsList>
      </div>
      {view !== "schedules" && (
        <PageBody className="pb-0 sm:pb-0">
          {/* What runs now, whichever list is open: scans and pentests' rounds alike. */}
          <RunningNowPanel live={liveRows} targetOf={targetOf} onOpenScan={(id) => navigate(scanPath(id))} />
        </PageBody>
      )}
      <TabsContent value="scans">
        <PageBody className="space-y-3">
          <ScansList
            list={scans}
            targetOf={targetOf}
            search={search}
            onSearch={setSearch}
            filter={oneOf<ScanFilter>(params.filter, SCAN_FILTERS.filter((f) => operator || f !== "awaiting_approval"), "all")}
            onFilter={(f) => setParams({ filter: f })}
            operator={operator}
          />
        </PageBody>
      </TabsContent>
      <TabsContent value="pentests">
        <PageBody className="space-y-3">
          <PentestsList
            list={pentests}
            targetOf={targetOf}
            search={search}
            onSearch={setSearch}
            filter={oneOf<PentestFilter>(
              params.filter,
              PENTEST_FILTERS.filter((f) => operator || f !== "awaiting_approval"),
              "all",
            )}
            onFilter={(f) => setParams({ filter: f })}
            operator={operator}
          />
        </PageBody>
      </TabsContent>
      <TabsContent value="schedules">
        <PageBody>
          <SchedulesList />
        </PageBody>
      </TabsContent>
      <NewScanFromAddress />
    </Tabs>
  );
}

type RunList = ReturnType<typeof useRunList>;

/** Search and filters over a list, with each filter's count. */
function ListTools<F extends string>({
  what,
  search,
  onSearch,
  filter,
  onFilter,
  options,
}: {
  /** What the list holds, for the names of its search and filters: "scans". */
  what: string;
  search: string;
  onSearch: (q: string) => void;
  filter: F;
  onFilter: (f: F) => void;
  options: { value: F; label: string; count: number }[];
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <div className="w-full sm:w-64">
        <SearchInput
          label={`Search ${what}`}
          placeholder="Search target, project, person"
          value={search}
          onChange={onSearch}
        />
      </div>
      <Segmented<F> label={`Filter ${what}`} value={filter} onChange={onFilter} options={options} />
    </div>
  );
}

/** Where a list stands against what the server has: the newest it loaded,
 *  and the way to load older ones. Search, filters and counts cover what is
 *  loaded; this says so. */
function LoadOlder({ list, noun }: { list: RunList; noun: string }) {
  if (list.more <= 0) return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2">
      <span className="font-mono text-xs text-fg-muted tabular-nums">
        Newest {list.items.length.toLocaleString()} of {list.total.toLocaleString()} {noun} loaded
      </span>
      <Button
        size="sm"
        loading={list.query.isFetching && list.query.isPlaceholderData}
        onClick={list.loadOlder}
      >
        Load {Math.min(SCAN_PAGE_SIZE, list.more).toLocaleString()} older
      </Button>
    </div>
  );
}

/** The table's frame: loading, an error, nothing to show, or the rows and
 *  their pager. */
function ListFrame({
  list,
  noun,
  empty,
  children,
}: {
  list: RunList;
  /** What the server's pages hold, for "Newest 200 of 450 scans loaded". */
  noun: string;
  empty: ReactNode | null;
  children: ReactNode;
}) {
  return (
    <Panel className="overflow-hidden">
      {list.query.isPending ? (
        <TableSkeleton rows={5} cols={6} />
      ) : list.query.isError ? (
        <ErrorState message={(list.query.error as Error).message} onRetry={() => void list.query.refetch()} />
      ) : (
        <>
          {empty ?? children}
          <LoadOlder list={list} noun={noun} />
        </>
      )}
    </Panel>
  );
}

/* ── The scans that stand alone ─────────────────────────────────────────── */

type ScanSortKey = "target" | "scan" | "status" | "findings" | "asked" | "when";

function ScansList({
  list,
  targetOf,
  search,
  onSearch,
  filter,
  onFilter,
  operator,
}: {
  list: RunList;
  targetOf: (s: ScanRow) => RunTarget;
  search: string;
  onSearch: (q: string) => void;
  filter: ScanFilter;
  onFilter: (f: ScanFilter) => void;
  operator: boolean;
}) {
  // What runs or waits in line is in Running now; the plans waiting for a decision stay here.
  const rows = useMemo(() => list.items.filter((s) => !IN_FLIGHT.has(s.status)), [list.items]);
  const searched = useMemo(() => rows.filter(matcher(search, targetOf)), [rows, search, targetOf]);
  const lines = useMemo(() => searched.filter(SCAN_SHOWN[filter]), [searched, filter]);
  const sortBy: Record<ScanSortKey, (s: ScanRow) => string | number | null> = {
    target: (s) => targetOf(s).name.toLowerCase(),
    scan: (s) => `${SCAN_PROFILE[s.profile].label} ${SCAN_INTENSITY[s.intensity].label}`,
    status: (s) => partialResults(s) ? "Partial" : SCAN_STATUS[s.status].label,
    findings: (s) => (s.status === "completed" ? s.findings_total : null),
    asked: (s) => s.requested_by_name?.toLowerCase() ?? "",
    when: (s) => Date.parse(s.started_at ?? s.created_at),
  };
  const { sort, toggle, sorted } = useSort(lines, sortBy, { key: "when", dir: "desc" });
  const [size, setSize] = useStoredPageSize("rs.scans.pageSize", PAGE_SIZES, 25);
  const paging = usePagination(sorted, size);
  // Its lines have ended or wait for a decision: nothing here counts up.
  const now = useNow(false);
  const options = SCAN_FILTERS.filter((f) => operator || f !== "awaiting_approval").map((f) => ({
    value: f,
    label: SCAN_FILTER_LABEL[f],
    count: searched.filter(SCAN_SHOWN[f]).length,
  }));
  const empty =
    lines.length > 0 ? null : rows.length > 0 ? (
      <EmptyState
        title="No scans match"
        description={list.more > 0 ? "Try a different search or filter, or load older scans below." : "Try a different search or filter."}
      />
    ) : (
      <EmptyState
        icon={Radar}
        title={list.items.length > 0 ? "Every scan is under way" : "No scans yet"}
        description={
          list.items.length > 0
            ? "They are in Running now above; they are listed here once they end."
            : operator
              ? "Start one with New scan."
              : "Scans of your projects show here."
        }
      />
    );
  return (
    <>
      <ListTools
        what="scans"
        search={search}
        onSearch={(q) => {
          onSearch(q);
          paging.setPage(1);
        }}
        filter={filter}
        onFilter={(f) => {
          onFilter(f);
          paging.setPage(1);
        }}
        options={options}
      />
      <ListFrame list={list} noun="scans" empty={empty}>
        <Table
          className="@max-3xl:[&_tr>*:nth-child(5)]:hidden @max-3xl:[&_tr>*:nth-child(6)]:hidden @max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-sm:[&_tr>*:nth-child(3)]:hidden"
          framed={false}
        >
          <Thead>
            <Tr>
              <SortTh sortKey="target" sort={sort} onSort={toggle}>
                Target
              </SortTh>
              <SortTh sortKey="scan" sort={sort} onSort={toggle}>
                Scan
              </SortTh>
              <SortTh sortKey="status" sort={sort} onSort={toggle}>
                Status
              </SortTh>
              <SortTh sortKey="findings" sort={sort} onSort={toggle}>
                Findings
              </SortTh>
              <SortTh sortKey="asked" sort={sort} onSort={toggle}>
                Asked by
              </SortTh>
              <SortTh sortKey="when" sort={sort} onSort={toggle}>
                Started
              </SortTh>
              {operator && <Th className="text-right">Action</Th>}
            </Tr>
          </Thead>
          <Tbody>
            {paging.pageItems.map((s) => (
              <ScanLine key={s.id} scan={s} target={targetOf(s)} now={now} operator={operator} />
            ))}
          </Tbody>
        </Table>
        <Pagination
          {...paging}
          pageSizeOptions={PAGE_SIZES}
          onPageSizeChange={(n) => {
            setSize(n);
            paging.setPage(1);
          }}
          numbered
          noun={paging.total === 1 ? "scan" : "scans"}
        />
      </ListFrame>
    </>
  );
}

/* ── Pentests ───────────────────────────────────────────────────────────── */

type PentestLine = { id: string; rounds: ScanRow[]; summary: PentestSummary };
type PentestSortKey = "target" | "rounds" | "status" | "findings" | "asked" | "when";

function PentestsList({
  list,
  targetOf,
  search,
  onSearch,
  filter,
  onFilter,
  operator,
}: {
  list: RunList;
  targetOf: (s: ScanRow) => RunTarget;
  search: string;
  onSearch: (q: string) => void;
  filter: PentestFilter;
  onFilter: (f: PentestFilter) => void;
  operator: boolean;
}) {
  const all = useMemo<PentestLine[]>(
    () =>
      groupScans(list.items).flatMap((e) =>
        e.kind === "pentest" ? [{ id: e.id, rounds: e.rounds, summary: pentestSummary(e.rounds) }] : [],
      ),
    [list.items],
  );
  const searched = useMemo(() => {
    const matches = matcher(search, targetOf);
    const q = search.trim().toLowerCase();
    return all.filter((p) => !q || "pentest".includes(q) || p.rounds.some(matches));
  }, [all, search, targetOf]);
  const lines = useMemo(() => searched.filter((p) => PENTEST_SHOWN[filter](p.summary)), [searched, filter]);
  const sortBy: Record<PentestSortKey, (p: PentestLine) => string | number | null> = {
    target: (p) => targetOf(p.rounds[0]!).name.toLowerCase(),
    rounds: (p) => p.rounds.length,
    status: (p) => p.summary.partial ? "Partial" : SCAN_STATUS[p.summary.shown.status].label,
    findings: (p) => p.summary.findings,
    asked: (p) => p.rounds[0]!.requested_by_name?.toLowerCase() ?? "",
    when: (p) => Date.parse(p.summary.at),
  };
  const { sort, toggle, sorted } = useSort(lines, sortBy, { key: "when", dir: "desc" });
  const [size, setSize] = useStoredPageSize("rs.scans.pageSize", PAGE_SIZES, 25);
  const paging = usePagination(sorted, size);
  // The pentests opened to show their rounds.
  const [opened, setOpened] = useState<Set<string>>(new Set());
  const toggleOpen = (id: string) =>
    setOpened((cur) => {
      const next = new Set(cur);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const now = useNow(list.items.some((s) => s.status === "running"));
  const options = PENTEST_FILTERS.filter((f) => operator || f !== "awaiting_approval").map((f) => ({
    value: f,
    label: PENTEST_FILTER_LABEL[f],
    count: searched.filter((p) => PENTEST_SHOWN[f](p.summary)).length,
  }));
  const empty =
    lines.length > 0 ? null : all.length > 0 ? (
      <EmptyState
        title="No pentests match"
        description={list.more > 0 ? "Try a different search or filter, or load older rounds below." : "Try a different search or filter."}
      />
    ) : (
      <EmptyState
        icon={FlaskConical}
        title="No pentests yet"
        description="A pentest is planned from a target's page, a round at a time."
      />
    );
  return (
    <>
      <ListTools
        what="pentests"
        search={search}
        onSearch={(q) => {
          onSearch(q);
          paging.setPage(1);
        }}
        filter={filter}
        onFilter={(f) => {
          onFilter(f);
          paging.setPage(1);
        }}
        options={options}
      />
      <ListFrame list={list} noun="rounds" empty={empty}>
        <Table
          className="@max-3xl:[&_tr>*:nth-child(5)]:hidden @max-3xl:[&_tr>*:nth-child(6)]:hidden @max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-sm:[&_tr>*:nth-child(3)]:hidden"
          framed={false}
        >
          <Thead>
            <Tr>
              <SortTh sortKey="target" sort={sort} onSort={toggle}>
                Target
              </SortTh>
              <SortTh sortKey="rounds" sort={sort} onSort={toggle}>
                Rounds
              </SortTh>
              <SortTh sortKey="status" sort={sort} onSort={toggle}>
                Status
              </SortTh>
              <SortTh sortKey="findings" sort={sort} onSort={toggle}>
                Findings
              </SortTh>
              <SortTh sortKey="asked" sort={sort} onSort={toggle}>
                Asked by
              </SortTh>
              <SortTh sortKey="when" sort={sort} onSort={toggle}>
                Started
              </SortTh>
              {operator && <Th className="text-right">Action</Th>}
            </Tr>
          </Thead>
          <Tbody>
            {paging.pageItems.map((p) => (
              <PentestLines
                key={p.id}
                rounds={p.rounds}
                target={targetOf(p.rounds[0]!)}
                now={now}
                open={opened.has(p.id)}
                onToggle={() => toggleOpen(p.id)}
                operator={operator}
              />
            ))}
          </Tbody>
        </Table>
        <Pagination
          {...paging}
          pageSizeOptions={PAGE_SIZES}
          onPageSizeChange={(n) => {
            setSize(n);
            paging.setPage(1);
          }}
          numbered
          noun={paging.total === 1 ? "pentest" : "pentests"}
        />
      </ListFrame>
    </>
  );
}

/* ── The lines ──────────────────────────────────────────────────────────── */

/** The target's name over its project; the name opens the line's scan on
 *  its page (the whole line does too). */
function TargetCell({ target, to, label }: { target: RunTarget; to?: string; label?: string }) {
  return (
    <div className="min-w-0">
      {to ? (
        <Link
          to={to}
          aria-label={label}
          className="block max-w-full truncate text-sm text-fg hover:underline"
          onClick={(e) => e.stopPropagation()}
        >
          {target.name}
        </Link>
      ) : (
        <div className="truncate text-sm text-fg">{target.name}</div>
      )}
      {target.project && <div className="truncate text-xs text-fg-subtle">{target.project}</div>}
    </div>
  );
}

/** Use the same evidence for the row label and the list filters. */
function ScanStatus({ scan: s }: { scan: ScanRow }) {
  return <RunStatusChip status={s.status} label={runWords(s)} partial={partialResults(s)} />;
}

/** One scan's line: the target and its project, the scan, how it stands,
 *  who asked. The line opens the scan's page. */
function ScanLine({
  scan: s,
  target,
  operator,
  now,
  round = false,
}: {
  scan: ScanRow;
  target: RunTarget;
  operator: boolean;
  now: number;
  /** A round inside its pentest's lines: named by its number, indented. */
  round?: boolean;
}) {
  const navigate = useNavigate();
  const pending = IN_FLIGHT.has(s.status) || s.status === "awaiting_approval";
  const kind = `${SCAN_PROFILE[s.profile].label} · ${SCAN_INTENSITY[s.intensity].label}`;
  const label = `Open the scan: ${round ? `round ${s.round}, ` : ""}${target.name}, ${SCAN_PROFILE[s.profile].label}, ${partialResults(s) ? "Partial" : scanStatusLabel(s)}`;
  return (
    <Tr className={round ? "cursor-pointer bg-bg-subtle" : "cursor-pointer"} onClick={rowClick(() => navigate(scanPath(s.id)))}>
      <Td className="max-w-[18rem]">
        <div className={round ? "pl-6" : undefined}>
          {round ? (
            <Link
              to={scanPath(s.id)}
              aria-label={label}
              className="block text-sm text-fg hover:underline"
              onClick={(e) => e.stopPropagation()}
            >
              Round {s.round}
            </Link>
          ) : (
            <TargetCell target={target} to={scanPath(s.id)} label={label} />
          )}
          {/* The Scan and Status columns fold in here when the table is narrow. */}
          <div className="text-xs text-fg-subtle @2xl:hidden">{kind}</div>
          <div className="mt-1 @sm:hidden">
            <ScanStatus scan={s} />
          </div>
        </div>
      </Td>
      <Td>
        <span className="text-sm text-fg">{SCAN_PROFILE[s.profile].label}</span>
        <span className="ml-1.5 font-mono text-2xs text-fg-subtle">{SCAN_INTENSITY[s.intensity].label}</span>
        {s.schedule_id && <span className="ml-1.5 text-2xs text-fg-subtle">scheduled</span>}
      </Td>
      <Td>
        <ScanStatus scan={s} />
      </Td>
      <Td className="font-mono text-xs tabular-nums text-fg">
        {s.status === "completed" ? s.findings_total.toLocaleString() : pending ? "…" : "—"}
      </Td>
      <Td className="max-w-[10rem] truncate text-xs text-fg-muted">{s.requested_by_name || "—"}</Td>
      <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
        <ScanWhen scan={s} now={now} />
      </Td>
      {operator && (
        <Td className="text-right">
          <div className="flex justify-end">
            <RowActions scan={s} target={{ name: target.name }} />
          </div>
        </Td>
      )}
    </Tr>
  );
}

// A round's square: ink for one that ran, the accent for the one at work, a
// hue where one did not end well, an outline for one that waits or was turned down.
const ROUND_SQUARE: Partial<Record<ScanStatus, string>> = {
  completed: "bg-fg-muted",
  running: "bg-accent-line animate-[rs-pulse_1.6s_ease-in-out_infinite]",
  queued: "border border-border-strong",
  approved: "border border-border-strong",
  awaiting_approval: "border border-sev-medium bg-[color-mix(in_srgb,var(--sev-medium)_12%,var(--surface))]",
  failed: "bg-danger",
  killed: "bg-danger",
  blocked: "bg-danger",
  cancelled: "border border-dashed border-border-strong",
  rejected: "border border-dashed border-border-strong",
};

/** A pentest's rounds as squares, one each in order, then how many. */
function RoundSquares({ rounds }: { rounds: readonly ScanRow[] }) {
  return (
    <div className="flex items-center gap-2">
      <span aria-hidden className="flex gap-[3px]">
        {rounds.map((r) => (
          <span
            key={r.id}
            title={`Round ${r.round}: ${partialResults(r) ? "Partial" : SCAN_STATUS[r.status].label}`}
            className={cn("size-2.5 shrink-0 rounded-[2px]", ROUND_SQUARE[r.status] ?? "bg-surface-active")}
          />
        ))}
      </span>
      <span className="text-xs whitespace-nowrap text-fg-muted">{roundCount(rounds.length)}</span>
    </div>
  );
}

/** What a pentest's line says of how it stands: its open round's status,
 *  named by the round ("Round 2 running · 7/26"), or how its rounds came out. */
function pentestWords(p: PentestSummary, rounds: number): string {
  if (!p.open) return SCAN_STATUS[p.shown.status].label;
  const words = runWords(p.open);
  const lower = words.charAt(0).toLowerCase() + words.slice(1);
  return rounds > 1 || p.open.round ? `Round ${p.open.round ?? rounds} ${lower}` : words;
}

/** A pentest's rounds as one line — its findings each counted once, its time
 *  added up, the round that waits and its action — which opens to list
 *  each round. */
function PentestLines({
  rounds,
  target,
  now,
  open,
  onToggle,
  operator,
}: {
  rounds: ScanRow[];
  target: RunTarget;
  now: number;
  open: boolean;
  onToggle: () => void;
  operator: boolean;
}) {
  const p = pentestSummary(rounds);
  const words = pentestWords(p, rounds.length);
  const status = <RunStatusChip status={p.open?.status ?? p.shown.status} label={words} partial={p.partial} />;
  const count = roundCount(rounds.length);
  return (
    <>
      <Tr className="cursor-pointer" onClick={onToggle}>
        <Td className="max-w-[18rem]">
          <div className="flex items-start gap-2">
            <button
              type="button"
              className="mt-0.5 text-fg-subtle hover:text-fg"
              aria-expanded={open}
              aria-label={`${open ? "Hide" : "Show"} the ${count} of the pentest on ${target.name}`}
              onClick={(e) => {
                e.stopPropagation();
                onToggle();
              }}
            >
              {open ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
            </button>
            <div className="min-w-0">
              <TargetCell target={target} />
              <div className="text-xs text-fg-subtle @2xl:hidden">Pentest · {count}</div>
              <div className="mt-1 @sm:hidden">{status}</div>
            </div>
          </div>
        </Td>
        <Td>
          <RoundSquares rounds={rounds} />
        </Td>
        <Td>{status}</Td>
        <Td
          className="font-mono text-xs tabular-nums text-fg"
          title={p.findings !== null ? "Each finding counted once, however many rounds reported it" : undefined}
        >
          {p.findings?.toLocaleString() ?? (p.open ? "…" : "—")}
        </Td>
        <Td className="max-w-[10rem] truncate text-xs text-fg-muted">{rounds[0]!.requested_by_name || "—"}</Td>
        <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
          <RoundsWhen rounds={rounds} now={now} />
        </Td>
        {operator && (
          <Td className="text-right">
            <div className="flex justify-end">{p.open && <RowActions scan={p.open} target={{ name: target.name }} />}</div>
          </Td>
        )}
      </Tr>
      {open &&
        [...rounds]
          .reverse()
          .map((r) => <ScanLine key={r.id} scan={r} target={target} now={now} round operator={operator} />)}
    </>
  );
}
