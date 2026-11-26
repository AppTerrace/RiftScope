import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Radar } from "lucide-react";
import { useMemo, useState } from "react";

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
import { NewScanButton } from "./NewScan";
import { ScanMonitorPanel } from "./ScanMonitorPanel";
import { IN_FLIGHT, scanPollInterval, scanStatusLabel } from "./queue";
import { loadScanPages, SCAN_PAGE_SIZE } from "./scanPages";
import { ScanActions } from "./ScanActions";
import { ScanDetailDialog } from "./ScanDetailDialog";
import { entryScan, groupScans, pentestSummary, roundCount, type ScanEntry } from "./scanGroups";
import { RoundsWhen, ScanWhen } from "./ScanWhen";
import { fetchTargets, TARGETS_KEY } from "./targets";

// "active" is the URL's word for it (old links keep working): queued or running.
const FILTERS = ["all", "active", "awaiting_approval"] as const;
type Filter = (typeof FILTERS)[number];

/** A target as a line names it: its name, and its host name beside it. */
interface Named {
  name: string;
  host: string | null;
}

/** A line of the list, with the target it names. */
type Line = ScanEntry & { target: Named };

/** A scan's target by its name, where the targets have been read; by its
 *  host name until then (or where it is not among them). */
function targetOf(labels: ReadonlyMap<string, string>, s: ScanRow): Named {
  const label = labels.get(s.target_id);
  return label ? { name: label, host: s.target_hostname } : { name: s.target_hostname, host: null };
}

type SortKey = "target" | "scan" | "status" | "findings" | "when";
const SORT: Record<SortKey, (e: Line) => string | number | null> = {
  target: (e) => e.target.name.toLowerCase(),
  scan: (e) =>
    e.kind === "pentest" ? "Pentest" : `${SCAN_PROFILE[e.scan.profile].label} ${SCAN_INTENSITY[e.scan.intensity].label}`,
  // Queued scans sort in their order in line.
  status: (e) => {
    const s = entryScan(e);
    return `${SCAN_STATUS[s.status].label} ${String(s.queue_position ?? 0).padStart(6, "0")}`;
  },
  findings: (e) =>
    e.kind === "pentest"
      ? pentestSummary(e.rounds).findings
      : e.scan.status === "completed"
        ? e.scan.findings_total
        : null,
  when: (e) =>
    Date.parse(e.kind === "pentest" ? pentestSummary(e.rounds).at : (e.scan.started_at ?? e.scan.created_at)),
};

/** Whether a line is in what a filter shows: a pentest by its open round. */
function shownBy(e: ScanEntry, filter: Filter): boolean {
  if (filter === "all") return true;
  const s = e.kind === "pentest" ? pentestSummary(e.rounds).open : e.scan;
  if (!s) return false;
  return filter === "active" ? IN_FLIGHT.has(s.status) : s.status === "awaiting_approval";
}

export function ScansDashboardPage() {
  const [params, setParams] = useQueryState({ q: "", filter: "all" });
  const filter = oneOf<Filter>(params.filter, FILTERS, "all");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const [selected, setSelected] = useState<Scan | null>(null);
  // The list arrives newest first, a page at a time; older pages load on demand.
  const [pages, setPages] = useState(1);
  // The pentests opened to show their rounds.
  const [opened, setOpened] = useState<Set<string>>(new Set());
  const toggleOpen = (id: string) =>
    setOpened((cur) => {
      const next = new Set(cur);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const query = useQuery({
    queryKey: ["scans", "pages", pages],
    queryFn: () => loadScanPages(pages),
    // Keep the rows on screen while a further page loads.
    placeholderData: keepPreviousData,
    // Poll so the dashboard shows live status while scans run. A plan that
    // only awaits approval is not running: it is read at the idle rate.
    refetchInterval: (q) => scanPollInterval(q.state.data?.items, { inFlight: 1500, idle: 8000 }),
  });
  // The targets' names: a scan row carries its host name only.
  const targets = useQuery({ queryKey: TARGETS_KEY, queryFn: fetchTargets });
  const labels = useMemo(() => new Map((targets.data ?? []).map((t) => [t.id, t.label])), [targets.data]);

  const all = useMemo(() => query.data?.items ?? [], [query.data]);
  const total = query.data?.total ?? all.length;
  const more = Math.max(0, total - all.length);
  const entries = useMemo(() => groupScans(all), [all]);
  // Search first, so the tabs count what each would show.
  const searched = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return entries;
    const matches = (s: ScanRow) =>
      [
        labels.get(s.target_id) ?? "",
        s.target_hostname,
        SCAN_PROFILE[s.profile].label,
        SCAN_INTENSITY[s.intensity].label,
        SCAN_STATUS[s.status].label,
      ].some((v) => v.toLowerCase().includes(q));
    return entries.filter((e) =>
      e.kind === "pentest" ? "pentest".includes(q) || e.rounds.some(matches) : matches(e.scan),
    );
  }, [entries, labels, search]);

  // Each tab counts the lines it would show, as the monitor above counts runs:
  // "Queued or running" is what its Running and Queue cells add up to.
  const counts = useMemo(
    () => ({
      all: searched.length,
      active: searched.filter((e) => shownBy(e, "active")).length,
      awaiting_approval: searched.filter((e) => shownBy(e, "awaiting_approval")).length,
    }),
    [searched],
  );
  const lines = useMemo<Line[]>(
    () =>
      searched
        .filter((e) => shownBy(e, filter))
        .map((e) => ({ ...e, target: targetOf(labels, e.kind === "pentest" ? e.rounds[0]! : e.scan) })),
    [searched, filter, labels],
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
  const { sort, toggle, sorted } = useSort(lines, SORT, { key: "when", dir: "desc" });
  // A running scan's duration counts up; nothing ticks when none is running.
  const now = useNow(all.some((s) => s.status === "running"));
  const paging = usePagination(sorted, 15);
  const selectedTarget = selected
    ? {
        name: labels.get(selected.target_id) ?? (selected as Partial<ScanRow>).target_hostname ?? "",
        href: targetPath(selected.project_id, selected.target_id),
      }
    : undefined;

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Scans"
        description="Every scan plans first and pauses for human approval before the engine runs."
        info="The kill switch halts all traffic at once."
        actions={
          <>
            <KillSwitch />
            <NewScanButton size="sm" />
          </>
        }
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
              { value: "active", label: "Queued or running", count: counts.active },
              { value: "awaiting_approval", label: "Needs approval", count: counts.awaiting_approval },
            ]}
          />
        </div>
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={5} cols={6} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : lines.length > 0 ? (
            <>
              <Table
                className="@max-3xl:[&_tr>*:nth-child(5)]:hidden @max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-sm:[&_tr>*:nth-child(3)]:hidden"
                framed={false}
              >
                <Thead>
                  <Tr>
                    <SortTh sortKey="target" sort={sort} onSort={toggle}>Target</SortTh>
                    <SortTh sortKey="scan" sort={sort} onSort={toggle}>Scan</SortTh>
                    <SortTh sortKey="status" sort={sort} onSort={toggle}>Status</SortTh>
                    <SortTh sortKey="findings" sort={sort} onSort={toggle}>Findings</SortTh>
                    <SortTh sortKey="when" sort={sort} onSort={toggle}>When</SortTh>
                    <Th className="text-right">Action</Th>
                  </Tr>
                </Thead>
                <Tbody>
                  {paging.pageItems.map((e) =>
                    e.kind === "scan" ? (
                      <ScanLine
                        key={e.scan.id}
                        scan={e.scan}
                        target={e.target}
                        now={now}
                        onOpen={() => setSelected(e.scan)}
                      />
                    ) : (
                      <PentestLines
                        key={e.id}
                        rounds={e.rounds}
                        target={e.target}
                        now={now}
                        open={opened.has(e.id)}
                        onToggle={() => toggleOpen(e.id)}
                        onOpenRound={setSelected}
                      />
                    ),
                  )}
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
              description="Start one with New scan: pick a target that is ready to scan."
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
      <ScanDetailDialog
        scan={selected}
        open={!!selected}
        onOpenChange={(o) => !o && setSelected(null)}
        target={selectedTarget}
      />
    </div>
  );
}

/** The target's name over its host name; the name opens the line's scan
 *  (the whole line does too). */
function TargetCell({ target, children }: { target: Named; children?: React.ReactNode }) {
  return (
    <div className="min-w-0">
      {children ?? <div className="truncate text-sm text-fg">{target.name}</div>}
      {target.host && <div className="truncate font-mono text-xs text-fg-subtle">{target.host}</div>}
    </div>
  );
}

/** One scan's line: the target, the scan, how it stands. The line opens its details. */
function ScanLine({
  scan: s,
  target,
  now,
  onOpen,
  round = false,
}: {
  scan: ScanRow;
  target: Named;
  now: number;
  onOpen: () => void;
  /** A round inside its pentest's lines: named by its number, indented. */
  round?: boolean;
}) {
  const st = SCAN_STATUS[s.status];
  const pending = IN_FLIGHT.has(s.status) || s.status === "awaiting_approval";
  const kind = `${SCAN_PROFILE[s.profile].label} · ${SCAN_INTENSITY[s.intensity].label}`;
  // A real button, so the scan's details open from the keyboard too.
  const opener = (
    <button
      type="button"
      className="block max-w-full truncate text-left text-sm text-fg hover:underline"
      aria-label={`Open scan details: ${round ? `round ${s.round}, ` : ""}${target.name}, ${SCAN_PROFILE[s.profile].label}, ${scanStatusLabel(s)}`}
      onClick={(e) => {
        e.stopPropagation();
        onOpen();
      }}
    >
      {round ? `Round ${s.round}` : target.name}
    </button>
  );
  return (
    <Tr className={round ? "cursor-pointer bg-bg-subtle" : "cursor-pointer"} onClick={onOpen}>
      <Td className="max-w-[18rem]">
        <div className={round ? "pl-6" : undefined}>
          {round ? opener : <TargetCell target={target}>{opener}</TargetCell>}
          {/* The Scan and Status columns fold in here when the table is narrow. */}
          <div className="text-xs text-fg-subtle @2xl:hidden">{kind}</div>
          <div className="mt-1 @sm:hidden">
            <StatusDot tone={st.tone} label={scanStatusLabel(s)} pulse={s.status === "running"} />
          </div>
        </div>
      </Td>
      <Td>
        <span className="text-sm text-fg">{SCAN_PROFILE[s.profile].label}</span>
        <span className="ml-1.5 font-mono text-2xs text-fg-subtle">{SCAN_INTENSITY[s.intensity].label}</span>
        {s.schedule_id && <span className="ml-1.5 text-2xs text-fg-subtle">scheduled</span>}
      </Td>
      <Td>
        <StatusDot tone={st.tone} label={scanStatusLabel(s)} pulse={s.status === "running"} />
      </Td>
      <Td className="font-mono text-xs tabular-nums text-fg">
        {s.status === "completed" ? s.findings_total.toLocaleString() : pending ? "…" : "—"}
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
}

/** A pentest's rounds as one line — its findings each counted once, its time
 *  added up, the round that waits and its actions — which opens to list
 *  each round. */
function PentestLines({
  rounds,
  target,
  now,
  open,
  onToggle,
  onOpenRound,
}: {
  rounds: ScanRow[];
  target: Named;
  now: number;
  open: boolean;
  onToggle: () => void;
  onOpenRound: (s: ScanRow) => void;
}) {
  const p = pentestSummary(rounds);
  const st = SCAN_STATUS[p.shown.status];
  const label = scanStatusLabel(p.shown);
  const status = p.open && rounds.length > 1 ? `Round ${p.open.round}: ${label}` : label;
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
              <div className="mt-1 @sm:hidden">
                <StatusDot tone={st.tone} label={status} pulse={p.shown.status === "running"} />
              </div>
            </div>
          </div>
        </Td>
        <Td>
          <span className="text-sm text-fg">Pentest</span>
          <span className="ml-1.5 font-mono text-2xs text-fg-subtle">{count}</span>
        </Td>
        <Td>
          <StatusDot tone={st.tone} label={status} pulse={p.shown.status === "running"} />
        </Td>
        <Td
          className="font-mono text-xs tabular-nums text-fg"
          title={p.findings !== null ? "Each finding counted once, however many rounds reported it" : undefined}
        >
          {p.findings?.toLocaleString() ?? (p.open ? "…" : "—")}
        </Td>
        <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
          <RoundsWhen rounds={rounds} now={now} />
        </Td>
        <Td className="text-right">
          <div className="flex justify-end">{p.open && <ScanActions scan={p.open} />}</div>
        </Td>
      </Tr>
      {open &&
        [...rounds]
          .reverse()
          .map((r) => <ScanLine key={r.id} scan={r} target={target} now={now} round onOpen={() => onOpenRound(r)} />)}
    </>
  );
}
