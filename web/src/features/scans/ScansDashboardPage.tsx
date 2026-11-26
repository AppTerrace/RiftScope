import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Radar } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  InfoTip,
  Pagination,
  Panel,
  SearchInput,
  Segmented,
  SortTh,
  StatusDot,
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
import { scanPath } from "@/lib/nav";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS } from "@/lib/labels";
import type { ScanRow } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { useNow } from "@/lib/useNow";
import { useSort } from "@/lib/useSort";
import { KillSwitch } from "./KillSwitch";
import { NewScanButton, NewScanFromAddress } from "./NewScan";
import { RowActions } from "./RowActions";
import { ScanMonitorPanel } from "./ScanMonitorPanel";
import { IN_FLIGHT, scanPollInterval, scanStatusLabel } from "./queue";
import { loadScanPages, SCAN_PAGE_SIZE } from "./scanPages";
import { rowClick } from "./scanRun";
import { entryScan, groupScans, pentestSummary, roundCount, type ScanEntry } from "./scanGroups";
import { SchedulesList } from "./SchedulesList";
import { RoundsWhen, ScanWhen } from "./ScanWhen";
import { fetchTargets, TARGETS_KEY } from "./targets";

// "active" is the URL's word for it (old links keep working): queued or running.
const FILTERS = ["all", "active", "awaiting_approval", "completed", "failed", "partial"] as const;
type Filter = (typeof FILTERS)[number];
const VIEWS = ["scans", "schedules"] as const;
type View = (typeof VIEWS)[number];

/** A target as a line names it: its name, the project it belongs to, and
 *  its host name where it has no name. */
interface Named {
  name: string;
  project: string;
}

/** A line of the list, with the target it names. */
type Line = ScanEntry & { target: Named };

type SortKey = "target" | "scan" | "status" | "findings" | "asked" | "when";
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
  asked: (e) => (e.kind === "pentest" ? e.rounds[0]! : e.scan).requested_by_name?.toLowerCase() ?? "",
  when: (e) =>
    Date.parse(e.kind === "pentest" ? pentestSummary(e.rounds).at : (e.scan.started_at ?? e.scan.created_at)),
};

/** A run that ran to its end. */
const completed = (s: ScanRow) => s.status === "completed" && !s.partial_reason;
/** A run that did not finish: it failed, the kill switch halted it, or the gate refused it. */
const failed = (s: ScanRow) => ["failed", "killed", "blocked"].includes(s.status);
/** A run that ended with part of its plan undone (a budget, a time limit). */
const partial = (s: ScanRow) => s.status === "completed" && !!s.partial_reason;

/** Whether a line is in what a filter shows: a pentest by its open round,
 *  or — for how runs ended — by the round its line shows. */
function shownBy(e: ScanEntry, filter: Filter): boolean {
  if (filter === "all") return true;
  if (filter === "active" || filter === "awaiting_approval") {
    const s = e.kind === "pentest" ? pentestSummary(e.rounds).open : e.scan;
    if (!s) return false;
    return filter === "active" ? IN_FLIGHT.has(s.status) : s.status === "awaiting_approval";
  }
  const s = entryScan(e);
  return filter === "completed" ? completed(s) : filter === "failed" ? failed(s) : partial(s);
}

/** "Nothing running · 3 waiting for approval": how scanning stands, from the
 *  runs on the list. */
function statusLine(scans: readonly ScanRow[], approvals: boolean): string {
  const running = scans.filter((s) => s.status === "running").length;
  const queued = scans.filter((s) => s.status === "queued" || s.status === "approved").length;
  const waiting = scans.filter((s) => s.status === "awaiting_approval").length;
  const parts = [
    running > 0 ? `${running.toLocaleString()} running` : queued > 0 ? "" : "Nothing running",
    queued > 0 ? `${queued.toLocaleString()} queued` : "",
    approvals && waiting > 0 ? `${waiting.toLocaleString()} waiting for approval` : "",
  ];
  return parts.filter(Boolean).join(" · ");
}

export function ScansDashboardPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  // Approving and stopping are for those who run scans; the rest read.
  const operator = can("scans:run");
  const [params, setParams] = useQueryState({ q: "", filter: "all", view: "scans" });
  const filters = FILTERS.filter((f) => operator || f !== "awaiting_approval");
  const filter = oneOf<Filter>(params.filter, filters, "all");
  const view = oneOf<View>(params.view, VIEWS, "scans");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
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
  // The targets' names and projects: a scan row carries its host name only.
  const targets = useQuery({ queryKey: TARGETS_KEY, queryFn: fetchTargets });
  const named = useMemo(
    () => new Map((targets.data ?? []).map((t) => [t.id, { name: t.label || t.hostname, project: t.project_name }])),
    [targets.data],
  );
  const targetOf = (s: ScanRow): Named => named.get(s.target_id) ?? { name: s.target_hostname, project: "" };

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
        named.get(s.target_id)?.name ?? "",
        named.get(s.target_id)?.project ?? "",
        s.target_hostname,
        s.requested_by_name ?? "",
        SCAN_PROFILE[s.profile].label,
        SCAN_INTENSITY[s.intensity].label,
        SCAN_STATUS[s.status].label,
      ].some((v) => v.toLowerCase().includes(q));
    return entries.filter((e) =>
      e.kind === "pentest" ? "pentest".includes(q) || e.rounds.some(matches) : matches(e.scan),
    );
  }, [entries, named, search]);

  // Each filter counts the lines it would show, as the monitor above counts runs:
  // "Queued or running" is what its Running and Queue cells add up to.
  const counts = useMemo(
    () => Object.fromEntries(FILTERS.map((f) => [f, searched.filter((e) => shownBy(e, f)).length])) as Record<Filter, number>,
    [searched],
  );
  const lines = useMemo<Line[]>(
    () =>
      searched
        .filter((e) => shownBy(e, filter))
        .map((e) => ({ ...e, target: targetOf(e.kind === "pentest" ? e.rounds[0]! : e.scan) })),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [searched, filter, named],
  );
  const { sort, toggle, sorted } = useSort(lines, SORT, { key: "when", dir: "desc" });
  // A running scan's duration counts up; nothing ticks when none is running.
  const now = useNow(all.some((s) => s.status === "running"));
  const paging = usePagination(sorted, 15);
  const labels: Record<Filter, string> = {
    all: "All",
    active: "Queued or running",
    awaiting_approval: "Needs approval",
    completed: "Completed",
    failed: "Failed",
    partial: "Partial",
  };

  return (
    <Tabs value={view} onValueChange={(v) => setParams({ view: v })}>
      <div className="border-b border-border bg-surface px-4 pt-5 sm:px-6">
        <div className="flex flex-col gap-3 pb-3 sm:flex-row sm:items-end sm:justify-between sm:gap-6">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-semibold tracking-[-0.015em] text-fg">Scans</h1>
              <InfoTip label="About Scans" side="bottom" align="start">
                <p>Every scan is planned first and waits for a person&apos;s approval before anything is sent.</p>
                <p>A schedule repeats a scan once it is approved; each run goes through the queue and the gate.</p>
                <p>The kill switch halts all traffic at once.</p>
              </InfoTip>
            </div>
            <p className="mt-1 text-sm text-fg-muted">{query.data ? statusLine(all, operator) : " "}</p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <KillSwitch />
            <NewScanButton size="sm" />
          </div>
        </div>
        <TabsList aria-label="Scans and schedules">
          <TabsTrigger value="scans">Scans</TabsTrigger>
          <TabsTrigger value="schedules">Schedules</TabsTrigger>
        </TabsList>
      </div>
      <TabsContent value="scans">
        <PageBody className="space-y-3">
          {/* Is scanning healthy right now: who runs the scans, what runs and waits. */}
          <ScanMonitorPanel onOpenScan={(id) => navigate(scanPath(id))} />
          <div className="flex flex-wrap items-center gap-2">
            <div className="w-full sm:w-64">
              <SearchInput
                label="Search scans"
                placeholder="Search target, project, person, status"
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
              options={filters.map((f) => ({ value: f, label: labels[f], count: counts[f] }))}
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
                        When
                      </SortTh>
                      {operator && <Th className="text-right">Action</Th>}
                    </Tr>
                  </Thead>
                  <Tbody>
                    {paging.pageItems.map((e) =>
                      e.kind === "scan" ? (
                        <ScanLine key={e.scan.id} scan={e.scan} target={e.target} now={now} operator={operator} />
                      ) : (
                        <PentestLines
                          key={e.id}
                          rounds={e.rounds}
                          target={e.target}
                          now={now}
                          open={opened.has(e.id)}
                          onToggle={() => toggleOpen(e.id)}
                          operator={operator}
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
                description={operator ? "Start one with New scan." : "Scans of your projects show here."}
              />
            )}
            {/* Search, filters and counts cover what is loaded; say so and offer the rest. */}
            {more > 0 && (
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2">
                <span className="font-mono text-xs text-fg-muted tabular-nums">
                  Newest {all.length.toLocaleString()} of {total.toLocaleString()} scans loaded
                </span>
                <Button
                  size="sm"
                  loading={query.isFetching && query.isPlaceholderData}
                  onClick={() => setPages((p) => p + 1)}
                >
                  Load {Math.min(SCAN_PAGE_SIZE, more).toLocaleString()} older
                </Button>
              </div>
            )}
          </Panel>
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

/** The target's name over its project; the name opens the line's scan on
 *  its page (the whole line does too). */
function TargetCell({ target, to, label }: { target: Named; to?: string; label?: string }) {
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

/** One scan's line: the target and its project, the scan, how it stands,
 *  who asked. The line opens the scan's page. */
function ScanLine({
  scan: s,
  target,
  now,
  operator,
  round = false,
}: {
  scan: ScanRow;
  target: Named;
  now: number;
  operator: boolean;
  /** A round inside its pentest's lines: named by its number, indented. */
  round?: boolean;
}) {
  const navigate = useNavigate();
  const st = SCAN_STATUS[s.status];
  const pending = IN_FLIGHT.has(s.status) || s.status === "awaiting_approval";
  const kind = `${SCAN_PROFILE[s.profile].label} · ${SCAN_INTENSITY[s.intensity].label}`;
  const label = `Open the scan: ${round ? `round ${s.round}, ` : ""}${target.name}, ${SCAN_PROFILE[s.profile].label}, ${scanStatusLabel(s)}`;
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
        {s.status === "completed" && s.partial_reason && (
          <Badge tone="outline" className="ml-1.5" title="This run did not finish its plan">
            partial
          </Badge>
        )}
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
  target: Named;
  now: number;
  open: boolean;
  onToggle: () => void;
  operator: boolean;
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
