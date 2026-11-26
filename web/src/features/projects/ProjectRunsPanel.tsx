import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Radar } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import {
  Badge,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  PanelHeader,
  PanelToolbar,
  SearchInput,
  Segmented,
  SortTh,
  StatusDot,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Thead,
  Tr,
} from "@/components/ui";
import { IN_FLIGHT, scanStatusLabel } from "@/features/scans/queue";
import { entryScan, groupScans, pentestSummary, roundCount, type ScanEntry } from "@/features/scans/scanGroups";
import { scanDurationMs, type Timed } from "@/features/scans/timing";
import { dayTime, formatDuration } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS } from "@/lib/labels";
import { scanPath, targetPath } from "@/lib/nav";
import type { ScanRow } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { usePagination } from "@/lib/usePagination";
import { useSort } from "@/lib/useSort";
import { projectScansQuery, projectTargetsQuery } from "./queries";

const PAGE_SIZE = 25;

type Filter = "all" | "active" | "awaiting_approval";

type SortKey = "target" | "scan" | "status" | "findings" | "when";

/** A line of the list, with the name of the target it ran on. */
type Line = ScanEntry & { name: string };

const SORT: Record<SortKey, (e: Line) => string | number | null> = {
  target: (e) => e.name.toLowerCase(),
  scan: (e) =>
    e.kind === "pentest" ? "Pentest" : `${SCAN_PROFILE[e.scan.profile].label} ${SCAN_INTENSITY[e.scan.intensity].label}`,
  status: (e) => SCAN_STATUS[entryScan(e).status].label,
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

/** Every run of the project, newest first: scans, and a pentest's rounds as
 *  one run that opens to show each round. A run opens its scan's page. */
export function ProjectRunsPanel({ projectId }: { projectId: string }) {
  // The project's page reads the same list, and follows a run to its end.
  const query = useQuery(projectScansQuery(projectId));
  const targets = useQuery(projectTargetsQuery(projectId));
  const names = useMemo(
    () => new Map((targets.data ?? []).map((t) => [t.id, t.label || t.hostname])),
    [targets.data],
  );
  const [filter, setFilter] = useState<Filter>("all");
  const [search, setSearch] = useState("");
  const [opened, setOpened] = useState<Set<string>>(new Set());
  const toggleOpen = (id: string) =>
    setOpened((cur) => {
      const next = new Set(cur);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const all = useMemo(() => query.data?.items ?? [], [query.data]);
  const total = query.data?.total ?? all.length;
  const now = useNow(all.some((s) => s.status === "running"));
  const entries = useMemo<Line[]>(
    () =>
      groupScans(all).map((e) => {
        const s = e.kind === "pentest" ? e.rounds[0]! : e.scan;
        return { ...e, name: names.get(s.target_id) ?? s.target_hostname };
      }),
    [all, names],
  );
  const searched = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((e) => [e.name, e.kind === "pentest" ? "pentest" : SCAN_PROFILE[e.scan.profile].label].some((v) => v.toLowerCase().includes(q)));
  }, [entries, search]);
  const counts = {
    all: searched.length,
    active: searched.filter((e) => shownBy(e, "active")).length,
    awaiting_approval: searched.filter((e) => shownBy(e, "awaiting_approval")).length,
  };
  const lines = useMemo(() => searched.filter((e) => shownBy(e, filter)), [searched, filter]);
  const { sort, toggle, sorted } = useSort(lines, SORT, { key: "when", dir: "desc" });
  const paging = usePagination(sorted, PAGE_SIZE);

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Engine"
        title="Runs"
        actions={
          all.length > 0 ? (
            <Badge
              tone="outline"
              mono
              title={total > all.length ? `The newest ${all.length.toLocaleString()} are listed here` : undefined}
            >
              {total > all.length && `newest ${all.length.toLocaleString()} of `}
              {total.toLocaleString()} {total === 1 ? "scan" : "scans"}
            </Badge>
          ) : undefined
        }
      />
      {all.length > 0 && (
        <PanelToolbar>
          <div className="w-full sm:w-56">
            <SearchInput
              label="Search runs"
              placeholder="Search target or profile"
              value={search}
              onChange={(q) => {
                setSearch(q);
                paging.setPage(1);
              }}
            />
          </div>
          <Segmented<Filter>
            label="Filter runs"
            value={filter}
            onChange={(f) => {
              setFilter(f);
              paging.setPage(1);
            }}
            options={[
              { value: "all", label: "All", count: counts.all },
              { value: "active", label: "Queued or running", count: counts.active },
              { value: "awaiting_approval", label: "Awaiting approval", count: counts.awaiting_approval },
            ]}
          />
        </PanelToolbar>
      )}
      {query.isPending ? (
        <TableSkeleton rows={5} cols={5} />
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : lines.length > 0 ? (
        <>
          <Table
            aria-label="Runs"
            // Spelled out, not computed: Tailwind only generates classes it can read in the source.
            // Narrower, in this order: When, Scan, Findings (each then said under the target).
            className="@max-3xl:[&_tr>*:nth-child(5)]:hidden @max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden"
            framed={false}
          >
            <Thead>
              <Tr>
                <SortTh sortKey="target" sort={sort} onSort={toggle}>Target</SortTh>
                <SortTh sortKey="scan" sort={sort} onSort={toggle}>Scan</SortTh>
                <SortTh sortKey="status" sort={sort} onSort={toggle}>Status</SortTh>
                <SortTh sortKey="findings" sort={sort} onSort={toggle}>Findings</SortTh>
                <SortTh sortKey="when" sort={sort} onSort={toggle}>When</SortTh>
              </Tr>
            </Thead>
            <Tbody>
              {paging.pageItems.map((e) =>
                e.kind === "scan" ? (
                  <RunLine key={e.scan.id} scan={e.scan} name={e.name} projectId={projectId} now={now} />
                ) : (
                  <PentestLines
                    key={e.id}
                    rounds={e.rounds}
                    name={e.name}
                    projectId={projectId}
                    now={now}
                    open={opened.has(e.id)}
                    onToggle={() => toggleOpen(e.id)}
                  />
                ),
              )}
            </Tbody>
          </Table>
          <Pagination {...paging} />
        </>
      ) : all.length > 0 ? (
        <EmptyState title="No runs match" description="Try a different search or filter." />
      ) : (
        <EmptyState icon={Radar} title="No runs yet" description="Scans of the project's targets are listed here." />
      )}
    </Panel>
  );
}

/** When a run started (or was asked for) and how long it took, in the one
 *  date format of the project's pages; a run in progress counts up. */
function When({ at, took, running, started }: { at: string; took: number | null; running: boolean; started: boolean }) {
  return (
    <div>
      <div>{dayTime(at)}</div>
      <div className="text-2xs text-fg-subtle">
        {!started ? "not started" : took !== null ? `${running ? "running " : ""}${formatDuration(took)}` : null}
      </div>
    </div>
  );
}

function ScanTime({ scan, now }: { scan: Timed; now: number }) {
  return (
    <When
      at={scan.started_at ?? scan.created_at}
      took={scanDurationMs(scan, now)}
      running={scan.status === "running" && !scan.finished_at}
      started={!!scan.started_at}
    />
  );
}

/** A pentest's rounds between them: when the first began, their time added up. */
function RoundsTime({ rounds, now }: { rounds: readonly Timed[]; now: number }) {
  const first = rounds[0]!;
  const took = rounds.reduce((n, r) => n + (scanDurationMs(r, now) ?? 0), 0);
  return (
    <When
      at={first.started_at ?? first.created_at}
      took={took > 0 ? took : null}
      running={rounds.some((r) => r.status === "running")}
      started={took > 0}
    />
  );
}

/** The target's name, a link to its page. */
function TargetLink({ scan: s, name, projectId }: { scan: ScanRow; name: string; projectId: string }) {
  return (
    <Link
      to={targetPath(projectId, s.target_id)}
      onClick={(ev) => ev.stopPropagation()}
      className="block max-w-full truncate text-sm text-fg hover:underline"
    >
      {name}
    </Link>
  );
}

/** One scan: the target, the scan, how it stands. The line opens the scan's page. */
function RunLine({
  scan: s,
  name,
  projectId,
  now,
  round = false,
}: {
  scan: ScanRow;
  name: string;
  projectId: string;
  now: number;
  /** A round inside its pentest's lines: named by its number, indented. */
  round?: boolean;
}) {
  const navigate = useNavigate();
  const st = SCAN_STATUS[s.status];
  const pending = IN_FLIGHT.has(s.status) || s.status === "awaiting_approval";
  const kind = `${SCAN_PROFILE[s.profile].label} · ${SCAN_INTENSITY[s.intensity].label}`;
  return (
    <Tr className={round ? "cursor-pointer bg-bg-subtle" : "cursor-pointer"} onClick={() => navigate(scanPath(s.id))}>
      <Td className="max-w-[18rem]">
        <div className={round ? "pl-6" : undefined}>
          {round ? (
            <Link
              to={scanPath(s.id)}
              onClick={(ev) => ev.stopPropagation()}
              className="text-sm text-fg hover:underline"
            >
              Round {s.round}
            </Link>
          ) : (
            <TargetLink scan={s} name={name} projectId={projectId} />
          )}
          {!round && s.target_hostname !== name && (
            <div className="truncate font-mono text-xs text-fg-subtle">{s.target_hostname}</div>
          )}
          {/* The Scan column folds in here when the table is narrow. */}
          <div className="text-xs text-fg-subtle @2xl:hidden">{kind}</div>
        </div>
      </Td>
      <Td>
        <Link
          to={scanPath(s.id)}
          onClick={(ev) => ev.stopPropagation()}
          className="text-sm text-fg hover:underline"
          aria-label={`Open the scan: ${round ? `round ${s.round}, ` : ""}${name}, ${SCAN_PROFILE[s.profile].label}, ${scanStatusLabel(s)}`}
        >
          {SCAN_PROFILE[s.profile].label}
        </Link>
        <span className="ml-1.5 font-mono text-2xs text-fg-subtle">{SCAN_INTENSITY[s.intensity].label}</span>
        {s.schedule_id && <span className="ml-1.5 text-2xs text-fg-subtle">scheduled</span>}
      </Td>
      <Td>
        <StatusDot tone={st.tone} label={scanStatusLabel(s)} pulse={s.status === "running"} />
      </Td>
      <Td className="font-mono text-xs text-fg tabular-nums">
        {s.status === "completed" ? s.findings_total.toLocaleString() : pending ? "…" : "—"}
      </Td>
      <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
        <ScanTime scan={s} now={now} />
      </Td>
    </Tr>
  );
}

/** A pentest's rounds as one line, which opens to list each round. */
function PentestLines({
  rounds,
  name,
  projectId,
  now,
  open,
  onToggle,
}: {
  rounds: ScanRow[];
  name: string;
  projectId: string;
  now: number;
  open: boolean;
  onToggle: () => void;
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
              aria-label={`${open ? "Hide" : "Show"} the ${count} of the pentest on ${name}`}
              onClick={(ev) => {
                ev.stopPropagation();
                onToggle();
              }}
            >
              {open ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
            </button>
            <div className="min-w-0">
              <TargetLink scan={rounds[0]!} name={name} projectId={projectId} />
              <div className="text-xs text-fg-subtle @2xl:hidden">Pentest · {count}</div>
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
          className="font-mono text-xs text-fg tabular-nums"
          title={p.findings !== null ? "Each finding counted once, however many rounds reported it" : undefined}
        >
          {p.findings?.toLocaleString() ?? (p.open ? "…" : "—")}
        </Td>
        <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
          <RoundsTime rounds={rounds} now={now} />
        </Td>
      </Tr>
      {open &&
        [...rounds]
          .reverse()
          .map((r) => <RunLine key={r.id} scan={r} name={name} projectId={projectId} now={now} round />)}
    </>
  );
}
