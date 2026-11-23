import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, GitCompareArrows, Radar } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import {
  Badge,
  Button,
  Checkbox,
  EmptyState,
  ErrorState,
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
import { absoluteTime, dateTime, formatDuration } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS } from "@/lib/labels";
import type { Scan, ScanProfile, ScanRow, ScanStatus } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { useNow } from "@/lib/useNow";
import { useSort } from "@/lib/useSort";
import { scanStatusLabel } from "./queue";
import { ScanActions } from "./ScanActions";
import { ScanCompareDialog } from "./ScanCompareDialog";
import { ScanDetailDialog } from "./ScanDetailDialog";
import { ScanWhen } from "./ScanWhen";
import { scanDurationMs } from "./timing";

const PAGE_SIZE = 5;
// Approved and not finished — waiting in the queue counts: the row must turn live by itself.
const LIVE = new Set(["approved", "queued", "running"]);
// Runs that have a findings report to compare (a halted or stopped run keeps what it found).
const COMPARABLE = new Set(["completed", "killed", "cancelled"]);

type SortKey = "scan" | "status" | "findings" | "requests" | "when";

/** A line of the list: a scan on its own, or a pentest — its rounds, oldest
 *  first, listed as one run that opens to show each round. */
type Entry = { kind: "scan"; scan: ScanRow } | { kind: "pentest"; id: string; rounds: ScanRow[] };

/** The scans as the list shows them: a pentest's rounds gathered where its
 *  newest round stands. */
function entries(scans: ScanRow[]): Entry[] {
  const byPentest = new Map<string, ScanRow[]>();
  const out: Entry[] = [];
  for (const s of scans) {
    if (!s.pentest_id) {
      out.push({ kind: "scan", scan: s });
      continue;
    }
    let rounds = byPentest.get(s.pentest_id);
    if (!rounds) {
      rounds = [];
      byPentest.set(s.pentest_id, rounds);
      out.push({ kind: "pentest", id: s.pentest_id, rounds });
    }
    rounds.push(s);
  }
  for (const rounds of byPentest.values()) rounds.sort((a, b) => (a.round ?? 0) - (b.round ?? 0));
  return out;
}

/** What a pentest's line says of it, read off its rounds. */
function pentestSummary(rounds: ScanRow[]) {
  // A round still waiting, queued or running: there is at most one, and its
  // actions (approve, stop) are the pentest's.
  const open = rounds.find((r) => LIVE.has(r.status) || r.status === "awaiting_approval") ?? null;
  const ran = rounds.filter((r) => COMPARABLE.has(r.status));
  const newest = rounds[rounds.length - 1]!;
  // Its status: the open round's; otherwise "Completed" once a round ran to
  // the end — a round rejected after it is not the pentest's state.
  const shown = open ?? [...rounds].reverse().find((r) => r.status === "completed") ?? newest;
  const first = rounds[0]!;
  return {
    open,
    shown,
    // Each finding once, however many rounds reported it.
    findings: ran.length > 0 ? (first.pentest_findings ?? ran.reduce((n, r) => n + r.findings_total, 0)) : null,
    requests: rounds.filter((r) => !LIVE.has(r.status)).reduce((n, r) => n + r.requests_made, 0),
    blocked: rounds.reduce((n, r) => n + r.requests_blocked, 0),
    at: first.started_at ?? first.created_at,
  };
}

const ENTRY_SORT: Record<SortKey, (e: Entry) => string | number | null> = {
  scan: (e) =>
    e.kind === "pentest" ? "Pentest" : `${SCAN_PROFILE[e.scan.profile].label} ${SCAN_INTENSITY[e.scan.intensity].label}`,
  status: (e) => {
    const s = e.kind === "pentest" ? pentestSummary(e.rounds).shown : e.scan;
    return `${SCAN_STATUS[s.status].label} ${String(s.queue_position ?? 0).padStart(6, "0")}`;
  },
  findings: (e) =>
    e.kind === "pentest"
      ? pentestSummary(e.rounds).findings
      : e.scan.status === "completed"
        ? e.scan.findings_total
        : null,
  requests: (e) => (e.kind === "pentest" ? pentestSummary(e.rounds).requests : e.scan.requests_made),
  when: (e) =>
    Date.parse(e.kind === "pentest" ? pentestSummary(e.rounds).at : (e.scan.started_at ?? e.scan.created_at)),
};

/** One target's scan history, newest first. */
export function ScansPanel({ targetId }: { targetId: string }) {
  const [selected, setSelected] = useState<Scan | null>(null);
  const [status, setStatus] = useState<ScanStatus | "all">("all");
  const [profile, setProfile] = useState<ScanProfile | "all">("all");
  // Up to two scans ticked for comparison (ids, oldest tick first), and the open comparison.
  const [picked, setPicked] = useState<string[]>([]);
  const [comparing, setComparing] = useState<[ScanRow, ScanRow] | null>(null);
  // The pentests opened to show their rounds.
  const [opened, setOpened] = useState<Set<string>>(new Set());
  const toggleOpen = (id: string) =>
    setOpened((cur) => {
      const next = new Set(cur);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const qc = useQueryClient();
  const query = useQuery({
    // The newest page with the server's total (a scheduled target outgrows one
    // page); under the same key prefix the other "target scans" queries use.
    queryKey: ["target", targetId, "scans", "page"],
    queryFn: () => api.getPage<ScanRow>(`/targets/${targetId}/scans`),
    // Follow a run to its end; without this the row would say "Running" until a reload.
    refetchInterval: (q) => ((q.state.data?.items ?? []).some((s) => LIVE.has(s.status)) ? 1500 : false),
  });
  const all = useMemo(() => query.data?.items ?? [], [query.data]);
  const total = query.data?.total ?? all.length;
  // When the last live run ends, what it found belongs on this page straight away.
  const liveRuns = all.filter((s) => LIVE.has(s.status)).length;
  // A running scan's duration counts up; nothing ticks when none is running.
  const now = useNow(all.some((s) => s.status === "running"));
  const hadLive = useRef(false);
  useEffect(() => {
    if (hadLive.current && liveRuns === 0) {
      qc.invalidateQueries({ queryKey: ["target", targetId, "findings"] });
      // …and what it tested, on the coverage matrix.
      qc.invalidateQueries({ queryKey: ["methodology", targetId] });
      // …and, where it was a round of a pentest, what the next round can be.
      qc.invalidateQueries({ queryKey: ["pentests", targetId] });
      qc.invalidateQueries({ queryKey: ["audit", "target", targetId] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["project-targets"] });
    }
    hadLive.current = liveRuns > 0;
  }, [liveRuns, qc, targetId]);

  // Ticking a third scan replaces the one ticked first.
  const togglePick = (id: string) =>
    setPicked((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id].slice(-2)));
  const pickedScans = picked.map((id) => all.find((s) => s.id === id)).filter((s): s is ScanRow => !!s);
  // Offer only the statuses and profiles these scans actually have.
  const statuses = useMemo(() => [...new Set(all.map((s) => s.status))], [all]);
  const profiles = useMemo(() => [...new Set(all.map((s) => s.profile))], [all]);
  const filtered = useMemo(
    () =>
      all.filter(
        (s) => (status === "all" || s.status === status) && (profile === "all" || s.profile === profile),
      ),
    [all, status, profile],
  );
  const lines = useMemo(() => entries(filtered), [filtered]);
  const { sort, toggle, sorted } = useSort(lines, ENTRY_SORT, { key: "when", dir: "desc" });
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
            <Badge
              tone="outline"
              mono
              title={total > all.length ? `The newest ${all.length} are listed here` : undefined}
            >
              {total > all.length && `newest ${all.length} of `}
              {total.toLocaleString()} {total === 1 ? "run" : "runs"}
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
          {/* Tick two runs in the list to see what each reported that the other did not. */}
          <div className="ml-auto flex items-center gap-1.5">
            {pickedScans.length > 0 && (
              <Button size="sm" variant="ghost" onClick={() => setPicked([])}>
                Clear
              </Button>
            )}
            <Button
              size="sm"
              disabled={pickedScans.length !== 2}
              title={pickedScans.length === 2 ? undefined : "Tick two scans in the list to compare them"}
              onClick={() => setComparing([pickedScans[0]!, pickedScans[1]!])}
            >
              <GitCompareArrows /> Compare{pickedScans.length > 0 ? ` · ${pickedScans.length} of 2` : ""}
            </Button>
          </div>
        </PanelToolbar>
        {filtered.length === 0 ? (
          <EmptyState icon={Radar} title="No scans match" description="Try a different filter." />
        ) : (
        <>
        <Table className="@max-3xl:[&_tr>*:nth-child(4)]:hidden @max-2xl:[&_tr>*:nth-child(5)]:hidden @max-xl:[&_tr>*:nth-child(3)]:hidden @max-sm:[&_tr>*:nth-child(2)]:hidden" framed={false}>
          <Thead>
            <Tr>
              <SortTh sortKey="scan" sort={sort} onSort={toggle}>Scan</SortTh>
              <SortTh sortKey="status" sort={sort} onSort={toggle}>Status</SortTh>
              <SortTh sortKey="findings" sort={sort} onSort={toggle}>Findings</SortTh>
              <SortTh sortKey="requests" sort={sort} onSort={toggle}>Requests</SortTh>
              <SortTh sortKey="when" sort={sort} onSort={toggle} className="text-right">When</SortTh>
              <Th className="text-right">Action</Th>
            </Tr>
          </Thead>
          <Tbody>
            {paging.pageItems.map((e) => {
              if (e.kind === "scan") {
                return (
                  <ScanLine
                    key={e.scan.id}
                    scan={e.scan}
                    now={now}
                    picked={picked.includes(e.scan.id)}
                    onPick={() => togglePick(e.scan.id)}
                    onOpen={() => setSelected(e.scan)}
                  />
                );
              }
              const isOpen = opened.has(e.id);
              return (
                <PentestLines
                  key={e.id}
                  rounds={e.rounds}
                  now={now}
                  open={isOpen}
                  onToggle={() => toggleOpen(e.id)}
                  picked={picked}
                  onPick={togglePick}
                  onOpenRound={setSelected}
                />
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
          description="Once this target is verified, ready and inside the window, run a scan."
        />
      )}
      <ScanDetailDialog scan={selected} open={!!selected} onOpenChange={(o) => !o && setSelected(null)} />
      <ScanCompareDialog scans={comparing} open={!!comparing} onOpenChange={(o) => !o && setComparing(null)} />
    </Panel>
  );
}

/** One scan's line — on its own, or as a round inside its pentest. */
function ScanLine({
  scan: s,
  now,
  picked,
  onPick,
  onOpen,
  round = false,
}: {
  scan: ScanRow;
  now: number;
  picked: boolean;
  onPick: () => void;
  onOpen: () => void;
  round?: boolean;
}) {
  const st = SCAN_STATUS[s.status];
  const name = round ? `Round ${s.round}` : SCAN_PROFILE[s.profile].label;
  return (
    <Tr className={round ? "cursor-pointer bg-bg-subtle" : "cursor-pointer"} onClick={onOpen}>
      <Td>
        <div className={round ? "flex items-start gap-2.5 pl-6" : "flex items-start gap-2.5"}>
          {/* The tick box lives in this cell so the column layout stays as it was. */}
          <Checkbox
            className="mt-0.5"
            checked={picked}
            disabled={!COMPARABLE.has(s.status)}
            title={
              COMPARABLE.has(s.status)
                ? "Select to compare with another scan"
                : "Only a scan that ran has findings to compare"
            }
            aria-label={`Select the ${round ? `round ${s.round}` : SCAN_PROFILE[s.profile].label} scan from ${dateTime(s.created_at)} to compare`}
            onClick={(e) => e.stopPropagation()}
            onCheckedChange={onPick}
          />
          <div>
            {/* A real button, so the scan's details open from the keyboard too. */}
            <button
              type="button"
              className="block text-left text-sm text-fg hover:underline"
              aria-label={`Open scan details: ${round ? `round ${s.round}, ` : ""}${SCAN_PROFILE[s.profile].label}, ${SCAN_INTENSITY[s.intensity].label}, ${scanStatusLabel(s)}, ${dateTime(s.created_at)}`}
              onClick={(e) => {
                e.stopPropagation();
                onOpen();
              }}
            >
              {name}
            </button>
            <div className="text-xs text-fg-subtle">
              {round && `${SCAN_PROFILE[s.profile].label} · `}
              {SCAN_INTENSITY[s.intensity].label}
              {s.schedule_id && " · scheduled"}
              {!round && s.round != null && ` · round ${s.round}`}
            </div>
            {/* The Status column folds in here when the table is narrow. */}
            <div className="mt-1 @sm:hidden">
              <StatusDot tone={st.tone} label={scanStatusLabel(s)} pulse={s.status === "running"} />
            </div>
          </div>
        </div>
      </Td>
      <Td>
        <StatusDot tone={st.tone} label={scanStatusLabel(s)} pulse={s.status === "running"} />
      </Td>
      <Td className="font-mono text-xs tabular-nums text-fg">
        {s.status === "completed" ? s.findings_total : "—"}
      </Td>
      <Td className="font-mono text-xs tabular-nums text-fg-muted">
        {/* The count is written when the run ends; until then 0 would read as "sent nothing". */}
        {LIVE.has(s.status) ? "—" : s.requests_made}
        {s.requests_blocked > 0 && <Badge tone="danger" className="ml-1.5">{s.requests_blocked} blocked</Badge>}
      </Td>
      <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">
        <ScanWhen scan={s} now={now} />
      </Td>
      <Td className="text-right">
        <div className="flex justify-end">
          <ScanActions scan={s} />
        </div>
      </Td>
    </Tr>
  );
}

/** A pentest as one line — its findings each counted once, its requests and
 *  time added up — which opens to list its rounds. */
function PentestLines({
  rounds,
  now,
  open,
  onToggle,
  picked,
  onPick,
  onOpenRound,
}: {
  rounds: ScanRow[];
  now: number;
  open: boolean;
  onToggle: () => void;
  picked: string[];
  onPick: (id: string) => void;
  onOpenRound: (s: ScanRow) => void;
}) {
  const p = pentestSummary(rounds);
  const st = SCAN_STATUS[p.shown.status];
  const label = scanStatusLabel(p.shown);
  const count = `${rounds.length} ${rounds.length === 1 ? "round" : "rounds"}`;
  const took = rounds.reduce((n, r) => n + (scanDurationMs(r, now) ?? 0), 0);
  const running = rounds.some((r) => r.status === "running");
  const first = rounds[0]!;
  const last = rounds[rounds.length - 1]!;
  const status = p.open && rounds.length > 1 ? `Round ${p.open.round}: ${label}` : label;
  return (
    <>
      <Tr className="cursor-pointer" onClick={onToggle}>
        <Td>
          <div className="flex items-start gap-2.5">
            <button
              type="button"
              className="mt-0.5 text-fg-subtle hover:text-fg"
              aria-expanded={open}
              aria-label={`${open ? "Hide" : "Show"} the ${count} of the pentest`}
              onClick={(e) => {
                e.stopPropagation();
                onToggle();
              }}
            >
              {open ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
            </button>
            <div>
              <div className="text-sm text-fg">Pentest</div>
              <div className="text-xs text-fg-subtle">{count}</div>
              <div className="mt-1 @sm:hidden">
                <StatusDot tone={st.tone} label={status} pulse={p.shown.status === "running"} />
              </div>
            </div>
          </div>
        </Td>
        <Td>
          <StatusDot tone={st.tone} label={status} pulse={p.shown.status === "running"} />
        </Td>
        <Td
          className="font-mono text-xs tabular-nums text-fg"
          title={p.findings !== null ? "Each finding counted once, however many rounds reported it" : undefined}
        >
          {p.findings ?? "—"}
        </Td>
        <Td className="font-mono text-xs tabular-nums text-fg-muted">
          {p.requests}
          {p.blocked > 0 && <Badge tone="danger" className="ml-1.5">{p.blocked} blocked</Badge>}
        </Td>
        <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">
          <div
            title={`Round 1 ${first.started_at ? `started ${absoluteTime(first.started_at)}` : `requested ${absoluteTime(first.created_at)}`}${
              rounds.length > 1 ? ` · round ${last.round} ${last.finished_at ? `finished ${absoluteTime(last.finished_at)}` : SCAN_STATUS[last.status].label.toLowerCase()}` : ""
            }`}
          >
            <div>{dateTime(p.at)}</div>
            <div className="text-2xs text-fg-subtle">
              {took > 0 ? `${running ? "running " : ""}${formatDuration(took)}` : "not started"}
            </div>
          </div>
        </Td>
        <Td className="text-right">
          <div className="flex justify-end">
            {p.open && <ScanActions scan={p.open} />}
          </div>
        </Td>
      </Tr>
      {open &&
        [...rounds].reverse().map((r) => (
          <ScanLine
            key={r.id}
            scan={r}
            now={now}
            round
            picked={picked.includes(r.id)}
            onPick={() => onPick(r.id)}
            onOpen={() => onOpenRound(r)}
          />
        ))}
    </>
  );
}
