import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ArrowLeftRight, ChevronLeft, ChevronRight, ChevronsLeft, Download } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import {
  Button,
  EmptyState,
  ErrorState,
  InfoTip,
  Input,
  Panel,
  PanelHeader,
  PanelToolbar,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityMeter,
  SortTh,
  Spinner,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { checkLabel } from "@/features/scans/planFacts";
import { api, type ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime, dayDate, splitDateTime } from "@/lib/format";
import { scanPath } from "@/lib/nav";
import type { Pentest } from "@/lib/types_ext";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import {
  BAND_LABEL,
  BANDS,
  CLEARED,
  filterParams,
  isFiltered,
  isId,
  logPath,
  OUTCOMES,
  PAGE_ROWS,
  PROOF_ROLE,
  REQUEST_DEFAULTS,
  runName,
  shownAddress,
  statusTone,
  statusWords,
  type Band,
  type Outcome,
  type RequestLogPage,
  type RequestRow,
  type RequestScan,
} from "./requestLog";

// A scan that may still write to its log: the first page is read again while one is.
const WRITING = new Set(["approved", "queued", "running"]);
const ANY = "all";

/** What was sent to a target and what was held back, across its scans or
 *  the rounds of one pentest: filtered, counted, paged, and taken away as a
 *  CSV. The filters are in the address, so a filtered list can be linked to.
 *  Reading only: nothing here sends, approves or changes anything.
 *
 *  `pentests` is off for a target that has none (a network range). */
export function RequestsPanel({ targetId, pentests = true }: { targetId: string; pentests?: boolean }) {
  const [state, set] = useQueryState(REQUEST_DEFAULTS);
  // The page reached, as the cursors that led to it; it starts over when what is asked changes.
  const [pos, setPos] = useState<{ key: string; stack: string[] }>({ key: "", stack: [] });
  // The path field holds its own text (see useUrlText): a new one once the filters are cleared.
  const [clears, setClears] = useState(0);

  const order = oneOf(state.order, ["newest", "oldest"] as const, "newest");
  const outcome = oneOf<Outcome>(state.outcome, OUTCOMES, "all");
  const band = outcome !== "refused" && (BANDS as readonly string[]).includes(state.band) ? (state.band as Band) : "";
  const inPentest = isId(state.pentest);
  const base = logPath(targetId, state);
  const filters = filterParams(state).toString();
  const key = `${base}?${filters}&order=${order}`;
  const stack = pos.key === key ? pos.stack : [];
  const cursor = stack.at(-1);

  const read = (more: Record<string, string>) => {
    const q = new URLSearchParams(filters);
    q.set("order", order);
    q.set("limit", String(PAGE_ROWS));
    for (const [k, v] of Object.entries(more)) q.set(k, v);
    return api.get<RequestLogPage>(`${base}?${q}`);
  };
  // The first page counts the filtered set; the pages after it do not count again.
  const first = useQuery({
    queryKey: ["requests", targetId, key],
    queryFn: () => read({}),
    placeholderData: keepPreviousData,
    refetchInterval: (q) => (q.state.data?.scans.some((s) => WRITING.has(s.status)) ? 5000 : false),
  });
  const later = useQuery({
    queryKey: ["requests", targetId, key, cursor],
    queryFn: () => read({ cursor: cursor!, counts: "false" }),
    enabled: !!cursor,
  });
  const chains = useQuery({
    queryKey: ["pentests", targetId],
    queryFn: () => api.get<Pentest[]>(`/targets/${targetId}/pentests`),
    enabled: pentests,
  });

  const page = cursor ? later : first;
  const rows = page.data?.rows;
  const counts = first.data?.counts ?? null;
  const scans = first.data?.scans ?? [];
  const byId = new Map(scans.map((s) => [s.id, s]));
  const total = counts?.total ?? 0;
  const cap = first.data?.export_cap ?? 0;
  const kept = first.data?.kept_days ?? 0;
  const writing = scans.some((s) => WRITING.has(s.status));
  const filtered = isFiltered(state);
  const from = stack.length * PAGE_ROWS + 1;

  const clear = () => {
    set(CLEARED);
    setClears((n) => n + 1);
  };
  const pick = (name: "run" | "check" | "method") => (v: string) => set({ [name]: v === ANY ? "" : v });

  const csv = `/api${base}.csv${filters ? `?${filters}` : ""}`;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Log"
        title="Requests"
        info={
          <>
            <p>
              Every request a scan sent to this target, and every request it held back because the scope, the
              authorization window, an exclusion or the request budget did not allow it.
            </p>
            <p>
              The address, the status and the time are kept. A request&apos;s headers and body are kept only where it
              is a finding&apos;s proof; such a row links to the finding. Credentials, keys and tokens in an address
              are masked.
            </p>
            {kept > 0 && <p>A scan&apos;s requests are removed {kept.toLocaleString()} days after it ended.</p>}
          </>
        }
        actions={
          <>
            {writing && (
              <span className="mr-1 inline-flex items-center gap-1.5 text-xs text-fg-muted">
                <Spinner /> A scan is running
              </span>
            )}
            {total > cap && cap > 0 && (
              <span className="font-mono text-2xs text-fg-subtle tabular-nums">
                CSV: first {cap.toLocaleString()} of {total.toLocaleString()}
              </span>
            )}
            {total > 0 ? (
              <Button size="sm" asChild>
                <a href={csv} download>
                  <Download /> Export CSV
                </a>
              </Button>
            ) : (
              <Button size="sm" disabled>
                <Download /> Export CSV
              </Button>
            )}
            <InfoTip label="About the export" align="end">
              <p>
                The list as it is filtered here, in the order the requests were sent
                {cap > 0 ? `, up to ${cap.toLocaleString()} rows` : ""}. A file that was cut short says so in its
                name.
              </p>
              <p>Addresses are masked as they are on this page. Taking the file is written to the audit log.</p>
            </InfoTip>
          </>
        }
      />

      <PanelToolbar>
        {pentests && (chains.data?.length ?? 0) > 0 && (
          <div className="w-48 shrink-0">
            <Select
              value={inPentest ? state.pentest : ANY}
              // A scan of one scope is not one of another.
              onValueChange={(v) => set({ pentest: v === ANY ? "" : v, run: "" })}
            >
              <SelectTrigger aria-label="Scans or one pentest">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ANY}>Every scan of this target</SelectItem>
                {chains.data!.map((p) => (
                  <SelectItem key={p.id} value={p.id}>
                    Pentest · {dayDate(p.created_at)}
                    {p.status === "open" ? " · open" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}
        <div className="w-48 shrink-0">
          <Select value={byId.has(state.run) ? state.run : ANY} onValueChange={pick("run")}>
            <SelectTrigger aria-label={inPentest ? "Filter by round" : "Filter by scan"}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ANY}>{inPentest ? "Any round" : "Any scan"}</SelectItem>
              {scans
                .filter((s) => s.id === state.run || (counts?.scans[s.id] ?? 0) > 0)
                .map((s) => (
                  <SelectItem key={s.id} value={s.id}>
                    {runName(s, inPentest)} · {dayDate(s.started_at ?? s.created_at)}
                    <Count n={counts?.scans[s.id]} />
                  </SelectItem>
                ))}
            </SelectContent>
          </Select>
        </div>
        <Facet
          label="Filter by check"
          any="Any check"
          value={state.check}
          counts={counts?.checks}
          name={checkLabel}
          onChange={pick("check")}
          className="w-44"
        />
        <Facet
          label="Filter by method"
          any="Any method"
          value={state.method}
          counts={counts?.methods}
          onChange={pick("method")}
          className="w-32"
        />
        <PathFilter key={clears} initial={state.path} onChange={(path) => set({ path })} />
      </PanelToolbar>

      <PanelToolbar>
        <Segmented<Outcome>
          label="Sent or refused"
          value={outcome}
          onChange={(v) => set({ outcome: v })}
          options={[
            { value: "all", label: "All" },
            { value: "sent", label: "Sent" },
            { value: "refused", label: "Refused", count: counts?.refused },
          ]}
        />
        {outcome !== "refused" && (
          <Segmented<Band | typeof ANY>
            label="Filter by status"
            value={band || ANY}
            onChange={(v) => set({ band: v === ANY ? "" : v })}
            options={[
              { value: ANY, label: "Any status" },
              ...BANDS.filter((b) => b !== "other" || band === "other" || (counts?.bands.other ?? 0) > 0).map((b) => ({
                value: b,
                label: BAND_LABEL[b],
                count: counts?.bands[b],
              })),
            ]}
          />
        )}
        <InfoTip label="About sent, refused and status">
          <p>
            Refused: held back before anything was sent. The row says why, as one of a fixed list of reasons.
          </p>
          <p>
            No status: sent, and no HTTP status came back: no answer, a closed port, a connection that failed, or a
            request an engine sent through the scope proxy.
          </p>
          <p>Other: a status outside 200 to 599, such as a TLS handshake or a connection that was accepted.</p>
        </InfoTip>
        {filtered && (
          <Button size="sm" variant="ghost" className="ml-auto" onClick={clear}>
            Clear filters
          </Button>
        )}
      </PanelToolbar>

      {/* Why they were held back, as counts: the first thing asked of a refused request. */}
      {outcome === "refused" && (counts?.refused_why.length ?? 0) > 0 && (
        <ul aria-label="Why requests were refused" className="flex flex-wrap gap-1.5 border-b border-border px-3.5 py-2">
          {counts!.refused_why.map((w) => (
            <li
              key={w.code}
              className="inline-flex h-6 items-center gap-1.5 rounded-[var(--radius-sm)] border border-border px-2 text-xs text-fg-muted"
            >
              {w.label}
              <span className="font-mono text-2xs text-fg tabular-nums">{w.count.toLocaleString()}</span>
            </li>
          ))}
        </ul>
      )}

      {page.isError ? (
        <div>
          <ErrorState
            title="Couldn't load the requests"
            message={(page.error as ApiError).message}
            onRetry={() => void page.refetch()}
          />
          {filtered && (
            <div className="-mt-8 pb-10 text-center">
              <Button size="sm" variant="ghost" onClick={clear}>
                Clear filters
              </Button>
            </div>
          )}
        </div>
      ) : rows === undefined ? (
        <TableSkeleton rows={8} cols={5} />
      ) : rows.length === 0 ? (
        filtered ? (
          <EmptyState
            icon={ArrowLeftRight}
            title="No requests match"
            description="No request of these scans matches the filters."
            action={
              <Button size="sm" onClick={clear}>
                Clear filters
              </Button>
            }
          />
        ) : (
          <EmptyState
            icon={ArrowLeftRight}
            title="No requests on record"
            description={
              inPentest
                ? "This pentest's rounds have sent nothing yet."
                : "A scan's requests are listed here once it has run."
            }
          />
        )
      ) : (
        <>
          <Table
            framed={false}
            aria-busy={first.isPlaceholderData || undefined}
            className={cn(
              "@max-3xl:[&_tr>*:nth-child(6)]:hidden @max-2xl:[&_tr>*:nth-child(3)]:hidden @max-lg:[&_tr>*:nth-child(2)]:hidden",
              first.isPlaceholderData && "opacity-60",
            )}
          >
            <Thead>
              <Tr>
                <SortTh
                  sortKey="time"
                  sort={{ key: "time", dir: order === "newest" ? "desc" : "asc" }}
                  onSort={() => set({ order: order === "newest" ? "oldest" : "newest" })}
                >
                  Time
                </SortTh>
                <Th>{inPentest ? "Round" : "Scan"}</Th>
                <Th>Check</Th>
                <Th>Request</Th>
                <Th className="text-right">Status</Th>
                <Th className="text-right">ms</Th>
              </Tr>
            </Thead>
            <Tbody>
              {rows.map((r) => (
                <RequestLine key={`${r.scan_id}.${r.seq}`} row={r} scan={byId.get(r.scan_id)} inPentest={inPentest} />
              ))}
            </Tbody>
          </Table>
          <nav
            aria-label="Pagination"
            className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2"
          >
            <span className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
              {from.toLocaleString()}–{(from + rows.length - 1).toLocaleString()} of{" "}
              {Math.max(total, from + rows.length - 1).toLocaleString()} requests
            </span>
            {(stack.length > 0 || page.data?.next_cursor) && (
              <div className="flex items-center gap-1.5">
                {stack.length > 1 && (
                  <Button size="icon-sm" aria-label="First page" onClick={() => setPos({ key, stack: [] })}>
                    <ChevronsLeft />
                  </Button>
                )}
                <Button
                  size="icon-sm"
                  aria-label="Previous page"
                  disabled={stack.length === 0}
                  onClick={() => setPos({ key, stack: stack.slice(0, -1) })}
                >
                  <ChevronLeft />
                </Button>
                <Button
                  size="icon-sm"
                  aria-label="Next page"
                  disabled={!page.data?.next_cursor}
                  onClick={() => setPos({ key, stack: [...stack, page.data!.next_cursor!] })}
                >
                  <ChevronRight />
                </Button>
              </div>
            )}
          </nav>
        </>
      )}
    </Panel>
  );
}

/** A request's moment as [day, time], to the second: a scan sends several in a minute. */
function toTheSecond(iso: string): [string, string] {
  const [day, time] = splitDateTime(iso);
  return [day, `${time}:${String(new Date(iso).getSeconds()).padStart(2, "0")}`];
}

function RequestLine({ row: r, scan, inPentest }: { row: RequestRow; scan?: RequestScan; inPentest: boolean }) {
  const [day, time] = toTheSecond(r.created_at);
  return (
    <Tr>
      {/* One line; on a narrow panel the day over the time, so the address keeps the width. */}
      <Td
        className="w-px font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums @max-lg:whitespace-normal"
        title={absoluteTime(r.created_at)}
      >
        <span className="whitespace-nowrap">{day},</span> <span className="whitespace-nowrap">{time}</span>
      </Td>
      <Td className="w-px text-xs whitespace-nowrap">
        <Link to={scanPath(r.scan_id)} className="text-fg underline-offset-2 hover:underline">
          {scan ? runName(scan, inPentest) : r.round !== null ? `Round ${r.round}` : "Scan"}
        </Link>
        <span className="ml-1.5 font-mono text-2xs text-fg-subtle tabular-nums">#{r.seq}</span>
      </Td>
      <Td className="max-w-40 truncate text-xs text-fg-muted">{checkLabel(r.check)}</Td>
      <Td className="min-w-0 py-1.5">
        <div className="font-mono text-xs break-all text-fg" title={r.url}>
          <span className="text-fg-subtle">{r.method} </span>
          {shownAddress(r)}
        </div>
        {r.why.length > 0 && (
          <div className={cn("text-xs", r.allowed ? "text-fg-muted" : "text-danger")}>
            {r.why.map((w) => w.label).join(" · ")}
          </div>
        )}
        {r.findings.map((f) => (
          <Link
            key={f.id}
            to={`/findings/${f.id}`}
            title={PROOF_ROLE[f.role]}
            className="mt-0.5 flex items-start gap-1.5 text-xs text-fg underline-offset-2 hover:underline"
          >
            <SeverityMeter severity={f.severity} className="mt-0.5 shrink-0" />
            <span className="[overflow-wrap:anywhere]">Finding: {f.title}</span>
          </Link>
        ))}
      </Td>
      <Td className={cn("w-px text-right font-mono text-xs whitespace-nowrap tabular-nums", statusTone(r))}>
        {statusWords(r)}
      </Td>
      <Td className="w-px text-right font-mono text-xs text-fg-subtle tabular-nums">{r.elapsed_ms ?? "—"}</Td>
    </Tr>
  );
}

/** A count at the end of a choice. */
function Count({ n }: { n: number | undefined }) {
  return n === undefined ? null : (
    <span className="ml-1.5 font-mono text-2xs text-fg-subtle tabular-nums">{n.toLocaleString()}</span>
  );
}

/** A filter whose choices are what the list holds, each with how many. */
function Facet({
  label,
  any,
  value,
  counts,
  name = (key) => key,
  onChange,
  className,
}: {
  label: string;
  any: string;
  value: string;
  counts: Record<string, number> | undefined;
  name?: (key: string) => string;
  onChange: (value: string) => void;
  className?: string;
}) {
  const keys = Object.keys(counts ?? {});
  // A choice the address names stays offered when nothing matches it.
  if (value && !keys.includes(value)) keys.push(value);
  keys.sort((a, b) => name(a).localeCompare(name(b)));
  return (
    <div className={cn("shrink-0", className)}>
      <Select value={value || ANY} onValueChange={onChange}>
        <SelectTrigger aria-label={label}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ANY}>{any}</SelectItem>
          {keys.map((k) => (
            <SelectItem key={k} value={k}>
              {name(k)}
              <Count n={counts?.[k]} />
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

function PathFilter({ initial, onChange }: { initial: string; onChange: (path: string) => void }) {
  const [text, setText] = useUrlText(initial, onChange);
  return (
    <div className="flex min-w-48 flex-1 items-center gap-1.5">
      <Input
        aria-label="Path starts with"
        placeholder="Path starts with"
        className="font-mono text-xs"
        value={text}
        maxLength={2000}
        spellCheck={false}
        onChange={(e) => setText(e.target.value)}
      />
      <InfoTip label="About the path filter">
        <p>The start of an address&apos;s path: /api/ lists /api/users and /api/orders.</p>
        <p>Written with https://, the start of the whole address. The query is not searched.</p>
      </InfoTip>
    </div>
  );
}
