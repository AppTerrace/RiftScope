import { useQuery } from "@tanstack/react-query";
import { Boxes } from "lucide-react";
import { useMemo } from "react";
import { Link } from "react-router-dom";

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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SortTh,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { OpenFindingsCell } from "@/features/targets/SeverityBar";
import { SEVERITIES, type SeverityCountMap } from "@/features/targets/severity";
import { dayDate, dayTime } from "@/lib/format";
import { scanPath, targetPath } from "@/lib/nav";
import { usePagination } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import type { SortDir, SortState } from "@/lib/useSort";
import { ASSETS_URL, projectAssetsQuery } from "./assets";
import type { Asset, AssetKind, AssetScope, SeenBy } from "./types";

const KIND: Record<AssetKind, string> = {
  application: "Application",
  api: "API",
  host: "Host",
  service: "Service",
  mobile_app: "Mobile app",
  storage: "Storage",
  network_range: "Network range",
};
const KINDS = Object.keys(KIND) as AssetKind[];

const SCOPES = ["registered", "within_target", "seen"] as const;
const SCOPE: Record<AssetScope, string> = {
  registered: "Registered target",
  within_target: "Inside a target",
  seen: "Seen, not in scope",
};
type ScopeFilter = AssetScope | "all";

const counts = (a: Asset): SeverityCountMap => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0, ...a.open_findings });

/** Most at risk first: the most criticals, then highs, and so on. */
const risk = (a: Asset) => SEVERITIES.reduce((n, s) => n * 1000 + Math.min(a.open_findings[s] ?? 0, 999), 0);
const when = (seen: SeenBy | null) => (seen?.at ? Date.parse(seen.at) : null);

type SortKey = "asset" | "kind" | "scope" | "findings" | "first" | "last";
const SORT: Record<SortKey, (a: Asset) => string | number | null> = {
  asset: (a) => a.name,
  kind: (a) => KIND[a.kind],
  scope: (a) => SCOPES.indexOf(a.scope),
  findings: risk,
  first: (a) => when(a.first_seen),
  last: (a) => when(a.last_seen),
};
const SORT_KEYS = Object.keys(SORT) as SortKey[];
/** A column sorted for the first time: numbers and dates biggest first, text
 *  and the order of scopes from the start. */
const FIRST_DIR: Record<SortKey, SortDir> = {
  asset: "asc",
  kind: "asc",
  scope: "asc",
  findings: "desc",
  first: "desc",
  last: "desc",
};

/** The rows in the order asked for; empty values last, ties as the server sent them. */
function sortRows(rows: readonly Asset[], key: SortKey, dir: SortDir): Asset[] {
  const get = SORT[key];
  const sign = dir === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    const x = get(a);
    const y = get(b);
    const xEmpty = x === null || x === "";
    const yEmpty = y === null || y === "";
    if (xEmpty || yEmpty) return xEmpty === yEmpty ? 0 : xEmpty ? 1 : -1;
    if (typeof x === "number" && typeof y === "number") return (x - y) * sign;
    return String(x).localeCompare(String(y), undefined, { numeric: true }) * sign;
  });
}

const PAGE_SIZE = 50;

/** The day something was seen, and the run that saw it: a scan opens its page. */
function Seen({ seen, label }: { seen: SeenBy | null; label: string }) {
  if (!seen) return <span className="text-xs text-fg-subtle">—</span>;
  const day = <span className="font-mono text-xs tabular-nums">{dayDate(seen.at)}</span>;
  const title = `${label} ${seen.at ? dayTime(seen.at) : ""}, by ${seen.kind === "scan" ? "a scan" : "an analysis of a build"}`;
  return seen.kind === "scan" ? (
    <Link to={scanPath(seen.id)} title={title} className="text-fg-muted underline-offset-2 hover:text-fg hover:underline">
      {day}
    </Link>
  ) : (
    <span title={title} className="text-fg-muted">
      {day}
    </span>
  );
}

/** Everything the project's scans and analyses have found, one row each: its
 *  registered targets, the hosts and services around them, the API an
 *  application's pages call, the storage addresses its pages name. Read from
 *  what the runs kept: opening this list sends nothing to anything. */
export function AssetsPanel({ projectId }: { projectId: string }) {
  const query = useQuery(projectAssetsQuery(projectId));
  const [params, setParams] = useQueryState(ASSETS_URL);
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const all = useMemo(() => query.data?.assets ?? [], [query.data]);

  const kinds = useMemo(() => KINDS.filter((k) => all.some((a) => a.kind === k)), [all]);
  const kind = oneOf<AssetKind | "">(params.kind, kinds, "");
  const scope = oneOf<ScopeFilter>(params.scope, SCOPES, "all");
  const sort: SortState<SortKey | ""> = {
    key: oneOf<SortKey | "">(params.sort, SORT_KEYS, ""),
    dir: params.dir === "desc" ? "desc" : "asc",
  };

  // Search and the kind first, so each scope counts what it would show.
  const narrowed = useMemo(() => {
    const words = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return all.filter((a) => {
      if (kind && a.kind !== kind) return false;
      if (words.length === 0) return true;
      const hay = [a.name, a.detail, a.host, a.target_name, KIND[a.kind], ...a.technology].join(" ").toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }, [all, search, kind]);
  const byScope = (s: AssetScope) => narrowed.filter((a) => a.scope === s).length;
  const filtered = useMemo(
    () => (scope === "all" ? narrowed : narrowed.filter((a) => a.scope === scope)),
    [narrowed, scope],
  );
  // With no column chosen the server's order stands: registered targets
  // first, then what is inside one, then what was only seen.
  const sorted = useMemo(
    () => (sort.key ? sortRows(filtered, sort.key, sort.dir) : filtered),
    [filtered, sort.key, sort.dir],
  );
  const paging = usePagination(sorted, PAGE_SIZE);
  const narrow = (patch: Partial<typeof ASSETS_URL>) => {
    setParams(patch);
    paging.setPage(1);
  };
  const onSort = (key: SortKey | "") => {
    if (!key) return;
    const dir = sort.key === key ? (sort.dir === "asc" ? "desc" : "asc") : FIRST_DIR[key];
    // "asc" is the resting direction, so it is left out of the address.
    narrow({ sort: key, dir: dir === "asc" ? "" : dir });
  };
  const isNarrowed = filtered.length < all.length;
  const leftOut = query.data?.left_out ?? 0;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Found"
        title="Assets"
        info={
          <>
            <p>
              Everything this project's scans and analyses have found, one row each: its targets, the hosts and
              services around them, the API an application's pages call, and the storage addresses its pages name.
            </p>
            <p>
              A <b className="font-medium text-fg">registered target</b> is in scope.{" "}
              <b className="font-medium text-fg">Inside a target</b> is part of one: a host of a registered range, or
              the host and port an application is served on.{" "}
              <b className="font-medium text-fg">Seen, not in scope</b> was noticed by a run and is covered by no
              target.
            </p>
            <p>
              Nothing is sent to an asset that is not in scope. To test one, add it as a target: it goes through
              ownership verification like any other.
            </p>
            <p>
              A target's row counts all of its open findings, and the hosts and services found around it count their
              own again, so the rows are not to be added up.
            </p>
          </>
        }
      />
      {all.length > 0 && (
        <PanelToolbar>
          <div className="min-w-40 flex-1 sm:max-w-64">
            <SearchInput
              label="Search assets"
              placeholder="Search name, host, technology or target"
              value={search}
              onChange={(q) => {
                setSearch(q);
                paging.setPage(1);
              }}
            />
          </div>
          <Segmented<ScopeFilter>
            label="Filter by scope"
            value={scope}
            onChange={(s) => narrow({ scope: s === "all" ? "" : s })}
            options={[
              { value: "all", label: "All", count: narrowed.length },
              ...SCOPES.map((s) => ({ value: s, label: SCOPE[s], count: byScope(s) })),
            ]}
          />
          {kinds.length > 1 && (
            <div className="w-40 shrink-0">
              <Select value={kind || "any"} onValueChange={(v) => narrow({ kind: v === "any" ? "" : v })}>
                <SelectTrigger aria-label="Filter by kind">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="any">Any kind</SelectItem>
                  {kinds.map((k) => (
                    <SelectItem key={k} value={k}>
                      {KIND[k]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
        </PanelToolbar>
      )}
      {query.isPending ? (
        <TableSkeleton rows={6} cols={6} />
      ) : query.isError ? (
        <ErrorState
          title="Couldn't load the assets"
          message={(query.error as Error).message}
          onRetry={() => void query.refetch()}
        />
      ) : paging.pageItems.length === 0 ? (
        <EmptyState
          icon={Boxes}
          title={isNarrowed ? "No assets match" : "No assets yet"}
          description={
            isNarrowed
              ? "Try a different search or filter."
              : "The project's targets, and what its scans find around them, are listed here."
          }
        />
      ) : (
        // Narrower, in this order: First seen, Technology, Kind, Last seen,
        // Scope. The kind is then said under the asset's name, where "of" or
        // "seen by" a target already says the scope.
        <Table
          aria-label="Assets"
          framed={false}
          className="@max-[76rem]:[&_tr>*:nth-child(6)]:hidden @max-[68rem]:[&_tr>*:nth-child(4)]:hidden @max-[54rem]:[&_tr>*:nth-child(2)]:hidden @max-[47rem]:[&_tr>*:nth-child(7)]:hidden @max-[40rem]:[&_tr>*:nth-child(3)]:hidden"
        >
          <Thead>
            <Tr>
              <SortTh sortKey="asset" sort={sort} onSort={onSort}>
                Asset
              </SortTh>
              <SortTh sortKey="kind" sort={sort} onSort={onSort}>
                Kind
              </SortTh>
              <SortTh sortKey="scope" sort={sort} onSort={onSort}>
                Scope
              </SortTh>
              <Th>Technology</Th>
              <SortTh sortKey="findings" sort={sort} onSort={onSort}>
                Open findings
              </SortTh>
              <SortTh sortKey="first" sort={sort} onSort={onSort}>
                First seen
              </SortTh>
              <SortTh sortKey="last" sort={sort} onSort={onSort}>
                Last seen
              </SortTh>
            </Tr>
          </Thead>
          <Tbody>
            {paging.pageItems.map((a) => (
              <Tr key={a.key}>
                <Td className="max-w-72 min-w-40 @max-md:max-w-40">
                  {a.scope === "registered" ? (
                    <Link
                      to={targetPath(projectId, a.target_id)}
                      className="block truncate font-mono text-xs font-medium text-fg underline-offset-2 hover:underline"
                    >
                      {a.name}
                    </Link>
                  ) : (
                    <span className="block truncate font-mono text-xs text-fg">{a.name}</span>
                  )}
                  <span className="block truncate text-xs text-fg-subtle">
                    <span className="@min-[54rem]:hidden">
                      {KIND[a.kind]}
                      {(a.detail || a.scope !== "registered") && " · "}
                    </span>
                    {a.detail}
                    {a.scope !== "registered" && (
                      <>
                        {a.detail && " · "}
                        {a.scope === "seen" ? "seen by " : "of "}
                        <Link to={targetPath(projectId, a.target_id)} className="hover:text-fg hover:underline">
                          {a.target_name}
                        </Link>
                      </>
                    )}
                  </span>
                </Td>
                <Td className="text-xs whitespace-nowrap text-fg-muted">{KIND[a.kind]}</Td>
                <Td className="whitespace-nowrap">
                  <Badge tone={a.scope === "registered" ? "accent" : a.scope === "seen" ? "outline" : "neutral"}>
                    {SCOPE[a.scope]}
                  </Badge>
                </Td>
                <Td className="max-w-56">
                  {a.technology.length > 0 ? (
                    <span className="block truncate font-mono text-xs text-fg-muted" title={a.technology.join(", ")}>
                      {a.technology.join(", ")}
                    </span>
                  ) : (
                    <span className="text-xs text-fg-subtle">—</span>
                  )}
                </Td>
                <Td>
                  <OpenFindingsCell counts={counts(a)} className="@max-md:w-28" />
                </Td>
                <Td className="whitespace-nowrap">
                  <Seen seen={a.first_seen} label="First seen" />
                </Td>
                <Td className="whitespace-nowrap">
                  <Seen seen={a.last_seen} label="Last seen" />
                </Td>
              </Tr>
            ))}
          </Tbody>
        </Table>
      )}
      <Pagination {...paging} noun="assets" />
      {leftOut > 0 && (
        <p className="border-t border-border px-3.5 py-2 text-xs text-fg-subtle">
          The first {all.length.toLocaleString()} of {(query.data?.total ?? 0).toLocaleString()} are listed;{" "}
          {leftOut.toLocaleString()} more are past the size of one list.
        </p>
      )}
    </Panel>
  );
}
