import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Download, Plus, X } from "lucide-react";
import { useState } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  Pagination,
  Panel,
  SearchInput,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, type ApiError } from "@/lib/api";
import { FINDING_VIEW, FINDING_VIEW_ORDER, PRIORITY, SEVERITY_ORDER, UNRESOLVED_STATUSES } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { FindingRow, FindingSummary, FindingViewCounts } from "@/lib/types";
import { useQueryState, useUrlText } from "@/lib/useQueryState";
import type { SortState } from "@/lib/useSort";
import { BulkBar } from "./BulkBar";
import { exportFindingsCsv } from "./bulk";
import { FindingDrafts } from "./FindingDrafts";
import { FindingsTable } from "./FindingsTable";
import { FINDING_SORT_DESC_FIRST, type FindingSortKey } from "./findingSort";
import { findingPath } from "./lifecycle";
import { ManualFindingDialog } from "./ManualFindingDialog";
import { useClientView } from "./useFindingActions";
import {
  CLIENT_VIEW,
  CLIENT_VIEW_ORDER,
  DEFAULT_SORT,
  filterParams,
  narrowLabel,
  PRIORITIES,
  queueAddress,
  readQueue,
  sortParams,
  viewLabel,
  walkPath,
  type Filters,
  type QueueView,
  type SevFilter,
} from "./queue";

const PAGE_SIZES = [25, 50, 100] as const;
/** The most rows GET /findings returns at once. */
const EXPORT_PAGE = 1000;

/** Every finding that matches, not only the page on screen. */
async function fetchAll(filters: Filters, sort: SortState<FindingSortKey>): Promise<FindingRow[]> {
  const rows: FindingRow[] = [];
  for (;;) {
    const p = sortParams(filterParams(filters), sort);
    p.set("limit", String(EXPORT_PAGE));
    p.set("offset", String(rows.length));
    const page = await api.getPage<FindingRow>(`/findings?${p}`);
    rows.push(...page.items);
    if (page.items.length === 0 || rows.length >= page.total) return rows;
  }
}

/** What an empty view says. */
const EMPTY: Record<QueueView, [string, string]> = {
  open: ["Nothing open", "No finding needs work right now."],
  triage: ["Nothing to triage", "Every finding has been looked at."],
  retest: ["Nothing waiting for a retest", "No fix is claimed and no retest is running."],
  not_retested: ["Nothing left unchecked", "The latest runs checked every open finding again."],
  developers: ["Nothing with developers", "No finding is assigned or being fixed."],
  mine: ["Nothing assigned to you", "Findings given to you appear here."],
  closed: ["Nothing closed yet", "Fixed findings, false positives and accepted risks appear here."],
  all: ["No findings yet", "Run a scan on a verified, ready target, or add a finding by hand."],
  being_fixed: ["Nothing being fixed", "Findings the team is fixing appear here."],
  fixed: ["Nothing fixed yet", "Findings retested and gone appear here."],
  accepted_risk: ["No accepted risk", "Findings whose risk was accepted appear here, with until when."],
};

const count = (n: number) => n.toLocaleString();

/** A tab's count, with its thousands separated. */
function Count({ n }: { n: number }) {
  return <span className="font-mono text-2xs text-fg-subtle tabular-nums">{count(n)}</span>;
}

/** The findings queue (/findings). An address from before the finding's own
 *  page (/findings?finding=…) leads to that page. */
export function FindingsPage() {
  const [params] = useSearchParams();
  const opened = params.get("finding");
  if (opened) return <Navigate to={`/findings/${encodeURIComponent(opened)}`} replace />;
  return <FindingsQueue />;
}

function FindingsQueue() {
  const { user, can } = useAuth();
  const navigate = useNavigate();
  const client = useClientView();
  const canTriage = can("findings:triage");
  // A developer fixes what is given to them: their own findings come first.
  const fixer = can("findings:fix") && !canTriage;
  const views: QueueView[] = client ? CLIENT_VIEW_ORDER : FINDING_VIEW_ORDER;
  const defaultView: QueueView = fixer ? "mine" : "open";
  // The view, filters and sort live in the URL: Home links to a view, a list
  // can be shared by its address, and a finding opened from it walks it.
  const [params, setParams] = useQueryState({
    view: "", q: "", sev: "all", status: "", priority: "all", rule: "", size: "25",
    sort: DEFAULT_SORT.key as string, dir: DEFAULT_SORT.dir as string, new: "",
  });
  const { filters, sort } = readQueue(new URLSearchParams(params), defaultView, views);
  const { view, sev, narrow, priority, rule } = filters;
  const pageSize = Number((PAGE_SIZES.map(String) as string[]).includes(params.size) ? params.size : "25");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const [requested, setRequested] = useState(1);
  const [exporting, setExporting] = useState(false);
  // What is ticked, with its row: a selection can reach past the page.
  const [ticked, setTicked] = useState<ReadonlyMap<string, FindingRow>>(new Map());
  const [everything, setEverything] = useState(false);
  const [selectingAll, setSelectingAll] = useState(false);
  const [adding, setAdding] = useState(false);

  // The server filters, sorts and pages (there can be tens of thousands of
  // findings). The search it runs is the one in the URL, which follows the
  // field a beat later, so typing does not send a request per keystroke.
  const query = useQuery({
    queryKey: ["findings", "page", filters, sort, requested, pageSize],
    queryFn: () => {
      const p = sortParams(filterParams(filters), sort);
      p.set("limit", String(pageSize));
      p.set("offset", String((requested - 1) * pageSize));
      return api.getPage<FindingRow>(`/findings?${p}`);
    },
    // The rows on screen stay until the next page or filter has arrived.
    placeholderData: keepPreviousData,
  });
  // Everything except severity, so the severity filter counts what each would show.
  const summary = useQuery({
    queryKey: ["findings", "summary", { ...filters, sev: "all" }],
    queryFn: () => api.get<FindingSummary>(`/findings/summary?${filterParams({ ...filters, sev: "all" })}`),
    placeholderData: keepPreviousData,
  });
  const teamViews = useQuery({
    queryKey: ["findings", "views"],
    queryFn: () => api.get<FindingViewCounts>("/findings/views"),
    enabled: !client,
  });
  // A client viewer's views are counted from every finding they may see, by status.
  const everyStatus = useQuery({
    queryKey: ["findings", "summary", "by-status"],
    queryFn: () => api.get<FindingSummary>("/findings/summary"),
    enabled: client,
  });
  const counts: Partial<Record<QueueView, number>> | undefined = client
    ? everyStatus.data &&
      Object.fromEntries(
        CLIENT_VIEW_ORDER.map((v) => [
          v,
          CLIENT_VIEW[v].statuses.reduce((n, s) => n + (everyStatus.data!.by_status[s] ?? 0), 0),
        ]),
      )
    : teamViews.data;

  const total = query.data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  // The list shrank under the page being shown (a finding closed elsewhere):
  // fall back to the last page there is.
  if (query.data && !query.isPlaceholderData && requested > pageCount) setRequested(pageCount);
  const page = Math.min(requested, pageCount);
  const rows = query.data?.items;
  const selected = [...ticked.values()];
  // Nothing to clear is no new state: typing in the search does not redraw for it.
  const clear = () => {
    setTicked((t) => (t.size ? new Map() : t));
    setEverything(false);
  };
  const address = queueAddress(filters, sort);

  const toggleSort = (key: FindingSortKey) => {
    const dir = sort.key === key ? (sort.dir === "asc" ? "desc" : "asc") : FINDING_SORT_DESC_FIRST.has(key) ? "desc" : "asc";
    filter({ sort: key, dir });
  };

  const runExport = async () => {
    setExporting(true);
    try {
      const all = await fetchAll(filters, sort);
      exportFindingsCsv(all);
      toast(`Exported ${count(all.length)} finding${all.length === 1 ? "" : "s"}`, { tone: "success" });
    } catch (e) {
      toast("Couldn't export the findings", { tone: "error", description: (e as ApiError).message });
    } finally {
      setExporting(false);
    }
  };

  const selectAll = async () => {
    setSelectingAll(true);
    try {
      const all = await fetchAll(filters, sort);
      setTicked(new Map(all.map((f) => [f.id, f])));
      setEverything(true);
    } catch (e) {
      toast("Couldn't select them all", { tone: "error", description: (e as ApiError).message });
    } finally {
      setSelectingAll(false);
    }
  };

  const narrowed =
    search !== "" || sev !== "all" || priority !== "all" || !!rule || (!!narrow && narrow !== "unresolved");
  // A filter, view or sort change starts from the first page, with nothing
  // ticked. The view is kept in the address once a status no longer implies it.
  function filter(patch: Parameters<typeof setParams>[0]) {
    setParams({ view: view === defaultView ? "" : view, ...patch });
    setRequested(1);
    clear();
  }
  const chooseView = (v: string) => filter({ view: v === defaultView ? "" : v, status: "" });

  // "Assigned to me" is for those findings are given to — or anyone who has some.
  const shown = views.filter(
    (v) => v !== "mine" || user?.role === "Developer" || (counts?.mine ?? 0) > 0 || view === "mine",
  );
  const sevCounts = summary.data;
  // With no finding at all, every view says how findings come.
  const none = client ? everyStatus.data?.total === 0 : counts?.all === 0;
  const [emptyTitle, emptyText] = EMPTY[none ? "all" : view];
  const canSelect = canTriage || can("ai:propose");
  const pageTicked = !!rows?.length && rows.every((f) => ticked.has(f.id));

  // /findings?new=1 opens New finding (the command palette's "Add a finding by
  // hand"); closing it takes the parameter away.
  const addOpen = adding || params.new === "1";
  const setAddOpen = (o: boolean) => {
    setAdding(o);
    if (!o && params.new) setParams({ new: "" });
  };

  return (
    <Tabs value={view} onValueChange={chooseView}>
      <PageHeader
        title="Findings"
        description={headline(client ? everyStatus.data : undefined, teamViews.data, { client, fixer })}
        info="Severity is CVSS 4.0: the engine proposes a vector, a person confirms it. The AI never produces findings."
        actions={
          <>
            {canTriage && (
              <Button asChild>
                <Link to="/findings/rules">False-positive rules</Link>
              </Button>
            )}
            <Button disabled={total === 0} loading={exporting} onClick={() => void runExport()}>
              <Download /> Export CSV
            </Button>
            <ManualFindingDialog
              open={addOpen}
              onOpenChange={setAddOpen}
              // A finding written down by hand is triaged next: on its page.
              onCreated={(f) => navigate(findingPath(f.id))}
              trigger={
                <Button variant="primary">
                  <Plus /> New finding
                </Button>
              }
            />
          </>
        }
      >
        <TabsList aria-label="Saved views" className="hidden sm:flex">
          {shown.map((v) => (
            <TabsTrigger key={v} value={v} title={client ? undefined : FINDING_VIEW[v as keyof typeof FINDING_VIEW]?.hint}>
              {viewLabel(v, { client })}
              {counts?.[v] !== undefined && <Count n={counts[v]!} />}
            </TabsTrigger>
          ))}
        </TabsList>
        {/* On a phone the views are one picker, not a row of tabs cut short. */}
        <div className="pb-3 sm:hidden">
          <Select value={view} onValueChange={chooseView}>
            <SelectTrigger aria-label="View" className="w-auto min-w-44">
              <SelectValue>
                {viewLabel(view, { client })}
                {counts?.[view] !== undefined && ` · ${count(counts[view]!)}`}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              {shown.map((v) => (
                <SelectItem key={v} value={v}>
                  {viewLabel(v, { client })}
                  {counts?.[v] !== undefined && ` · ${count(counts[v]!)}`}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </PageHeader>
      <TabsContent value={view}>
        <PageBody className="space-y-3">
          {/* What an assistant wrote down for this person, above the findings it is not yet among. */}
          {!client && <FindingDrafts />}
          <div className="flex flex-wrap items-center gap-2">
            <div className="w-full sm:w-72">
              <SearchInput
                label="Search findings"
                placeholder="Search title, CWE, CVE, endpoint, target"
                value={search}
                onChange={(q) => {
                  setSearch(q);
                  setRequested(1);
                  clear();
                }}
              />
            </div>
            <div className="w-36 shrink-0">
              <Select value={sev} onValueChange={(v) => filter({ sev: v })}>
                <SelectTrigger aria-label="Filter by severity">
                  <SelectValue>
                    {sev === "all" ? "Any severity" : sev.charAt(0).toUpperCase() + sev.slice(1)}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  {(["all", ...SEVERITY_ORDER] as SevFilter[]).map((s) => (
                    <SelectItem key={s} value={s}>
                      <span className="flex w-36 items-center justify-between gap-3">
                        {s === "all" ? "Any severity" : s.charAt(0).toUpperCase() + s.slice(1)}
                        <span className="font-mono text-2xs text-fg-subtle tabular-nums">
                          {sevCounts ? count(s === "all" ? sevCounts.total : sevCounts.by_severity[s]) : ""}
                        </span>
                      </span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="w-36 shrink-0">
              <Select value={priority} onValueChange={(v) => filter({ priority: v })}>
                <SelectTrigger aria-label="Filter by priority">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">Any priority</SelectItem>
                  {PRIORITIES.map((p) => (
                    <SelectItem key={p} value={p}>
                      {PRIORITY[p].label} · {PRIORITY[p].short}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            {narrow && narrow !== "unresolved" && (
              <Button
                size="sm"
                aria-label={`Remove the filter: ${narrowLabel(narrow)}`}
                onClick={() => filter({ status: "" })}
              >
                {narrowLabel(narrow)} <X />
              </Button>
            )}
            {rule && (
              <Button size="sm" aria-label="Remove the filter: Held by a false-positive rule" onClick={() => filter({ rule: "" })}>
                Held by a false-positive rule <X />
              </Button>
            )}
          </div>
          {selected.length > 0 && (
            <BulkBar
              rows={selected}
              onDone={clear}
              all={{
                total,
                view: viewLabel(view, { client }),
                everything,
                offered: pageTicked,
                busy: selectingAll,
                onSelect: () => void selectAll(),
              }}
            />
          )}
          <Panel className="overflow-hidden">
            <FindingsTable
              label={`${viewLabel(view, { client })} findings`}
              rows={rows}
              isPending={query.isPending}
              isError={query.isError}
              error={query.error}
              onRetry={() => void query.refetch()}
              sort={sort}
              onSort={toggleSort}
              // A finding opened from here walks this list: Next, Previous, J, K.
              linkTo={(f, i) => walkPath(f.id, address, (page - 1) * pageSize + i)}
              // Ticking rows is for changing them together (triage) or asking
              // the triage agent about them.
              selection={
                canSelect && rows
                  ? {
                      selected: new Set(ticked.keys()),
                      toggle: (id) => {
                        setEverything(false);
                        setTicked((s) => {
                          const next = new Map(s);
                          const row = rows.find((f) => f.id === id);
                          if (!next.delete(id) && row) next.set(id, row);
                          return next;
                        });
                      },
                      setAll: (ids, on) => {
                        setEverything(false);
                        setTicked((s) => {
                          const next = new Map(s);
                          for (const id of ids) {
                            const row = rows.find((f) => f.id === id);
                            if (on && row) next.set(id, row);
                            else next.delete(id);
                          }
                          return next;
                        });
                      },
                    }
                  : undefined
              }
              emptyTitle={narrowed ? "No findings match" : emptyTitle}
              emptyDescription={narrowed ? "Try a different search or filter." : emptyText}
              emptyAction={
                narrowed ? (
                  <Button
                    size="sm"
                    onClick={() => {
                      setSearch("");
                      filter({ q: "", sev: "all", status: "", priority: "all", rule: "" });
                    }}
                  >
                    Clear filters
                  </Button>
                ) : undefined
              }
            />
            <Pagination
              page={page}
              pageCount={pageCount}
              total={total}
              pageSize={pageSize}
              setPage={setRequested}
              pageSizeOptions={total > PAGE_SIZES[0] ? PAGE_SIZES : undefined}
              onPageSizeChange={(n) => filter({ size: String(n) })}
            />
          </Panel>
        </PageBody>
      </TabsContent>
    </Tabs>
  );
}

/** The line under the title: how things stand, for whoever reads it. A
 *  client viewer's confirmed findings are counted apart from those awaiting
 *  the testers' review; a developer's own come first. */
function headline(
  byStatus: FindingSummary | undefined,
  views: FindingViewCounts | undefined,
  { client, fixer }: { client: boolean; fixer: boolean },
): string | undefined {
  if (client) {
    if (!byStatus) return undefined;
    const awaiting = byStatus.by_status.open ?? 0;
    const confirmed = UNRESOLVED_STATUSES.reduce((n, s) => n + (byStatus.by_status[s] ?? 0), 0) - awaiting;
    if (confirmed === 0 && awaiting === 0) return "Nothing open";
    return [
      confirmed > 0 ? `${count(confirmed)} confirmed open` : "Nothing confirmed open",
      awaiting > 0 && `${count(awaiting)} awaiting review`,
    ]
      .filter(Boolean)
      .join(" · ");
  }
  if (!views) return undefined;
  if (fixer) {
    return [
      views.mine > 0 ? `${count(views.mine)} assigned to you` : "Nothing assigned to you",
      views.open > 0 && `${count(views.open)} open`,
    ]
      .filter(Boolean)
      .join(" · ");
  }
  return `${views.open > 0 ? `${count(views.open)} open` : "Nothing open"}${
    views.triage > 0 ? ` · ${count(views.triage)} waiting for triage` : ""
  }`;
}

