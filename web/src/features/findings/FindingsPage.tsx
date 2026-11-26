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
import { FINDING_STATUS, FINDING_VIEW, FINDING_VIEW_ORDER, PRIORITY, SEVERITY_ORDER } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type {
  FindingRow,
  FindingStatus,
  FindingSummary,
  FindingView,
  FindingViewCounts,
  Priority,
  Severity,
} from "@/lib/types";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import type { SortState } from "@/lib/useSort";
import { BulkBar } from "./BulkBar";
import { exportFindingsCsv } from "./bulk";
import { FindingsTable } from "./FindingsTable";
import { FINDING_SORT_DESC_FIRST, FINDING_SORT_PARAM, type FindingSortKey } from "./findingSort";
import { findingPath } from "./lifecycle";
import { ManualFindingDialog } from "./ManualFindingDialog";

type SevFilter = Severity | "all";
type PriorityFilter = Priority | "all";
/** A status a link narrows a view to (the addresses from before the saved
 *  views say `status=…`): one status, the leads ("leads") or everything but
 *  them ("established"). "unresolved" was Open work itself. */
type Narrow = FindingStatus | "leads" | "established" | "unresolved" | "";

const STATUSES: FindingStatus[] = [
  "open", "confirmed", "assigned", "in_progress", "fix_claimed",
  "retest", "reopened", "closed", "risk_accepted", "false_positive", "remediated",
];
const PRIORITIES: Priority[] = ["p1", "p2", "p3", "p4"];
const PAGE_SIZES = [25, 50, 100] as const;
/** The most rows GET /findings returns at once. */
const EXPORT_PAGE = 1000;

/** The view an address that only names a status opens on: the one that holds it. */
const STATUS_VIEW: Record<Exclude<Narrow, "">, FindingView> = {
  unresolved: "open",
  leads: "triage",
  established: "open",
  open: "triage",
  reopened: "triage",
  confirmed: "open",
  assigned: "developers",
  in_progress: "developers",
  fix_claimed: "retest",
  retest: "retest",
  closed: "closed",
  remediated: "closed",
  risk_accepted: "closed",
  false_positive: "closed",
};

function narrowLabel(n: Exclude<Narrow, "" | "unresolved">): string {
  if (n === "leads") return "Unconfirmed only";
  if (n === "established") return "Without unconfirmed";
  return `${FINDING_STATUS[n].label} only`;
}

interface Filters {
  view: FindingView;
  q: string;
  sev: SevFilter;
  narrow: Narrow;
  priority: PriorityFilter;
}

/** The filters as GET /findings and /findings/summary take them. */
function filterParams({ view, q, sev, narrow, priority }: Filters): URLSearchParams {
  const p = new URLSearchParams();
  if (view !== "all") p.set("view", view);
  if (q.trim()) p.set("q", q.trim());
  if (sev !== "all") p.set("severity", sev);
  if (narrow === "leads") p.set("lead", "true");
  else if (narrow === "established") p.set("lead", "false");
  else if (narrow && narrow !== "unresolved") p.set("status", narrow);
  if (priority !== "all") p.set("priority", priority);
  return p;
}

function sortParams(p: URLSearchParams, sort: SortState<FindingSortKey>): URLSearchParams {
  p.set("sort", FINDING_SORT_PARAM[sort.key]);
  p.set("dir", sort.dir);
  return p;
}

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
const EMPTY: Record<FindingView, [string, string]> = {
  open: ["Nothing open", "No finding needs work right now."],
  triage: ["Nothing to triage", "Every finding has been looked at."],
  retest: ["Nothing waiting for a retest", "No fix is claimed and no retest is running."],
  not_retested: ["Nothing left unchecked", "The latest runs checked every open finding again."],
  developers: ["Nothing with developers", "No finding is assigned or being fixed."],
  mine: ["Nothing assigned to you", "Findings given to you appear here."],
  closed: ["Nothing closed yet", "Fixed findings, false positives and accepted risks appear here."],
  all: ["No findings yet", "Run a scan on a verified, ready target, or add a finding by hand."],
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
  // The view and filters live in the URL: Home links to a view, and a list
  // can be shared by its address.
  const [params, setParams] = useQueryState({
    view: "", q: "", sev: "all", status: "", priority: "all", size: "25",
  });
  const narrow = oneOf<Narrow>(params.status, ["", "unresolved", "leads", "established", ...STATUSES], "");
  const view = oneOf<FindingView>(params.view, FINDING_VIEW_ORDER, narrow ? STATUS_VIEW[narrow] : "open");
  const sev = oneOf<SevFilter>(params.sev, ["all", ...SEVERITY_ORDER], "all");
  const priority = oneOf<PriorityFilter>(params.priority, ["all", ...PRIORITIES], "all");
  const pageSize = Number(oneOf(params.size, PAGE_SIZES.map(String), "25"));
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const [sort, setSort] = useState<SortState<FindingSortKey>>({ key: "prio", dir: "asc" });
  const [requested, setRequested] = useState(1);
  const [exporting, setExporting] = useState(false);
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());

  // The server filters, sorts and pages (there can be tens of thousands of
  // findings). The search it runs is the one in the URL, which follows the
  // field a beat later, so typing does not send a request per keystroke.
  const filters: Filters = { view, q: params.q, sev, narrow, priority };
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
  const views = useQuery({
    queryKey: ["findings", "views"],
    queryFn: () => api.get<FindingViewCounts>("/findings/views"),
  });
  const counts = views.data;

  const total = query.data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  // The list shrank under the page being shown (a finding closed elsewhere):
  // fall back to the last page there is.
  if (query.data && !query.isPlaceholderData && requested > pageCount) setRequested(pageCount);
  const page = Math.min(requested, pageCount);
  const rows = query.data?.items;
  // What is ticked on the page on screen; another page starts unticked.
  const selected = (rows ?? []).filter((f) => ticked.has(f.id));
  const clear = () => setTicked(new Set());
  const setPage = (p: number) => {
    setRequested(p);
    clear();
  };

  const toggle = (key: FindingSortKey) => {
    setSort((s) =>
      s.key === key
        ? { key, dir: s.dir === "asc" ? "desc" : "asc" }
        : { key, dir: FINDING_SORT_DESC_FIRST.has(key) ? "desc" : "asc" },
    );
    setPage(1);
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

  const narrowed = search !== "" || sev !== "all" || priority !== "all" || (!!narrow && narrow !== "unresolved");
  // A filter or view change starts from the first page, with nothing ticked.
  // The view is kept in the address once a status no longer implies it.
  const filter = (patch: Parameters<typeof setParams>[0]) => {
    setParams({ view: view === "open" ? "" : view, ...patch });
    setPage(1);
  };
  const canTriage = can("findings:triage");

  // "Assigned to me" is for those findings are given to — or anyone who has some.
  const shown = FINDING_VIEW_ORDER.filter(
    (v) => v !== "mine" || user?.role === "Developer" || (counts?.mine ?? 0) > 0 || view === "mine",
  );
  const sevCounts = summary.data;
  // With no finding at all, every view says how findings come.
  const [emptyTitle, emptyText] = EMPTY[counts?.all === 0 ? "all" : view];

  return (
    <Tabs value={view} onValueChange={(v) => filter({ view: v === "open" ? "" : v, status: "" })}>
      <PageHeader
        title="Findings"
        description={
          counts
            ? `${counts.open > 0 ? `${count(counts.open)} open` : "Nothing open"}${
                counts.triage > 0 ? ` · ${count(counts.triage)} waiting for triage` : ""
              }`
            : undefined
        }
        info="Severity is CVSS 4.0: the engine proposes a vector, a person confirms it. The AI never produces findings."
        actions={
          <>
            {canTriage && (
              <Button asChild>
                <Link to="/findings/rules">Rules for false positives</Link>
              </Button>
            )}
            <Button disabled={total === 0} loading={exporting} onClick={() => void runExport()}>
              <Download /> Export CSV
            </Button>
            <ManualFindingDialog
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
        <TabsList aria-label="Saved views">
          {shown.map((v) => (
            <TabsTrigger key={v} value={v} title={FINDING_VIEW[v].hint}>
              {FINDING_VIEW[v].label}
              {counts && <Count n={counts[v]} />}
            </TabsTrigger>
          ))}
        </TabsList>
      </PageHeader>
      <TabsContent value={view}>
        <PageBody className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="w-full sm:w-72">
              <SearchInput
                label="Search findings"
                placeholder="Search title, CWE, CVE, endpoint, target"
                value={search}
                onChange={(q) => {
                  setSearch(q);
                  setPage(1);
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
          </div>
          {selected.length > 0 && <BulkBar rows={selected} onDone={clear} />}
          <Panel className="overflow-hidden">
            <FindingsTable
              label={`${FINDING_VIEW[view].label} findings`}
              rows={rows}
              isPending={query.isPending}
              isError={query.isError}
              error={query.error}
              onRetry={() => void query.refetch()}
              sort={sort}
              onSort={toggle}
              // Ticking rows is for changing them together: triage's to do.
              selection={
                canTriage
                  ? {
                      selected: ticked,
                      toggle: (id) =>
                        setTicked((s) => {
                          const next = new Set(s);
                          if (!next.delete(id)) next.add(id);
                          return next;
                        }),
                      setAll: (ids, on) => setTicked(on ? new Set(ids) : new Set()),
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
                      filter({ q: "", sev: "all", status: "", priority: "all" });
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
              setPage={setPage}
              pageSizeOptions={total > PAGE_SIZES[0] ? PAGE_SIZES : undefined}
              onPageSizeChange={(n) => filter({ size: String(n) })}
            />
          </Panel>
        </PageBody>
      </TabsContent>
    </Tabs>
  );
}
