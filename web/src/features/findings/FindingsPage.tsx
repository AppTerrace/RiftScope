import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  Pagination,
  Panel,
  SearchInput,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { api, type ApiError } from "@/lib/api";
import { downloadText, toCsv } from "@/lib/csv";
import { CONFIDENCE, FINDING_STATUS, PRIORITY, SEVERITY_ORDER } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { FindingRow, FindingStatus, FindingSummary, Priority, Severity } from "@/lib/types";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import type { SortState } from "@/lib/useSort";
import { FindingDetailDialog } from "./FindingDetailDialog";
import { FindingsTable } from "./FindingsTable";
import { FINDING_SORT_DESC_FIRST, FINDING_SORT_PARAM, type FindingSortKey } from "./findingSort";
import { ManualFindingDialog } from "./ManualFindingDialog";

type SevFilter = Severity | "all";
/** "unresolved" is every status that still needs work; "leads" is what no
 *  engine was sure of and nobody has looked at, "established" everything
 *  else; the rest are single statuses. */
type StatusFilter = FindingStatus | "all" | "unresolved" | "leads" | "established";
type PriorityFilter = Priority | "all";

const STATUS_FILTERS: FindingStatus[] = [
  "open", "confirmed", "assigned", "in_progress", "fix_claimed",
  "retest", "reopened", "closed", "risk_accepted", "false_positive",
];
const PRIORITIES: Priority[] = ["p1", "p2", "p3", "p4"];
const PAGE_SIZES = [25, 50, 100] as const;

/** The most rows GET /findings returns at once. */
const EXPORT_PAGE = 1000;

interface Filters {
  q: string;
  sev: SevFilter;
  status: StatusFilter;
  priority: PriorityFilter;
}

/** The filters as GET /findings and /findings/summary take them. */
function filterParams({ q, sev, status, priority }: Filters): URLSearchParams {
  const p = new URLSearchParams();
  if (q.trim()) p.set("q", q.trim());
  if (sev !== "all") p.set("severity", sev);
  if (status === "unresolved") p.set("unresolved", "true");
  else if (status === "leads") p.set("lead", "true");
  else if (status === "established") p.set("lead", "false");
  else if (status !== "all") p.set("status", status);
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

function exportCsv(rows: FindingRow[]) {
  const csv = toCsv(
    ["Priority", "Severity", "CVSS 4.0", "Status", "Title", "CWE", "CVE", "OWASP", "Target", "Endpoint", "Parameter", "Confidence", "Severity confirmed", "Last seen"],
    rows.map((f) => [
      f.priority ? PRIORITY[f.priority].label : "",
      f.severity,
      f.cvss4_score > 0 ? f.cvss4_score.toFixed(1) : "",
      FINDING_STATUS[f.status].label,
      f.title,
      f.cwe,
      f.cve,
      f.owasp_category,
      f.target_hostname,
      f.endpoint,
      f.param,
      CONFIDENCE[f.confidence],
      f.severity_confirmed ? "yes" : "no",
      f.last_seen_at,
    ]),
  );
  downloadText(`riftscope-findings-${new Date().toISOString().slice(0, 10)}.csv`, csv);
  toast(`Exported ${rows.length} finding${rows.length === 1 ? "" : "s"}`, { tone: "success" });
}

export function FindingsPage() {
  // Filters live in the URL: links from the Overview land pre-filtered, and a
  // finding opened here can be shared by its address.
  const [params, setParams] = useQueryState({
    q: "", sev: "all", status: "all", priority: "all", finding: "", size: "25",
  });
  const sev = oneOf<SevFilter>(params.sev, ["all", ...SEVERITY_ORDER], "all");
  const status = oneOf<StatusFilter>(params.status, ["all", "unresolved", "leads", "established", ...STATUS_FILTERS], "all");
  const priority = oneOf<PriorityFilter>(params.priority, ["all", ...PRIORITIES], "all");
  const pageSize = Number(oneOf(params.size, PAGE_SIZES.map(String), "25"));
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const [sort, setSort] = useState<SortState<FindingSortKey>>({ key: "prio", dir: "asc" });
  const [requested, setPage] = useState(1);
  const [exporting, setExporting] = useState(false);

  // The server filters, sorts and pages (there can be tens of thousands of
  // findings). The search it runs is the one in the URL, which follows the
  // field a beat later, so typing does not send a request per keystroke.
  const filters: Filters = { q: params.q, sev, status, priority };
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
  // Everything except severity, so the severity tabs count what each would show.
  const summary = useQuery({
    queryKey: ["findings", "summary", { ...filters, sev: "all" }],
    queryFn: () => api.get<FindingSummary>(`/findings/summary?${filterParams({ ...filters, sev: "all" })}`),
    placeholderData: keepPreviousData,
  });
  const counts = summary.data;

  const total = query.data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  // The list shrank under the page being shown (a finding closed elsewhere):
  // fall back to the last page there is.
  if (query.data && !query.isPlaceholderData && requested > pageCount) setPage(pageCount);
  const page = Math.min(requested, pageCount);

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
      exportCsv(await fetchAll(filters, sort));
    } catch (e) {
      toast("Couldn't export the findings", { tone: "error", description: (e as ApiError).message });
    } finally {
      setExporting(false);
    }
  };

  const narrowed = search !== "" || sev !== "all" || status !== "all" || priority !== "all";
  // A filter change starts from the first page.
  const filter = (patch: Parameters<typeof setParams>[0]) => {
    setParams(patch);
    setPage(1);
  };

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Findings & remediation"
        description="Triage, rate and drive findings to closed."
        info="Severity is CVSS 4.0 — the engine proposes a vector, a human confirms it. The AI never produces findings."
        actions={
          <>
            <Button size="sm" disabled={total === 0} loading={exporting} onClick={() => void runExport()}>
              <Download /> Export CSV
            </Button>
            <ManualFindingDialog />
          </>
        }
      />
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
          <Segmented<SevFilter>
            label="Filter by severity"
            value={sev}
            onChange={(v) => filter({ sev: v })}
            options={[
              { value: "all", label: "All", count: counts?.total ?? 0 },
              ...SEVERITY_ORDER.map((s) => ({
                value: s as SevFilter,
                label: s.charAt(0).toUpperCase() + s.slice(1),
                count: counts?.by_severity[s] ?? 0,
              })),
            ]}
          />
          <div className="ml-auto flex items-center gap-2">
            <Select value={status} onValueChange={(v) => filter({ status: v })}>
              <SelectTrigger aria-label="Filter by status" className="w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Any status</SelectItem>
                <SelectItem value="unresolved">Needs work</SelectItem>
                <SelectItem value="established">In reports</SelectItem>
                <SelectItem value="leads">Leads, not confirmed</SelectItem>
                <SelectSeparator />
                {STATUS_FILTERS.map((s) => (
                  <SelectItem key={s} value={s}>{FINDING_STATUS[s].label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={priority} onValueChange={(v) => filter({ priority: v })}>
              <SelectTrigger aria-label="Filter by priority" className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Any priority</SelectItem>
                {PRIORITIES.map((p) => (
                  <SelectItem key={p} value={p}>{PRIORITY[p].label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <Panel className="overflow-hidden">
          <FindingsTable
            rows={query.data?.items}
            isPending={query.isPending}
            isError={query.isError}
            error={query.error}
            onRetry={() => void query.refetch()}
            sort={sort}
            onSort={toggle}
            onOpen={(id) => setParams({ finding: id })}
            emptyTitle={narrowed ? "No findings match" : "No findings yet"}
            emptyDescription={
              narrowed
                ? "Try a different search or filter."
                : "Run a scan on a verified, ready target, or add a finding by hand."
            }
            emptyAction={
              narrowed ? (
                <Button
                  size="sm"
                  onClick={() => {
                    setSearch("");
                    filter({ q: "", sev: "all", status: "all", priority: "all" });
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
      <FindingDetailDialog
        findingId={params.finding || null}
        open={!!params.finding}
        onOpenChange={(o) => !o && setParams({ finding: "" })}
      />
    </div>
  );
}
