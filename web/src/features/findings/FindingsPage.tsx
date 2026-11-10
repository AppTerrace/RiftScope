import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useMemo } from "react";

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
import { api } from "@/lib/api";
import { downloadText, toCsv } from "@/lib/csv";
import { CONFIDENCE, FINDING_STATUS, PRIORITY, SEVERITY_ORDER, UNRESOLVED_STATUSES } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { FindingRow, FindingStatus, Priority, Severity } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { useSort } from "@/lib/useSort";
import { FindingDetailDialog } from "./FindingDetailDialog";
import { FindingsTable } from "./FindingsTable";
import { FINDING_SORT } from "./findingSort";
import { ManualFindingDialog } from "./ManualFindingDialog";

type SevFilter = Severity | "all";
/** "unresolved" is every status that still needs work; the rest are single statuses. */
type StatusFilter = FindingStatus | "all" | "unresolved";
type PriorityFilter = Priority | "all";

const STATUS_FILTERS: FindingStatus[] = [
  "open", "confirmed", "assigned", "in_progress", "fix_claimed",
  "retest", "reopened", "closed", "risk_accepted", "false_positive",
];
const PRIORITIES: Priority[] = ["p1", "p2", "p3", "p4"];
const PAGE_SIZES = [25, 50, 100] as const;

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
  const status = oneOf<StatusFilter>(params.status, ["all", "unresolved", ...STATUS_FILTERS], "all");
  const priority = oneOf<PriorityFilter>(params.priority, ["all", ...PRIORITIES], "all");
  const pageSize = Number(oneOf(params.size, PAGE_SIZES.map(String), "25"));
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));

  const query = useQuery({ queryKey: ["findings"], queryFn: () => api.get<FindingRow[]>("/findings") });
  const all = useMemo(() => query.data ?? [], [query.data]);

  // Everything except severity, so the severity tabs count what each would show.
  const base = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all.filter(
      (f) =>
        (status === "all" ||
          (status === "unresolved" ? UNRESOLVED_STATUSES.includes(f.status) : f.status === status)) &&
        (priority === "all" || f.priority === priority) &&
        (!q ||
          [f.title, f.cwe, f.cve, f.endpoint, f.param, f.target_hostname, f.owasp_category].some((v) =>
            v.toLowerCase().includes(q),
          )),
    );
  }, [all, search, status, priority]);

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: base.length };
    for (const f of base) c[f.severity] = (c[f.severity] ?? 0) + 1;
    return c;
  }, [base]);

  const filtered = useMemo(() => base.filter((f) => sev === "all" || f.severity === sev), [base, sev]);
  const { sort, toggle, sorted } = useSort(filtered, FINDING_SORT, { key: "prio", dir: "asc" });
  const paging = usePagination(sorted, pageSize);

  const narrowed = search !== "" || sev !== "all" || status !== "all" || priority !== "all";
  // A filter change starts from the first page.
  const filter = (patch: Parameters<typeof setParams>[0]) => {
    setParams(patch);
    paging.setPage(1);
  };

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Findings & remediation"
        description="Triage, rate and drive findings to closed. Severity is CVSS 4.0 — the engine proposes a vector, a human confirms it. The AI never produces findings."
        actions={
          <>
            <Button size="sm" disabled={sorted.length === 0} onClick={() => exportCsv(sorted)}>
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
                paging.setPage(1);
              }}
            />
          </div>
          <Segmented<SevFilter>
            label="Filter by severity"
            value={sev}
            onChange={(v) => filter({ sev: v })}
            options={[
              { value: "all", label: "All", count: counts.all ?? 0 },
              ...SEVERITY_ORDER.map((s) => ({
                value: s as SevFilter,
                label: s.charAt(0).toUpperCase() + s.slice(1),
                count: counts[s] ?? 0,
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
            rows={paging.pageItems}
            isPending={query.isPending}
            isError={query.isError}
            error={query.error}
            onRetry={() => void query.refetch()}
            sort={sort}
            onSort={toggle}
            onOpen={(id) => setParams({ finding: id })}
            emptyTitle={all.length > 0 ? "No findings match" : "No findings yet"}
            emptyDescription={
              all.length > 0
                ? "Try a different search or filter."
                : "Run a scan on a verified, ready target, or add a finding by hand."
            }
            emptyAction={
              all.length > 0 && narrowed ? (
                <Button
                  size="sm"
                  onClick={() => {
                    setSearch("");
                    filter({ sev: "all", status: "all", priority: "all" });
                  }}
                >
                  Clear filters
                </Button>
              ) : undefined
            }
          />
          <Pagination
            {...paging}
            pageSizeOptions={all.length > PAGE_SIZES[0] ? PAGE_SIZES : undefined}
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
