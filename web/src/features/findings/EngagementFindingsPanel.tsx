import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useMemo, useState } from "react";

import {
  Badge,
  Input,
  Pagination,
  Panel,
  PanelHeader,
  PanelToolbar,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { api } from "@/lib/api";
import { FINDING_STATUS, SEVERITY_ORDER } from "@/lib/labels";
import type { FindingRow, FindingStatus, Severity } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { useSort } from "@/lib/useSort";
import { FindingsTable } from "./FindingsTable";
import { FINDING_SORT } from "./findingSort";

const PAGE_SIZE = 5;

/** "latest": what each target's newest completed scan reported (plus manual
 *  findings), so the results follow the latest run instead of accumulating.
 *  "all": every finding ever recorded, older ones marked "earlier scan". */
type View = "latest" | "all";

export function EngagementFindingsPanel({ engagementId }: { engagementId: string }) {
  const [view, setView] = useState<View>("latest");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [status, setStatus] = useState<FindingStatus | "all">("all");
  const query = useQuery({
    queryKey: ["engagement-findings", engagementId],
    queryFn: () => api.get<FindingRow[]>(`/engagements/${engagementId}/findings`),
  });

  const all = useMemo(() => query.data ?? [], [query.data]);
  const latest = useMemo(() => all.filter((f) => f.in_latest_scan), [all]);
  const inView = view === "latest" ? latest : all;
  const statuses = useMemo(() => [...new Set(all.map((f) => f.status))], [all]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return inView.filter(
      (f) =>
        (severity === "all" || f.severity === severity) &&
        (status === "all" || f.status === status) &&
        (!q ||
          [f.title, f.cwe, f.cve, f.endpoint, f.target_hostname].some((v) =>
            v.toLowerCase().includes(q),
          )),
    );
  }, [inView, search, severity, status]);
  const { sort, toggle, sorted } = useSort(filtered, FINDING_SORT, { key: "prio", dir: "asc" });
  const paging = usePagination(sorted, PAGE_SIZE);
  const filter =
    <T,>(set: (v: T) => void) =>
    (v: T) => {
      set(v);
      paging.setPage(1);
    };

  const open = inView.filter((f) => f.status === "open" || f.status === "confirmed").length;
  const narrowed = filtered.length < inView.length;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Results"
        title="Findings"
        actions={
          all.length > 0 ? (
            <Badge tone={open > 0 ? "outline" : "accent"} mono>
              {open} open
            </Badge>
          ) : undefined
        }
      />
      {all.length > 0 && (
        <PanelToolbar>
          <Segmented<View>
            label="Which findings"
            value={view}
            onChange={filter(setView)}
            options={[
              { value: "latest", label: "Latest scan", count: latest.length },
              { value: "all", label: "All history", count: all.length },
            ]}
          />
          <div className="min-w-40 flex-1">
            <Input
              leading={<Search />}
              placeholder="Search title, CWE, CVE, endpoint"
              aria-label="Search findings"
              value={search}
              onChange={(ev) => filter(setSearch)(ev.target.value)}
            />
          </div>
          <div className="w-32 shrink-0">
            <Select value={severity} onValueChange={filter((v: string) => setSeverity(v as Severity | "all"))}>
              <SelectTrigger aria-label="Filter by severity">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Any severity</SelectItem>
                {SEVERITY_ORDER.map((s) => (
                  <SelectItem key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="w-36 shrink-0">
            <Select value={status} onValueChange={filter((v: string) => setStatus(v as FindingStatus | "all"))}>
              <SelectTrigger aria-label="Filter by status">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Any status</SelectItem>
                {statuses.map((s) => (
                  <SelectItem key={s} value={s}>{FINDING_STATUS[s].label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </PanelToolbar>
      )}
      <FindingsTable
        rows={paging.pageItems}
        isPending={query.isPending}
        isError={query.isError}
        error={query.error}
        onRetry={() => void query.refetch()}
        showHost={false}
        sort={sort}
        onSort={toggle}
        emptyTitle={narrowed ? "No findings match" : view === "latest" && all.length > 0 ? "Latest scan is clean" : "No findings"}
        emptyDescription={
          narrowed
            ? "Try a different search or filter."
            : view === "latest" && all.length > 0
              ? "The newest scan of each target reported nothing. Switch to All history for earlier findings."
              : undefined
        }
      />
      <Pagination {...paging} />
    </Panel>
  );
}
