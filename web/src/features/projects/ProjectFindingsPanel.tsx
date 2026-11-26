import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";

import {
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
} from "@/components/ui";
import { FindingsTable } from "@/features/findings/FindingsTable";
import { FINDING_SORT } from "@/features/findings/findingSort";
import { FINDING_STATUS, SEVERITY_ORDER, UNRESOLVED_STATUSES } from "@/lib/labels";
import type { FindingStatus, Severity } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { useSort } from "@/lib/useSort";
import { projectFindingsQuery } from "./queries";

const PAGE_SIZE = 25;

/** "open": what still needs work; "all": every finding the project recorded. */
type View = "open" | "all";

/** Every finding of the project, across its targets: what still needs work
 *  first, worst priority first. Each opens its own page. */
export function ProjectFindingsPanel({ projectId }: { projectId: string }) {
  const query = useQuery(projectFindingsQuery(projectId));
  const [view, setView] = useState<View>("open");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [status, setStatus] = useState<FindingStatus | "all">("all");

  const all = useMemo(() => query.data ?? [], [query.data]);
  const open = useMemo(() => all.filter((f) => UNRESOLVED_STATUSES.includes(f.status)), [all]);
  const inView = view === "open" ? open : all;
  const statuses = useMemo(() => [...new Set(inView.map((f) => f.status))], [inView]);
  const filtered = useMemo(() => {
    const words = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return inView.filter((f) => {
      if (severity !== "all" && f.severity !== severity) return false;
      if (status !== "all" && f.status !== status) return false;
      if (words.length === 0) return true;
      const hay = [f.title, f.cwe, f.cve, f.endpoint, f.target_label, f.target_hostname].join(" ").toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }, [inView, search, severity, status]);
  const { sort, toggle, sorted } = useSort(filtered, FINDING_SORT, { key: "prio", dir: "asc" });
  const paging = usePagination(sorted, PAGE_SIZE);
  const filter =
    <T,>(set: (v: T) => void) =>
    (v: T) => {
      set(v);
      paging.setPage(1);
    };
  const narrowed = filtered.length < inView.length;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader eyebrow="Results" title="Findings" />
      {all.length > 0 && (
        <PanelToolbar>
          <Segmented<View>
            label="Which findings"
            value={view}
            onChange={(v) => {
              filter(setView)(v);
              setStatus("all");
            }}
            options={[
              { value: "open", label: "Open", count: open.length },
              { value: "all", label: "All", count: all.length },
            ]}
          />
          <div className="min-w-40 flex-1">
            <SearchInput
              label="Search findings"
              placeholder="Search title, target, CWE, CVE, endpoint"
              value={search}
              onChange={filter(setSearch)}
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
                  <SelectItem key={s} value={s}>
                    {s.charAt(0).toUpperCase() + s.slice(1)}
                  </SelectItem>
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
                  <SelectItem key={s} value={s}>
                    {FINDING_STATUS[s].label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </PanelToolbar>
      )}
      <FindingsTable
        label="Project findings"
        rows={paging.pageItems}
        isPending={query.isPending}
        isError={query.isError}
        error={query.error}
        onRetry={() => void query.refetch()}
        sort={sort}
        onSort={toggle}
        emptyTitle={narrowed ? "No findings match" : view === "open" && all.length > 0 ? "Nothing open" : "No findings yet"}
        emptyDescription={
          narrowed
            ? "Try a different search or filter."
            : view === "open" && all.length > 0
              ? "Every finding of this project is resolved. All shows them."
              : "What the project's scans find is listed here."
        }
      />
      <Pagination {...paging} />
    </Panel>
  );
}
