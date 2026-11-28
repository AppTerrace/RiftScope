import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useMemo, useState } from "react";

import {
  Badge,
  InfoTip,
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
import type { FindingRow, FindingStatus, ScanRow, Severity } from "@/lib/types";
import { usePagination } from "@/lib/usePagination";
import { useSort } from "@/lib/useSort";
import { FindingsTable } from "./FindingsTable";
import { FINDING_SORT } from "./findingSort";
import { ImportFindings } from "./ImportFindingsDialog";

const PAGE_SIZE = 25;

/** "latest": what the target's newest completed scan — or an app's newest
 *  build — reported (plus manual findings), so the results follow the latest
 *  run instead of accumulating; its count is the one the run itself shows.
 *  Where that scan is a round of a pentest, the latest run is the pentest:
 *  what any of its rounds reported, unless a later round looked again and
 *  no longer saw it.
 *  "all": every finding ever recorded; the ones the latest run did not report
 *  are marked "No longer seen" (it looked and they were gone) or "Not checked
 *  by latest run" (it did not look for them, so they are not taken as fixed). */
type View = "latest" | "all";

/** One target's findings. */
export function FindingsPanel({ targetId, app = false }: { targetId: string; app?: boolean }) {
  // The target's scans (the list the Scans panel shows, fetched once for
  // both): is its newest completed one a round of a pentest?
  const scans = useQuery({
    queryKey: ["target", targetId, "scans", "page"],
    queryFn: () => api.getPage<ScanRow>(`/targets/${targetId}/scans`),
    enabled: !app,
  });
  const pentest = useMemo(() => {
    const done = (scans.data?.items ?? []).filter((s) => s.status === "completed");
    const at = (s: ScanRow) => Date.parse(s.finished_at ?? s.created_at);
    const newest = done.reduce<ScanRow | null>((a, s) => (a === null || at(s) > at(a) ? s : a), null);
    return !!newest?.pentest_id;
  }, [scans.data]);
  // A mobile app has builds where another target has scans; a pentest, rounds.
  const run = app ? "build" : pentest ? "pentest" : "scan";
  const [view, setView] = useState<View>("latest");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [status, setStatus] = useState<FindingStatus | "all">("all");
  const query = useQuery({
    queryKey: ["target", targetId, "findings"],
    queryFn: () => api.get<FindingRow[]>(`/targets/${targetId}/findings`),
  });

  const all = useMemo(() => query.data ?? [], [query.data]);
  const latest = useMemo(() => all.filter((f) => f.latest_run === "reported"), [all]);
  // Left out of "latest" because the latest run did not look for them — said
  // so, so a narrower run does not silently empty the list.
  const notChecked = useMemo(() => all.filter((f) => f.latest_run === "not_checked").length, [all]);
  const inView = view === "latest" ? latest : all;
  const statuses = useMemo(() => [...new Set(all.map((f) => f.status))], [all]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return inView.filter(
      (f) =>
        (severity === "all" || f.severity === severity) &&
        (status === "all" || f.status === status) &&
        (!q ||
          [f.title, f.title_override ?? "", f.cwe, f.cve, f.endpoint].some((v) =>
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
          <>
            {all.length > 0 && (
              <Badge tone={open > 0 ? "outline" : "accent"} mono>
                {open} open
              </Badge>
            )}
            {/* Other tools report on addresses: an app's findings come from its builds. */}
            {!app && <ImportFindings targetId={targetId} />}
          </>
        }
      />
      {all.length > 0 && (
        <PanelToolbar>
          <Segmented<View>
            label="Which findings"
            value={view}
            onChange={filter(setView)}
            options={[
              { value: "latest", label: `Latest ${run}`, count: latest.length },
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
      {view === "latest" && notChecked > 0 && (
        <p className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 border-b border-border px-3.5 py-2 text-xs text-fg-muted">
          <span>
            {notChecked === 1 ? "1 finding" : `${notChecked.toLocaleString()} findings`} not checked by the latest{" "}
            {run} {notChecked === 1 ? "is" : "are"} left out here.
          </span>
          <InfoTip label="About findings not checked by the latest run">
            {notChecked === 1 ? "It comes" : "They come"} from an earlier {app ? "build" : "scan"}. The latest {run} did
            not look for {notChecked === 1 ? "it" : "them"}, so {notChecked === 1 ? "it is" : "they are"} not taken as
            fixed either.
          </InfoTip>
          <button
            type="button"
            className="text-fg underline underline-offset-2 hover:opacity-80"
            onClick={() => filter(setView)("all")}
          >
            Show all history
          </button>
        </p>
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
        emptyTitle={
          narrowed
            ? "No findings match"
            : view === "latest" && all.length > 0
              ? notChecked > 0
                ? `Latest ${run} reported nothing`
                : `Latest ${run} is clean`
              : "No findings"
        }
        emptyDescription={
          narrowed
            ? "Try a different search or filter."
            : view === "latest" && all.length > 0
              ? `The newest ${run} of this ${app ? "app" : "target"} reported nothing. Switch to All history for earlier findings.`
              : app
                ? "What the analysis of a build finds is filed here."
                : undefined
        }
      />
      <Pagination {...paging} />
    </Panel>
  );
}
