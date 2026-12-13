import { useQuery } from "@tanstack/react-query";
import { FolderKanban, Plus } from "lucide-react";
import { useMemo } from "react";
import { Link, useNavigate } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  SearchInput,
  Segmented,
  SeverityBadge,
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
import { useAuth } from "@/features/auth/useAuth";
import { OpenFindingsCell } from "@/features/targets/SeverityBar";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { SampleBadge } from "@/features/sample/SampleBadge";
import { useCreateSample, useSample } from "@/features/sample/useSample";
import { dayTimeIn, relativeTime, windowPhase } from "@/lib/format";
import { CRITICALITY, PROJECT_STATUS } from "@/lib/labels";
import type { Criticality, ProjectRow, Severity } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { usePagination, useStoredPageSize } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { useSort } from "@/lib/useSort";
import { RestrictedBadge } from "./RestrictedBadge";
import { NewProjectDialog } from "./NewProjectDialog";
import { projectNeeds, type Need } from "./readiness";

const STATUS_FILTERS = ["all", "active", "draft", "closed"] as const;
type StatusFilter = (typeof STATUS_FILTERS)[number];

const CRITICALITY_RANK: Criticality[] = ["low", "medium", "high", "critical"];
const SEVERITY_WEIGHT: Record<Severity, number> = { critical: 1e8, high: 1e6, medium: 1e4, low: 1e2, info: 1 };

type SortKey = "project" | "status" | "window" | "needs" | "findings" | "targets" | "criticality" | "pic";

/** The order of urgency: active projects whose window closes soonest (one
 *  already ended first), then drafts by when they open, then closed ones,
 *  most recently ended first. */
function windowOrder(e: ProjectRow): string {
  if (e.status === "active") return `0 ${e.window_end}`;
  if (e.status === "draft") return `1 ${e.window_start}`;
  return `2 ${String(9e15 - Date.parse(e.window_end)).padStart(16, "0")}`;
}

const SORT: Record<SortKey, (e: ProjectRow) => string | number | null> = {
  project: (e) => e.name,
  status: (e) => PROJECT_STATUS[e.status].label,
  window: windowOrder,
  needs: (e) => projectNeeds(e).length || null,
  findings: (e) =>
    (Object.keys(SEVERITY_WEIGHT) as Severity[]).reduce((n, s) => n + (e.open_findings?.[s] ?? 0) * SEVERITY_WEIGHT[s], 0) ||
    null,
  targets: (e) => e.target_count,
  criticality: (e) => CRITICALITY_RANK.indexOf(e.criticality),
  pic: (e) => e.pic || null,
};

const NO_FINDINGS: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

const PAGE_SIZES = [10, 25, 50, 100] as const;
const PAGE_SIZE_KEY = "rs.projects.pageSize";

/** How the projects stand, for the line under the title: "2 active · 1
 *  draft · Patient Portal Assessment closes in 3 days". */
function standing(rows: readonly ProjectRow[], now: number): string | undefined {
  if (rows.length === 0) return undefined;
  const active = rows.filter((r) => r.status === "active");
  const drafts = rows.filter((r) => r.status === "draft").length;
  const parts: string[] = [];
  if (active.length > 0) parts.push(`${active.length.toLocaleString()} active`);
  if (drafts > 0) parts.push(`${drafts.toLocaleString()} ${drafts === 1 ? "draft" : "drafts"}`);
  if (parts.length === 0) parts.push(`${rows.length.toLocaleString()} closed`);
  // The active window that closes soonest, within the week.
  const closing = active
    .filter((r) => {
      const end = Date.parse(r.window_end);
      return end > now && end - now < 7 * 864e5;
    })
    .sort((a, b) => Date.parse(a.window_end) - Date.parse(b.window_end))[0];
  if (closing) parts.push(`${closing.name} closes ${relativeTime(closing.window_end, now)}`);
  return parts.join(" · ");
}

const NEED_TONE: Record<Need["tone"], string> = {
  warning: "border-transparent bg-[color-mix(in_srgb,var(--sev-medium)_12%,var(--surface))] text-[var(--sev-medium)]",
  accent: "border-accent-line/50 bg-accent-weak text-accent-text",
  neutral: "border-transparent bg-surface-active text-fg-muted",
};

function Needs({ needs, className }: { needs: Need[]; className?: string }) {
  if (needs.length === 0) return <span className={cn("text-xs text-fg-subtle", className)}>—</span>;
  return (
    <span className={cn("flex flex-wrap gap-1", className)}>
      {needs.map((n) => (
        <span
          key={n.key}
          className={cn(
            "inline-flex h-5 items-center rounded-[var(--radius-sm)] border px-1.5 text-xs font-medium whitespace-nowrap",
            NEED_TONE[n.tone],
          )}
        >
          {n.label}
        </span>
      ))}
    </span>
  );
}

export function ProjectsPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const canManage = can("projects:manage");
  // Someone who may not read targets (a client viewer) has no Targets column.
  const canTargets = can("targets:read");
  const [params, setParams] = useQueryState({ q: "", status: "all", new: "" });
  const filter = oneOf<StatusFilter>(params.status, STATUS_FILTERS, "all");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const now = useNow(false);

  // Each row carries what the list shows of it: no request per project.
  const query = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<ProjectRow[]>("/projects"),
  });

  // Search first, so the status tabs count what each would show.
  const searched = useMemo(() => {
    const q = search.trim().toLowerCase();
    const data = query.data ?? [];
    if (!q) return data;
    return data.filter((e) =>
      [e.name, e.organization_name, e.description, e.pic].some((v) => v.toLowerCase().includes(q)),
    );
  }, [query.data, search]);

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: searched.length };
    for (const e of searched) c[e.status] = (c[e.status] ?? 0) + 1;
    return c;
  }, [searched]);

  const filtered = useMemo(
    () => searched.filter((e) => filter === "all" || e.status === filter),
    [searched, filter],
  );
  const { sort, toggle, sorted } = useSort(filtered, SORT, { key: "window", dir: "asc" });
  const [pageSize, setPageSize] = useStoredPageSize(PAGE_SIZE_KEY, PAGE_SIZES, PAGE_SIZES[0]);
  const paging = usePagination(sorted, pageSize);
  // A new size keeps the first row on screen in view rather than jumping back to the start.
  const changePageSize = (size: number) => {
    paging.setPage(Math.floor(((paging.page - 1) * pageSize) / size) + 1);
    setPageSize(size);
  };

  const sample = useSample(canManage);
  const createSample = useCreateSample();
  // /projects?new=1 opens New project (the N P shortcut, the command palette).
  const creating = canManage && params.new === "1";
  const newButton = (
    <Button variant="primary" onClick={() => setParams({ new: "1" })}>
      <Plus />
      New project
    </Button>
  );

  return (
    <div>
      <PageHeader
        title="Projects"
        description={standing(query.data ?? [], now)}
        info="Scoped assessments under a signed Rules of Engagement. Nothing runs outside an active project's window. Needs says what a project waits for: its RoE, targets to verify, plans to approve."
        actions={
          canManage && (
            <>
              {/* An install with a practice target and no sample project yet. */}
              {sample.data?.available && !sample.data.project_id && can("targets:manage") && (
                <Button loading={createSample.isPending} onClick={() => createSample.mutate()}>
                  Create the sample project
                </Button>
              )}
              {newButton}
            </>
          )
        }
      />
      <PageBody className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-full sm:w-64">
            <SearchInput
              label="Search projects"
              placeholder="Search project or organization"
              value={search}
              onChange={(q) => {
                setSearch(q);
                paging.setPage(1);
              }}
            />
          </div>
          <Segmented<StatusFilter>
            label="Filter by status"
            value={filter}
            onChange={(status) => {
              setParams({ status });
              paging.setPage(1);
            }}
            options={[
              { value: "all", label: "All", count: counts.all ?? 0 },
              { value: "active", label: "Active", count: counts.active ?? 0 },
              { value: "draft", label: "Draft", count: counts.draft ?? 0 },
              { value: "closed", label: "Closed", count: counts.closed ?? 0 },
            ]}
          />
        </div>
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={4} cols={6} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : sorted.length > 0 ? (
            <>
              <Table
                // Spelled out, not computed: Tailwind only generates classes it can read in the source.
                // Narrower, in this order: Description, Person in charge, Criticality,
                // Targets, Open findings, Needs (then under the name), Window (then under the name).
                className={
                  canTargets
                    ? "@max-7xl:[&_tr>*:nth-child(9)]:hidden @max-6xl:[&_tr>*:nth-child(8)]:hidden @max-5xl:[&_tr>*:nth-child(7)]:hidden @max-4xl:[&_tr>*:nth-child(6)]:hidden @max-3xl:[&_tr>*:nth-child(5)]:hidden @max-2xl:[&_tr>*:nth-child(4)]:hidden @max-xl:[&_tr>*:nth-child(3)]:hidden"
                    : "@max-7xl:[&_tr>*:nth-child(8)]:hidden @max-6xl:[&_tr>*:nth-child(7)]:hidden @max-5xl:[&_tr>*:nth-child(6)]:hidden @max-3xl:[&_tr>*:nth-child(5)]:hidden @max-2xl:[&_tr>*:nth-child(4)]:hidden @max-xl:[&_tr>*:nth-child(3)]:hidden"
                }
                framed={false}
              >
                <Thead>
                  <Tr>
                    <SortTh sortKey="project" sort={sort} onSort={toggle}>Project</SortTh>
                    <SortTh sortKey="status" sort={sort} onSort={toggle}>Status</SortTh>
                    <SortTh sortKey="window" sort={sort} onSort={toggle}>Window</SortTh>
                    <SortTh sortKey="needs" sort={sort} onSort={toggle}>Needs</SortTh>
                    <SortTh sortKey="findings" sort={sort} onSort={toggle}>Open findings</SortTh>
                    {canTargets && (
                      <SortTh sortKey="targets" sort={sort} onSort={toggle}>Targets</SortTh>
                    )}
                    <SortTh sortKey="criticality" sort={sort} onSort={toggle}>Criticality</SortTh>
                    <SortTh sortKey="pic" sort={sort} onSort={toggle}>Person in charge</SortTh>
                    <Th>Description</Th>
                  </Tr>
                </Thead>
                <Tbody>
                  {paging.pageItems.map((e) => {
                    const st = PROJECT_STATUS[e.status];
                    const win = windowPhase(e.window_start, e.window_end, now);
                    const needs = projectNeeds(e, now);
                    const winLabel = win.phase === "closed" ? `ended ${relativeTime(e.window_end, now)}` : win.label;
                    return (
                      <Tr key={e.id} className="cursor-pointer" onClick={() => navigate(`/projects/${e.id}`)}>
                        <Td className="min-w-[12rem]">
                          {/* A real link, so the row is reachable by keyboard and opens in a new tab. */}
                          <Link
                            to={`/projects/${e.id}`}
                            className="font-medium text-fg hover:underline"
                            onClick={(ev) => ev.stopPropagation()}
                          >
                            {e.name}
                          </Link>
                          {e.is_sample && <SampleBadge className="ml-1.5 align-middle" />}
                          {e.restricted && <RestrictedBadge className="ml-1.5 align-middle" />}
                          <div className="text-xs text-fg-subtle">
                            {e.organization_name}
                            {/* The Window column folds in here when the table is narrow. */}
                            {e.status !== "closed" && <span className="@xl:hidden"> · {winLabel}</span>}
                          </div>
                          {/* …and the Needs column. */}
                          {needs.length > 0 && <Needs needs={needs} className="mt-1 @2xl:hidden" />}
                        </Td>
                        <Td>
                          <StatusDot tone={st.tone} label={st.label} pulse={e.status === "active" && e.window_open} />
                        </Td>
                        <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
                          {e.status === "closed" ? (
                            "—"
                          ) : (
                            <span
                              title={`${dayTimeIn(e.window_start, e.timezone)} – ${dayTimeIn(e.window_end, e.timezone)}`}
                              className={
                                win.phase === "closed" || win.soon
                                  ? "text-danger"
                                  : win.phase === "open"
                                    ? "text-fg"
                                    : undefined
                              }
                            >
                              {winLabel}
                            </span>
                          )}
                        </Td>
                        <Td>
                          <Needs needs={needs} />
                        </Td>
                        <Td>
                          <OpenFindingsCell counts={e.open_findings ?? NO_FINDINGS} />
                        </Td>
                        {canTargets && (
                          <Td className="font-mono text-xs text-fg-muted tabular-nums">
                            {e.target_count === null || e.target_count === undefined
                              ? "—"
                              : e.target_count.toLocaleString()}
                          </Td>
                        )}
                        <Td>
                          <SeverityBadge severity={CRITICALITY[e.criticality].severity} />
                        </Td>
                        <Td className="max-w-[14rem]">
                          {e.pic ? (
                            <span className="line-clamp-2 text-sm text-fg" title={e.pic}>
                              {e.pic}
                            </span>
                          ) : (
                            <span className="text-xs text-fg-subtle">—</span>
                          )}
                        </Td>
                        <Td className="max-w-[22rem] min-w-[12rem]">
                          {e.description ? (
                            <p className="line-clamp-2 text-xs text-fg-muted" title={e.description}>
                              {e.description}
                            </p>
                          ) : (
                            <span className="text-xs text-fg-subtle">—</span>
                          )}
                        </Td>
                      </Tr>
                    );
                  })}
                </Tbody>
              </Table>
              <Pagination {...paging} pageSizeOptions={PAGE_SIZES} onPageSizeChange={changePageSize} />
            </>
          ) : query.data && query.data.length > 0 ? (
            <EmptyState title="No projects match" description="Try a different search or status filter." />
          ) : (
            <EmptyState
              icon={FolderKanban}
              title="No projects yet"
              description="Open a project for a client organization to get started."
              action={canManage ? newButton : undefined}
            />
          )}
        </Panel>
      </PageBody>
      {canManage && (
        <NewProjectDialog
          open={creating}
          onOpenChange={(o) => setParams({ new: o ? "1" : "" })}
          onCreated={(p) => {
            // Back from the new project returns to the list, not to this dialog.
            setParams({ new: "" });
            navigate(`/projects/${p.id}`);
          }}
        />
      )}
    </div>
  );
}
