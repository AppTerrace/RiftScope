import { useQuery } from "@tanstack/react-query";
import { Crosshair, Plus } from "lucide-react";
import { Fragment, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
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
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { liveByTarget, useLiveScans } from "@/features/scans/liveScans";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { TARGET_TYPE } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import { TARGET_FILTER_LABEL, targetState, type TargetFilter, type TargetStateKey } from "@/lib/targetState";
import type { Project, TargetType } from "@/lib/types";
import type { ScanRow } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { usePagination } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { useSort } from "@/lib/useSort";
import { AddTargetsDialog } from "./AddTargetsDialog";
import { OpenFindingsCell } from "./SeverityBar";
import { SEVERITIES, total } from "./severity";
import { TARGET_CELL } from "./TargetAddress";
import { TargetName } from "./TargetName";
import { TargetStateChip } from "./TargetStateChip";
import { TargetTypeLabel } from "./TargetTypeLabel";
import { lastRunWhen, plural } from "./targetOverview";
import { countRuns, runFilterOf, type RunFilter } from "./runFilters";
import { RunStrip, TargetRunCell, TargetRunFoot } from "./TargetRuns";

// "actionable" stays the address of "Ready to scan", so old links keep working.
const FILTERS = ["all", "actionable", "needs_verification", "letter_in_review", "not_scannable"] as const;
type Filter = (typeof FILTERS)[number];
const FILTER_OF: Record<TargetFilter, Exclude<Filter, "all">> = {
  ready: "actionable",
  needs_verification: "needs_verification",
  letter_in_review: "letter_in_review",
  not_scannable: "not_scannable",
};
/** The filters' addresses before there was one per state. */
const LEGACY: Record<string, Filter> = { locked: "not_scannable", unverified: "needs_verification" };

/** Ready first, then what someone can unlock, then what is over. */
const STATE_ORDER: TargetStateKey[] = [
  "ready",
  "needs_verification",
  "letter_in_review",
  "not_marked_ready",
  "roe_not_covered",
  "project_draft",
  "outside_window",
  "locked",
  "app",
  "retired",
  "project_closed",
];

/** Most at risk first: the most criticals, then highs, and so on. A target
 *  nothing has run against yet has no risk to rank, and sorts last. */
function risk(t: TargetSummary): number | null {
  if (!t.last_run && !t.last_scan_at) return null;
  return SEVERITIES.reduce((n, s) => n * 1000 + Math.min(t.open_findings[s] ?? 0, 999), 0);
}

type SortKey = "target" | "type" | "project" | "state" | "risk" | "run";
const SORT: Record<SortKey, (t: TargetSummary) => string | number | null> = {
  target: (t) => t.label || t.hostname,
  type: (t) => TARGET_TYPE[t.type],
  project: (t) => t.project_name,
  state: (t) => STATE_ORDER.indexOf(targetState(t).key),
  risk,
  run: (t) => (t.last_run ? Date.parse(t.last_run.finished_at ?? t.last_run.created_at) : null),
};

const PAGE_SIZE = 25;

/** "8 targets · 4 ready to scan · 1 needs verification": how they stand. */
function standing(rows: TargetSummary[]): string {
  const by = (f: TargetFilter) => rows.filter((t) => targetState(t).filter === f).length;
  const parts = [plural(rows.length, "target")];
  const ready = by("ready");
  if (ready > 0) parts.push(`${ready.toLocaleString()} ready to scan`);
  const verify = by("needs_verification");
  if (verify > 0) parts.push(`${verify.toLocaleString()} ${verify === 1 ? "needs" : "need"} verification`);
  const letters = by("letter_in_review");
  if (letters > 0) parts.push(`${plural(letters, "letter")} in review`);
  return parts.join(" · ");
}

export function TargetsPage() {
  const { can } = useAuth();
  const [params, setParams] = useQueryState({ q: "", filter: "all", project: "", type: "", add: "" });
  const filter = LEGACY[params.filter] ?? oneOf<Filter>(params.filter, FILTERS, "all");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const query = useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetSummary[]>("/targets") });
  const all = useMemo(() => query.data ?? [], [query.data]);

  // The projects and kinds there are, for their filters.
  const projects = useMemo(
    () =>
      [...new Map(all.map((t) => [t.project_id, t.project_name])).entries()].sort((a, b) => a[1].localeCompare(b[1])),
    [all],
  );
  const types = useMemo(
    () => (Object.keys(TARGET_TYPE) as TargetType[]).filter((k) => all.some((t) => t.type === k)),
    [all],
  );
  const project = projects.some(([id]) => id === params.project) ? params.project : "";
  const type = (types as string[]).includes(params.type) ? (params.type as TargetType) : "";

  // Search and the project and type filters first, so the state filters count what each would show.
  const narrowed = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all.filter(
      (t) =>
        (!project || t.project_id === project) &&
        (!type || t.type === type) &&
        (!q ||
          [t.hostname, t.label, t.base_url, t.project_name, TARGET_TYPE[t.type]].some((v) =>
            v.toLowerCase().includes(q),
          )),
    );
  }, [all, search, project, type]);

  const counts = useMemo(() => {
    const out: Record<Filter, number> = {
      all: narrowed.length,
      actionable: 0,
      needs_verification: 0,
      letter_in_review: 0,
      not_scannable: 0,
    };
    for (const t of narrowed) out[FILTER_OF[targetState(t).filter]] += 1;
    return out;
  }, [narrowed]);
  // The runs under way, each by its target: shown in full while they work,
  // and counted in the strip above the table, which narrows it further.
  const live = useLiveScans();
  const liveOf = useMemo(() => liveByTarget(live.data), [live.data]);
  const runOf = (t: TargetSummary) => runFilterOf(t.last_run?.status ?? t.last_scan_status, liveOf.get(t.id));
  const runCounts = countRuns(narrowed, runOf);
  const [run, setRun] = useState<RunFilter | null>(null);
  // A count that has emptied (its run ended) narrows nothing any more.
  const byRun = run && runCounts[run] > 0 ? run : null;
  const filtered = useMemo(
    () =>
      narrowed.filter(
        (t) =>
          (filter === "all" || FILTER_OF[targetState(t).filter] === filter) &&
          (!byRun || runFilterOf(t.last_run?.status ?? t.last_scan_status, liveOf.get(t.id)) === byRun),
      ),
    [narrowed, filter, byRun, liveOf],
  );
  const { sort, toggle, sorted } = useSort(filtered, SORT, { key: "risk", dir: "desc" });
  const paging = usePagination(sorted, PAGE_SIZE);
  const rows = paging.pageItems;
  const narrow = (patch: Partial<typeof params>) => {
    setParams(patch);
    paging.setPage(1);
  };

  return (
    <div>
      <PageHeader
        title="Targets"
        description={query.data ? standing(all) : undefined}
        info={
          <>
            <p>Every target across your projects, and whether it can be scanned now.</p>
            <p>
              A target can be scanned once its ownership is verified, it is marked ready, its project is active
              inside its window, and the Rules of Engagement cover what testing it takes. Its state opens what is
              missing and who can lift it.
            </p>
          </>
        }
        actions={
          <AddTargetsAction open={params.add === "1"} onOpenChange={(o) => setParams({ add: o ? "1" : "" })} />
        }
      />
      <PageBody className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-full sm:w-56">
            <SearchInput
              label="Search targets"
              placeholder="Search name, host or project"
              value={search}
              onChange={(q) => {
                setSearch(q);
                paging.setPage(1);
              }}
            />
          </div>
          <Segmented<Filter>
            label="Filter targets"
            value={filter}
            onChange={(f) => narrow({ filter: f })}
            options={[
              { value: "all", label: "All", count: counts.all },
              ...(Object.keys(FILTER_OF) as TargetFilter[]).map((f) => ({
                value: FILTER_OF[f],
                label: TARGET_FILTER_LABEL[f],
                count: counts[FILTER_OF[f]],
              })),
            ]}
          />
          {projects.length > 1 && (
            <div className="w-48 max-w-full">
              <Select value={project || "any"} onValueChange={(v) => narrow({ project: v === "any" ? "" : v })}>
                <SelectTrigger aria-label="Filter by project">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="any">Any project</SelectItem>
                  {projects.map(([id, name]) => (
                    <SelectItem key={id} value={id}>
                      {name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
          {types.length > 1 && (
            <div className="w-36">
              <Select value={type || "any"} onValueChange={(v) => narrow({ type: v === "any" ? "" : v })}>
                <SelectTrigger aria-label="Filter by type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="any">Any type</SelectItem>
                  {types.map((k) => (
                    <SelectItem key={k} value={k}>
                      {TARGET_TYPE[k]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
        </div>
        <Panel className="overflow-hidden">
          {query.data && (
            <RunStrip
              counts={runCounts}
              value={byRun}
              onChange={(f) => {
                setRun(f);
                paging.setPage(1);
              }}
            />
          )}
          {query.isPending ? (
            <TableSkeleton rows={4} cols={6} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : rows.length > 0 ? (
            <>
              {/* Narrower, in this order: Type, Project, Last run, Open findings —
                  type and project said under the target's address instead. */}
              <Table
                className="@max-4xl:[&_tr>*:nth-child(2)]:hidden @max-3xl:[&_tr>*:nth-child(3)]:hidden @max-2xl:[&_tr>*:nth-child(6)]:hidden @max-lg:[&_tr>*:nth-child(5)]:hidden"
                framed={false}
              >
                <Thead>
                  <Tr>
                    <SortTh sortKey="target" sort={sort} onSort={toggle}>
                      Target
                    </SortTh>
                    <SortTh sortKey="type" sort={sort} onSort={toggle}>
                      Type
                    </SortTh>
                    <SortTh sortKey="project" sort={sort} onSort={toggle}>
                      Project
                    </SortTh>
                    <SortTh sortKey="state" sort={sort} onSort={toggle}>
                      State
                    </SortTh>
                    <SortTh sortKey="risk" sort={sort} onSort={toggle}>
                      Open findings
                    </SortTh>
                    <SortTh sortKey="run" sort={sort} onSort={toggle}>
                      Last run
                    </SortTh>
                  </Tr>
                </Thead>
                <Tbody>
                  {rows.map((t) => {
                    const liveRun = liveOf.get(t.id);
                    const running = liveRun?.status === "running";
                    return (
                      <Fragment key={t.id}>
                        <Tr className={cn(running && "bg-accent-weak/50")}>
                          <Td className={TARGET_CELL}>
                            <TargetName target={t} to={targetPath(t.project_id, t.id)} watch={t.watch}>
                              <div className="truncate text-xs text-fg-subtle @4xl:hidden">
                                {TARGET_TYPE[t.type]}
                                <span className="@3xl:hidden"> · {t.project_name}</span>
                              </div>
                            </TargetName>
                          </Td>
                          <Td>
                            <TargetTypeLabel type={t.type} />
                          </Td>
                          <Td className="whitespace-nowrap">
                            <Link to={`/projects/${t.project_id}`} className="text-fg-muted hover:text-fg">
                              {t.project_name}
                            </Link>
                          </Td>
                          <Td className="whitespace-nowrap">
                            <TargetStateChip target={t} />
                          </Td>
                          <Td>
                            {t.last_run || t.last_scan_at || total(t.open_findings) > 0 ? (
                              <OpenFindingsCell counts={t.open_findings} />
                            ) : (
                              <span className="text-xs whitespace-nowrap text-fg-subtle">
                                {t.type === "mobile_app" ? "Not analysed yet" : "Not scanned yet"}
                              </span>
                            )}
                          </Td>
                          <Td className="whitespace-nowrap">
                            <LastRunCell target={t} live={liveRun} canVerify={can("targets:verify")} />
                          </Td>
                        </Tr>
                        {running && <TargetRunFoot live={liveRun!} columns={6} />}
                      </Fragment>
                    );
                  })}
                </Tbody>
              </Table>
              <Pagination {...paging} />
            </>
          ) : all.length > 0 ? (
            <EmptyState title="No targets match" description="Try a different search or filter." />
          ) : (
            <EmptyState
              icon={Crosshair}
              title="No targets yet"
              description="Targets are added to a project."
              action={
                <Button asChild size="sm">
                  <Link to="/projects">Go to projects</Link>
                </Button>
              }
            />
          )}
        </Panel>
      </PageBody>
    </div>
  );
}

/** A target's newest run — the one at work in full, or its status over what
 *  it was and when — or, where nothing has run and its ownership is what
 *  stands in the way, the way to verify it or who it waits for. */
function LastRunCell({ target: t, live, canVerify }: { target: TargetSummary; live?: ScanRow; canVerify: boolean }) {
  const key = targetState(t).key;
  const settings = `${targetPath(t.project_id, t.id)}?tab=settings`;
  if (key === "needs_verification" && canVerify) {
    return (
      <Button asChild size="sm">
        <Link to={settings} aria-label={`Verify ${t.label || t.hostname}`}>
          Verify
        </Link>
      </Button>
    );
  }
  if (key === "letter_in_review" && !t.last_run) {
    return t.can_approve_letter ? (
      <Button asChild size="sm">
        <Link to={settings} aria-label={`Review the letter for ${t.label || t.hostname}`}>
          Review letter
        </Link>
      </Button>
    ) : (
      <span className="text-xs text-fg-muted">Waiting for a second Lead or Admin</span>
    );
  }
  const run = t.last_run;
  return (
    <TargetRunCell
      status={run?.status}
      live={live}
      note={run ? lastRunWhen(run) : undefined}
      label={run?.kind === "build" && run.status === "completed" ? "Analysed" : undefined}
      empty={<span className="text-xs text-fg-subtle">Never</span>}
    />
  );
}

/** "Add targets": the project they go to is the dialog's first field. A
 *  closed project takes none; a draft one does. */
function AddTargetsAction({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { can } = useAuth();
  const allowed = can("targets:manage") && can("projects:read");
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
    enabled: allowed,
  });
  if (!allowed) return null;
  const choices = (projects.data ?? [])
    .filter((p) => p.status !== "closed")
    // Active first, then drafts; by name within each.
    .sort((a, b) => Number(a.status !== "active") - Number(b.status !== "active") || a.name.localeCompare(b.name));
  return (
    <AddTargetsDialog
      projects={choices}
      projectsPending={projects.isPending}
      open={open}
      onOpenChange={onOpenChange}
      trigger={
        <Button variant="primary" onClick={() => onOpenChange(true)}>
          <Plus /> Add targets
        </Button>
      }
    />
  );
}
