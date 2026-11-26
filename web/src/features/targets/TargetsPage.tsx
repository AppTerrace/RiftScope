import { useQuery } from "@tanstack/react-query";
import { ChevronDown, Crosshair, Plus } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  SearchInput,
  Segmented,
  SortTh,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { TARGET_TYPE } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import { isAppTarget, targetState, type TargetStateKey } from "@/lib/targetState";
import type { Project } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { usePagination } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { useSort } from "@/lib/useSort";
import { AddTargetsDialog } from "./AddTargetsDialog";
import { TARGET_CELL } from "./TargetAddress";
import { TargetName } from "./TargetName";
import { TargetStateChip } from "./TargetStateChip";
import { TargetTypeLabel } from "./TargetTypeLabel";

// "actionable" stays the address of "Ready to scan", so old links keep working.
const FILTERS = ["all", "actionable", "locked", "unverified"] as const;
type Filter = (typeof FILTERS)[number];

/** Ready first, then what someone can unlock, then what is over. */
const STATE_ORDER: TargetStateKey[] = [
  "ready",
  "needs_verification",
  "not_marked_ready",
  "project_draft",
  "outside_window",
  "locked",
  "app",
  "retired",
  "project_closed",
];

type SortKey = "target" | "type" | "project" | "state";
const SORT: Record<SortKey, (t: TargetRow) => string | number | null> = {
  target: (t) => t.label || t.hostname,
  type: (t) => TARGET_TYPE[t.type],
  project: (t) => t.project_name,
  state: (t) => STATE_ORDER.indexOf(targetState(t).key),
};

const PAGE_SIZE = 25;

// A mobile app has no gate and no ownership check: neither locked nor unverified.
const IN_FILTER: Record<Filter, (t: TargetRow) => boolean> = {
  all: () => true,
  actionable: (t) => t.actionable,
  locked: (t) => !isAppTarget(t) && !t.actionable,
  unverified: (t) => !isAppTarget(t) && t.verification_status !== "verified",
};

export function TargetsPage() {
  const [params, setParams] = useQueryState({ q: "", filter: "all" });
  const filter = oneOf<Filter>(params.filter, FILTERS, "all");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const query = useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetRow[]>("/targets") });

  // Search first, so the tabs count what each would show.
  const searched = useMemo(() => {
    const q = search.trim().toLowerCase();
    const data = query.data ?? [];
    if (!q) return data;
    return data.filter((t) =>
      [t.hostname, t.label, t.base_url, t.project_name, TARGET_TYPE[t.type]].some((v) => v.toLowerCase().includes(q)),
    );
  }, [query.data, search]);

  const counts = useMemo(
    () =>
      Object.fromEntries(FILTERS.map((f) => [f, searched.filter(IN_FILTER[f]).length])) as Record<Filter, number>,
    [searched],
  );
  const filtered = useMemo(() => searched.filter(IN_FILTER[filter]), [searched, filter]);
  const { sort, toggle, sorted } = useSort(filtered, SORT, { key: "project", dir: "asc" });
  const paging = usePagination(sorted, PAGE_SIZE);
  const rows = paging.pageItems;

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Targets"
        description="Every target across your projects, and whether it can be scanned now."
        actions={<AddTargetsAction />}
      />
      <PageBody className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-full sm:w-64">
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
            onChange={(f) => {
              setParams({ filter: f });
              paging.setPage(1);
            }}
            options={[
              { value: "all", label: "All", count: counts.all },
              { value: "actionable", label: "Ready to scan", count: counts.actionable },
              { value: "locked", label: "Locked", count: counts.locked },
              { value: "unverified", label: "Unverified", count: counts.unverified },
            ]}
          />
        </div>
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={4} cols={4} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : rows.length > 0 ? (
            <>
              {/* Narrower, in this order: Type, then Project — each said under the
                  target's address instead. */}
              <Table
                className="@max-2xl:[&_tr>*:nth-child(2)]:hidden @max-lg:[&_tr>*:nth-child(3)]:hidden"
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
                    <SortTh sortKey="state" sort={sort} onSort={toggle} className="text-right">
                      State
                    </SortTh>
                  </Tr>
                </Thead>
                <Tbody>
                  {rows.map((t) => (
                    <Tr key={t.id}>
                      <Td className={TARGET_CELL}>
                        <TargetName target={t} to={targetPath(t.project_id, t.id)}>
                          <div className="truncate text-xs text-fg-subtle @2xl:hidden">
                            {TARGET_TYPE[t.type]}
                            <span className="@lg:hidden"> · {t.project_name}</span>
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
                      <Td className="text-right whitespace-nowrap">
                        <TargetStateChip target={t} />
                      </Td>
                    </Tr>
                  ))}
                </Tbody>
              </Table>
              <Pagination {...paging} />
            </>
          ) : query.data && query.data.length > 0 ? (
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

/** "Add targets": choose the project they go to, then the project's own
 *  Add targets dialog. A closed project takes none; a draft one does. */
function AddTargetsAction() {
  const { can } = useAuth();
  const allowed = can("targets:manage") && can("projects:read");
  const [chosen, setChosen] = useState<Project | null>(null);
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
    enabled: allowed,
  });
  if (!allowed) return null;
  const open = (projects.data ?? [])
    .filter((p) => p.status !== "closed")
    // Active first, then drafts; by name within each.
    .sort((a, b) => Number(a.status !== "active") - Number(b.status !== "active") || a.name.localeCompare(b.name));
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="primary">
            <Plus /> Add targets <ChevronDown />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent className="max-h-80 max-w-80 overflow-y-auto">
          <DropdownMenuLabel>To project</DropdownMenuLabel>
          {projects.isPending ? (
            <DropdownMenuItem disabled>Loading…</DropdownMenuItem>
          ) : open.length === 0 ? (
            <DropdownMenuItem disabled>No project is open</DropdownMenuItem>
          ) : (
            open.map((p) => (
              <DropdownMenuItem key={p.id} onSelect={() => setChosen(p)}>
                <span className="min-w-0 truncate">{p.name}</span>
                <span className="ml-auto shrink-0 pl-3 text-xs text-fg-subtle">
                  {p.status === "draft" ? "Draft" : p.organization_name}
                </span>
              </DropdownMenuItem>
            ))
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      {chosen && (
        <AddTargetsDialog
          key={chosen.id}
          project={chosen}
          open
          onOpenChange={(o) => !o && setChosen(null)}
          trigger={null}
          showProject
        />
      )}
    </>
  );
}
