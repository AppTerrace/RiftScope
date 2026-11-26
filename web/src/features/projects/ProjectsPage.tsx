import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FolderKanban, Plus } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  Field,
  Input,
  inputClass,
  Pagination,
  Panel,
  SearchInput,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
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
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dateTime, windowPhase, zonedTime, zoneName } from "@/lib/format";
import { CRITICALITY, PROJECT_STATUS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Criticality, Project, Organization } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { usePagination, useStoredPageSize } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { useSort } from "@/lib/useSort";

const STATUS_FILTERS = ["all", "active", "draft", "closed"] as const;
type StatusFilter = (typeof STATUS_FILTERS)[number];

const CRITICALITY_RANK: Criticality[] = ["low", "medium", "high", "critical"];
type SortKey = "project" | "pic" | "targets" | "status" | "criticality" | "window" | "created";
/** A project with how many targets it has (null until they are counted). */
type Row = Project & { target_count: number | null };
const SORT: Record<SortKey, (e: Row) => string | number | null> = {
  project: (e) => e.name,
  pic: (e) => e.pic || null,
  targets: (e) => e.target_count,
  status: (e) => PROJECT_STATUS[e.status].label,
  criticality: (e) => CRITICALITY_RANK.indexOf(e.criticality),
  // Soonest-closing first when ascending.
  window: (e) => (e.status === "active" ? Date.parse(e.window_end) : null),
  created: (e) => Date.parse(e.created_at),
};

const PAGE_SIZES = [10, 25, 50, 100] as const;
const PAGE_SIZE_KEY = "rs.projects.pageSize";

export function ProjectsPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const canManage = can("projects:manage");
  const [params, setParams] = useQueryState({ q: "", status: "all" });
  const filter = oneOf<StatusFilter>(params.status, STATUS_FILTERS, "all");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));

  const query = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
  });
  // How many targets each project has: the one list the Targets page reads
  // already, so no request per project. Someone who may not read targets
  // (a client viewer) has no such column.
  const canTargets = can("targets:read");
  const targets = useQuery({
    queryKey: ["targets"],
    queryFn: () => api.get<TargetRow[]>("/targets"),
    enabled: canTargets,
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

  const filtered = useMemo(() => {
    const counts = new Map<string, number>();
    for (const t of targets.data ?? []) counts.set(t.project_id, (counts.get(t.project_id) ?? 0) + 1);
    return searched
      .filter((e) => filter === "all" || e.status === filter)
      .map((e): Row => ({ ...e, target_count: targets.data ? (counts.get(e.id) ?? 0) : null }));
  }, [searched, filter, targets.data]);
  const { sort, toggle, sorted } = useSort(filtered, SORT, { key: "created", dir: "desc" });
  const [pageSize, setPageSize] = useStoredPageSize(PAGE_SIZE_KEY, PAGE_SIZES, PAGE_SIZES[0]);
  const paging = usePagination(sorted, pageSize);
  // A new size keeps the first row on screen in view rather than jumping back to the start.
  const changePageSize = (size: number) => {
    paging.setPage(Math.floor(((paging.page - 1) * pageSize) / size) + 1);
    setPageSize(size);
  };

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Projects"
        description="Scoped assessments under a signed Rules of Engagement."
        info="Nothing runs outside an active project's window."
        actions={canManage && <CreateProjectDialog />}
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
              // Narrower, in this order: Created, Description, Criticality, Window,
              // Person in charge, Targets.
              className={
                canTargets
                  ? "@max-5xl:[&_tr>*:nth-child(8)]:hidden @max-4xl:[&_tr>*:nth-child(2)]:hidden @max-2xl:[&_tr>*:nth-child(6)]:hidden @max-xl:[&_tr>*:nth-child(7)]:hidden @max-lg:[&_tr>*:nth-child(3)]:hidden @max-md:[&_tr>*:nth-child(4)]:hidden"
                  : "@max-5xl:[&_tr>*:nth-child(7)]:hidden @max-4xl:[&_tr>*:nth-child(2)]:hidden @max-2xl:[&_tr>*:nth-child(5)]:hidden @max-xl:[&_tr>*:nth-child(6)]:hidden @max-lg:[&_tr>*:nth-child(3)]:hidden"
              }
              framed={false}
            >
              <Thead>
                <Tr>
                  <SortTh sortKey="project" sort={sort} onSort={toggle}>Project</SortTh>
                  <Th>Description</Th>
                  <SortTh sortKey="pic" sort={sort} onSort={toggle}>Person in charge</SortTh>
                  {canTargets && (
                    <SortTh sortKey="targets" sort={sort} onSort={toggle}>Targets</SortTh>
                  )}
                  <SortTh sortKey="status" sort={sort} onSort={toggle}>Status</SortTh>
                  <SortTh sortKey="criticality" sort={sort} onSort={toggle}>Criticality</SortTh>
                  <SortTh sortKey="window" sort={sort} onSort={toggle}>Window</SortTh>
                  <SortTh sortKey="created" sort={sort} onSort={toggle} className="text-right">Created</SortTh>
                </Tr>
              </Thead>
              <Tbody>
                {paging.pageItems.map((e) => {
                  const st = PROJECT_STATUS[e.status];
                  const win = windowPhase(e.window_start, e.window_end);
                  return (
                    <Tr
                      key={e.id}
                      className="cursor-pointer"
                      onClick={() => navigate(`/projects/${e.id}`)}
                    >
                      <Td>
                        {/* A real link, so the row is reachable by keyboard and opens in a new tab. */}
                        <Link
                          to={`/projects/${e.id}`}
                          className="font-medium text-fg hover:underline"
                          onClick={(ev) => ev.stopPropagation()}
                        >
                          {e.name}
                        </Link>
                        <div className="text-xs text-fg-subtle">{e.organization_name}</div>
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
                      <Td className="max-w-[14rem]">
                        {e.pic ? (
                          <span className="line-clamp-2 text-sm text-fg" title={e.pic}>
                            {e.pic}
                          </span>
                        ) : (
                          <span className="text-xs text-fg-subtle">—</span>
                        )}
                      </Td>
                      {canTargets && (
                        <Td className="font-mono text-xs text-fg-muted tabular-nums">
                          {e.target_count === null ? "—" : e.target_count.toLocaleString()}
                        </Td>
                      )}
                      <Td>
                        <StatusDot
                          tone={st.tone}
                          label={st.label}
                          pulse={e.status === "active" && e.window_open}
                        />
                      </Td>
                      <Td>
                        <SeverityBadge severity={CRITICALITY[e.criticality].severity} />
                      </Td>
                      <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
                        {e.status === "closed" ? (
                          "—"
                        ) : (
                          <span
                            title={`${zonedTime(e.window_start)} → ${zonedTime(e.window_end)}`}
                            className={
                              win.phase === "closed" || win.soon ? "text-danger" : win.phase === "open" ? "text-fg" : undefined
                            }
                          >
                            {win.label}
                          </span>
                        )}
                      </Td>
                      <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">
                        {dateTime(e.created_at)}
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
              action={canManage ? <CreateProjectDialog /> : undefined}
            />
          )}
        </Panel>
      </PageBody>
    </div>
  );
}

function toLocalInput(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function CreateProjectDialog() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const orgs = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
    enabled: open,
  });

  const now = new Date();
  const weekOut = new Date(now.getTime() + 7 * 864e5);
  const [form, setForm] = useState({
    organization_id: "",
    name: "",
    description: "",
    pic: "",
    criticality: "medium" as Criticality,
    window_start: toLocalInput(now),
    window_end: toLocalInput(weekOut),
  });

  const create = useMutation({
    mutationFn: () =>
      api.post<Project>("/projects", {
        organization_id: form.organization_id,
        name: form.name.trim(),
        description: form.description.trim(),
        pic: form.pic.trim(),
        criticality: form.criticality,
        window_start: new Date(form.window_start).toISOString(),
        window_end: new Date(form.window_end).toISOString(),
      }),
    onSuccess: (e) => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      setOpen(false);
      toast(`${e.name} created as draft`, {
        tone: "success",
        description: "Upload the signed RoE, then activate it.",
      });
      navigate(`/projects/${e.id}`);
    },
  });

  // Caught here, before the round trip; the API enforces the same rule.
  const windowError =
    form.window_start && form.window_end && new Date(form.window_end) <= new Date(form.window_start)
      ? "Must be after the window opens."
      : null;

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!form.organization_id || windowError) return;
    create.mutate();
  }

  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) create.reset(); }}>
      <Button variant="primary" onClick={() => setOpen(true)}>
        <Plus />
        New project
      </Button>
      <DialogContent
        title="New project"
        description="It starts as a draft. You'll add the signed RoE before activating."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              type="submit"
              form="create-project"
              size="sm"
              variant="primary"
              loading={create.isPending}
              disabled={!form.organization_id || !!windowError}
            >
              Create project
            </Button>
          </>
        }
      >
        <form id="create-project" className="space-y-4" onSubmit={onSubmit}>
          <Field
            id="eng-org"
            label="Organization"
            hint={orgs.data && orgs.data.length === 0 ? "Add an organization first." : undefined}
          >
            <Select
              value={form.organization_id}
              onValueChange={(v) => setForm({ ...form, organization_id: v })}
            >
              <SelectTrigger id="eng-org" aria-label="Organization">
                <SelectValue placeholder={orgs.isPending ? "Loading…" : "Select an organization"} />
              </SelectTrigger>
              <SelectContent>
                {(orgs.data ?? []).map((o) => (
                  <SelectItem key={o.id} value={o.id}>
                    {o.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <Field id="eng-name" label="Name">
            <Input
              id="eng-name"
              required
              maxLength={200}
              placeholder="Q4 External Assessment"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </Field>
          <Field id="eng-desc" label="Description">
            <textarea
              id="eng-desc"
              rows={3}
              maxLength={5000}
              className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5")}
              placeholder="What is being assessed, and why"
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
            />
          </Field>
          <Field id="eng-pic" label="Person in charge" hint="Optional">
            <Input
              id="eng-pic"
              maxLength={200}
              aria-describedby="eng-pic-hint"
              placeholder="Name, title, how to reach them"
              value={form.pic}
              onChange={(e) => setForm({ ...form, pic: e.target.value })}
            />
          </Field>
          <Field id="eng-crit" label="Project criticality" tip="Drives how intensely targets are tested later.">
            <Select
              value={form.criticality}
              onValueChange={(v) => setForm({ ...form, criticality: v as Criticality })}
            >
              <SelectTrigger id="eng-crit">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(CRITICALITY) as Criticality[]).map((c) => (
                  <SelectItem key={c} value={c}>
                    {CRITICALITY[c].label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <div className="grid grid-cols-2 gap-3">
            {/* A datetime-local input has no zone of its own: the browser's is
                used, so each label names it (it can differ across a clock change). */}
            <Field id="eng-start" label={`Window opens (${zoneName(form.window_start)})`}>
              <Input
                id="eng-start"
                type="datetime-local"
                required
                value={form.window_start}
                onChange={(e) => setForm({ ...form, window_start: e.target.value })}
              />
            </Field>
            <Field id="eng-end" label={`Window closes (${zoneName(form.window_end)})`} error={windowError}>
              <Input
                id="eng-end"
                type="datetime-local"
                required
                min={form.window_start}
                aria-invalid={!!windowError}
                aria-describedby={windowError ? "eng-end-error" : undefined}
                value={form.window_end}
                onChange={(e) => setForm({ ...form, window_end: e.target.value })}
              />
            </Field>
          </div>
          {create.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(create.error as ApiError).message}
            </p>
          )}
        </form>
      </DialogContent>
    </Dialog>
  );
}
