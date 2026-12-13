import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Lock, Plus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { useUnsavedChanges } from "@/components/layout/useUnsavedChanges";
import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  Field,
  Input,
  inputClass,
  Panel,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
  UsageMeter,
} from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { useAuth } from "@/features/auth/useAuth";
import { licenseName } from "@/features/licensing/editions";
import { ENTITLEMENTS_KEY, useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { PROJECT_STATUS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Organization, Project, UserRow } from "@/lib/types";

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

/** The client organizations, each with its projects and the people pinned to
 *  it. A row opens the organization: its name and notes can be changed there. */
export function OrganizationsPage() {
  const { can } = useAuth();
  const canManage = can("orgs:manage");
  const [params, setParams] = useSearchParams();
  const query = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
  });
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
    enabled: can("projects:read"),
  });
  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api.get<UserRow[]>("/users"),
    enabled: can("users:read"),
  });
  const ent = useEntitlements();
  // Only a limit that is set is shown; at it, a new organization is refused.
  const limit = ent.limit("organizations");
  const full = ent.full("organizations");

  const openId = params.get("org");
  const open = (id: string | null) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (id) next.set("org", id);
        else next.delete("org");
        return next;
      },
      { replace: true },
    );
  const orgs = query.data ?? [];
  const opened = orgs.find((o) => o.id === openId) ?? null;
  const projectsOf = (id: string) => (projects.data ?? []).filter((p) => p.organization_id === id);
  const peopleOf = (id: string) => (users.data ?? []).filter((u) => u.organization_id === id);

  return (
    <div>
      <PageHeader
        title="Organizations"
        description={
          query.data
            ? [plural(orgs.length, "organization"), projects.data ? plural(projects.data.length, "project") : ""]
                .filter(Boolean)
                .join(" · ")
            : undefined
        }
        info="The client organizations you run projects for. Client viewers, and developers pinned to one, see that organization's projects alone; the notes are the team's own and are never shown to the client."
        actions={
          canManage && (
            <>
              {limit && <UsageMeter inline label="Organizations" used={limit.used} max={limit.max} />}
              <CreateOrgDialog disabled={full} />
            </>
          )
        }
      />
      <PageBody className="space-y-3">
        {canManage && full && limit && ent.data && (
          <p className="flex items-start gap-1.5 text-xs text-fg-muted">
            <Lock className="mt-0.5 size-3 shrink-0 text-fg-subtle" aria-hidden />
            {licenseName(ent.data)} allows {limit.max} organization{limit.max === 1 ? "" : "s"}, and{" "}
            {limit.used} {limit.used === 1 ? "is" : "are"} in use.
          </p>
        )}
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={3} cols={4} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : orgs.length > 0 ? (
            <Table
              className="@max-xl:[&_tr>*:nth-child(4)]:hidden @max-lg:[&_tr>*:nth-child(5)]:hidden"
              framed={false}
            >
              <Thead>
                <Tr>
                  <Th>Organization</Th>
                  <Th className="w-28">Projects</Th>
                  <Th className="w-32">Client viewers</Th>
                  <Th>Notes</Th>
                  <Th className="text-right">Added</Th>
                </Tr>
              </Thead>
              <Tbody>
                {orgs.map((o) => {
                  const viewers = peopleOf(o.id).filter((u) => u.role === "ClientViewer").length;
                  return (
                    <Tr key={o.id} className="cursor-pointer" onClick={() => open(o.id)}>
                      <Td>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            open(o.id);
                          }}
                          className="font-medium text-fg hover:underline"
                        >
                          {o.name}
                        </button>
                      </Td>
                      <Td className="font-mono text-xs text-fg-muted tabular-nums">
                        {projects.data ? projectsOf(o.id).length : "…"}
                      </Td>
                      <Td className="font-mono text-xs text-fg-muted tabular-nums">{users.data ? viewers : "…"}</Td>
                      <Td className="max-w-80 truncate text-fg-muted">
                        {o.notes || <span className="text-fg-subtle">—</span>}
                      </Td>
                      <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">{stamp(o.created_at)}</Td>
                    </Tr>
                  );
                })}
              </Tbody>
            </Table>
          ) : (
            <EmptyState
              icon={Building2}
              title="No organizations yet"
              description="Add a client organization before opening a project for it."
              action={canManage ? <CreateOrgDialog /> : undefined}
            />
          )}
        </Panel>
      </PageBody>

      <Dialog open={!!opened} onOpenChange={(o) => !o && open(null)}>
        {opened && (
          <OrganizationPanel
            key={opened.id}
            org={opened}
            projects={projects.data ? projectsOf(opened.id) : undefined}
            people={users.data ? peopleOf(opened.id) : undefined}
            canManage={canManage}
            canDelete={canManage && can("projects:delete")}
            onSaved={() => open(null)}
          />
        )}
      </Dialog>
    </div>
  );
}

/** One organization: what it holds (its projects, the people who see it
 *  alone) and its name and notes, which an admin can change. */
function OrganizationPanel({
  org,
  projects,
  people,
  canManage,
  canDelete,
  onSaved,
}: {
  org: Organization;
  projects: Project[] | undefined;
  people: UserRow[] | undefined;
  canManage: boolean;
  canDelete: boolean;
  onSaved: () => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState(org.name);
  const [notes, setNotes] = useState(org.notes);
  // Deleting: asked for first, then the name is typed.
  const [deleting, setDeleting] = useState(false);
  const [typed, setTyped] = useState("");
  const remove = useMutation({
    mutationFn: () =>
      api.post<{ projects: number; erased_accounts_unpinned: number }>(`/organizations/${org.id}/delete`, {
        confirm: typed.trim(),
      }),
    onSuccess: (done) => {
      qc.invalidateQueries({ queryKey: ["organizations"] });
      qc.invalidateQueries({ queryKey: ["projects"] });
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY });
      toast(`${org.name} deleted`, {
        tone: "success",
        description: `With ${plural(done.projects, "project")}. Its authorization records are kept.`,
      });
      onSaved();
    },
  });
  const changed: Partial<Organization> = {
    ...(name.trim() !== org.name ? { name: name.trim() } : {}),
    ...(notes !== org.notes ? { notes } : {}),
  };
  const dirty = canManage && Object.keys(changed).length > 0;
  // Project links leave this page without dismissing the dialog first.
  useUnsavedChanges({ dirty, what: "the organization" });
  const save = useMutation({
    mutationFn: () => api.patch<Organization>(`/organizations/${org.id}`, changed),
    onSuccess: (o) => {
      qc.invalidateQueries({ queryKey: ["organizations"] });
      // Projects and people carry the organization's name.
      qc.invalidateQueries({ queryKey: ["projects"] });
      qc.invalidateQueries({ queryKey: ["users"] });
      toast(`${o.name} saved`, { tone: "success" });
      onSaved();
    },
  });
  const viewers = (people ?? []).filter((u) => u.role === "ClientViewer");
  const developers = (people ?? []).filter((u) => u.role === "Developer");

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (dirty && name.trim()) save.mutate();
  }

  return (
    <DialogContent
      className="max-w-[560px]"
      title={org.name}
      description={`Added ${stamp(org.created_at)}`}
      dirty={dirty}
      footer={
        canManage ? (
          <>
            <DialogClose asChild>
              <Button size="sm">{dirty ? "Discard changes" : "Close"}</Button>
            </DialogClose>
            <Button
              type="submit"
              form="edit-org"
              size="sm"
              variant="primary"
              disabled={!dirty || !name.trim()}
              loading={save.isPending}
            >
              Save
            </Button>
          </>
        ) : undefined
      }
    >
      <div className="space-y-4">
        <section aria-label="Projects" className="space-y-1.5">
          <h3 className="label-mono">{projects ? plural(projects.length, "project") : "Projects"}</h3>
          {projects && projects.length > 0 ? (
            <ul className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
              {projects.map((p) => (
                <li key={p.id} className="flex items-center justify-between gap-2 px-3 py-1.5 text-sm">
                  <Link to={`/projects/${p.id}`} className="min-w-0 truncate font-medium text-fg hover:underline">
                    {p.name}
                  </Link>
                  <Badge tone="outline">{PROJECT_STATUS[p.status].label}</Badge>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-fg-subtle">{projects ? "No project yet" : "…"}</p>
          )}
        </section>

        <section aria-label="People" className="space-y-1.5">
          <h3 className="label-mono">
            {people ? `${plural(viewers.length, "client viewer")} · ${plural(developers.length, "developer")}` : "People"}
          </h3>
          {people && people.length > 0 ? (
            <ul className="flex flex-wrap gap-1.5">
              {[...viewers, ...developers].map((u) => (
                <li key={u.id}>
                  <Badge tone="outline">
                    {u.name || u.email} · {u.role === "ClientViewer" ? "client viewer" : "developer"}
                  </Badge>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-fg-subtle">{people ? "Nobody sees this organization alone" : "…"}</p>
          )}
        </section>

        {canManage ? (
          <form id="edit-org" className="space-y-3 border-t border-border pt-3" onSubmit={onSubmit}>
            <Field id="edit-org-name" label="Name">
              <Input id="edit-org-name" required value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field id="edit-org-notes" label="Notes" hint="The team's own; never shown to the client.">
              <textarea
                id="edit-org-notes"
                rows={3}
                maxLength={5000}
                className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5")}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
              />
            </Field>
            {save.isError && (
              <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
                {(save.error as ApiError).message}
              </p>
            )}
          </form>
        ) : (
          org.notes && <p className="text-sm whitespace-pre-wrap text-fg-muted">{org.notes}</p>
        )}

        {canDelete && (
          <section aria-label="Delete organization" className="space-y-3 border-t border-border pt-3">
            {!deleting ? (
              <Button size="sm" variant="danger" onClick={() => setDeleting(true)}>
                Delete organization…
              </Button>
            ) : (
              <form
                className="space-y-3"
                onSubmit={(e: FormEvent) => {
                  e.preventDefault();
                  if (typed.trim() === org.name) remove.mutate();
                }}
              >
                <Field
                  id="delete-org-confirm"
                  label={`Type ${org.name} to delete it`}
                  tip={
                    <>
                      <p>
                        The organization goes with every project of it: targets, scans, findings, reports and
                        the rest, as deleting each project removes them. This cannot be taken back.
                      </p>
                      <p>
                        Kept: each project&apos;s authorization record with its signed documents, and the audit
                        log.
                      </p>
                      <p>
                        Refused while a scan of one of its projects runs, and while an account is still pinned
                        to it: erase each such account, or change its organization, first.
                      </p>
                    </>
                  }
                >
                  <Input
                    id="delete-org-confirm"
                    autoComplete="off"
                    spellCheck={false}
                    value={typed}
                    onChange={(e) => setTyped(e.target.value)}
                  />
                </Field>
                {remove.isError && (
                  <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
                    {(remove.error as ApiError).message}
                  </p>
                )}
                <div className="flex gap-2">
                  <Button
                    type="submit"
                    size="sm"
                    variant="danger"
                    disabled={typed.trim() !== org.name}
                    loading={remove.isPending}
                  >
                    Delete {org.name} and {projects ? plural(projects.length, "project") : "its projects"}
                  </Button>
                  <Button
                    size="sm"
                    onClick={() => {
                      setDeleting(false);
                      setTyped("");
                    }}
                  >
                    Keep it
                  </Button>
                </div>
              </form>
            )}
          </section>
        )}
      </div>
    </DialogContent>
  );
}

function CreateOrgDialog({ disabled }: { disabled?: boolean }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: "", notes: "" });
  const dirty = open && !!(form.name.trim() || form.notes.trim());
  useUnsavedChanges({ dirty, what: "the new organization" });
  const create = useMutation({
    mutationFn: () => api.post<Organization>("/organizations", form),
    onSuccess: (o) => {
      qc.invalidateQueries({ queryKey: ["organizations"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // organizations in use
      setOpen(false);
      setForm({ name: "", notes: "" });
      toast(`${o.name} added`, { tone: "success" });
    },
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    create.mutate();
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) {
          create.reset();
          setForm({ name: "", notes: "" });
        }
      }}
    >
      <Button variant="primary" disabled={disabled} onClick={() => setOpen(true)}>
        <Plus />
        Add organization
      </Button>
      <DialogContent
        title="Add organization"
        dirty={dirty}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">{dirty ? "Discard changes" : "Cancel"}</Button>
            </DialogClose>
            <Button type="submit" form="create-org" size="sm" variant="primary" loading={create.isPending}>
              Add organization
            </Button>
          </>
        }
      >
        <form id="create-org" className="space-y-4" onSubmit={onSubmit}>
          <Field id="org-name" label="Name">
            <Input
              id="org-name"
              required
              placeholder="Acme Corporation"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </Field>
          <Field id="org-notes" label="Notes" aside={<span className="text-xs text-fg-subtle">Optional</span>}>
            <Input
              id="org-notes"
              placeholder="Primary contact, scope summary…"
              value={form.notes}
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
            />
          </Field>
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
