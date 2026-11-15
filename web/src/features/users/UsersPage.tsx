import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Copy, Eye, EyeOff, MoreHorizontal, Plus, Power, Search, Trash2, UserRoundX } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Avatar,
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EmptyState,
  ErrorState,
  Field,
  Input,
  Panel,
  SearchInput,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  StatusDot,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
  UsageMeter,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { editionLabel } from "@/features/licensing/editions";
import { ENTITLEMENTS_KEY, useEntitlements, type EntitlementsView } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { absoluteTime, dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Organization, Role, User } from "@/lib/types";

const ROLES: { value: Role; label: string; hint: string }[] = [
  { value: "Admin", label: "Admin", hint: "Everything, including user management" },
  { value: "Lead", label: "Lead", hint: "Runs projects, verifies targets, triages" },
  { value: "Tester", label: "Tester", hint: "Runs approved scans and writes findings" },
  { value: "Developer", label: "Developer", hint: "Reads and triages findings for their systems" },
  { value: "ClientViewer", label: "Client viewer", hint: "Read-only view of projects and reports" },
];
const roleLabel = (r: Role) => ROLES.find((x) => x.value === r)?.label ?? r;

/** A client viewer sees one organization's data and nothing else, so the
 *  account is not usable until it has one. Staff roles see every organization. */
const needsOrganization = (r: Role) => r === "ClientViewer";

/** The roles that run scans take a tester seat; the others are free. */
const takesSeat = (r: Role) => r === "Admin" || r === "Lead" || r === "Tester";

/** The role options, with Client viewer off when the edition lacks the client
 *  portal. An account that already is one keeps working. */
function RoleItems({ ent }: { ent: EntitlementsView }) {
  const portal = ent.needs("client_portal");
  return ROLES.map((r) =>
    r.value === "ClientViewer" && portal ? (
      <SelectItem key={r.value} value={r.value} disabled hint={`Needs ${editionLabel(portal)}`}>
        {r.label}
      </SelectItem>
    ) : (
      <SelectItem key={r.value} value={r.value} hint={r.hint}>
        {r.label}
      </SelectItem>
    ),
  );
}

type UserChange = Partial<Pick<User, "role" | "is_active" | "organization_id">>;

type RoleFilter = Role | "all";
type StatusFilter = "any" | "active" | "disabled";

export function UsersPage() {
  const { can, user: me } = useAuth();
  const qc = useQueryClient();
  const canManage = can("users:manage");
  const query = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users") });
  const ent = useEntitlements();
  const seats = ent.data?.limits.seats;

  const [search, setSearch] = useState("");
  const [role, setRole] = useState<RoleFilter>("all");
  const [status, setStatus] = useState<StatusFilter>("any");
  const [confirmDisable, setConfirmDisable] = useState<User | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<User | null>(null);
  // The user being given an organization, and the role they take with it (when
  // the dialog was opened by switching their role to Client viewer).
  const [assignOrg, setAssignOrg] = useState<{ user: User; role?: Role } | null>(null);
  const update = useMutation({
    mutationFn: (v: { user: User; body: UserChange }) => api.patch<User>(`/users/${v.user.id}`, v.body),
    onSuccess: (updated, v) => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // seats in use
      if (v.body.role) {
        toast(`${updated.email} is now ${roleLabel(updated.role)}`, {
          tone: "success",
          description: updated.organization_name
            ? `They see ${updated.organization_name} only. Their existing sessions were signed out.`
            : "Their existing sessions were signed out so the new permissions apply immediately.",
        });
      } else if (v.body.organization_id) {
        toast(`${updated.email} now sees ${updated.organization_name ?? "their organization"}`, {
          tone: "success",
          description: "Their existing sessions were signed out so the change applies immediately.",
        });
      } else {
        toast(`${updated.email} ${updated.is_active ? "re-enabled" : "disabled"}`, {
          tone: "success",
          description: updated.is_active
            ? "They can sign in again. API tokens revoked when they were disabled stay revoked."
            : "All of their sessions ended and their API tokens were revoked.",
        });
      }
    },
    onError: (e) => toast("Change not saved", { tone: "error", description: (e as ApiError).message }),
  });

  const remove = useMutation({
    mutationFn: (u: User) => api.del<void>(`/users/${u.id}`),
    onSuccess: (_, u) => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // seats in use
      toast(`${u.email} deleted`, { tone: "success" });
    },
    onError: (e) => toast("User not deleted", { tone: "error", description: (e as ApiError).message }),
  });

  const all = useMemo(() => query.data ?? [], [query.data]);
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: all.length };
    for (const u of all) c[u.role] = (c[u.role] ?? 0) + 1;
    return c;
  }, [all]);

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all.filter(
      (u) =>
        (role === "all" || u.role === role) &&
        (status === "any" || (status === "active") === u.is_active) &&
        (!q || u.email.toLowerCase().includes(q) || u.name.toLowerCase().includes(q)),
    );
  }, [all, search, role, status]);

  const filtered = search !== "" || role !== "all" || status !== "any";
  const clearFilters = () => {
    setSearch("");
    setRole("all");
    setStatus("any");
  };

  return (
    <div>
      <PageHeader
        eyebrow="Govern"
        title="Users"
        description="Who can sign in and what they can do. Role changes take effect immediately — affected sessions are signed out."
        actions={
          canManage && (
            <>
              {seats && <UsageMeter inline label="Tester seats" used={seats.used} max={seats.max} />}
              <CreateUserDialog ent={ent} />
            </>
          )
        }
      />
      <PageBody className="space-y-3">
        {/* Toolbar */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-full sm:w-64">
            <SearchInput label="Search users" placeholder="Search name or email" value={search} onChange={setSearch} />
          </div>
          <Segmented<RoleFilter>
            label="Filter by role"
            value={role}
            onChange={setRole}
            options={[
              { value: "all", label: "All", count: counts.all ?? 0 },
              ...ROLES.map((r) => ({ value: r.value, label: r.label, count: counts[r.value] ?? 0 })),
            ]}
          />
          <div className="ml-auto w-36">
            <Select value={status} onValueChange={(v) => setStatus(v as StatusFilter)}>
              <SelectTrigger aria-label="Filter by status">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="any">Any status</SelectItem>
                <SelectItem value="active">Active</SelectItem>
                <SelectItem value="disabled">Disabled</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={4} cols={5} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : rows.length === 0 ? (
            filtered ? (
              <EmptyState
                icon={Search}
                title="No users match these filters"
                description="Try a different name, role or status."
                action={<Button size="sm" onClick={clearFilters}>Clear filters</Button>}
              />
            ) : (
              <EmptyState icon={UserRoundX} title="No users yet" description="Add your first teammate to get started." />
            )
          ) : (
            <Table className="@max-2xl:[&_tr>*:nth-child(3)]:hidden @max-xl:[&_tr>*:nth-child(5)]:hidden @max-lg:[&_tr>*:nth-child(4)]:hidden @max-sm:[&_tr>*:nth-child(2)]:hidden" framed={false}>
              <Thead>
                <Tr>
                  <Th>Member</Th>
                  <Th className="w-48">Role</Th>
                  <Th>Sign-in</Th>
                  <Th>Status</Th>
                  <Th className="text-right">Last sign-in</Th>
                  {canManage && <Th className="w-10"><span className="sr-only">Actions</span></Th>}
                </Tr>
              </Thead>
              <Tbody>
                {rows.map((u) => {
                  const isSelf = u.id === me?.id;
                  const busy =
                    (update.isPending && update.variables?.user.id === u.id) ||
                    (remove.isPending && remove.variables?.id === u.id);
                  return (
                    <Tr key={u.id} className={u.is_active ? undefined : "[&>td]:text-fg-subtle"} aria-busy={busy || undefined}>
                      <Td>
                        <div className="flex items-center gap-2.5">
                          <Avatar name={u.name || u.email} className={u.is_active ? undefined : "opacity-50"} />
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className={u.is_active ? "font-medium text-fg" : "font-medium text-fg-muted"}>
                                {u.name || u.email.split("@")[0]}
                              </span>
                              {isSelf && <Badge mono>you</Badge>}
                            </div>
                            <div className="truncate font-mono text-xs text-fg-subtle">{u.email}</div>
                          </div>
                        </div>
                      </Td>
                      <Td className="py-1">
                        {canManage && !isSelf ? (
                          <Select
                            value={u.role}
                            disabled={busy}
                            onValueChange={(r) =>
                              needsOrganization(r as Role)
                                ? setAssignOrg({ user: u, role: r as Role })
                                : update.mutate({ user: u, body: { role: r as Role } })
                            }
                          >
                            <SelectTrigger bare className="-ml-2.5 w-44" aria-label={`Role for ${u.email}`}>
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent className="w-72">
                              <RoleItems ent={ent} />
                            </SelectContent>
                          </Select>
                        ) : (
                          <span className="text-sm text-fg">{roleLabel(u.role)}</span>
                        )}
                        {needsOrganization(u.role) && (
                          <div className="truncate pb-1 text-xs text-fg-subtle">
                            {u.organization_name ?? (
                              <span className="text-danger">No organization — sees nothing</span>
                            )}
                          </div>
                        )}
                      </Td>
                      <Td>
                        <div className="flex gap-1">
                          {u.sso_linked && <Badge tone="outline" mono>sso</Badge>}
                          {u.has_password && <Badge tone="outline" mono>password</Badge>}
                          {!u.sso_linked && !u.has_password && <span className="text-xs whitespace-nowrap text-fg-subtle">Awaiting SSO</span>}
                        </div>
                      </Td>
                      <Td>
                        {u.is_active ? (
                          <StatusDot tone="accent" label="Active" />
                        ) : (
                          <StatusDot tone="pending" label="Disabled" />
                        )}
                      </Td>
                      <Td className="text-right">
                        <time
                          dateTime={u.last_login_at ?? undefined}
                          title={absoluteTime(u.last_login_at)}
                          className="font-mono text-xs text-fg-muted tabular-nums"
                        >
                          {dateTime(u.last_login_at)}
                        </time>
                        <span className="sr-only">, {absoluteTime(u.last_login_at)}</span>
                      </Td>
                      {canManage && (
                        <Td className="pr-2">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon-sm" aria-label={`Actions for ${u.email}`} loading={busy}>
                                {!busy && <MoreHorizontal />}
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent>
                              <DropdownMenuItem
                                onSelect={() => {
                                  void navigator.clipboard?.writeText(u.email);
                                  toast("Email copied");
                                }}
                              >
                                <Copy /> Copy email
                              </DropdownMenuItem>
                              {needsOrganization(u.role) && (
                                <DropdownMenuItem onSelect={() => setAssignOrg({ user: u })}>
                                  <Building2 /> Change organization…
                                </DropdownMenuItem>
                              )}
                              <DropdownMenuSeparator />
                              {u.is_active ? (
                                <DropdownMenuItem destructive disabled={isSelf} onSelect={() => setConfirmDisable(u)}>
                                  <Power /> Disable account…
                                </DropdownMenuItem>
                              ) : (
                                <DropdownMenuItem onSelect={() => update.mutate({ user: u, body: { is_active: true } })}>
                                  <Power /> Re-enable account
                                </DropdownMenuItem>
                              )}
                              <DropdownMenuItem destructive disabled={isSelf} onSelect={() => setConfirmDelete(u)}>
                                <Trash2 /> Delete user…
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </Td>
                      )}
                    </Tr>
                  );
                })}
              </Tbody>
            </Table>
          )}
          {query.isSuccess && rows.length > 0 && (
            <div className="flex h-9 items-center justify-between border-t border-border bg-bg-subtle px-3.5 font-mono text-2xs text-fg-subtle uppercase">
              <span className="tabular-nums">
                {rows.length} of {all.length} users
              </span>
              {filtered && (
                <button type="button" onClick={clearFilters} className="uppercase hover:text-fg">
                  Clear filters
                </button>
              )}
            </div>
          )}
        </Panel>
      </PageBody>

      <Dialog open={!!confirmDisable} onOpenChange={(o) => !o && setConfirmDisable(null)}>
        {confirmDisable && (
          <DialogContent
            title={`Disable ${confirmDisable.email}?`}
            description="They're signed out everywhere immediately, their API tokens are revoked, and they can't sign in until re-enabled. Their history stays intact."
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button
                  size="sm"
                  variant="danger"
                  onClick={() => {
                    update.mutate({ user: confirmDisable, body: { is_active: false } });
                    setConfirmDisable(null);
                  }}
                >
                  Disable account
                </Button>
              </>
            }
          >
            <div className="flex items-center gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5">
              <Avatar name={confirmDisable.name || confirmDisable.email} />
              <div className="min-w-0">
                <div className="text-sm font-medium text-fg">{confirmDisable.name || confirmDisable.email}</div>
                <div className="font-mono text-xs text-fg-subtle">{roleLabel(confirmDisable.role)}</div>
              </div>
            </div>
          </DialogContent>
        )}
      </Dialog>

      <Dialog open={!!confirmDelete} onOpenChange={(o) => !o && setConfirmDelete(null)}>
        {confirmDelete && (
          <DialogContent
            title={`Delete ${confirmDelete.email}?`}
            description="The account is removed for good and its email can be used again. An account that appears on projects, targets, scans, findings or reports can't be deleted; disable it instead. The audit log keeps its entries."
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button
                  size="sm"
                  variant="danger"
                  onClick={() => {
                    remove.mutate(confirmDelete);
                    setConfirmDelete(null);
                  }}
                >
                  Delete user
                </Button>
              </>
            }
          >
            <div className="flex items-center gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5">
              <Avatar name={confirmDelete.name || confirmDelete.email} />
              <div className="min-w-0">
                <div className="text-sm font-medium text-fg">{confirmDelete.name || confirmDelete.email}</div>
                <div className="font-mono text-xs text-fg-subtle">{roleLabel(confirmDelete.role)}</div>
              </div>
            </div>
          </DialogContent>
        )}
      </Dialog>

      <AssignOrganizationDialog
        request={assignOrg}
        onClose={() => setAssignOrg(null)}
        onSubmit={(organizationId) => {
          if (!assignOrg) return;
          update.mutate({
            user: assignOrg.user,
            body: assignOrg.role
              ? { role: assignOrg.role, organization_id: organizationId }
              : { organization_id: organizationId },
          });
          setAssignOrg(null);
        }}
      />
    </div>
  );
}

/* ── Organization for a client viewer ────────────────────────────── */

function OrganizationField({
  id,
  value,
  onChange,
  enabled,
  error,
}: {
  id: string;
  value: string;
  onChange: (organizationId: string) => void;
  enabled: boolean;
  error?: string | null;
}) {
  const orgs = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
    enabled,
  });
  const none = orgs.data?.length === 0;
  return (
    <Field
      id={id}
      label="Organization"
      hint={
        none
          ? "Add the client under Organizations first."
          : "A client viewer sees this organization's projects, findings and reports — nothing else."
      }
      error={orgs.isError ? (orgs.error as Error).message : error}
    >
      <Select value={value} onValueChange={onChange} disabled={!orgs.data || none}>
        <SelectTrigger id={id} aria-label="Organization" aria-invalid={!!error}>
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
  );
}

function AssignOrganizationDialog({
  request,
  onClose,
  onSubmit,
}: {
  request: { user: User; role?: Role } | null;
  onClose: () => void;
  onSubmit: (organizationId: string) => void;
}) {
  return (
    <Dialog open={!!request} onOpenChange={(o) => !o && onClose()}>
      {/* Keyed by user so each opening starts from that user's organization. */}
      {request && <AssignOrganizationForm key={request.user.id} request={request} onSubmit={onSubmit} />}
    </Dialog>
  );
}

function AssignOrganizationForm({
  request,
  onSubmit,
}: {
  request: { user: User; role?: Role };
  onSubmit: (organizationId: string) => void;
}) {
  const { user, role } = request;
  const [organizationId, setOrganizationId] = useState(user.organization_id ?? "");
  const unchanged = !role && organizationId === (user.organization_id ?? "");
  return (
    <DialogContent
      title={role ? `Make ${user.email} a client viewer` : `Organization for ${user.email}`}
      description={
        role
          ? "Client viewers are read-only and limited to one organization. Choose which one."
          : "Moving them changes everything they can see. Their existing sessions are signed out."
      }
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button
            size="sm"
            variant="primary"
            disabled={!organizationId || unchanged}
            onClick={() => onSubmit(organizationId)}
          >
            {role ? "Change role" : "Save"}
          </Button>
        </>
      }
    >
      <OrganizationField id="assign-org" value={organizationId} onChange={setOrganizationId} enabled />
    </DialogContent>
  );
}

/* ── Add user ────────────────────────────────────────────────────── */

const EMPTY = { email: "", name: "", role: "Tester" as Role, password: "", organization_id: "" };

function CreateUserDialog({ ent }: { ent: EntitlementsView }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState(EMPTY);
  const [reveal, setReveal] = useState(false);
  const [touched, setTouched] = useState(false);
  const resetForm = () => {
    setForm(EMPTY);
    setTouched(false);
    setReveal(false);
  };

  const passwordError =
    touched && form.password && form.password.length < 12 ? "Use at least 12 characters, or leave blank." : null;
  const wantsOrg = needsOrganization(form.role);
  const orgError = touched && wantsOrg && !form.organization_id ? "Choose the organization they belong to." : null;
  const seats = ent.limit("seats");
  const noSeat = takesSeat(form.role) && ent.full("seats");

  const create = useMutation({
    mutationFn: () =>
      api.post<User>("/users", {
        email: form.email,
        name: form.name,
        role: form.role,
        password: form.password || null,
        // Only a client viewer is assigned one; the API refuses it for staff.
        organization_id: wantsOrg ? form.organization_id : null,
      }),
    onSuccess: (u) => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // seats in use
      // Radix does not call onOpenChange for a programmatic close, so the reset
      // there never runs here: without this the next "Add user" would open with
      // this user's email and password still in the form.
      setOpen(false);
      resetForm();
      toast(`${u.email} added as ${roleLabel(u.role)}`, {
        tone: "success",
        description: [
          u.organization_name && `They see ${u.organization_name} only.`,
          u.has_password ? "Share the password through a secure channel." : "They'll sign in with SSO.",
        ]
          .filter(Boolean)
          .join(" "),
      });
    },
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (form.password && form.password.length < 12) return;
    if (wantsOrg && !form.organization_id) return;
    create.mutate();
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) {
          resetForm();
          create.reset();
        }
      }}
    >
      <Button variant="primary" onClick={() => setOpen(true)}>
        <Plus />
        Add user
      </Button>
      <DialogContent
        title="Add user"
        description="They get exactly the permissions of the role you pick. You can change it later."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button type="submit" form="create-user" size="sm" variant="primary" loading={create.isPending}>
              Add user
            </Button>
          </>
        }
      >
        <form id="create-user" className="space-y-4" onSubmit={onSubmit}>
          <div className="grid grid-cols-2 gap-3">
            <Field id="new-email" label="Email">
              <Input
                id="new-email"
                type="email"
                required
                placeholder="name@company.com"
                value={form.email}
                onChange={(e) => setForm({ ...form, email: e.target.value })}
              />
            </Field>
            <Field id="new-name" label="Name">
              <Input
                id="new-name"
                placeholder="Optional"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </Field>
          </div>
          <Field id="new-role" label="Role" hint={ROLES.find((r) => r.value === form.role)?.hint}>
            <Select value={form.role} onValueChange={(r) => setForm({ ...form, role: r as Role })}>
              <SelectTrigger id="new-role" aria-describedby="new-role-hint">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <RoleItems ent={ent} />
              </SelectContent>
            </Select>
          </Field>
          {noSeat && seats && (
            <p role="status" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-xs text-fg">
              All {seats.max} tester seats are in use. Admins, leads and testers take one; developers and client
              viewers do not.
            </p>
          )}
          {wantsOrg && (
            <OrganizationField
              id="new-org"
              value={form.organization_id}
              onChange={(v) => setForm({ ...form, organization_id: v })}
              enabled={open}
              error={orgError}
            />
          )}
          <Field
            id="new-password"
            label="Password"
            aside={<span className="text-xs text-fg-subtle">Optional</span>}
            hint="Leave blank for an SSO-only account."
            error={passwordError}
          >
            <Input
              id="new-password"
              type={reveal ? "text" : "password"}
              autoComplete="new-password"
              placeholder="12+ characters"
              aria-invalid={!!passwordError}
              aria-describedby={passwordError ? "new-password-error" : "new-password-hint"}
              value={form.password}
              onBlur={() => setTouched(true)}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
              trailing={
                <button
                  type="button"
                  onClick={() => setReveal((r) => !r)}
                  aria-label={reveal ? "Hide password" : "Show password"}
                  aria-pressed={reveal}
                  className="grid size-7 place-items-center rounded-[var(--radius-sm)] text-fg-subtle hover:bg-surface-hover hover:text-fg"
                >
                  {reveal ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                </button>
              }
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
