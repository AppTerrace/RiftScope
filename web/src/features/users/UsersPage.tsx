import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Eye, EyeOff, MoreHorizontal, Plus, Power, Search, UserRoundX, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";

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
  Kbd,
  Panel,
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
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { absoluteTime, relativeTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Role, User } from "@/lib/types";

const ROLES: { value: Role; label: string; hint: string }[] = [
  { value: "Admin", label: "Admin", hint: "Everything, including user management" },
  { value: "Lead", label: "Lead", hint: "Runs engagements, verifies targets, triages" },
  { value: "Tester", label: "Tester", hint: "Runs approved scans and writes findings" },
  { value: "Developer", label: "Developer", hint: "Reads and triages findings for their systems" },
  { value: "ClientViewer", label: "Client viewer", hint: "Read-only view of engagements and reports" },
];
const roleLabel = (r: Role) => ROLES.find((x) => x.value === r)?.label ?? r;

type RoleFilter = Role | "all";
type StatusFilter = "any" | "active" | "disabled";

export function UsersPage() {
  const { can, user: me } = useAuth();
  const qc = useQueryClient();
  const canManage = can("users:manage");
  const query = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users") });

  const [search, setSearch] = useState("");
  const [role, setRole] = useState<RoleFilter>("all");
  const [status, setStatus] = useState<StatusFilter>("any");
  const [confirmDisable, setConfirmDisable] = useState<User | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  // "/" focuses search, like most data tools.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const t = e.target as HTMLElement;
      if (e.key === "/" && !["INPUT", "TEXTAREA"].includes(t.tagName) && !document.querySelector("[role=dialog]")) {
        e.preventDefault();
        searchRef.current?.focus();
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const update = useMutation({
    mutationFn: (v: { user: User; body: Partial<Pick<User, "role" | "is_active">> }) =>
      api.patch<User>(`/users/${v.user.id}`, v.body),
    onSuccess: (updated, v) => {
      qc.invalidateQueries({ queryKey: ["users"] });
      if (v.body.role) {
        toast(`${updated.email} is now ${roleLabel(updated.role)}`, {
          tone: "success",
          description: "Their existing sessions were signed out so the new permissions apply immediately.",
        });
      } else {
        toast(`${updated.email} ${updated.is_active ? "re-enabled" : "disabled"}`, {
          tone: "success",
          description: updated.is_active ? "They can sign in again." : "All of their sessions ended.",
        });
      }
    },
    onError: (e) => toast("Change not saved", { tone: "error", description: (e as ApiError).message }),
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
        actions={canManage && <CreateUserDialog />}
      />
      <PageBody className="space-y-3">
        {/* Toolbar */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-full sm:w-64">
            <Input
              ref={searchRef}
              type="search"
              aria-label="Search users"
              placeholder="Search name or email"
              leading={<Search />}
              trailing={search ? (
                <button
                  type="button"
                  aria-label="Clear search"
                  onClick={() => setSearch("")}
                  className="grid size-6 place-items-center rounded-[var(--radius-sm)] text-fg-subtle hover:text-fg"
                >
                  <X className="size-3.5" />
                </button>
              ) : (
                <Kbd className="mr-1.5">/</Kbd>
              )}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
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
                  const busy = update.isPending && update.variables?.user.id === u.id;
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
                            onValueChange={(r) => update.mutate({ user: u, body: { role: r as Role } })}
                          >
                            <SelectTrigger bare className="-ml-2.5 w-44" aria-label={`Role for ${u.email}`}>
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent className="w-72">
                              {ROLES.map((r) => (
                                <SelectItem key={r.value} value={r.value} hint={r.hint}>
                                  {r.label}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        ) : (
                          <span className="text-sm text-fg">{roleLabel(u.role)}</span>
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
                          {relativeTime(u.last_login_at)}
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
            description="They're signed out everywhere immediately and can't sign in until re-enabled. Their history stays intact."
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
    </div>
  );
}

/* ── Add user ────────────────────────────────────────────────────── */

const EMPTY = { email: "", name: "", role: "Tester" as Role, password: "" };

function CreateUserDialog() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState(EMPTY);
  const [reveal, setReveal] = useState(false);
  const [touched, setTouched] = useState(false);

  const passwordError =
    touched && form.password && form.password.length < 12 ? "Use at least 12 characters, or leave blank." : null;

  const create = useMutation({
    mutationFn: () =>
      api.post<User>("/users", {
        email: form.email,
        name: form.name,
        role: form.role,
        password: form.password || null,
      }),
    onSuccess: (u) => {
      qc.invalidateQueries({ queryKey: ["users"] });
      setOpen(false);
      toast(`${u.email} added as ${roleLabel(u.role)}`, {
        tone: "success",
        description: u.has_password ? "Share the password through a secure channel." : "They'll sign in with SSO.",
      });
    },
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (form.password && form.password.length < 12) return;
    create.mutate();
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) {
          setForm(EMPTY);
          setTouched(false);
          setReveal(false);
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
                {ROLES.map((r) => (
                  <SelectItem key={r.value} value={r.value} hint={r.hint}>
                    {r.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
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
