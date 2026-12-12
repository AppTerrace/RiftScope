import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Building2,
  Copy,
  Download,
  Eraser,
  Eye,
  EyeOff,
  KeyRound,
  LockKeyhole,
  MonitorSmartphone,
  MoreHorizontal,
  Plus,
  Power,
  Search,
  ShieldOff,
  Trash2,
  UserRoundX,
} from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Avatar,
  Badge,
  Button,
  CopyField,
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
  InfoTip,
  Input,
  Panel,
  SearchInput,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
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
import { stamp } from "@/features/admin/when";
import { useAuth } from "@/features/auth/useAuth";
import { editionLabel } from "@/features/licensing/editions";
import { ENTITLEMENTS_KEY, useEntitlements, type EntitlementsView } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { downloadFrom } from "@/lib/download";
import { absoluteTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Organization, Role, UserRow } from "@/lib/types";

import { EraseAccountDialog } from "./EraseAccountDialog";

const ROLES: { value: Role; label: string; hint: string }[] = [
  { value: "Admin", label: "Admin", hint: "Everything, including people and the installation" },
  { value: "Lead", label: "Lead", hint: "Runs projects, verifies targets, approves, accepts risk" },
  { value: "Tester", label: "Tester", hint: "Plans scans, records and triages findings" },
  { value: "Developer", label: "Developer", hint: "Fixes the findings assigned to them" },
  { value: "ClientViewer", label: "Client viewer", hint: "Reads one organization's projects and reports" },
];
const roleLabel = (r: Role) => ROLES.find((x) => x.value === r)?.label ?? r;
const nameOf = (u: Pick<UserRow, "name" | "email">) => u.name || u.email;

/** A client viewer sees one organization's data and nothing else, so the
 *  account is not usable until it has one. */
const needsOrganization = (r: Role) => r === "ClientViewer";
/** A developer may be pinned to one organization (one who works for a
 *  client), or see every organization. Other roles are never pinned. */
const mayPin = (r: Role) => r === "ClientViewer" || r === "Developer";
/** The value of "Every organization" in a picker: a developer left unpinned. */
const EVERY = "every";

/** The roles that run scans take a seat; the others are free. */
const takesSeat = (r: Role) => r === "Admin" || r === "Lead" || r === "Tester";
const SEATS_TIP = "Admins, leads and testers take a seat each; developers and client viewers take none.";

/** While failed sign-ins keep the account locked: until when; else null. */
const lockedUntil = (u: UserRow): string | null =>
  u.locked_until && Date.parse(u.locked_until) > Date.now() ? u.locked_until : null;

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

type UserChange = Partial<Pick<UserRow, "role" | "is_active" | "organization_id">>;

type RoleFilter = Role | "all";
type StatusFilter = "any" | "active" | "locked" | "disabled";

export function UsersPage() {
  const { can, user: me } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const canManage = can("users:manage");
  const query = useQuery({ queryKey: ["users"], queryFn: () => api.get<UserRow[]>("/users") });
  const ent = useEntitlements();
  const seats = ent.data?.limits.seats;

  const [search, setSearch] = useState("");
  const [role, setRole] = useState<RoleFilter>("all");
  const [status, setStatus] = useState<StatusFilter>("any");
  const [confirmDisable, setConfirmDisable] = useState<UserRow | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<UserRow | null>(null);
  const [erasing, setErasing] = useState<UserRow | null>(null);
  // A role picked in a row: nothing changes until it is confirmed.
  const [roleChange, setRoleChange] = useState<{ user: UserRow; role: Role } | null>(null);
  const [orgChange, setOrgChange] = useState<UserRow | null>(null);
  const [resetting, setResetting] = useState<UserRow | null>(null);
  const [resettingFactor, setResettingFactor] = useState<UserRow | null>(null);

  const update = useMutation({
    mutationFn: (v: { user: UserRow; body: UserChange }) => api.patch<UserRow>(`/users/${v.user.id}`, v.body),
    onSuccess: (updated, v) => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // seats in use
      const who = nameOf(updated);
      if (v.body.role) {
        toast(`${who} is now ${roleLabel(updated.role)}`, {
          tone: "success",
          description: updated.organization_name
            ? `They see ${updated.organization_name} only, and were signed out.`
            : "They were signed out; the new role applies when they sign in.",
        });
      } else if ("organization_id" in v.body) {
        toast(
          updated.organization_name ? `${who} now sees ${updated.organization_name} only` : `${who} now sees every organization`,
          { tone: "success", description: "They were signed out so the change applies at once." },
        );
      } else {
        toast(`${who} ${updated.is_active ? "re-enabled" : "disabled"}`, {
          tone: "success",
          description: updated.is_active ? "They can sign in again." : "All of their sessions ended.",
        });
      }
    },
    onError: (e) => toast("Change not saved", { tone: "error", description: (e as ApiError).message }),
  });

  const remove = useMutation({
    mutationFn: (u: UserRow) => api.del<void>(`/users/${u.id}`),
    onSuccess: (_, u) => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // seats in use
      toast(`${nameOf(u)} deleted`, { tone: "success" });
    },
    onError: (e) => toast("User not deleted", { tone: "error", description: (e as ApiError).message }),
  });

  const all = useMemo(() => query.data ?? [], [query.data]);
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: all.length, locked: 0, disabled: 0 };
    for (const u of all) {
      c[u.role] = (c[u.role] ?? 0) + 1;
      if (!u.is_active) c.disabled = (c.disabled ?? 0) + 1;
      else if (lockedUntil(u)) c.locked = (c.locked ?? 0) + 1;
    }
    return c;
  }, [all]);

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all.filter(
      (u) =>
        (role === "all" || u.role === role) &&
        (status === "any" ||
          (status === "disabled" && !u.is_active) ||
          (status === "locked" && u.is_active && !!lockedUntil(u)) ||
          (status === "active" && u.is_active && !lockedUntil(u))) &&
        (!q || u.email.toLowerCase().includes(q) || u.name.toLowerCase().includes(q)),
    );
  }, [all, search, role, status]);

  const filtered = search !== "" || role !== "all" || status !== "any";
  const clearFilters = () => {
    setSearch("");
    setRole("all");
    setStatus("any");
  };

  const standing = query.data
    ? [
        `${all.length} ${all.length === 1 ? "person" : "people"}`,
        counts.locked ? `${counts.locked} locked` : "",
        counts.disabled ? `${counts.disabled} disabled` : "",
      ]
        .filter(Boolean)
        .join(" · ")
    : undefined;

  return (
    <div>
      <PageHeader
        title="Users"
        description={standing}
        info="Who can sign in, and with which role. A change of role or organization signs the person out at once, so the new rights apply from their next sign-in."
        actions={
          canManage ? (
            <>
              {seats && (
                <span className="inline-flex items-center gap-1.5">
                  <UsageMeter inline label="Seats" used={seats.used} max={seats.max} />
                  <InfoTip label="About seats">{SEATS_TIP}</InfoTip>
                </span>
              )}
              <CreateUserDialog ent={ent} />
            </>
          ) : (
            <span className="inline-flex items-center gap-1.5">
              <Badge tone="outline">Read only</Badge>
              <InfoTip label="About read only">
                Only an Admin adds people, changes roles and resets passwords.
              </InfoTip>
            </span>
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
                <SelectItem value="locked">Locked</SelectItem>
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
                  <Th className="w-56">Role</Th>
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
                  const locked = lockedUntil(u);
                  return (
                    <Tr key={u.id} className={u.is_active ? undefined : "[&>td]:text-fg-subtle"} aria-busy={busy || undefined}>
                      <Td>
                        <div className="flex items-center gap-2.5">
                          <Avatar name={nameOf(u)} className={u.is_active ? undefined : "opacity-50"} />
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className={u.is_active ? "font-medium text-fg" : "font-medium text-fg-muted"}>
                                {u.name || u.email.split("@")[0]}
                              </span>
                              {isSelf && <Badge mono>you</Badge>}
                            </div>
                            {/* An erased account has no address: the row stands for the work it did. */}
                            <div className="truncate font-mono text-xs text-fg-subtle">
                              {u.erased_at ? `personal data erased ${stamp(u.erased_at)}` : u.email}
                            </div>
                          </div>
                        </div>
                      </Td>
                      <Td className="py-1.5">
                        {canManage && !isSelf && !u.erased_at ? (
                          <Select
                            value={u.role}
                            disabled={busy}
                            // Nothing is saved on pick: the change is confirmed first.
                            onValueChange={(r) => r !== u.role && setRoleChange({ user: u, role: r as Role })}
                          >
                            <SelectTrigger className="h-7 w-44" aria-label={`Role for ${u.email}`}>
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent className="w-72">
                              <RoleItems ent={ent} />
                            </SelectContent>
                          </Select>
                        ) : (
                          <span className="text-sm text-fg">{roleLabel(u.role)}</span>
                        )}
                        <OrganizationLine user={u} />
                      </Td>
                      <Td>
                        <div className="flex gap-1">
                          {u.sso_linked && <Badge tone="outline" mono>sso</Badge>}
                          {u.has_password && <Badge tone="outline" mono>password</Badge>}
                          {u.second_factor && <Badge tone="outline" mono>2fa</Badge>}
                          {!u.sso_linked && !u.has_password && <span className="text-xs whitespace-nowrap text-fg-subtle">Awaiting SSO</span>}
                        </div>
                      </Td>
                      <Td>
                        {u.erased_at ? (
                          <StatusDot tone="pending" label="Erased" />
                        ) : !u.is_active ? (
                          <StatusDot tone="pending" label="Disabled" />
                        ) : locked ? (
                          <span title={absoluteTime(locked)}>
                            <StatusDot tone="danger" label={`Locked until ${stamp(locked)}`} />
                          </span>
                        ) : (
                          <StatusDot tone="accent" label="Active" />
                        )}
                      </Td>
                      <Td className="text-right">
                        <time
                          dateTime={u.last_login_at ?? undefined}
                          title={absoluteTime(u.last_login_at)}
                          className="font-mono text-xs text-fg-muted tabular-nums"
                        >
                          {stamp(u.last_login_at)}
                        </time>
                        <span className="sr-only">, {absoluteTime(u.last_login_at)}</span>
                      </Td>
                      {canManage && (
                        <Td className="pr-2">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button
                                variant="ghost"
                                size="icon-sm"
                                aria-label={`Actions for ${u.erased_at ? "an erased account" : u.email}`}
                                loading={busy}
                              >
                                {!busy && <MoreHorizontal />}
                              </Button>
                            </DropdownMenuTrigger>
                            {u.erased_at ? (
                              // Nothing of an erased account can be changed: what is left of it
                              // can be read, and the row deleted where no record refers to it.
                              <DropdownMenuContent>
                                <DropdownMenuItem onSelect={() => downloadFrom(`/api/users/${u.id}/personal-data`)}>
                                  <Download /> What is held about it
                                </DropdownMenuItem>
                                <DropdownMenuSeparator />
                                <DropdownMenuItem destructive onSelect={() => setConfirmDelete(u)}>
                                  <Trash2 /> Delete user…
                                </DropdownMenuItem>
                              </DropdownMenuContent>
                            ) : (
                            <DropdownMenuContent>
                              <DropdownMenuItem
                                onSelect={() => {
                                  void navigator.clipboard?.writeText(u.email);
                                  toast("Email copied");
                                }}
                              >
                                <Copy /> Copy email
                              </DropdownMenuItem>
                              {mayPin(u.role) && (
                                <DropdownMenuItem onSelect={() => setOrgChange(u)}>
                                  <Building2 /> Change organization…
                                </DropdownMenuItem>
                              )}
                              {!isSelf && (
                                <DropdownMenuItem onSelect={() => setResetting(u)}>
                                  <LockKeyhole /> Reset password…
                                </DropdownMenuItem>
                              )}
                              {!isSelf && u.second_factor && (
                                <DropdownMenuItem onSelect={() => setResettingFactor(u)}>
                                  <ShieldOff /> Reset second factor…
                                </DropdownMenuItem>
                              )}
                              <DropdownMenuItem
                                onSelect={() => navigate(isSelf ? "/account/tokens" : `/account/tokens?user=${u.id}`)}
                              >
                                <KeyRound /> API tokens
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onSelect={() => navigate(isSelf ? "/account/sessions" : `/account/sessions?user=${u.id}`)}
                              >
                                <MonitorSmartphone /> Sessions
                              </DropdownMenuItem>
                              <DropdownMenuItem onSelect={() => downloadFrom(`/api/users/${u.id}/personal-data`)}>
                                <Download /> What is held about them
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
                              <DropdownMenuItem destructive disabled={isSelf} onSelect={() => setErasing(u)}>
                                <Eraser /> Erase personal data…
                              </DropdownMenuItem>
                              <DropdownMenuItem destructive disabled={isSelf} onSelect={() => setConfirmDelete(u)}>
                                <Trash2 /> Delete user…
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                            )}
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
            title={`Disable ${nameOf(confirmDisable)}?`}
            description="They are signed out everywhere now and cannot sign in until re-enabled. Their history stays."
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
            <Person user={confirmDisable} />
          </DialogContent>
        )}
      </Dialog>

      <Dialog open={!!erasing} onOpenChange={(o) => !o && setErasing(null)}>
        {erasing && <EraseAccountDialog key={erasing.id} user={erasing} onDone={() => setErasing(null)} />}
      </Dialog>

      <Dialog open={!!confirmDelete} onOpenChange={(o) => !o && setConfirmDelete(null)}>
        {confirmDelete && (
          <DialogContent
            title={`Delete ${nameOf(confirmDelete)}?`}
            description="The account is removed for good and its email can be used again. An account that appears on projects, targets, scans, findings or reports can't be deleted; disable it instead."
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
            <Person user={confirmDelete} />
          </DialogContent>
        )}
      </Dialog>

      <Dialog open={!!roleChange} onOpenChange={(o) => !o && setRoleChange(null)}>
        {roleChange && (
          <RoleChangeForm
            key={`${roleChange.user.id}:${roleChange.role}`}
            user={roleChange.user}
            role={roleChange.role}
            ent={ent}
            onSubmit={(body) => {
              update.mutate({ user: roleChange.user, body });
              setRoleChange(null);
            }}
          />
        )}
      </Dialog>

      <Dialog open={!!orgChange} onOpenChange={(o) => !o && setOrgChange(null)}>
        {/* Keyed by user so each opening starts from that user's organization. */}
        {orgChange && (
          <OrganizationForm
            key={orgChange.id}
            user={orgChange}
            onSubmit={(organizationId) => {
              update.mutate({ user: orgChange, body: { organization_id: organizationId } });
              setOrgChange(null);
            }}
          />
        )}
      </Dialog>

      <Dialog open={!!resetting} onOpenChange={(o) => !o && setResetting(null)}>
        {resetting && <ResetPasswordForm key={resetting.id} user={resetting} />}
      </Dialog>

      <Dialog open={!!resettingFactor} onOpenChange={(o) => !o && setResettingFactor(null)}>
        {resettingFactor && (
          <ResetSecondFactorForm
            key={resettingFactor.id}
            user={resettingFactor}
            onDone={() => setResettingFactor(null)}
          />
        )}
      </Dialog>
    </div>
  );
}

/** Taking someone's second factor away, for a lost phone and lost recovery
 *  codes. Their sessions end; they sign in with the password alone and set up
 *  a new factor. */
function ResetSecondFactorForm({ user, onDone }: { user: UserRow; onDone: () => void }) {
  const qc = useQueryClient();
  const reset = useMutation({
    mutationFn: () => api.post<void>(`/users/${user.id}/second-factor/reset`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["users"] });
      onDone();
      toast(`Second factor of ${nameOf(user)} reset`, {
        tone: "success",
        description: "Their password alone signs them in until they set up a new one.",
      });
    },
  });
  return (
    <DialogContent
      title={`Reset the second factor of ${nameOf(user)}?`}
      description="Their sessions end now. Their password alone signs them in until they set up a new factor. Recorded in the audit log."
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button size="sm" variant="danger" loading={reset.isPending} onClick={() => reset.mutate()}>
            Reset second factor
          </Button>
        </>
      }
    >
      <Person user={user} />
      {reset.isError && (
        <p role="alert" className="mt-3 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
          {(reset.error as ApiError).message}
        </p>
      )}
    </DialogContent>
  );
}

function Person({ user }: { user: UserRow }) {
  return (
    <div className="flex items-center gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5">
      <Avatar name={nameOf(user)} />
      <div className="min-w-0">
        <div className="text-sm font-medium text-fg">{nameOf(user)}</div>
        <div className="font-mono text-xs text-fg-subtle">{roleLabel(user.role)}</div>
      </div>
    </div>
  );
}

/** Under a pinnable role: the one organization the person sees, or a warning
 *  when that is nothing (a client viewer with none) or everything (a
 *  developer left unpinned). */
function OrganizationLine({ user: u }: { user: UserRow }) {
  if (u.role === "ClientViewer") {
    return (
      <div className="truncate pt-0.5 text-xs text-fg-subtle">
        {u.organization_name ?? <span className="text-danger">No organization — sees nothing</span>}
      </div>
    );
  }
  if (u.role === "Developer") {
    return (
      <div className="truncate pt-0.5 text-xs text-fg-subtle">
        {u.organization_name ?? (
          <span className="text-danger">Every organization · sees every client&apos;s projects and findings</span>
        )}
      </div>
    );
  }
  return null;
}

/* ── Organization of a client viewer or a developer ────────────────────── */

function OrganizationField({
  id,
  role,
  value,
  onChange,
  enabled,
  error,
}: {
  id: string;
  role: Role;
  /** An organization's id, or EVERY (a developer only), or "" for none yet. */
  value: string;
  onChange: (value: string) => void;
  enabled: boolean;
  error?: string | null;
}) {
  const orgs = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
    enabled,
  });
  const optional = role === "Developer";
  const none = orgs.data?.length === 0;
  return (
    <div className="space-y-2">
      <Field
        id={id}
        label="Organization"
        hint={none && !optional ? "Add the client under Organizations first." : optional ? "Optional" : undefined}
        tip={
          optional
            ? "A developer who works for a client is pinned to that client: they see its projects and findings only. Every organization: they see every client's."
            : "A client viewer sees this organization's projects, findings and reports, nothing else."
        }
        error={orgs.isError ? (orgs.error as Error).message : error}
      >
        <Select value={value} onValueChange={onChange} disabled={!orgs.data || (none && !optional)}>
          <SelectTrigger id={id} aria-label="Organization" aria-invalid={!!error}>
            <SelectValue placeholder={orgs.isPending ? "Loading…" : "Select an organization"} />
          </SelectTrigger>
          <SelectContent>
            {optional && (
              <>
                <SelectItem value={EVERY}>Every organization</SelectItem>
                {(orgs.data ?? []).length > 0 && <SelectSeparator />}
              </>
            )}
            {(orgs.data ?? []).map((o) => (
              <SelectItem key={o.id} value={o.id}>
                {o.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </Field>
      {optional && value === EVERY && <EveryOrganizationWarning />}
    </div>
  );
}

function EveryOrganizationWarning() {
  return (
    <p role="note" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-xs text-fg">
      Sees every client&apos;s projects and findings.
    </p>
  );
}

/** The organization a pinnable role starts from: a client viewer's own, or a
 *  developer's (every organization when unpinned). */
const startingOrganization = (u: UserRow, role: Role): string =>
  u.organization_id ?? (role === "Developer" ? EVERY : "");

/** A new role, confirmed before it is saved: it signs the person out at once. */
function RoleChangeForm({
  user,
  role,
  ent,
  onSubmit,
}: {
  user: UserRow;
  role: Role;
  ent: EntitlementsView;
  onSubmit: (body: UserChange) => void;
}) {
  const [organization, setOrganization] = useState(() => startingOrganization(user, role));
  const pin = mayPin(role);
  const missing = needsOrganization(role) && (!organization || organization === EVERY);
  const noSeat = takesSeat(role) && !takesSeat(user.role) && ent.full("seats");
  return (
    <DialogContent
      title={`${nameOf(user)} becomes ${roleLabel(role)}`}
      description="They are signed out now, and sign in again with the new role's rights."
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button
            size="sm"
            variant="primary"
            disabled={missing || noSeat}
            onClick={() =>
              onSubmit(
                pin
                  ? { role, organization_id: organization === EVERY || !organization ? null : organization }
                  : { role },
              )
            }
          >
            Change role
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <p className="text-sm text-fg-muted">
          {roleLabel(user.role)} → <span className="font-medium text-fg">{roleLabel(role)}</span>
          <span className="text-fg-subtle"> · {ROLES.find((r) => r.value === role)?.hint}</span>
        </p>
        {pin && (
          <OrganizationField id="role-org" role={role} value={organization} onChange={setOrganization} enabled />
        )}
        {noSeat && (
          <p role="status" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-xs text-fg">
            Every seat is in use. {SEATS_TIP}
          </p>
        )}
      </div>
    </DialogContent>
  );
}

function OrganizationForm({ user, onSubmit }: { user: UserRow; onSubmit: (organizationId: string | null) => void }) {
  const [organization, setOrganization] = useState(() => startingOrganization(user, user.role));
  const current = startingOrganization(user, user.role);
  const missing = needsOrganization(user.role) && (!organization || organization === EVERY);
  return (
    <DialogContent
      title={`Organization for ${nameOf(user)}`}
      description="Moving them changes everything they can see. They are signed out now."
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button
            size="sm"
            variant="primary"
            disabled={missing || organization === current}
            onClick={() => onSubmit(organization === EVERY ? null : organization)}
          >
            Save
          </Button>
        </>
      }
    >
      <OrganizationField id="assign-org" role={user.role} value={organization} onChange={setOrganization} enabled />
    </DialogContent>
  );
}

/* ── Reset password ──────────────────────────────────────────────── */

/** A new password for someone who forgot theirs: asked first, then shown
 *  once, for the admin to pass on. */
function ResetPasswordForm({ user }: { user: UserRow }) {
  const qc = useQueryClient();
  const reset = useMutation({
    mutationFn: () => api.post<{ password: string; valid_hours?: number }>(`/users/${user.id}/reset-password`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }),
  });
  if (reset.data) {
    return (
      <DialogContent
        title={`New password for ${nameOf(user)}`}
        description={`Shown this once. Pass it on through a channel only they read; their sessions have ended. They are asked for a password of their own at the next sign-in${
          reset.data.valid_hours ? `, and this one stops working after ${reset.data.valid_hours} hours` : ""
        }.`}
        footer={
          <DialogClose asChild>
            <Button size="sm" variant="primary">
              Done
            </Button>
          </DialogClose>
        }
      >
        <CopyField label="Password" value={reset.data.password} />
      </DialogContent>
    );
  }
  return (
    <DialogContent
      title={`Reset the password of ${nameOf(user)}?`}
      description="Their sessions end now, and a lock from failed sign-ins is lifted. The new password is shown once."
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button size="sm" variant="primary" loading={reset.isPending} onClick={() => reset.mutate()}>
            Reset password
          </Button>
        </>
      }
    >
      <Person user={user} />
      {reset.isError && (
        <p role="alert" className="mt-3 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
          {(reset.error as ApiError).message}
        </p>
      )}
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
  const wantsOrg = mayPin(form.role);
  const organization = form.role === "Developer" ? form.organization_id || EVERY : form.organization_id;
  const orgMissing = needsOrganization(form.role) && !form.organization_id;
  const orgError = touched && orgMissing ? "Choose the organization they belong to." : null;
  const seats = ent.limit("seats");
  const noSeat = takesSeat(form.role) && ent.full("seats");

  const create = useMutation({
    mutationFn: () =>
      api.post<UserRow>("/users", {
        email: form.email,
        name: form.name,
        role: form.role,
        password: form.password || null,
        // A client viewer must be pinned; a developer may be; the API refuses it for others.
        organization_id: wantsOrg && organization !== EVERY ? organization || null : null,
      }),
    onSuccess: (u) => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // seats in use
      // Radix does not call onOpenChange for a programmatic close, so the reset
      // there never runs here: without this the next "Add user" would open with
      // this user's email and password still in the form.
      setOpen(false);
      resetForm();
      toast(`${nameOf(u)} added as ${roleLabel(u.role)}`, {
        tone: "success",
        description: [
          u.organization_name && `They see ${u.organization_name} only.`,
          u.has_password
            ? "Share the password through a secure channel. It is temporary: they choose their own at the first sign-in, and it expires if they do not sign in soon."
            : "They'll sign in with SSO.",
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
    if (orgMissing) return;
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
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field id="new-email" label="Email">
              <Input
                id="new-email"
                type="email"
                required
                // Somebody else's address: not the one this browser remembers.
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="name@company.com"
                value={form.email}
                onChange={(e) => setForm({ ...form, email: e.target.value })}
              />
            </Field>
            <Field id="new-name" label="Name">
              <Input
                id="new-name"
                autoComplete="off"
                placeholder="Optional"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </Field>
          </div>
          <Field id="new-role" label="Role" hint={ROLES.find((r) => r.value === form.role)?.hint}>
            <Select
              value={form.role}
              onValueChange={(r) => setForm({ ...form, role: r as Role, organization_id: "" })}
            >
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
              All {seats.max} seats are in use. {SEATS_TIP}
            </p>
          )}
          {wantsOrg && (
            <OrganizationField
              id="new-org"
              role={form.role}
              value={organization}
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
