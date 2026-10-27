import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, UserPlus } from "lucide-react";
import { useState } from "react";

import { PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DialogTrigger,
  EmptyState,
  ErrorState,
  Input,
  Label,
  LoadingState,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import type { Role, User } from "@/lib/types";

const ROLES: Role[] = ["Admin", "Lead", "Tester", "Developer", "ClientViewer"];

function formatDate(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function UsersPage() {
  const { can, user: me } = useAuth();
  const qc = useQueryClient();
  const canManage = can("users:manage");
  const query = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users") });

  const update = useMutation({
    mutationFn: (v: { id: string; body: Partial<Pick<User, "role" | "is_active">> }) =>
      api.patch<User>(`/users/${v.id}`, v.body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }),
  });

  return (
    <div>
      <PageHeader
        title="Users"
        description="Team members and their roles. Roles determine what each person can do."
        actions={canManage && <CreateUserDialog />}
      />
      <div className="p-6">
        {query.isLoading ? (
          <LoadingState />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : query.data && query.data.length > 0 ? (
          <Table>
            <Thead>
              <Tr>
                <Th>User</Th>
                <Th>Role</Th>
                <Th>Auth</Th>
                <Th>Status</Th>
                <Th>Last login</Th>
              </Tr>
            </Thead>
            <Tbody>
              {query.data.map((u) => {
                const isSelf = u.id === me?.id;
                return (
                  <Tr key={u.id}>
                    <Td>
                      <div className="font-medium text-fg">{u.name || "—"}</div>
                      <div className="text-xs text-fg-subtle">{u.email}</div>
                    </Td>
                    <Td>
                      {canManage ? (
                        <Select
                          value={u.role}
                          disabled={update.isPending}
                          onValueChange={(role) =>
                            update.mutate({ id: u.id, body: { role: role as Role } })
                          }
                        >
                          <SelectTrigger className="h-7 w-36" aria-label={`Role for ${u.email}`}>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {ROLES.map((r) => (
                              <SelectItem key={r} value={r}>
                                {r}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      ) : (
                        <Badge>{u.role}</Badge>
                      )}
                    </Td>
                    <Td>
                      <div className="flex gap-1">
                        {u.sso_linked && <Badge tone="accent">SSO</Badge>}
                        {u.has_password && <Badge>Password</Badge>}
                      </div>
                    </Td>
                    <Td>
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={u.is_active}
                          disabled={!canManage || isSelf || update.isPending}
                          aria-label={`${u.is_active ? "Active" : "Disabled"} — toggle`}
                          onCheckedChange={(is_active) =>
                            update.mutate({ id: u.id, body: { is_active } })
                          }
                        />
                        <span className="text-xs text-fg-muted">
                          {u.is_active ? "Active" : "Disabled"}
                        </span>
                      </div>
                    </Td>
                    <Td className="text-fg-muted" data-numeric>
                      {formatDate(u.last_login_at)}
                    </Td>
                  </Tr>
                );
              })}
            </Tbody>
          </Table>
        ) : (
          <EmptyState icon={UserPlus} title="No users yet" description="Add your first teammate." />
        )}
        {update.isError && (
          <p role="alert" className="mt-3 text-sm text-danger">
            {(update.error as ApiError).message}
          </p>
        )}
      </div>
    </div>
  );
}

function CreateUserDialog() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ email: "", name: "", role: "Tester" as Role, password: "" });
  const create = useMutation({
    mutationFn: () =>
      api.post<User>("/users", {
        email: form.email,
        name: form.name,
        role: form.role,
        password: form.password || null,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      setOpen(false);
      setForm({ email: "", name: "", role: "Tester", password: "" });
    },
  });

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm">
          <Plus className="size-4" />
          Add user
        </Button>
      </DialogTrigger>
      <DialogContent
        title="Add user"
        description="Set a password for email login, or leave blank for SSO-only."
      >
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate();
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="new-email">Email</Label>
            <Input
              id="new-email"
              type="email"
              required
              value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="new-name">Name</Label>
            <Input
              id="new-name"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </div>
          <div className="space-y-1.5">
            <Label>Role</Label>
            <Select value={form.role} onValueChange={(role) => setForm({ ...form, role: role as Role })}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {ROLES.map((r) => (
                  <SelectItem key={r} value={r}>
                    {r}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="new-password">Password (optional)</Label>
            <Input
              id="new-password"
              type="password"
              minLength={12}
              autoComplete="new-password"
              placeholder="At least 12 characters"
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
            />
          </div>
          {create.isError && (
            <p role="alert" className="text-sm text-danger">
              {(create.error as ApiError).message}
            </p>
          )}
          <div className="flex justify-end gap-2 pt-1">
            <DialogClose asChild>
              <Button variant="secondary" size="sm">
                Cancel
              </Button>
            </DialogClose>
            <Button type="submit" size="sm" disabled={create.isPending}>
              Create user
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
