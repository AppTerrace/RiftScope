import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Lock, Plus } from "lucide-react";
import { useState, type FormEvent } from "react";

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
import { useAuth } from "@/features/auth/useAuth";
import { licenseName } from "@/features/licensing/editions";
import { ENTITLEMENTS_KEY, useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Organization } from "@/lib/types";

export function OrganizationsPage() {
  const { can } = useAuth();
  const canManage = can("orgs:manage");
  const query = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
  });
  const ent = useEntitlements();
  // Only a limit that is set is shown; at it, a new organization is refused.
  const limit = ent.limit("organizations");
  const full = ent.full("organizations");

  return (
    <div>
      <PageHeader
        eyebrow="Govern"
        title="Organizations"
        description="The client organizations you run projects for."
        info="Client viewers only ever see their own."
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
            <TableSkeleton rows={3} cols={3} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : query.data && query.data.length > 0 ? (
            <Table className="@max-lg:[&_tr>*:nth-child(2)]:hidden" framed={false}>
              <Thead>
                <Tr>
                  <Th>Organization</Th>
                  <Th>Notes</Th>
                  <Th className="text-right">Added</Th>
                </Tr>
              </Thead>
              <Tbody>
                {query.data.map((o) => (
                  <Tr key={o.id}>
                    <Td className="font-medium text-fg">{o.name}</Td>
                    <Td className="text-fg-muted">{o.notes || <span className="text-fg-subtle">—</span>}</Td>
                    <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">
                      {dateTime(o.created_at)}
                    </Td>
                  </Tr>
                ))}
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
    </div>
  );
}

function CreateOrgDialog({ disabled }: { disabled?: boolean }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: "", notes: "" });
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
        if (!o) create.reset();
      }}
    >
      <Button variant="primary" disabled={disabled} onClick={() => setOpen(true)}>
        <Plus />
        Add organization
      </Button>
      <DialogContent
        title="Add organization"
        description="Who you're assessing for."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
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
