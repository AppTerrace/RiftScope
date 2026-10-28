import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Plus } from "lucide-react";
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
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Organization } from "@/lib/types";

export function OrganizationsPage() {
  const { can } = useAuth();
  const canManage = can("orgs:manage");
  const query = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
  });

  return (
    <div>
      <PageHeader
        eyebrow="Govern"
        title="Organizations"
        description="The client organizations you run engagements for. Client viewers only ever see their own."
        actions={canManage && <CreateOrgDialog />}
      />
      <PageBody>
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
                      {relativeTime(o.created_at)}
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          ) : (
            <EmptyState
              icon={Building2}
              title="No organizations yet"
              description="Add a client organization before opening an engagement for it."
              action={canManage ? <CreateOrgDialog /> : undefined}
            />
          )}
        </Panel>
      </PageBody>
    </div>
  );
}

function CreateOrgDialog() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: "", notes: "" });
  const create = useMutation({
    mutationFn: () => api.post<Organization>("/organizations", form),
    onSuccess: (o) => {
      qc.invalidateQueries({ queryKey: ["organizations"] });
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
      <Button variant="primary" onClick={() => setOpen(true)}>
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
