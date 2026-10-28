import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FolderKanban, Plus } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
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
  Panel,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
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
import { relativeTime } from "@/lib/format";
import { CRITICALITY, ENGAGEMENT_STATUS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Criticality, Engagement, EngagementStatus, Organization } from "@/lib/types";

type StatusFilter = EngagementStatus | "all";

export function EngagementsPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const canManage = can("engagements:manage");
  const [filter, setFilter] = useState<StatusFilter>("all");

  const query = useQuery({
    queryKey: ["engagements"],
    queryFn: () => api.get<Engagement[]>("/engagements"),
  });

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: query.data?.length ?? 0 };
    for (const e of query.data ?? []) c[e.status] = (c[e.status] ?? 0) + 1;
    return c;
  }, [query.data]);

  const rows = (query.data ?? []).filter((e) => filter === "all" || e.status === filter);

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Engagements"
        description="Scoped assessments under a signed Rules of Engagement. Nothing runs outside an active engagement's window."
        actions={canManage && <CreateEngagementDialog />}
      />
      <PageBody className="space-y-3">
        <Segmented<StatusFilter>
          label="Filter by status"
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "All", count: counts.all ?? 0 },
            { value: "active", label: "Active", count: counts.active ?? 0 },
            { value: "draft", label: "Draft", count: counts.draft ?? 0 },
            { value: "closed", label: "Closed", count: counts.closed ?? 0 },
          ]}
        />
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={4} cols={5} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : rows.length > 0 ? (
            <Table className="@max-3xl:[&_tr>*:nth-child(6)]:hidden @max-2xl:[&_tr>*:nth-child(5)]:hidden @max-xl:[&_tr>*:nth-child(3)]:hidden @max-lg:[&_tr>*:nth-child(4)]:hidden" framed={false}>
              <Thead>
                <Tr>
                  <Th>Engagement</Th>
                  <Th>Status</Th>
                  <Th>Criticality</Th>
                  <Th>Window</Th>
                  <Th>RoE</Th>
                  <Th className="text-right">Created</Th>
                </Tr>
              </Thead>
              <Tbody>
                {rows.map((e) => {
                  const st = ENGAGEMENT_STATUS[e.status];
                  return (
                    <Tr
                      key={e.id}
                      className="cursor-pointer"
                      onClick={() => navigate(`/engagements/${e.id}`)}
                    >
                      <Td>
                        <div className="font-medium text-fg">{e.name}</div>
                        <div className="text-xs text-fg-subtle">{e.organization_name}</div>
                      </Td>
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
                      <Td className="font-mono text-xs text-fg-muted tabular-nums">
                        {e.status === "active" ? (
                          e.window_open ? (
                            <span className="text-fg">Open now</span>
                          ) : (
                            `opens ${relativeTime(e.window_start)}`
                          )
                        ) : (
                          "—"
                        )}
                      </Td>
                      <Td>
                        {e.roe_document ? (
                          <Badge tone="outline" mono>
                            on file
                          </Badge>
                        ) : (
                          <span className="text-xs text-fg-subtle">Not uploaded</span>
                        )}
                      </Td>
                      <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">
                        {relativeTime(e.created_at)}
                      </Td>
                    </Tr>
                  );
                })}
              </Tbody>
            </Table>
          ) : query.data && query.data.length > 0 ? (
            <EmptyState title="No engagements match" description="Try a different status filter." />
          ) : (
            <EmptyState
              icon={FolderKanban}
              title="No engagements yet"
              description="Open an engagement for a client organization to get started."
              action={canManage ? <CreateEngagementDialog /> : undefined}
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

function CreateEngagementDialog() {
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
    criticality: "medium" as Criticality,
    window_start: toLocalInput(now),
    window_end: toLocalInput(weekOut),
  });

  const create = useMutation({
    mutationFn: () =>
      api.post<Engagement>("/engagements", {
        organization_id: form.organization_id,
        name: form.name,
        description: form.description,
        criticality: form.criticality,
        window_start: new Date(form.window_start).toISOString(),
        window_end: new Date(form.window_end).toISOString(),
      }),
    onSuccess: (e) => {
      qc.invalidateQueries({ queryKey: ["engagements"] });
      setOpen(false);
      toast(`${e.name} created as draft`, {
        tone: "success",
        description: "Upload the signed RoE, then activate it.",
      });
      navigate(`/engagements/${e.id}`);
    },
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!form.organization_id) return;
    create.mutate();
  }

  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) create.reset(); }}>
      <Button variant="primary" onClick={() => setOpen(true)}>
        <Plus />
        New engagement
      </Button>
      <DialogContent
        title="New engagement"
        description="It starts as a draft. You'll add the signed RoE before activating."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              type="submit"
              form="create-engagement"
              size="sm"
              variant="primary"
              loading={create.isPending}
              disabled={!form.organization_id}
            >
              Create engagement
            </Button>
          </>
        }
      >
        <form id="create-engagement" className="space-y-4" onSubmit={onSubmit}>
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
              placeholder="Q4 External Assessment"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </Field>
          <Field id="eng-crit" label="Asset criticality" hint="Drives how intensely targets are tested later.">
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
            <Field id="eng-start" label="Window opens">
              <Input
                id="eng-start"
                type="datetime-local"
                required
                value={form.window_start}
                onChange={(e) => setForm({ ...form, window_start: e.target.value })}
              />
            </Field>
            <Field id="eng-end" label="Window closes">
              <Input
                id="eng-end"
                type="datetime-local"
                required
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
