import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  Input,
  inputClass,
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { zoneName } from "@/lib/format";
import { CRITICALITY } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Criticality, Organization, Project, User } from "@/lib/types";
import { inWords, toLocalInput, windowProblem } from "./readiness";

// The organization picker's last item: add one here, for whoever may.
const NEW_ORG = "__new__";

/** Who to ask for an organization that is not listed: the active Admins by
 *  name ("Maya Okafor (Admin)"), or an Admin. */
function askWho(admins: string[]): string {
  if (admins.length === 0 || admins.length > 3) return "an Admin";
  return `${inWords(admins).replace(/ and ([^,]+)$/, " or $1")} (${admins.length === 1 ? "Admin" : "Admins"})`;
}

/** A new project, as a draft: for which client, what it is, who is in charge,
 *  how critical it is and its window. Opened from the projects list, and
 *  from anywhere with /projects?new=1. */
export function NewProjectDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (project: Project) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {/* Mounted while open, so each opening starts from an empty form. */}
      {open && <NewProject onCreated={onCreated} />}
    </Dialog>
  );
}

function NewProject({ onCreated }: { onCreated: (project: Project) => void }) {
  const { can } = useAuth();
  const canOrgs = can("orgs:manage");
  const qc = useQueryClient();
  const orgs = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
  });
  // Whoever cannot add an organization is told who can, by name.
  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api.get<User[]>("/users"),
    enabled: !canOrgs && can("users:read"),
  });
  const admins = (users.data ?? []).filter((u) => u.role === "Admin" && u.is_active).map((u) => u.name || u.email);

  const [form, setForm] = useState(() => {
    const now = new Date();
    return {
      organization_id: "",
      name: "",
      description: "",
      pic: "",
      criticality: "medium" as Criticality,
      window_start: toLocalInput(now),
      window_end: toLocalInput(new Date(now.getTime() + 7 * 864e5)),
    };
  });
  // The name of an organization being added here; null while picking one.
  const [newOrg, setNewOrg] = useState<string | null>(null);
  const noOrgs = orgs.data?.length === 0;
  const adding = canOrgs && (newOrg !== null || noOrgs);

  const addOrg = useMutation({
    mutationFn: (name: string) => api.post<Organization>("/organizations", { name }),
    onSuccess: (o) => {
      qc.setQueryData<Organization[]>(["organizations"], (list) =>
        [...(list ?? []), o].sort((a, b) => a.name.localeCompare(b.name)),
      );
      void qc.invalidateQueries({ queryKey: ["organizations"] });
      setForm((f) => ({ ...f, organization_id: o.id }));
      setNewOrg(null);
      toast(`${o.name} added`, { tone: "success" });
    },
  });
  const orgName = (newOrg ?? "").trim();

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
      void qc.invalidateQueries({ queryKey: ["projects"] });
      toast(`${e.name} created as draft`, {
        tone: "success",
        description: "Upload the signed RoE, then activate it.",
      });
      onCreated(e);
    },
  });

  const windowError = windowProblem(form.window_start, form.window_end);
  // Why Create is not available yet, said beside it.
  const blocker = !form.organization_id
    ? adding
      ? orgName
        ? `Add “${orgName}” first: press Add`
        : "Name the organization, then Add"
      : "Pick an organization"
    : !form.name.trim()
      ? "Name the project"
      : null;
  // Something typed that closing would throw away.
  const dirty = !!(orgName || form.name.trim() || form.description.trim() || form.pic.trim());

  function onSubmit(ev: FormEvent) {
    ev.preventDefault();
    if (blocker || windowError) return;
    create.mutate();
  }

  const orgHint = canOrgs
    ? undefined
    : noOrgs
      ? `No organizations yet. Ask ${askWho(admins)} to add one.`
      : `Not listed? Ask ${askWho(admins)} to add it.`;

  return (
    <DialogContent
      title="New project"
      description="It starts as a draft: the signed RoE activates it."
      dirty={dirty && !create.isPending}
      footer={
        <>
          {blocker && <span className="mr-auto text-xs text-fg-muted">{blocker}</span>}
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button
            type="submit"
            form="create-project"
            size="sm"
            variant="primary"
            loading={create.isPending}
            disabled={!!blocker || !!windowError}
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
          hint={orgHint}
          error={adding && addOrg.isError ? (addOrg.error as ApiError).message : null}
        >
          {adding ? (
            <div className="flex gap-2">
              <Input
                id="eng-org"
                placeholder="Name of the new organization"
                maxLength={200}
                value={newOrg ?? ""}
                onChange={(ev) => setNewOrg(ev.target.value)}
                onKeyDown={(ev) => {
                  // Adds the organization; it does not create the project.
                  if (ev.key === "Enter") {
                    ev.preventDefault();
                    if (orgName) addOrg.mutate(orgName);
                  }
                }}
              />
              <Button size="sm" disabled={!orgName} loading={addOrg.isPending} onClick={() => addOrg.mutate(orgName)}>
                Add
              </Button>
              {!noOrgs && (
                <Button size="sm" variant="ghost" onClick={() => setNewOrg(null)}>
                  Cancel
                </Button>
              )}
            </div>
          ) : (
            <Select
              value={form.organization_id}
              onValueChange={(v) => (v === NEW_ORG ? setNewOrg("") : setForm({ ...form, organization_id: v }))}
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
                {canOrgs && (
                  <>
                    {(orgs.data?.length ?? 0) > 0 && <SelectSeparator />}
                    <SelectItem value={NEW_ORG}>New organization…</SelectItem>
                  </>
                )}
              </SelectContent>
            </Select>
          )}
        </Field>
        <Field id="eng-name" label="Name">
          <Input
            id="eng-name"
            required
            maxLength={200}
            placeholder="Q4 External Assessment"
            value={form.name}
            onChange={(ev) => setForm({ ...form, name: ev.target.value })}
          />
        </Field>
        <Field id="eng-desc" label="Description" hint="Optional">
          <textarea
            id="eng-desc"
            rows={3}
            maxLength={5000}
            className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5")}
            placeholder="What is being assessed, and why"
            value={form.description}
            onChange={(ev) => setForm({ ...form, description: ev.target.value })}
          />
        </Field>
        <Field id="eng-pic" label="Person in charge" hint="Optional">
          <Input
            id="eng-pic"
            maxLength={200}
            placeholder="Name, title, how to reach them"
            value={form.pic}
            onChange={(ev) => setForm({ ...form, pic: ev.target.value })}
          />
        </Field>
        <Field id="eng-crit" label="Project criticality" tip="Drives how intensely targets are tested later.">
          <Select value={form.criticality} onValueChange={(v) => setForm({ ...form, criticality: v as Criticality })}>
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
              onChange={(ev) => setForm({ ...form, window_start: ev.target.value })}
            />
          </Field>
          <Field id="eng-end" label={`Window closes (${zoneName(form.window_end)})`} error={windowError}>
            <Input
              id="eng-end"
              type="datetime-local"
              required
              min={form.window_start}
              value={form.window_end}
              onChange={(ev) => setForm({ ...form, window_end: ev.target.value })}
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
  );
}
