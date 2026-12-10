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
import { OrganizationBox } from "./OrganizationBox";
import { nearOrganization, sameOrganization } from "./organizationNames";
import { inWords, toLocalInput, windowProblem } from "./readiness";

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
      // The organization by name: one that is listed, or a new one.
      organization: "",
      name: "",
      description: "",
      pic: "",
      criticality: "medium" as Criticality,
      window_start: toLocalInput(now),
      window_end: toLocalInput(new Date(now.getTime() + 7 * 864e5)),
    };
  });
  const [listOpen, setListOpen] = useState(false);
  // A new name close to a listed one is asked about once, before it is made.
  const [askingNear, setAskingNear] = useState(false);
  const noOrgs = orgs.data?.length === 0;
  const orgName = form.organization.trim();
  const listed = sameOrganization(orgName, orgs.data ?? []);
  // What is typed is not listed: a new organization, made with the project.
  const newOrg = canOrgs && !!orgName && !listed && !orgs.isPending;
  const near = newOrg ? nearOrganization(orgName, orgs.data ?? []) : null;

  const create = useMutation({
    mutationFn: async (use?: Organization) => {
      let org = use ?? listed;
      let added: Organization | null = null;
      if (!org) {
        org = added = await api.post<Organization>("/organizations", { name: orgName });
        // It exists from here on, whatever becomes of the project.
        const made = added;
        qc.setQueryData<Organization[]>(["organizations"], (list) =>
          [...(list ?? []), made].sort((a, b) => a.name.localeCompare(b.name)),
        );
        void qc.invalidateQueries({ queryKey: ["organizations"] });
      }
      const project = await api.post<Project>("/projects", {
        organization_id: org.id,
        name: form.name.trim(),
        description: form.description.trim(),
        pic: form.pic.trim(),
        criticality: form.criticality,
        window_start: new Date(form.window_start).toISOString(),
        window_end: new Date(form.window_end).toISOString(),
      });
      return { project, added };
    },
    onSuccess: ({ project, added }) => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      toast(`${project.name} created as draft`, {
        tone: "success",
        description: added
          ? `“${added.name}” was added. Upload the signed RoE, then activate the project.`
          : "Upload the signed RoE, then activate it.",
      });
      onCreated(project);
    },
  });

  const windowError = windowProblem(form.window_start, form.window_end);
  // Why Create is not available yet, said beside it.
  const blocker = !orgName
    ? canOrgs
      ? "Name the organization"
      : "Pick an organization"
    : !listed && !newOrg
      ? orgs.isPending
        ? "Loading the organizations"
        : "No organization by that name"
      : !form.name.trim()
        ? "Name the project"
        : null;
  // Something typed that closing would throw away.
  const dirty = !!(orgName || form.name.trim() || form.description.trim() || form.pic.trim());

  function onSubmit(ev: FormEvent) {
    ev.preventDefault();
    if (blocker || windowError || create.isPending) return;
    if (near) setAskingNear(true);
    else create.mutate(undefined);
  }

  const orgHint = canOrgs
    ? newOrg
      ? "New: it is added with the project"
      : undefined
    : noOrgs
      ? `No organizations yet. Ask ${askWho(admins)} to add one.`
      : `Not listed? Ask ${askWho(admins)} to add it.`;

  return (
    <DialogContent
      title="New project"
      description="It starts as a draft: the signed RoE activates it."
      dirty={dirty && !create.isPending}
      onEscapeKeyDown={(ev) => {
        // Escape closes the organization list first, not the dialog.
        if (listOpen) {
          ev.preventDefault();
          setListOpen(false);
        }
      }}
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
            {newOrg ? `Create project and “${orgName}”` : "Create project"}
          </Button>
        </>
      }
    >
      <form id="create-project" className="space-y-4" onSubmit={onSubmit}>
        <Field id="eng-org" label="Organization" hint={orgHint}>
          <OrganizationBox
            id="eng-org"
            value={form.organization}
            onChange={(organization) => setForm({ ...form, organization })}
            orgs={orgs.data ?? []}
            loading={orgs.isPending}
            canCreate={canOrgs}
            open={listOpen}
            onOpenChange={setListOpen}
          />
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
      {askingNear && near && (
        <Dialog open onOpenChange={(o) => !o && setAskingNear(false)}>
          <DialogContent
            title={`Add “${orgName}” as a new organization?`}
            description={`“${near.name}” is already listed, and the names are close.`}
            footer={
              <>
                <Button
                  size="sm"
                  onClick={() => {
                    setAskingNear(false);
                    create.mutate(undefined);
                  }}
                >
                  Add “{orgName}”
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => {
                    setAskingNear(false);
                    setForm({ ...form, organization: near.name });
                    create.mutate(near);
                  }}
                >
                  Use “{near.name}”
                </Button>
              </>
            }
          >
            <p className="text-sm text-fg-muted">The project is created either way.</p>
          </DialogContent>
        </Dialog>
      )}
    </DialogContent>
  );
}
