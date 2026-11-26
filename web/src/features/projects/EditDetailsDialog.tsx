import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import {
  Button,
  Dialog,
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
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dayTime, zoneName } from "@/lib/format";
import { CRITICALITY } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Criticality, Project, ScanRow } from "@/lib/types";
import { invalidateProject } from "./queries";
import { toLocalInput, windowProblem } from "./readiness";

type Form = {
  name: string;
  description: string;
  pic: string;
  criticality: Criticality;
  window_start: string;
  window_end: string;
};

/** The project's details: name, description, person in charge, criticality
 *  and window. Moving the window asks first: scans running outside the new
 *  one stop, and the signed RoE must authorize the new dates. */
export function EditDetailsDialog({
  project,
  scans,
  open,
  onOpenChange,
}: {
  project: Project;
  /** The project's scans, to say which a moved window would stop. */
  scans: readonly ScanRow[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {/* Mounted while open, so each opening starts from the project as it is. */}
      {open && <EditDetails project={project} scans={scans} onDone={() => onOpenChange(false)} />}
    </Dialog>
  );
}

function EditDetails({ project: e, scans, onDone }: { project: Project; scans: readonly ScanRow[]; onDone: () => void }) {
  const qc = useQueryClient();
  const initial: Form = {
    name: e.name,
    description: e.description,
    pic: e.pic,
    criticality: e.criticality,
    window_start: toLocalInput(new Date(e.window_start)),
    window_end: toLocalInput(new Date(e.window_end)),
  };
  const [form, setForm] = useState<Form>(initial);
  // The window moved: a second look before saving.
  const [confirming, setConfirming] = useState(false);
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }));

  const changes: Record<string, string> = {};
  if (form.name.trim() !== e.name) changes.name = form.name.trim();
  if (form.description.trim() !== e.description) changes.description = form.description.trim();
  if (form.pic.trim() !== e.pic) changes.pic = form.pic.trim();
  if (form.criticality !== e.criticality) changes.criticality = form.criticality;
  const startMoved = form.window_start !== initial.window_start;
  const endMoved = form.window_end !== initial.window_end;
  if (startMoved) changes.window_start = new Date(form.window_start).toISOString();
  if (endMoved) changes.window_end = new Date(form.window_end).toISOString();
  const moved = startMoved || endMoved;
  const windowError = windowProblem(form.window_start, form.window_end);
  const nameMissing = !form.name.trim();

  const save = useMutation({
    mutationFn: () => api.patch<Project>(`/projects/${e.id}`, changes),
    onSuccess: () => {
      invalidateProject(qc, e.id);
      // A window moved past this moment ends what runs under it.
      if (moved) void qc.invalidateQueries({ queryKey: ["scans"] });
      onDone();
      toast(moved ? "Details saved, window moved" : "Details saved", { tone: "success" });
    },
  });

  function onSubmit(ev: FormEvent) {
    ev.preventDefault();
    if (nameMissing || windowError || Object.keys(changes).length === 0) return;
    if (moved && !confirming) setConfirming(true);
    else save.mutate();
  }

  // What the new window ends: only an active project runs anything, and only
  // a window that leaves this moment out stops it.
  const start = new Date(form.window_start).getTime();
  const end = new Date(form.window_end).getTime();
  const now = new Date().getTime();
  const outside = e.status === "active" && (now < start || now >= end);
  const running = outside ? scans.filter((s) => s.status === "running").length : 0;
  const waiting = outside ? scans.filter((s) => s.status === "approved" || s.status === "queued").length : 0;

  const failure = save.isError ? (
    <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
      {(save.error as ApiError).message}
    </p>
  ) : null;

  if (confirming) {
    return (
      <DialogContent
        title="Move the window?"
        footer={
          <>
            <Button size="sm" onClick={() => setConfirming(false)} disabled={save.isPending}>
              Back
            </Button>
            <Button size="sm" variant="primary" loading={save.isPending} onClick={() => save.mutate()}>
              Move the window
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-sm">
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1">
            <dt className="text-fg-muted">From</dt>
            <dd className="text-fg tabular-nums">
              {dayTime(e.window_start)} – {dayTime(e.window_end)}
            </dd>
            <dt className="text-fg-muted">To</dt>
            <dd className="font-medium text-fg tabular-nums">
              {dayTime(new Date(start).toISOString())} – {dayTime(new Date(end).toISOString())}
            </dd>
          </dl>
          {outside && (
            <p role="note" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-fg">
              {running > 0
                ? `${running === 1 ? "1 running scan stops" : `${running} running scans stop`} now: the new window leaves this moment out.`
                : "Nothing can run now: the new window leaves this moment out."}
              {waiting > 0 && ` ${waiting === 1 ? "1 approved scan" : `${waiting} approved scans`} will not start.`}
            </p>
          )}
          <p className="text-fg-muted">The signed Rules of Engagement must authorize the new dates.</p>
          {failure}
        </div>
      </DialogContent>
    );
  }

  return (
    <DialogContent
      title="Edit details"
      footer={
        <>
          {nameMissing && <span className="mr-auto text-xs text-fg-muted">Name the project</span>}
          <Button size="sm" onClick={onDone}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="edit-project"
            size="sm"
            variant="primary"
            loading={save.isPending}
            disabled={nameMissing || !!windowError || Object.keys(changes).length === 0}
          >
            Save
          </Button>
        </>
      }
    >
      <form id="edit-project" className="space-y-4" onSubmit={onSubmit}>
        <Field id="edit-name" label="Name">
          <Input
            id="edit-name"
            required
            maxLength={200}
            value={form.name}
            onChange={(ev) => set({ name: ev.target.value })}
          />
        </Field>
        <Field id="edit-desc" label="Description" hint="Optional">
          <textarea
            id="edit-desc"
            rows={3}
            maxLength={5000}
            className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5")}
            value={form.description}
            onChange={(ev) => set({ description: ev.target.value })}
          />
        </Field>
        <Field id="edit-pic" label="Person in charge" hint="Optional">
          <Input
            id="edit-pic"
            maxLength={200}
            placeholder="Name, title, how to reach them"
            value={form.pic}
            onChange={(ev) => set({ pic: ev.target.value })}
          />
        </Field>
        <Field id="edit-crit" label="Project criticality" tip="Drives how intensely targets are tested.">
          <Select value={form.criticality} onValueChange={(v) => set({ criticality: v as Criticality })}>
            <SelectTrigger id="edit-crit">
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
          <Field id="edit-start" label={`Window opens (${zoneName(form.window_start)})`}>
            <Input
              id="edit-start"
              type="datetime-local"
              required
              value={form.window_start}
              onChange={(ev) => set({ window_start: ev.target.value })}
            />
          </Field>
          <Field id="edit-end" label={`Window closes (${zoneName(form.window_end)})`} error={windowError}>
            <Input
              id="edit-end"
              type="datetime-local"
              required
              min={form.window_start}
              value={form.window_end}
              onChange={(ev) => set({ window_end: ev.target.value })}
            />
          </Field>
        </div>
        {failure}
      </form>
    </DialogContent>
  );
}
