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
import { dayTimeIn } from "@/lib/format";
import { CRITICALITY } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Criticality, Project, ScanRow } from "@/lib/types";
import { invalidateProject } from "./queries";
import { WindowFields } from "./WindowFields";
import { instantToWall, windowFormProblem, windowInstants, type WindowForm } from "./windowZone";

type Form = {
  name: string;
  description: string;
  pic: string;
  criticality: Criticality;
  window: WindowForm;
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
  const zone = e.timezone ?? "UTC";
  const initial: Form = {
    name: e.name,
    description: e.description,
    pic: e.pic,
    criticality: e.criticality,
    window: {
      timezone: zone,
      start: instantToWall(zone, e.window_start),
      end: instantToWall(zone, e.window_end),
    },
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
  // The two moments, to the minute, as the fields hold them and as they were.
  const was = windowInstants(initial.window);
  const moments = windowInstants(form.window);
  const startMoved = moments.start !== null && moments.start !== was.start;
  const endMoved = moments.end !== null && moments.end !== was.end;
  if (startMoved) changes.window_start = new Date(moments.start!).toISOString();
  if (endMoved) changes.window_end = new Date(moments.end!).toISOString();
  if (form.window.timezone !== zone) changes.timezone = form.window.timezone;
  const moved = startMoved || endMoved;
  const windowError = windowFormProblem(form.window);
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
  const start = moments.start ?? was.start ?? 0;
  const end = moments.end ?? was.end ?? 0;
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
              {dayTimeIn(e.window_start, zone)} – {dayTimeIn(e.window_end, zone)}
            </dd>
            <dt className="text-fg-muted">To</dt>
            <dd className="font-medium text-fg tabular-nums">
              {dayTimeIn(new Date(start).toISOString(), form.window.timezone)} –{" "}
              {dayTimeIn(new Date(end).toISOString(), form.window.timezone)}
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
        <WindowFields
          id="edit"
          value={form.window}
          onChange={(window) => set({ window })}
          // The saved moments stay where they are: a change of zone changes
          // the clock they are read on, until a date or a time is retyped.
          onZone={(timezone) => {
            const at = windowInstants(form.window);
            set({
              window: {
                timezone,
                start: at.start === null ? form.window.start : instantToWall(timezone, at.start),
                end: at.end === null ? form.window.end : instantToWall(timezone, at.end),
              },
            });
          }}
        />
        {failure}
      </form>
    </DialogContent>
  );
}
