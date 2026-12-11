import { useMutation, useQueryClient } from "@tanstack/react-query";
import { OctagonX, Play, ShieldAlert } from "lucide-react";
import { useState } from "react";

import { Button, Dialog, DialogClose, DialogContent, Field, Input } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { fullDate } from "@/features/scans/scanWords";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Project } from "@/lib/types";
import { invalidateProject } from "./queries";

function useHaltChange(project: Project, done: () => void) {
  const qc = useQueryClient();
  const after = () => {
    invalidateProject(qc, project.id);
    void qc.invalidateQueries({ queryKey: ["scans"] });
    done();
  };
  return { qc, after };
}

/** Halt the testing of this project and no other: for the call that comes
 *  during an engagement. It asks why, and the reason is shown on the project
 *  until the halt is lifted. Offered to whoever may run a scan. */
export function HaltButton({ project }: { project: Project }) {
  const { can } = useAuth();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const { after } = useHaltChange(project, () => {
    setOpen(false);
    setReason("");
  });
  const halt = useMutation({
    mutationFn: () =>
      api.post<Project>(`/projects/${project.id}/halt`, {
        reason: reason.trim(),
      }),
    onSuccess: () => {
      after();
      toast("Testing halted", {
        tone: "error",
        description: "Its running scans stop at their next request.",
      });
    },
    onError: (e) =>
      toast("Couldn't halt", {
        tone: "error",
        description: (e as ApiError).message,
      }),
  });
  if (project.status !== "active" || project.halted_at || !can("scans:run")) return null;
  const why = reason.trim();
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) setReason("");
      }}
    >
      <Button variant="danger" size="sm" onClick={() => setOpen(true)}>
        <OctagonX /> Halt testing
      </Button>
      <DialogContent
        title={`Halt the testing of ${project.name}?`}
        description="Other projects carry on."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="danger"
              loading={halt.isPending}
              disabled={why.length < 3}
              title={why.length < 3 ? "Say why first" : undefined}
              onClick={() => halt.mutate()}
            >
              <OctagonX /> Halt testing
            </Button>
          </>
        }
      >
        <ul aria-label="What the halt does" className="mb-3 list-disc space-y-0.5 pl-5 text-sm text-fg">
          <li>Its running scans stop at their next request; they keep what they found.</li>
          <li>No scan of its targets starts until the halt is lifted.</li>
          <li>Scans the halt ended stay ended; plan them again if they are still needed.</li>
        </ul>
        <Field id="project-halt-reason" label="Why" hint="Shown on the project until the halt is lifted">
          <Input
            id="project-halt-reason"
            placeholder="e.g. The client reports an outage"
            maxLength={500}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </Field>
      </DialogContent>
    </Dialog>
  );
}

/** Said across the project's page while its testing is halted: by whom,
 *  since when, and why. Whoever may lift it (a Lead, an Admin, or the person
 *  who halted) is offered that, after a confirmation. */
export function HaltBanner({ project }: { project: Project }) {
  const { can, user } = useAuth();
  const [open, setOpen] = useState(false);
  const { after } = useHaltChange(project, () => setOpen(false));
  const resume = useMutation({
    mutationFn: () => api.del<Project>(`/projects/${project.id}/halt`),
    onSuccess: () => {
      after();
      toast("Halt lifted", { tone: "success" });
    },
    onError: (e) =>
      toast("Couldn't lift the halt", {
        tone: "error",
        description: (e as ApiError).message,
      }),
  });
  if (!project.halted_at) return null;
  const who = [project.halted_by_name ? `by ${project.halted_by_name}` : "", fullDate(project.halted_at)]
    .filter(Boolean)
    .join(" · ");
  const mayLift = can("scans:resume") || (can("scans:run") && !!user && project.halted_by === user.id);
  return (
    <div
      role="status"
      className="flex items-center gap-3 border-b border-[color-mix(in_srgb,var(--danger)_45%,var(--border))] bg-danger-weak px-4 py-2.5 sm:px-6"
    >
      <ShieldAlert className="size-5 shrink-0 text-danger" />
      <div className="min-w-0 flex-1">
        <div className="text-sm font-medium text-fg">Testing of this project is halted</div>
        <div className="text-xs text-fg-muted">
          {who}
          {project.halt_reason ? ` · “${project.halt_reason}”` : ""}
        </div>
      </div>
      {mayLift && (
        <Dialog open={open} onOpenChange={setOpen}>
          <Button variant="primary" size="sm" onClick={() => setOpen(true)}>
            <Play /> Lift the halt…
          </Button>
          <DialogContent
            title="Lift the halt?"
            description="Scans of this project can be planned, approved and started again."
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button size="sm" variant="primary" loading={resume.isPending} onClick={() => resume.mutate()}>
                  <Play /> Lift the halt
                </Button>
              </>
            }
          >
            <p className="text-sm text-fg-muted">
              Halted {who}
              {project.halt_reason ? `, because “${project.halt_reason}”` : ""}. Scans the halt ended stay ended; plan
              them again if they are still needed.
            </p>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
