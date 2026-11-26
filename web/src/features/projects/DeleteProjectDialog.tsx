import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";

import { Button, Dialog, DialogContent, Field, Input } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { FindingRow, Project, Report } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";

/** The confirmation of "Delete project", for an admin, opened from the
 *  project's More actions. Deletion is permanent and takes everything recorded
 *  under the project with it, so the project's name has to be typed before
 *  the button arms. */
export function DeleteProjectDialog({
  project,
  open,
  onOpenChange,
  onDeleted,
}: {
  project: Project;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onDeleted: () => void;
}) {
  const qc = useQueryClient();
  const [typed, setTyped] = useState("");
  const setOpen = (o: boolean) => {
    onOpenChange(o);
    if (!o) setTyped("");
  };

  // What goes with it, so the confirmation can say so. The keys are the ones
  // the project page already reads, so what it has loaded is not asked again.
  const targets = useQuery({
    queryKey: ["project-targets", project.id],
    queryFn: () => api.get<TargetSummary[]>(`/projects/${project.id}/targets`),
    enabled: open,
  });
  const findings = useQuery({
    queryKey: ["project", project.id, "findings"],
    queryFn: () => api.get<FindingRow[]>(`/projects/${project.id}/findings`),
    enabled: open,
  });
  const reports = useQuery({
    queryKey: ["reports", project.id],
    queryFn: () => api.get<Report[]>(`/projects/${project.id}/reports`),
    enabled: open,
  });

  const remove = useMutation({
    mutationFn: () => api.del<void>(`/projects/${project.id}`),
    onSuccess: () => {
      setOpen(false);
      onDeleted();
      for (const key of ["project", "project-targets", "project-tracker", "reports"]) {
        qc.removeQueries({ queryKey: [key, project.id] });
      }
      // Its targets, scans, findings and proposals were in most other lists.
      qc.invalidateQueries();
      toast("Project deleted", { tone: "success", description: project.name });
    },
    onError: (e) => toast("Couldn't delete the project", { tone: "error", description: (e as ApiError).message }),
  });

  const confirmed = typed.trim() === project.name.trim();
  const count = (n: number | undefined, one: string) =>
    n === undefined ? `its ${one}s` : `${n.toLocaleString()} ${one}${n !== 1 ? "s" : ""}`;

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (confirmed && !remove.isPending) remove.mutate();
  }

  return (
    <>
      <Dialog
        open={open}
        onOpenChange={(o) => {
          if (remove.isPending) return;
          setOpen(o);
        }}
      >
        <DialogContent
          title="Delete this project?"
          description={project.organization_name}
          footer={
            <>
              <Button size="sm" disabled={remove.isPending} onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <Button
                type="submit"
                form="delete-project"
                size="sm"
                variant="danger"
                loading={remove.isPending}
                disabled={!confirmed}
              >
                <Trash2 /> Delete project
              </Button>
            </>
          }
        >
          <form id="delete-project" className="space-y-4" onSubmit={onSubmit}>
            <div className="space-y-2 text-sm text-fg-muted">
              <p>
                This permanently removes <span className="font-medium text-fg">{project.name}</span> along with{" "}
                {count(targets.data?.length, "target")}, {count(findings.data?.length, "finding")} and{" "}
                {count(reports.data?.length, "report")}, and every scan, schedule and document under it
                {project.roe_document ? ", the signed RoE included." : "."}
              </p>
              <p>This can't be undone. The audit log keeps a record of the project and of this deletion.</p>
            </div>
            <Field id="delete-project-name" label={`Type ${project.name} to confirm`}>
              <Input
                id="delete-project-name"
                autoComplete="off"
                spellCheck={false}
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
              />
            </Field>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
