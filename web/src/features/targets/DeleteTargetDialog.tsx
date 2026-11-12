import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { useState } from "react";

import { Button, Dialog, DialogContent } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { FindingRow, ScanRow, Target } from "@/lib/types";

/** "Delete target" button plus its confirmation. Deletion is permanent and takes the
 *  target's scans, findings, specs and verification history with it. */
export function DeleteTargetButton({ target, onDeleted }: { target: Target; onDeleted: () => void }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);

  // What goes with it, so the confirmation can say so.
  const findings = useQuery({
    queryKey: ["target", target.id, "findings"],
    queryFn: () => api.get<FindingRow[]>(`/targets/${target.id}/findings`),
    enabled: open,
  });
  // A mobile app has builds where another target has scans.
  const app = target.type === "mobile_app";
  const scans = useQuery({
    queryKey: ["target", target.id, "scans"],
    queryFn: () => api.get<ScanRow[]>(`/targets/${target.id}/scans`),
    enabled: open && !app,
  });
  const builds = useQuery({
    queryKey: ["target", target.id, "apk"],
    queryFn: () => api.get<unknown[]>(`/targets/${target.id}/apk`),
    enabled: open && app,
  });

  const remove = useMutation({
    mutationFn: () => api.del<void>(`/targets/${target.id}`),
    onSuccess: () => {
      setOpen(false);
      onDeleted();
      for (const key of ["targets", "project-targets", "findings", "scans"]) {
        qc.invalidateQueries({ queryKey: [key] });
      }
      qc.removeQueries({ queryKey: ["target", target.id] });
      toast("Target deleted", { tone: "success", description: target.hostname });
    },
    onError: (e) => toast("Couldn't delete target", { tone: "error", description: (e as ApiError).message }),
  });

  const count = (n: number | undefined, one: string) =>
    n === undefined ? `its ${one}s` : `${n} ${one}${n !== 1 ? "s" : ""}`;

  return (
    <>
      <Button size="sm" variant="danger" onClick={() => setOpen(true)}>
        <Trash2 /> Delete
      </Button>
      <Dialog open={open} onOpenChange={(o) => !remove.isPending && setOpen(o)}>
        <DialogContent
          title="Delete this target?"
          description={<span className="font-mono text-xs">{target.base_url}</span>}
          footer={
            <>
              <Button size="sm" disabled={remove.isPending} onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <Button size="sm" variant="danger" loading={remove.isPending} onClick={() => remove.mutate()}>
                <Trash2 /> Delete target
              </Button>
            </>
          }
        >
          <div className="space-y-2 text-sm text-fg-muted">
            <p>
              This permanently removes <span className="font-medium text-fg">{target.label || target.hostname}</span>{" "}
              along with {count(findings.data?.length, "finding")}
              {app ? (
                <> and {count(builds.data?.length, "analysed build")}.</>
              ) : (
                <>, {count(scans.data?.length, "scan")}, its specs and its verification history.</>
              )}
            </p>
            <p>This can't be undone. The audit log keeps a record of the target and of this deletion.</p>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
