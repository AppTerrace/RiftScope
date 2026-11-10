import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, X } from "lucide-react";

import { Button } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Scan } from "@/lib/types";

/** Inline approve/reject actions, reused in the dashboard and detail. */
export function ScanActions({ scan, size = "sm" }: { scan: Scan; size?: "sm" }) {
  const qc = useQueryClient();
  const { can, user } = useAuth();
  // Four eyes: when the approval policy asks for it, the requester cannot approve.
  const needsOther = !!scan.plan.second_approver_required && scan.requested_by === user?.id;
  function invalidate() {
    qc.invalidateQueries({ queryKey: ["scans"] });
    qc.invalidateQueries({ queryKey: ["scan", scan.id] });
    qc.invalidateQueries({ queryKey: ["findings"] });
    // The target page's scans and findings, and the project's per-target summary.
    qc.invalidateQueries({ queryKey: ["target", scan.target_id] });
    qc.invalidateQueries({ queryKey: ["project-targets"] });
  }
  const approve = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan.id}/approve`, {}),
    onSuccess: () => {
      invalidate();
      toast("Scan approved — running", { tone: "success" });
    },
    onError: (e) => toast("Couldn't approve", { tone: "error", description: (e as ApiError).message }),
  });
  const reject = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan.id}/reject`, {}),
    onSuccess: () => {
      invalidate();
      toast("Plan rejected");
    },
    onError: (e) => toast("Couldn't reject", { tone: "error", description: (e as ApiError).message }),
  });

  // Both actions call scans:run endpoints; viewers without it would only get a 403.
  if (!can("scans:run")) return null;

  if (scan.status === "awaiting_approval") {
    return (
      <div className="flex flex-wrap items-center justify-end gap-1.5">
        <Button
          size={size}
          variant="danger"
          loading={reject.isPending}
          onClick={(e) => {
            e.stopPropagation();
            reject.mutate();
          }}
        >
          <X /> Reject
        </Button>
        <Button
          size={size}
          variant="primary"
          loading={approve.isPending}
          disabled={needsOther}
          title={needsOther ? "You requested this scan — a second person must approve it" : undefined}
          onClick={(e) => {
            e.stopPropagation();
            approve.mutate();
          }}
        >
          <Check /> {needsOther ? "Needs a second approver" : "Approve"}
        </Button>
      </div>
    );
  }
  return null;
}
