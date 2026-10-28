import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, CheckCheck, X } from "lucide-react";

import { Button } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Scan } from "@/lib/types";

/** Inline approve/reject/triage-complete actions, reused in the dashboard and detail. */
export function ScanActions({ scan, size = "sm" }: { scan: Scan; size?: "sm" }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  function invalidate() {
    qc.invalidateQueries({ queryKey: ["scans"] });
    qc.invalidateQueries({ queryKey: ["scan", scan.id] });
    qc.invalidateQueries({ queryKey: ["engagement-scans"] });
    qc.invalidateQueries({ queryKey: ["findings"] });
    qc.invalidateQueries({ queryKey: ["engagement-findings"] });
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
  const triage = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan.id}/triage-complete`),
    onSuccess: () => {
      invalidate();
      toast("Triage closed out", { tone: "success" });
    },
    onError: (e) => toast("Couldn't close triage", { tone: "error", description: (e as ApiError).message }),
  });

  // Both actions call scans:run endpoints; viewers without it would only get a 403.
  if (!can("scans:run")) return null;

  if (scan.status === "awaiting_approval") {
    return (
      <div className="flex items-center gap-1.5">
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
          onClick={(e) => {
            e.stopPropagation();
            approve.mutate();
          }}
        >
          <Check /> Approve
        </Button>
      </div>
    );
  }
  if (scan.status === "awaiting_triage") {
    return (
      <Button
        size={size}
        variant="primary"
        loading={triage.isPending}
        onClick={(e) => {
          e.stopPropagation();
          triage.mutate();
        }}
      >
        <CheckCheck /> Close triage
      </Button>
    );
  }
  return null;
}
