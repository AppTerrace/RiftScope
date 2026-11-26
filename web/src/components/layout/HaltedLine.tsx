import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { Button, Dialog, DialogClose, DialogContent } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, type ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { SystemState } from "@/lib/types";

/** Scanning halted, said in the status bar on every page: who halted it, when
 *  and why, and Resume for whoever may resume it (a Lead, an Admin, or the
 *  person who halted), after a confirmation. */
export function HaltedLine() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  const state = useQuery({
    queryKey: ["scan-state"],
    queryFn: () => api.get<SystemState>("/system/scan-state"),
    refetchInterval: 15_000,
    enabled: can("targets:read"),
  });
  const resume = useMutation({
    mutationFn: () => api.post<SystemState>("/system/resume"),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["scan-state"] });
      setConfirming(false);
      toast("Scanning resumed", { tone: "success" });
    },
    onError: (e) => toast("Couldn't resume", { tone: "error", description: (e as ApiError).message }),
  });
  const s = state.data;
  if (!s?.scanning_halted) return null;
  const when = s.halted_at
    ? new Date(s.halted_at).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })
    : "";
  const who = [s.halted_by_name ? `by ${s.halted_by_name}` : "", when].filter(Boolean).join(" · ");
  return (
    <span role="status" className="flex min-w-0 items-center gap-2 text-danger">
      <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-danger" />
      <span className="shrink-0 font-medium uppercase">Scanning halted</span>
      <span className="min-w-0 truncate text-fg-muted normal-case">
        {who}
        {s.halt_reason ? ` · “${s.halt_reason}”` : ""}
      </span>
      {s.can_resume && (
        <Dialog open={confirming} onOpenChange={setConfirming}>
          <button
            type="button"
            onClick={() => setConfirming(true)}
            className="shrink-0 text-fg underline-offset-2 hover:underline"
          >
            Resume…
          </button>
          <DialogContent title="Resume scanning?" description="Approved scans can start again, and new ones can be planned.">
            <p className="text-sm text-fg-muted">
              Halted {who}
              {s.halt_reason ? `, because “${s.halt_reason}”` : ""}. Scans cancelled by the halt stay cancelled; plan them again if
              they are still needed.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <DialogClose asChild>
                <Button variant="secondary">Cancel</Button>
              </DialogClose>
              <Button variant="primary" loading={resume.isPending} onClick={() => resume.mutate()}>
                Resume scanning
              </Button>
            </div>
          </DialogContent>
        </Dialog>
      )}
    </span>
  );
}
