import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { OctagonX, Play, ShieldAlert } from "lucide-react";
import { useState } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Input,
  Label,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { SystemState } from "@/lib/types";

export function KillSwitch() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canOperate = can("scans:run");
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");

  const state = useQuery({
    queryKey: ["scan-state"],
    queryFn: () => api.get<SystemState>("/system/scan-state"),
    refetchInterval: 5000,
  });

  const halt = useMutation({
    mutationFn: () => api.post<SystemState>("/system/kill-switch", { reason }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scan-state"] });
      qc.invalidateQueries({ queryKey: ["scans"] });
      setOpen(false);
      toast("Scanning halted", { tone: "error", description: "All traffic stopped." });
    },
    onError: (e) => toast("Couldn't halt", { tone: "error", description: (e as ApiError).message }),
  });
  const resume = useMutation({
    mutationFn: () => api.post<SystemState>("/system/resume"),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scan-state"] });
      toast("Scanning resumed", { tone: "success" });
    },
    onError: (e) => toast("Couldn't resume", { tone: "error", description: (e as ApiError).message }),
  });

  const halted = state.data?.scanning_halted;

  if (halted) {
    return (
      <div className="flex items-center gap-3 rounded-[var(--radius-lg)] border border-[color-mix(in_srgb,var(--danger)_45%,var(--border))] bg-danger-weak px-4 py-2.5">
        <ShieldAlert className="size-5 shrink-0 text-danger" />
        <div className="min-w-0 flex-1">
          <div className="text-sm font-medium text-fg">Scanning is halted</div>
          <div className="text-xs text-fg-muted">
            All traffic stopped{state.data?.halt_reason ? ` — ${state.data.halt_reason}` : ""}
            {state.data?.halted_at ? ` · ${absoluteTime(state.data.halted_at)}` : ""}
          </div>
        </div>
        {canOperate && (
          <Button variant="primary" size="sm" loading={resume.isPending} onClick={() => resume.mutate()}>
            <Play /> Resume scanning
          </Button>
        )}
      </div>
    );
  }

  if (!canOperate) return null;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button variant="danger" size="sm" onClick={() => setOpen(true)}>
        <OctagonX /> Kill switch
      </Button>
      <DialogContent
        title="Halt all scanning?"
        description="Every running scan aborts at its next request, and new scans are refused until you resume."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="danger" loading={halt.isPending} onClick={() => halt.mutate()}>
              <OctagonX /> Halt everything
            </Button>
          </>
        }
      >
        <Label htmlFor="halt-reason" className="mb-1.5 block">
          Reason
        </Label>
        <Input
          id="halt-reason"
          placeholder="e.g. client asked us to pause"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
      </DialogContent>
    </Dialog>
  );
}
