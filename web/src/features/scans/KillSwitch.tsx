import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { OctagonX, Play, ShieldAlert } from "lucide-react";
import { useState } from "react";

import { Button, Dialog, DialogClose, DialogContent, Field, Input } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { SystemState } from "@/lib/types";
import type { ScanMonitor } from "@/lib/types_scans";
import { fullDate } from "./scanWords";

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** The kill switch, on the Scans page. Halting says what it stops and what
 *  it cancels, and asks why: the reason is shown to everyone until scanning
 *  resumes. While halted, the page says so, and Resume is offered to whoever
 *  may resume (a Lead, an Admin, or the person who halted), after a
 *  confirmation. */
export function KillSwitch() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canOperate = can("scans:run");
  const [open, setOpen] = useState(false);
  const [resuming, setResuming] = useState(false);
  const [reason, setReason] = useState("");

  const state = useQuery({
    queryKey: ["scan-state"],
    queryFn: () => api.get<SystemState>("/system/scan-state"),
    refetchInterval: 5000,
  });
  // What a halt would reach: the runs at work, and the approved ones waiting for a slot.
  const monitor = useQuery({
    queryKey: ["scan-monitor"],
    queryFn: () => api.get<ScanMonitor>("/system/scan-monitor"),
    enabled: open && canOperate,
  });

  const halt = useMutation({
    mutationFn: () => api.post<SystemState>("/system/kill-switch", { reason: reason.trim() }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scan-state"] });
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["scan-monitor"] });
      setOpen(false);
      setReason("");
      toast("Scanning halted", { tone: "error", description: "Running scans stop at their next request." });
    },
    onError: (e) => toast("Couldn't halt", { tone: "error", description: (e as ApiError).message }),
  });
  const resume = useMutation({
    mutationFn: () => api.post<SystemState>("/system/resume"),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scan-state"] });
      setResuming(false);
      toast("Scanning resumed", { tone: "success" });
    },
    onError: (e) => toast("Couldn't resume", { tone: "error", description: (e as ApiError).message }),
  });

  const s = state.data;
  if (s?.scanning_halted) {
    const who = [s.halted_by_name ? `by ${s.halted_by_name}` : "", s.halted_at ? fullDate(s.halted_at) : ""]
      .filter(Boolean)
      .join(" · ");
    return (
      <div className="flex items-center gap-3 rounded-[var(--radius-lg)] border border-[color-mix(in_srgb,var(--danger)_45%,var(--border))] bg-danger-weak px-4 py-2.5">
        <ShieldAlert className="size-5 shrink-0 text-danger" />
        <div className="min-w-0 flex-1">
          <div className="text-sm font-medium text-fg">Scanning is halted</div>
          <div className="text-xs text-fg-muted">
            {who}
            {s.halt_reason ? ` · “${s.halt_reason}”` : ""}
          </div>
        </div>
        {s.can_resume && (
          <Dialog open={resuming} onOpenChange={setResuming}>
            <Button variant="primary" size="sm" onClick={() => setResuming(true)}>
              <Play /> Resume…
            </Button>
            <DialogContent
              title="Resume scanning?"
              description="Approved scans can start again, and new ones can be planned."
              footer={
                <>
                  <DialogClose asChild>
                    <Button size="sm">Cancel</Button>
                  </DialogClose>
                  <Button size="sm" variant="primary" loading={resume.isPending} onClick={() => resume.mutate()}>
                    <Play /> Resume scanning
                  </Button>
                </>
              }
            >
              <p className="text-sm text-fg-muted">
                Halted {who}
                {s.halt_reason ? `, because “${s.halt_reason}”` : ""}. Scans the halt cancelled stay cancelled; plan
                them again if they are still needed.
              </p>
            </DialogContent>
          </Dialog>
        )}
      </div>
    );
  }

  if (!canOperate) return null;

  const m = monitor.data;
  const running = m ? m.running.length : null;
  const waiting = m ? m.queue.waiting : null;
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
        <OctagonX /> Kill switch
      </Button>
      <DialogContent
        title="Halt all scanning?"
        description={
          running === null || waiting === null ? (
            "Every running scan stops at its next request; queued and approved scans are cancelled."
          ) : (
            <ul className="mt-1 list-disc space-y-0.5 pl-5">
              <li>
                Stops <span className="font-medium text-fg">{plural(running, "running scan")}</span>; they keep what
                they found.
              </li>
              <li>
                Cancels <span className="font-medium text-fg">{waiting.toLocaleString()} queued or approved</span>;
                they must be planned and approved again.
              </li>
            </ul>
          )
        }
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="danger"
              loading={halt.isPending}
              disabled={!why}
              title={why ? undefined : "Say why first"}
              onClick={() => halt.mutate()}
            >
              <OctagonX /> Halt everything
            </Button>
          </>
        }
      >
        <Field id="halt-reason" label="Why" hint="Shown to everyone until it resumes">
          <Input
            id="halt-reason"
            placeholder="e.g. Client reported an outage"
            maxLength={500}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </Field>
        <p className="mt-2 text-xs text-fg-muted">New scans are refused until scanning resumes.</p>
      </DialogContent>
    </Dialog>
  );
}
