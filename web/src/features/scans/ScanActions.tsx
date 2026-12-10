import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Play, RotateCw, Square, X } from "lucide-react";
import { useState } from "react";

import { Button, Dialog, DialogClose, DialogContent, Field, inputClass } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { toast } from "@/lib/toast";
import type { Scan } from "@/lib/types";
import { planFacts, type PlanChange } from "./planFacts";
import { portsSpec } from "./ports";
import { approvedToast, WAITING } from "./queue";
import { fullDate } from "./scanWords";

/** Approving, rejecting and stopping one scan, with what each refreshes and
 *  says. `can` is false for someone who may not run scans: every one of
 *  these calls a scans:run endpoint. */
function useScanDecision(scan: Scan) {
  const qc = useQueryClient();
  const { can, user } = useAuth();
  // Four eyes: when the approval policy asks for it, the requester cannot approve.
  const needsOther = !!scan.plan.second_approver_required && scan.requested_by === user?.id;
  // Approved but not started: Stop takes it out of the queue.
  const waiting = WAITING.has(scan.status);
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
    onSuccess: (s) => {
      invalidate();
      const { title, description } = approvedToast(s);
      toast(title, { tone: "success", description });
    },
    onError: (e) => toast("Couldn't approve", { tone: "error", description: (e as ApiError).message }),
  });
  const reject = useMutation({
    mutationFn: (note: string) => api.post<Scan>(`/scans/${scan.id}/reject`, { note }),
    onSuccess: () => {
      invalidate();
      toast("Plan rejected", { description: "The person who asked sees your reason." });
    },
    onError: (e) => toast("Couldn't reject", { tone: "error", description: (e as ApiError).message }),
  });
  const stop = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan.id}/stop`),
    onSuccess: (s) => {
      invalidate();
      // A live run ends at its next request; the poll picks up the final status.
      toast(
        s.status !== "cancelled"
          ? "Stopping — it ends at its next request"
          : waiting
            ? "Removed from the queue — it never ran"
            : "Scan stopped",
      );
    },
    onError: (e) => toast("Couldn't stop", { tone: "error", description: (e as ApiError).message }),
  });
  return { can: can("scans:run"), needsOther, waiting, approve, reject, stop };
}

/** Stop for a scan that runs or waits in the queue. Nothing else: a plan is
 *  decided at the foot of its review, with its facts in view, never from a
 *  row of a list. */
export function ScanActions({ scan, size = "sm" }: { scan: Scan; size?: "sm" }) {
  const { can, waiting, stop } = useScanDecision(scan);

  // All actions call scans:run endpoints; viewers without it would only get a 403.
  if (!can) return null;
  if (scan.status !== "running" && !waiting) return null;
  // A stop already asked for (here or by someone else) is winding the run down.
  const stopping = stop.isSuccess || (scan.status === "running" && !!scan.stop_requested);
  return (
    <Button
      size={size}
      variant="danger"
      loading={stop.isPending}
      disabled={stopping}
      title={waiting ? "Take this scan out of the queue; it will not run" : undefined}
      onClick={(e) => {
        e.stopPropagation();
        stop.mutate();
      }}
    >
      <Square /> {stopping ? "Stopping…" : "Stop"}
    </Button>
  );
}

/** What the confirmation before running a state-changing plan restates. */
export interface PlanContext {
  /** The target by name and port: "Patient portal · 127.0.0.1:8101". */
  target: string;
  project?: string;
  windowEnd?: string | null;
}

/** The decision on a plan, at the foot of the review that shows it — after
 *  the summary, not above it: who is recorded, then Reject and Approve and
 *  run. Approving starts the run, so a plan that changes the target asks
 *  once more, restating the target, the project, the window and what it
 *  changes. Rejecting asks why: the person who asked reads it. Renders
 *  nothing for a scan that waits for no decision, or for someone who may not
 *  make one. `inDialog` adds Close. */
export function PlanDecisionFooter({
  scan,
  context,
  inDialog = true,
}: {
  scan: Scan;
  context?: PlanContext;
  inDialog?: boolean;
}) {
  const { can, needsOther, approve, reject } = useScanDecision(scan);
  const [confirming, setConfirming] = useState(false);
  const [rejecting, setRejecting] = useState(false);
  if (!can || scan.status !== "awaiting_approval") return null;
  const changes = planFacts(scan.plan, scan.destructive).changes;
  return (
    <DecisionBar
      note={needsOther ? "You asked for this scan: a second person must approve it." : "You are recorded as the approver."}
    >
      {inDialog && (
        <DialogClose asChild>
          <Button size="sm">Close</Button>
        </DialogClose>
      )}
      <Button size="sm" variant="danger" onClick={() => setRejecting(true)}>
        <X /> Reject…
      </Button>
      <Button
        size="sm"
        variant="primary"
        loading={approve.isPending && !confirming}
        disabled={needsOther}
        title={needsOther ? "You requested this scan — a second person must approve it" : undefined}
        onClick={() => (changes.length > 0 ? setConfirming(true) : approve.mutate())}
      >
        <Play /> {needsOther ? "Needs a second approver" : "Approve and run"}
      </Button>
      {confirming && (
        <ChangingPlanConfirm
          changes={changes}
          context={context}
          pending={approve.isPending}
          onCancel={() => setConfirming(false)}
          onRun={() => approve.mutate(undefined, { onSuccess: () => setConfirming(false) })}
        />
      )}
      {rejecting && (
        <RejectDialog
          pending={reject.isPending}
          onCancel={() => setRejecting(false)}
          onReject={(note) => reject.mutate(note, { onSuccess: () => setRejecting(false) })}
        />
      )}
    </DecisionBar>
  );
}

/** Asked once more before a plan that changes the target runs: the target,
 *  the project, the window and what it changes, restated. */
export function ChangingPlanConfirm({
  changes,
  context,
  pending,
  onCancel,
  onRun,
}: {
  changes: readonly PlanChange[];
  context?: PlanContext;
  pending: boolean;
  onCancel: () => void;
  onRun: () => void;
}) {
  return (
    <Dialog open onOpenChange={(o) => !o && onCancel()}>
      <DialogContent
        title="Run a plan that changes the target?"
        description="Approving starts it now, or as soon as a slot is free."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="danger" loading={pending} onClick={onRun}>
              <Play /> Run it now
            </Button>
          </>
        }
      >
        <dl className="space-y-1.5 text-sm">
          {context?.target && (
            <div className="flex gap-2">
              <dt className="w-20 shrink-0 text-fg-muted">Target</dt>
              <dd className="min-w-0 text-fg [overflow-wrap:anywhere]">{context.target}</dd>
            </div>
          )}
          {context?.project && (
            <div className="flex gap-2">
              <dt className="w-20 shrink-0 text-fg-muted">Project</dt>
              <dd className="min-w-0 text-fg">{context.project}</dd>
            </div>
          )}
          {context?.windowEnd && (
            <div className="flex gap-2">
              <dt className="w-20 shrink-0 text-fg-muted">Window</dt>
              <dd className="min-w-0 text-fg">closes {fullDate(context.windowEnd)}</dd>
            </div>
          )}
          <div className="flex gap-2">
            <dt className="w-20 shrink-0 text-fg-muted">Changes</dt>
            <dd className="min-w-0">
              <ul aria-label="What it changes on the target" className="space-y-0.5">
                {changes.map((c) => (
                  <li key={c.title} className="text-danger [overflow-wrap:anywhere]">
                    {c.title}
                    {c.detail && <span className="text-fg-muted"> — {c.detail}</span>}
                  </li>
                ))}
              </ul>
            </dd>
          </div>
        </dl>
      </DialogContent>
    </Dialog>
  );
}

/** Why the plan is rejected: asked before it is, shown to the person who asked. */
function RejectDialog({
  pending,
  onCancel,
  onReject,
}: {
  pending: boolean;
  onCancel: () => void;
  onReject: (note: string) => void;
}) {
  const [note, setNote] = useState("");
  const reason = note.trim();
  return (
    <Dialog open onOpenChange={(o) => !o && onCancel()}>
      <DialogContent
        title="Reject this plan?"
        description="Nothing is sent. The person who asked can plan it again."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="danger"
              disabled={!reason}
              title={reason ? undefined : "Say why first"}
              loading={pending}
              onClick={() => onReject(reason)}
            >
              <X /> Reject the plan
            </Button>
          </>
        }
      >
        <Field id="reject-reason" label="Why" hint="Shown to the person who asked">
          <textarea
            id="reject-reason"
            rows={3}
            maxLength={2000}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            className={cn(inputClass, "h-auto py-2")}
          />
        </Field>
      </DialogContent>
    </Dialog>
  );
}

/** A dialog footer that decides something: a short line on the left saying
 *  who is recorded, the buttons on the right; it wraps on a phone. */
export function DecisionBar({ note, children }: { note?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="flex w-full flex-wrap items-center justify-end gap-x-2 gap-y-1.5">
      {/* On a phone the line takes a row of its own, the buttons the next. */}
      {note && <span className="mr-auto basis-full text-xs text-fg-muted sm:basis-auto">{note}</span>}
      {children}
    </div>
  );
}

const ENDED = new Set(["completed", "failed", "killed", "cancelled"]);

/** What planning a scan again asks for: the same profile, intensity,
 *  engines, port scan and scope. */
function planAgainBody(scan: Scan) {
  return {
    profile: scan.profile,
    intensity: scan.intensity,
    use_nuclei: (scan.plan.test_classes ?? []).includes("nuclei"),
    use_zap: (scan.plan.test_classes ?? []).includes("zap"),
    // A port scan asks the same ports again; for a network range they are the whole plan.
    port_scan: (scan.plan.test_classes ?? []).includes("network_services"),
    ...(scan.plan.ports?.length ? { ports: portsSpec(scan.plan.ports) } : {}),
    function_ids: (scan.plan.scoped_endpoints ?? []).map((ep) => ep.function_id),
  };
}

/** Plan the same scan again (same profile, intensity, engine, port scan and
 *  Focus scope). It is a new plan and waits for approval like any other. A
 *  destructive opt-in is never carried over: that choice is made fresh each time.
 *
 *  A run of approved input tests is planned again as those tests — the same
 *  forms, the same fields — to see whether a fix holds. Where it sent forms
 *  by POST, the button says that it will again: pressing it is the fresh
 *  choice, and the plan still waits for approval. */
export function PlanAgainButton({ scan }: { scan: Scan }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const inputTests = (scan.plan.input_tests?.forms?.length ?? 0) > 0;
  const posts = inputTests && scan.destructive && (scan.plan.input_tests?.forms ?? []).some((f) => f.method === "POST");
  const again = useMutation({
    mutationFn: () =>
      api.post<Scan>(
        `/targets/${scan.target_id}/scans`,
        inputTests
          ? { profile: scan.profile, intensity: scan.intensity, destructive: posts, input_tests_from: scan.id }
          : planAgainBody(scan),
      ),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["target", scan.target_id] });
      toast("Scan planned again", { tone: "success", description: "It waits for approval before it runs." });
    },
    onError: (e) => toast("Couldn't plan the scan", { tone: "error", description: (e as ApiError).message }),
  });
  if (!can("scans:run") || !ENDED.has(scan.status)) return null;
  return (
    <Button size="sm" loading={again.isPending} onClick={() => again.mutate()}>
      <RotateCw /> {posts ? "Plan again, POST forms included" : "Plan again"}
    </Button>
  );
}
