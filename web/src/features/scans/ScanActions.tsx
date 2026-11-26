import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, RotateCw, Square, X } from "lucide-react";

import { Button, DialogClose } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Scan } from "@/lib/types";
import { portsSpec } from "./ports";
import { approvedToast, WAITING } from "./queue";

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
    mutationFn: () => api.post<Scan>(`/scans/${scan.id}/reject`, {}),
    onSuccess: () => {
      invalidate();
      toast("Plan rejected");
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

/** Inline approve/reject actions, reused in the dashboard and detail. */
export function ScanActions({ scan, size = "sm" }: { scan: Scan; size?: "sm" }) {
  const { can, needsOther, waiting, approve, reject, stop } = useScanDecision(scan);

  // All actions call scans:run endpoints; viewers without it would only get a 403.
  if (!can) return null;

  if (scan.status === "running" || waiting) {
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

/** The decision on a plan, at the foot of the dialog that shows it — after
 *  the summary, not above it: who is recorded, then Reject and Approve.
 *  Renders nothing for a scan that waits for no decision, or for someone
 *  who may not make one. */
export function PlanDecisionFooter({ scan }: { scan: Scan }) {
  const { can, needsOther, approve, reject } = useScanDecision(scan);
  if (!can || scan.status !== "awaiting_approval") return null;
  return (
    <DecisionBar
      note={needsOther ? "You asked for this scan: a second person must approve it." : "You are recorded as the approver."}
    >
      <DialogClose asChild>
        <Button size="sm">Close</Button>
      </DialogClose>
      <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => reject.mutate()}>
        <X /> Reject
      </Button>
      <Button
        size="sm"
        variant="primary"
        loading={approve.isPending}
        disabled={needsOther}
        title={needsOther ? "You requested this scan — a second person must approve it" : undefined}
        onClick={() => approve.mutate()}
      >
        <Check /> {needsOther ? "Needs a second approver" : "Approve"}
      </Button>
    </DecisionBar>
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
