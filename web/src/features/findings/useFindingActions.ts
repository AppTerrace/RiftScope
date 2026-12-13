/* The requests that change one finding, shared by its page and its dialog:
   status steps, who owns it and how urgent it is, the fix note, a retest, a
   retest plan or a look again, a risk accepted and a CVSS 4.0 rating. */
import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { PRIORITY } from "@/lib/labels";
import { scanPath } from "@/lib/nav";
import { toast } from "@/lib/toast";
import type { Assignee, Finding, FindingProof, FindingStatus, Priority, Scan } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { checkRerun, isAutoRetestable, retestKind, statusName } from "./lifecycle";
import { useRetestOptions } from "./retests";

/** Everything a change to findings can move: the finding (or every finding),
 *  its history and its retests, the lists and their counts, a target's
 *  findings, a project's per-target open counts and its retest rounds. */
export function invalidateFindings(qc: QueryClient, id?: string) {
  void qc.invalidateQueries({ queryKey: id ? ["finding", id] : ["finding"] });
  void qc.invalidateQueries({ queryKey: id ? ["finding-history", id] : ["finding-history"] });
  void qc.invalidateQueries({ queryKey: id ? ["finding-retests", id] : ["finding-retests"] });
  void qc.invalidateQueries({ queryKey: id ? ["finding-retest-options", id] : ["finding-retest-options"] });
  void qc.invalidateQueries({ queryKey: ["findings"] });
  void qc.invalidateQueries({ queryKey: ["target"] });
  void qc.invalidateQueries({ queryKey: ["project-targets"] });
  void qc.invalidateQueries({ queryKey: ["retest-rounds"] });
}

/** GET /findings/{id}, as a query: under the key the app shell's breadcrumb
 *  reads its title from. */
export function findingQuery(id: string) {
  return { queryKey: ["finding", id], queryFn: () => api.get<Finding>(`/findings/${id}`) };
}

/** One finding (GET /findings/{id}). An automated retest is followed to its
 *  result; a manual one has nothing to wait for. */
export function useFinding(id: string | null | undefined, { enabled = true }: { enabled?: boolean } = {}) {
  return useQuery({
    ...findingQuery(id ?? ""),
    enabled: enabled && !!id,
    refetchInterval: (q) => {
      const d = q.state.data as Finding | undefined;
      return d?.status === "retest" && isAutoRetestable(d) ? 1200 : false;
    },
  });
}

/** The requests and answers kept as proof of a finding, and whether a
 *  screenshot was kept (GET /findings/{id}/proof). */
export function useFindingProof(id: string) {
  return useQuery({
    queryKey: ["finding-proof", id],
    queryFn: () => api.get<FindingProof>(`/findings/${id}/proof`),
  });
}

/** One change to a finding, as GET /findings/{id}/history gives it. */
export interface FindingHistoryEntry {
  id: number;
  created_at: string;
  action: string;
  /** Who made it, by name; "" when RiftScope did (a retest, a rule, an expiry). */
  actor_name: string;
  details: Record<string, unknown>;
}

/** Who changed the finding and what, newest first: for anyone who may read
 *  the finding (GET /findings/{id}/history). */
export function useFindingHistory(id: string) {
  return useQuery({
    queryKey: ["finding-history", id],
    queryFn: () => api.get<FindingHistoryEntry[]>(`/findings/${id}/history`),
  });
}

/** The proposals waiting for a decision about one finding
 *  (GET /ai/proposals?subject_id=…&status=pending). Only those who may ask
 *  for proposals may read them (the API refuses others). */
export function useFindingProposals(findingId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["ai-proposals", "subject", findingId],
    queryFn: () =>
      api.get<AiProposal[]>(
        `/ai/proposals?${new URLSearchParams({ subject_id: findingId, status: "pending", limit: "20" })}`,
      ),
    enabled,
  });
}

/** Whether the signed-in person reads findings as the client: confirmed
 *  findings counted apart from those awaiting the testers' review, and none
 *  of the team's own working detail. */
export function useClientView(): boolean {
  return useAuth().user?.role === "ClientViewer";
}

/** The people a finding can be assigned to. Only someone who can triage is
 *  given the list (the API refuses others). With a project: those who can
 *  open it, which is whom the API lets a finding of it be given to. */
export function useAssignees(enabled: boolean, projectId?: string) {
  return useQuery({
    queryKey: ["assignees", projectId ?? null],
    queryFn: () => api.get<Assignee[]>(projectId ? `/assignees?project_id=${projectId}` : "/assignees"),
    enabled,
    staleTime: 60_000,
  });
}

/** Said when a retest was put on record as a request and not started. */
const WAITS = "Nothing was sent. It starts when somebody else who may run scans asks for the same.";

const failed = (title: string) => (e: unknown) =>
  toast(title, { tone: "error", description: (e as ApiError).message });

export type FindingActions = ReturnType<typeof useFindingActions>;

/** What the signed-in person can do to `f`, and the requests that do it. One
 *  per finding view: the fix note typed in one place goes with the step taken
 *  in another. */
export function useFindingActions(f: Finding) {
  const qc = useQueryClient();
  const { can, user } = useAuth();
  const canTriage = can("findings:triage");
  const canAcceptRisk = can("findings:accept_risk");
  // The person fixing it: the finding is theirs, and so are starting the fix
  // and claiming it. Without triage rights that is all they change.
  const mine = !!user && f.assignee?.id === user.id;
  const fixer = mine && (canTriage || can("findings:fix"));
  // Re-running a check takes scans:run, not findings:triage.
  const canRun = can("scans:run");
  const [autoRefused, setAutoRefused] = useState(false);
  const [fixNote, setFixNote] = useState(f.fix_note);
  // The note is written while the fix is under way or claimed; the person
  // fixing it may write it before claiming the fix straight away.
  const noteStates: FindingStatus[] = fixer
    ? ["assigned", "reopened", "in_progress", "fix_claimed"]
    : ["in_progress", "fix_claimed"];
  const noteShown = (canTriage || fixer) && noteStates.includes(f.status);
  const noteChanged = noteShown && fixNote !== f.fix_note;
  const done = () => invalidateFindings(qc, f.id);

  const patch = useMutation({
    mutationFn: (v: { body: Record<string, unknown>; said?: string }) =>
      api.patch<Finding>(`/findings/${f.id}`, v.body),
    onSuccess: (_d, v) => {
      done();
      if (v.said) toast(v.said, { tone: "success" });
    },
    onError: failed("Can't do that"),
  });
  const retest = useMutation({
    mutationFn: () => api.post<Finding>(`/findings/${f.id}/retest`, {}),
    onSuccess: (d) => {
      done();
      // Not moved to "retest": the call was put on record as a request, and
      // nothing is sent before somebody else approves it.
      if (d.status !== "retest") toast("Retest asked for", { tone: "success", description: WAITS });
      else toast("Retest started", { tone: "success", description: "Re-running only this check." });
    },
    onError: (e) => {
      // The target can no longer be scanned: the fix can still be verified by
      // hand, so the manual hand-over is offered instead.
      if (e instanceof ApiError && e.status === 409) setAutoRefused(true);
      failed("Couldn't retest")(e);
    },
  });
  const verify = useMutation({
    mutationFn: () => api.post<Finding>(`/findings/${f.id}/verify`, {}),
    onSuccess: (d) => {
      done();
      if (d.status !== "retest") toast("Re-run asked for", { tone: "success", description: WAITS });
      else toast("Re-running this check", { tone: "success", description: "The finding stays open." });
    },
    onError: failed("Couldn't re-run the check"),
  });
  // A finding found by changing the target is retested by a plan a person
  // approves; the one it has waiting, if any, is asked for.
  const kind = retestKind(f);
  const options = useRetestOptions(f.id, kind === "plan");
  const pendingPlan = options.data?.pending_scan_id ?? null;
  const planRetest = useMutation({
    mutationFn: () => api.post<Scan>(`/findings/${f.id}/retest-plan`, {}),
    onSuccess: (scan) => {
      done();
      toast("Retest planned", {
        tone: "success",
        description: "It waits for approval.",
        action: { label: "Open the plan", href: scanPath(scan.id) },
      });
    },
    onError: (e) => {
      done();
      failed("Couldn't plan the retest")(e);
    },
  });
  // A person vouches for it. An open finding is confirmed by the same act
  // (the Confirm step); this is for one that is past open and that nobody
  // signed off: its risk was accepted, or a scan closed it, before anyone had.
  const signOff = useMutation({
    mutationFn: () => api.post<Finding>(`/findings/${f.id}/sign-off`, {}),
    onSuccess: () => {
      done();
      toast("Signed off", { tone: "success" });
    },
    onError: failed("Couldn't sign it off"),
  });
  const riskAccept = useMutation({
    mutationFn: (v: { until: string; reason: string; on_behalf_of?: string }) =>
      api.post<Finding>(`/findings/${f.id}/risk-accept`, v),
    onSuccess: () => {
      done();
      toast("Risk accepted", { tone: "success" });
    },
    onError: failed("Couldn't accept the risk"),
  });
  const rate = useMutation({
    mutationFn: (vector: string) =>
      api.post<Finding>(`/findings/${f.id}/confirm-severity`, { cvss4_vector: vector }),
    onSuccess: () => {
      done();
      toast("CVSS 4.0 rating saved", { tone: "success" });
    },
    onError: failed("Couldn't save the rating"),
  });
  // A triage decision: one or two requests (confirm, then assign), told
  // apart from the page's other changes so its own button shows the wait.
  const decide = useMutation({
    mutationFn: async (bodies: Record<string, unknown>[]) => {
      for (const body of bodies) await api.patch<Finding>(`/findings/${f.id}`, body);
    },
    onSuccess: done,
    onError: (e) => {
      // A first step may have been saved before a second was refused.
      done();
      failed("Can't do that")(e);
    },
  });

  /** Move the finding on. An edited fix note goes with whichever step it is. */
  function transition(to: FindingStatus, extra: Record<string, unknown> = {}) {
    const body: Record<string, unknown> = { status: to, ...extra };
    if (noteChanged) body.fix_note = fixNote;
    patch.mutate({ body, said: `Moved to ${statusName(to)}` });
  }

  /** Start fixing and claim the fix in one go, for the person fixing it: the
   *  API takes them one step at a time. */
  function claimNow() {
    const note = noteChanged ? { fix_note: fixNote } : {};
    decide.mutate([{ status: "in_progress" }, { status: "fix_claimed", ...note }], {
      onSuccess: () => toast("Fix claimed", { tone: "success", description: "It waits for a retest." }),
    });
  }

  /** Give the finding to someone (or no one). `andMove` also moves it to
   *  Assigned, in the same request; `onDone` hears when it is saved. */
  function assign(who: Pick<Assignee, "id" | "name"> | null, andMove = false, onDone?: () => void) {
    const body: Record<string, unknown> = { assignee_id: who?.id ?? null };
    if (andMove) body.status = "assigned";
    if (andMove && noteChanged) body.fix_note = fixNote;
    patch.mutate({ body, said: who ? `Assigned to ${who.name}` : "Unassigned" }, { onSuccess: onDone });
  }

  function setPriority(p: Priority) {
    patch.mutate({ body: { priority: p }, said: `Priority set to ${PRIORITY[p].label}` });
  }

  function saveNote() {
    patch.mutate({ body: { fix_note: fixNote }, said: "Fix note saved" });
  }

  /** "Retest this check": a retest, or on an open finding a look again —
   *  not once the server has refused to re-run it. */
  const rerunKind = autoRefused ? null : checkRerun(f, canRun);
  function rerun() {
    if (rerunKind === "verify") verify.mutate();
    else if (rerunKind === "retest") retest.mutate();
  }

  return {
    finding: f,
    canTriage,
    canAcceptRisk,
    fixer,
    canRun,
    autoRefused,
    fixNote,
    setFixNote,
    noteShown,
    noteChanged,
    patch,
    decide,
    retest,
    verify,
    riskAccept,
    signOff,
    rate,
    transition,
    claimNow,
    assign,
    setPriority,
    saveNote,
    rerunKind,
    rerun,
    rerunning: retest.isPending || verify.isPending,
    /** Who retests it: the engine, a plan, or a person. */
    retestKind: kind,
    /** Its retest plan waiting for approval or running: whether, and its scan. */
    pendingPlan: pendingPlan !== null,
    pendingPlanId: pendingPlan,
    planRetest,
  };
}
