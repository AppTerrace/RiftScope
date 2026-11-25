import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleCheck, Crosshair, RotateCw, ShieldCheck, Sparkles } from "lucide-react";
import { useState } from "react";

import {
  Badge,
  Button,
  Dialog,
  DialogContent,
  ErrorState,
  InfoTip,
  Input,
  Label,
  LoadingState,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { absoluteTime, dateTime } from "@/lib/format";
import { CONFIDENCE, ENGINE_LABEL, FINDING_STATUS, PRIORITY, RETESTABLE_TEST_CLASSES } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Assignee, Finding, FindingStatus, Priority } from "@/lib/types";
import { Cvss4Builder } from "./Cvss4Builder";
import { FalsePositiveMemory } from "./FalsePositiveMemory";
import { IssueTrackerCard } from "./IssueTrackerCard";
import { ComplianceCard } from "./ComplianceCard";
import { ProofCard } from "./ProofCard";
import { RemediationCard } from "./RemediationCard";

const cveList = (cve: string) => (cve ? cve.split(", ") : []);

// Verb labels for lifecycle transition buttons.
const ACTION_LABEL: Partial<Record<FindingStatus, string>> = {
  confirmed: "Confirm",
  false_positive: "Reject · false positive",
  open: "Reopen as open",
  assigned: "Mark assigned",
  in_progress: "Start fixing",
  fix_claimed: "Claim fix",
  retest: "Send to manual retest",
  closed: "Close · verified",
  reopened: "Reopen",
};

/** Whether the scanner can re-run the check behind this finding. Mirrors the
 *  API's `is_retestable`: a built-in check, or a Nuclei finding that names its
 *  template (which is run again, alone). Everything else — a manual finding,
 *  one of ZAP's — is retested by hand and closed manually. */
function isAutoRetestable(f: Pick<Finding, "is_manual" | "test_class" | "param">): boolean {
  if (f.is_manual) return false;
  if (f.test_class === "nuclei") return !!f.param;
  return (RETESTABLE_TEST_CLASSES as string[]).includes(f.test_class);
}

function invalidateFindings(qc: ReturnType<typeof useQueryClient>, id: string) {
  qc.invalidateQueries({ queryKey: ["finding", id] });
  qc.invalidateQueries({ queryKey: ["findings"] });
  // Any target page's findings, and the project's per-target open counts.
  qc.invalidateQueries({ queryKey: ["target"] });
  qc.invalidateQueries({ queryKey: ["project-targets"] });
}

export function FindingDetailDialog({
  findingId,
  open,
  onOpenChange,
}: {
  findingId: string | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const query = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => api.get<Finding>(`/findings/${findingId}`),
    enabled: open && !!findingId,
    // Follow an automated retest to its result. A manual retest has nothing to
    // wait for: it ends when someone closes or reopens the finding.
    refetchInterval: (q) => {
      const d = q.state.data as Finding | undefined;
      return d?.status === "retest" && isAutoRetestable(d) ? 1200 : false;
    },
  });
  const f = query.data;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        style={{ maxWidth: "46rem" }}
        title={f?.title ?? "Finding"}
        description={
          f ? (
            <span className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={f.severity} />
              {f.priority && <Badge tone={PRIORITY[f.priority].tone === "danger" ? "danger" : "outline"} mono>{PRIORITY[f.priority].label}</Badge>}
              <Badge tone="outline" mono>{f.cwe}</Badge>
              {cveList(f.cve).map((c) => <Badge key={c} tone="outline" mono>{c}</Badge>)}
              {f.owasp_category && <Badge tone="outline" mono>{f.owasp_category}</Badge>}
              <Badge tone="outline" mono>{ENGINE_LABEL[f.engine]}</Badge>
              {f.is_manual && <Badge tone="outline" mono>manual</Badge>}
            </span>
          ) : undefined
        }
      >
        {query.isError ? (
          <ErrorState
            title="Couldn't open this finding"
            message={(query.error as ApiError).message}
            onRetry={() => void query.refetch()}
          />
        ) : query.isPending || !f ? (
          <LoadingState label="Loading finding" />
        ) : (
          <FindingDetail key={f.id} finding={f} />
        )}
      </DialogContent>
    </Dialog>
  );
}

function FindingDetail({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canTriage = can("findings:triage");
  const canRun = can("scans:run");

  return (
    <div className="space-y-4">
      {f.description && <p className="text-sm text-fg-muted">{f.description}</p>}

      {f.trace && (
        <div className="rounded-[var(--radius-md)] border border-accent-line/40 bg-accent-weak/40 p-3">
          <div className="flex items-center gap-1.5">
            <Crosshair className="size-3.5 text-accent-text" />
            <span className="label-mono text-accent-text">Focus scan · traced to function</span>
          </div>
          <div className="mt-1.5 flex items-center gap-1.5">
            <Badge tone="outline" mono>{f.trace.method}</Badge>
            <span className="font-mono text-xs text-fg">{f.trace.path}</span>
          </div>
          <p className="mt-1 text-xs text-fg-subtle">
            Spec section <span className="text-fg-muted">{f.trace.source_section || "—"}</span> ·{" "}
            <span className="font-mono">{f.trace.spec_filename}</span>
          </p>
        </div>
      )}

      {f.lead && (
        <p
          role="note"
          className="rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 text-xs text-fg-muted"
        >
          <span className="font-medium text-fg">A lead, not yet a finding.</span> Confirm it to make it a
          finding, or mark it a false positive.{" "}
          <InfoTip label="About leads">
            The engine that reported it was not sure, and nobody has looked at it. Reports list it apart from the
            findings and count it in nothing.
          </InfoTip>
        </p>
      )}
      <SeverityCard finding={f} canTriage={canTriage} qc={qc} />
      <RatingsRow finding={f} canTriage={canTriage} qc={qc} />
      <LifecycleCard finding={f} canTriage={canTriage} canRun={canRun} qc={qc} />
      <FalsePositiveMemory finding={f} />
      <IssueTrackerCard finding={f} />
      <RemediationCard finding={f} />
      <ComplianceCard finding={f} />

      <dl className="divide-y divide-border rounded-[var(--radius-md)] border border-border text-xs">
        <Meta label="Location">
          <span className="font-mono text-fg">
            {f.endpoint || "—"}
            {f.param && <span className="text-fg-subtle"> · {f.param}</span>}
          </span>
        </Meta>
        <Meta label="CVSS 3.1 (engine)">
          <span className="font-mono text-fg tabular-nums">
            {f.cvss_score > 0 ? f.cvss_score.toFixed(1) : "—"}
            <span className="ml-1.5 text-fg-subtle">{f.cvss_vector}</span>
          </span>
        </Meta>
        <Meta label="Confidence">{CONFIDENCE[f.confidence]}</Meta>
        <Meta label="Observed">
          <span title={absoluteTime(f.last_seen_at)}>{f.times_seen}× · last {dateTime(f.last_seen_at)}</span>
        </Meta>
      </dl>

      <div>
        <div className="label-mono mb-1.5">Evidence (redacted)</div>
        <pre className="max-h-40 overflow-auto rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3 font-mono text-xs whitespace-pre-wrap text-fg-muted">
          {f.evidence || "No evidence captured."}
        </pre>
      </div>
      <ProofCard finding={f} />
    </div>
  );
}

function Meta({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 px-3.5 py-2">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="text-right text-fg">{children}</dd>
    </div>
  );
}

/* ── Severity (CVSS 4.0, engine proposes → human confirms) ─────────────────── */

function SeverityCard({ finding: f, canTriage, qc }: { finding: Finding; canTriage: boolean; qc: ReturnType<typeof useQueryClient> }) {
  const [vector, setVector] = useState(f.cvss4_vector || f.cvss4_proposed_vector);
  const [editing, setEditing] = useState(false);

  const confirm = useMutation({
    mutationFn: () => api.post<Finding>(`/findings/${f.id}/confirm-severity`, { cvss4_vector: vector }),
    onSuccess: () => {
      invalidateFindings(qc, f.id);
      setEditing(false);
      toast("Severity confirmed", { tone: "success" });
    },
    onError: (e) => toast("Couldn't confirm", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <div className="rounded-[var(--radius-md)] border border-border p-3">
      <div className="flex items-center justify-between">
        <div className="label-mono flex items-center gap-1.5">
          CVSS 4.0 severity
          {f.severity_confirmed ? (
            <Badge tone="accent"><CircleCheck /> human-confirmed</Badge>
          ) : (
            <Badge tone="outline"><Sparkles /> engine proposed</Badge>
          )}
        </div>
        <div className="flex items-baseline gap-1.5">
          <span className="text-lg font-medium tabular-nums text-fg">{f.cvss4_score.toFixed(1)}</span>
          <SeverityBadge severity={f.severity} />
        </div>
      </div>
      <div className="mt-1.5 font-mono text-2xs break-all text-fg-subtle">{f.cvss4_vector}</div>

      {canTriage && (
        <div className="mt-2.5">
          {editing ? (
            <div className="space-y-2.5">
              <Cvss4Builder vector={vector} onChange={setVector} />
              <div className="flex items-center justify-end gap-2">
                <Button size="sm" onClick={() => { setVector(f.cvss4_vector); setEditing(false); }}>Cancel</Button>
                <Button size="sm" variant="primary" loading={confirm.isPending} onClick={() => confirm.mutate()}>
                  <ShieldCheck /> Confirm severity
                </Button>
              </div>
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <Button size="sm" onClick={() => { setVector(f.cvss4_vector || f.cvss4_proposed_vector); setEditing(true); }}>
                Edit vector
              </Button>
              {!f.severity_confirmed && (
                <Button size="sm" variant="primary" loading={confirm.isPending} onClick={() => confirm.mutate()}>
                  <ShieldCheck /> Confirm proposed
                </Button>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ── Priority + assignment ─────────────────────────────────────────────────── */

function RatingsRow({ finding: f, canTriage, qc }: { finding: Finding; canTriage: boolean; qc: ReturnType<typeof useQueryClient> }) {
  const assignees = useQuery({
    queryKey: ["assignees"],
    queryFn: () => api.get<Assignee[]>("/assignees"),
    enabled: canTriage,
  });
  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch<Finding>(`/findings/${f.id}`, body),
    onSuccess: () => invalidateFindings(qc, f.id),
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });

  if (!canTriage) {
    return (
      <div className="flex items-center gap-4 text-xs text-fg-muted">
        <span>Priority: <span className="text-fg">{f.priority ? PRIORITY[f.priority].label : "—"}</span></span>
        <span>Assignee: <span className="text-fg">{f.assignee?.name ?? "Unassigned"}</span></span>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-2 gap-3">
      <div>
        <Label className="mb-1.5 block">Priority</Label>
        <Select value={f.priority ?? ""} onValueChange={(v) => patch.mutate({ priority: v as Priority })}>
          <SelectTrigger aria-label="Priority"><SelectValue placeholder="Set priority" /></SelectTrigger>
          <SelectContent>
            {(["p1", "p2", "p3", "p4"] as Priority[]).map((p) => (
              <SelectItem key={p} value={p}>{PRIORITY[p].label} — {PRIORITY[p].hint}</SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div>
        <Label className="mb-1.5 block">Assignee</Label>
        <Select
          value={f.assignee?.id ?? "none"}
          onValueChange={(v) => patch.mutate({ assignee_id: v === "none" ? null : v })}
        >
          <SelectTrigger aria-label="Assignee"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="none">Unassigned</SelectItem>
            {(assignees.data ?? []).map((u) => (
              <SelectItem key={u.id} value={u.id}>{u.name} · {u.role}</SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
    </div>
  );
}

/* ── Lifecycle: transitions, retest, risk-accept ───────────────────────────── */

function LifecycleCard({ finding: f, canTriage, canRun, qc }: { finding: Finding; canTriage: boolean; canRun: boolean; qc: ReturnType<typeof useQueryClient> }) {
  const [fixNote, setFixNote] = useState(f.fix_note);
  // The note is written while the fix is under way or claimed.
  const noteShown = canTriage && (f.status === "in_progress" || f.status === "fix_claimed");
  const noteChanged = noteShown && fixNote !== f.fix_note;
  const [showRisk, setShowRisk] = useState(false);
  const [until, setUntil] = useState("");
  const [reason, setReason] = useState("");

  const st = FINDING_STATUS[f.status];
  const autoRetest = isAutoRetestable(f);
  // The server refused to re-run the check (the target can no longer be
  // scanned: its window or project closed). The fix can still be verified by
  // hand, so the manual hand-over is offered instead.
  const [autoRefused, setAutoRefused] = useState(false);
  // The Retest button stands in for the hand-over to "retest" where the check
  // can be re-run. Where it can't, that step stays a manual transition,
  // followed by a manual Close or Reopen.
  const transitions = f.allowed_transitions.filter(
    (t) => t !== "risk_accepted" && !(t === "retest" && autoRetest && !autoRefused),
  );
  // The retest endpoint asks for scans:run, not findings:triage.
  const retestable = canRun && autoRetest &&
    ["confirmed", "assigned", "in_progress", "fix_claimed", "reopened"].includes(f.status);
  // Before anyone has decided about it, the same look decides nothing: the
  // finding stays open, with whether it was seen again and what was answered.
  const verifiable = canRun && autoRetest && f.status === "open";

  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch<Finding>(`/findings/${f.id}`, body),
    onSuccess: () => invalidateFindings(qc, f.id),
    onError: (e) => toast("Can't do that", { tone: "error", description: (e as ApiError).message }),
  });
  const retest = useMutation({
    mutationFn: () => api.post<Finding>(`/findings/${f.id}/retest`, {}),
    onSuccess: () => { invalidateFindings(qc, f.id); toast("Retest started", { tone: "success", description: "Re-running only this check." }); },
    onError: (e) => {
      if (e instanceof ApiError && e.status === 409) setAutoRefused(true);
      toast("Couldn't retest", { tone: "error", description: (e as ApiError).message });
    },
  });
  const verify = useMutation({
    mutationFn: () => api.post<Finding>(`/findings/${f.id}/verify`, {}),
    onSuccess: () => {
      invalidateFindings(qc, f.id);
      toast("Verification started", { tone: "success", description: "Re-running only this check. The finding stays open." });
    },
    onError: (e) => toast("Couldn't verify", { tone: "error", description: (e as ApiError).message }),
  });
  const riskAccept = useMutation({
    mutationFn: () => api.post<Finding>(`/findings/${f.id}/risk-accept`, { until, reason }),
    onSuccess: () => { invalidateFindings(qc, f.id); setShowRisk(false); toast("Risk accepted", { tone: "default" }); },
    onError: (e) => toast("Couldn't accept risk", { tone: "error", description: (e as ApiError).message }),
  });

  function transition(to: FindingStatus) {
    const body: Record<string, unknown> = { status: to };
    // An edited note goes with whichever step is taken, not only the first claim.
    if (noteChanged) body.fix_note = fixNote;
    patch.mutate(body);
  }

  return (
    <div className="rounded-[var(--radius-md)] border border-border p-3">
      <div className="flex items-center justify-between">
        <div className="label-mono">Lifecycle</div>
        <Badge tone={st.tone === "accent" ? "accent" : st.tone === "danger" ? "danger" : "outline"}>{st.label}</Badge>
      </div>

      {f.status === "retest" && autoRetest && (
        <p className="mt-2 flex items-center gap-1.5 text-xs text-fg-muted">
          <RotateCw className="size-3 animate-spin" /> Retesting — re-running the check. If no result arrives,
          verify the fix by hand and close or reopen it.
        </p>
      )}
      {autoRefused && f.status !== "retest" && (
        <p className="mt-2 text-xs text-fg-muted">
          The automated retest was refused, so this finding can be sent to a manual retest instead: verify
          the fix by hand, then close or reopen it.
        </p>
      )}
      {f.status === "retest" && !autoRetest && (
        <p className="mt-2 text-xs text-fg-muted">
          Awaiting manual retest — this finding has no automated check. Verify the fix by hand, then close or reopen it.
        </p>
      )}
      {f.status === "fix_claimed" && autoRetest && !canRun && (
        <p className="mt-2 text-xs text-fg-muted">Fix claimed — someone who can run scans retests it to close or reopen.</p>
      )}
      {f.last_retest_at && f.retest_reproduced !== null && f.status !== "retest" && (
        <p className="mt-2 text-xs text-fg-muted">
          Last retest {dateTime(f.last_retest_at)} —{" "}
          {f.retest_reproduced
            ? <span className="text-danger">still present</span>
            : <span className="text-accent-text">{/* Only a retest that closed it says "fixed": a verification decides nothing. */}
              {f.status === "closed" ? "not reproduced (fixed)" : "not reproduced"}</span>}
        </p>
      )}
      {f.retest_evidence && f.status !== "retest" && (
        <details className="mt-2">
          <summary className="cursor-pointer text-xs text-fg-muted">What the last retest sent and was answered (redacted)</summary>
          <pre className="mt-1.5 max-h-64 overflow-auto rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3 font-mono text-xs whitespace-pre-wrap text-fg-muted">
            {f.retest_evidence}
          </pre>
        </details>
      )}
      {f.status === "risk_accepted" && f.risk_accepted_until && (
        <p className="mt-2 text-xs text-fg-muted">Risk accepted until <span className="text-fg">{f.risk_accepted_until}</span>.</p>
      )}

      {(canTriage || retestable || verifiable) && (
        <>
          {noteShown && (
            <div className="mt-2.5">
              <Label htmlFor="fix-note" className="mb-1 block">Fix note</Label>
              <div className="flex items-center gap-2">
                <Input
                  id="fix-note"
                  placeholder="What was changed to fix this"
                  maxLength={4000}
                  value={fixNote}
                  onChange={(e) => setFixNote(e.target.value)}
                />
                {/* Not every step from here is one of the buttons below (an
                    automated retest is its own request), so the note can be
                    saved on its own. */}
                {noteChanged && (
                  <Button size="sm" loading={patch.isPending} onClick={() => patch.mutate({ fix_note: fixNote })}>
                    Save note
                  </Button>
                )}
              </div>
            </div>
          )}

          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            {canTriage && transitions.map((t) => (
              <Button
                key={t}
                size="sm"
                variant={t === "closed" || t === "confirmed" ? "primary" : "secondary"}
                loading={patch.isPending}
                disabled={t === "assigned" && !f.assignee}
                title={t === "assigned" && !f.assignee ? "Pick an assignee first" : undefined}
                onClick={() => transition(t)}
              >
                {ACTION_LABEL[t] ?? FINDING_STATUS[t].label}
              </Button>
            ))}
            {retestable && (
              <Button size="sm" variant="secondary" loading={retest.isPending} onClick={() => retest.mutate()}>
                <RotateCw /> Retest
              </Button>
            )}
            {verifiable && (
              <Button
                size="sm"
                variant="secondary"
                loading={verify.isPending}
                title="Re-run only this check and show what was answered. The finding stays open: confirming it is your decision."
                onClick={() => verify.mutate()}
              >
                <RotateCw /> Verify
              </Button>
            )}
            {canTriage && ["open", "confirmed", "assigned", "in_progress", "reopened"].includes(f.status) && (
              <Button size="sm" variant="ghost" onClick={() => setShowRisk((s) => !s)}>Accept risk…</Button>
            )}
          </div>

          {showRisk && (
            <div className="mt-2.5 space-y-2 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5">
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <Label htmlFor="risk-until" className="mb-1 block">Expires</Label>
                  <Input id="risk-until" type="date" value={until} onChange={(e) => setUntil(e.target.value)} />
                </div>
                <div>
                  <Label htmlFor="risk-reason" className="mb-1 block">Reason</Label>
                  <Input id="risk-reason" placeholder="Compensating control…" value={reason} onChange={(e) => setReason(e.target.value)} />
                </div>
              </div>
              <div className="flex items-center justify-between">
                <p className="text-2xs text-fg-subtle">You are recorded as the approver.</p>
                <Button size="sm" variant="primary" disabled={!until} loading={riskAccept.isPending} onClick={() => riskAccept.mutate()}>
                  Accept risk
                </Button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
