import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, FileCheck2, Globe, ListChecks, Radar, ScanLine, ShieldCheck, X } from "lucide-react";
import { useRef, useState } from "react";

import * as DialogPrimitive from "@radix-ui/react-dialog";

import {
  Badge,
  Button,
  Dialog,
  DialogContent,
  LoadingState,
  Segmented,
  SeverityBadge,
  Spinner,
  StatusDot,
  Tooltip,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { RunScanDialog } from "@/features/scans/RunScanDialog";
import { SpecCatalogDialog } from "@/features/specs/SpecCatalogDialog";
import { DeleteTargetButton } from "./DeleteTargetDialog";
import { cn } from "@/lib/cn";
import { absoluteTime, relativeTime } from "@/lib/format";
import { VERIFICATION_METHOD, VERIFICATION_STATUS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type {
  FindingRow,
  GateDecision,
  SpecDocument,
  Target,
  VerificationAttempt,
  VerificationInstructions,
  VerificationMethod,
} from "@/lib/types";

function CopyField({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div>
      <div className="label-mono mb-1">{label}</div>
      <div className="flex items-stretch gap-1.5">
        <code className="min-w-0 flex-1 overflow-x-auto rounded-[var(--radius-md)] border border-border bg-bg-subtle px-2.5 py-1.5 font-mono text-xs whitespace-nowrap text-fg">
          {value}
        </code>
        <Tooltip content={copied ? "Copied" : "Copy"}>
          <Button
            variant="secondary"
            size="icon"
            aria-label={`Copy ${label}`}
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(value);
                setCopied(true);
                setTimeout(() => setCopied(false), 1200);
              } catch {
                /* clipboard may be blocked */
              }
            }}
          >
            {copied ? <Check className="text-accent-text" /> : <Copy />}
          </Button>
        </Tooltip>
      </div>
    </div>
  );
}

export function TargetVerifyDialog({
  target,
  open,
  onOpenChange,
}: {
  target: Target;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canVerify = can("targets:verify");
  const canManage = can("targets:manage");
  const canRun = can("scans:run");
  const [method, setMethod] = useState<VerificationMethod>(
    target.verification_method ?? "dns_txt",
  );
  const [catalogOpen, setCatalogOpen] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const specs = useQuery({
    queryKey: ["specs", target.id],
    queryFn: () => api.get<SpecDocument[]>(`/targets/${target.id}/specs`),
    enabled: open && canRun,
  });

  const instructions = useQuery({
    queryKey: ["target", target.id, "verification"],
    queryFn: () => api.get<VerificationInstructions>(`/targets/${target.id}/verification`),
    enabled: open,
  });
  const gate = useQuery({
    queryKey: ["target", target.id, "gate"],
    queryFn: () => api.get<GateDecision>(`/targets/${target.id}/gate`),
    enabled: open,
  });
  const attempts = useQuery({
    queryKey: ["target", target.id, "attempts"],
    queryFn: () => api.get<VerificationAttempt[]>(`/targets/${target.id}/attempts`),
    enabled: open,
  });
  const targetFindings = useQuery({
    queryKey: ["target", target.id, "findings"],
    queryFn: () => api.get<FindingRow[]>(`/targets/${target.id}/findings`),
    enabled: open && can("findings:read"),
  });

  function invalidate() {
    qc.invalidateQueries({ queryKey: ["targets"] });
    qc.invalidateQueries({ queryKey: ["target", target.id] });
    qc.invalidateQueries({ queryKey: ["engagement-targets"] });
  }

  const runCheck = useMutation({
    mutationFn: (m: "dns" | "well-known") => api.post<Target>(`/targets/${target.id}/verify/${m}`),
    onSuccess: () => {
      invalidate();
      toast("Ownership verified", { tone: "success", description: target.hostname });
    },
    onError: (e) => toast("Verification failed", { tone: "error", description: (e as ApiError).message }),
  });
  const uploadLetter = useMutation({
    mutationFn: (file: File) => api.put<Target>(`/targets/${target.id}/verify/letter`, file),
    onSuccess: () => {
      invalidate();
      toast("Letter uploaded", { tone: "success", description: "Awaiting a second reviewer." });
    },
    onError: (e) => toast("Upload failed", { tone: "error", description: (e as ApiError).message }),
  });
  const approveLetter = useMutation({
    mutationFn: () => api.post<Target>(`/targets/${target.id}/verify/letter/approve`),
    onSuccess: () => {
      invalidate();
      toast("Letter approved — ownership verified", { tone: "success" });
    },
    onError: (e) => toast("Can't approve", { tone: "error", description: (e as ApiError).message }),
  });
  const markReady = useMutation({
    mutationFn: () => api.post<Target>(`/targets/${target.id}/ready`),
    onSuccess: () => {
      invalidate();
      toast("Target marked ready", { tone: "success" });
    },
    onError: (e) => toast("Can't mark ready", { tone: "error", description: (e as ApiError).message }),
  });
  const revoke = useMutation({
    mutationFn: () => api.post<Target>(`/targets/${target.id}/verification/revoke`),
    onSuccess: () => {
      invalidate();
      toast("Verification revoked", { tone: "success", description: "Target returned to draft." });
    },
  });

  const vs = VERIFICATION_STATUS[target.verification_status];
  const verified = target.verification_status === "verified";
  const pendingReview = target.verification_status === "pending_review";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="max-w-lg"
        title={target.label || target.hostname}
        description={
          <span className="font-mono text-xs">
            {target.base_url}
          </span>
        }
      >
        <div className="space-y-4">
          {/* Status row */}
          <div className="flex flex-wrap items-center gap-2 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2">
            <StatusDot tone={vs.tone} label={vs.label} />
            <span className="h-4 w-px bg-border" />
            <Badge tone={target.status === "ready" ? "accent" : "outline"} mono>
              {target.status}
            </Badge>
            {target.verified_at && (
              <span className="ml-auto font-mono text-2xs text-fg-subtle">
                via {VERIFICATION_METHOD[target.verification_method!]} ·{" "}
                {relativeTime(target.verified_at)}
              </span>
            )}
          </div>

          {/* Gate decision */}
          <div className="rounded-[var(--radius-md)] border border-border">
            <div className="flex items-center justify-between border-b border-border px-3 py-2">
              <span className="label-mono">Authorization gate</span>
              {gate.data ? (
                gate.data.actionable ? (
                  <Badge tone="accent">
                    <ShieldCheck /> Actionable
                  </Badge>
                ) : (
                  <Badge tone="outline">Locked</Badge>
                )
              ) : (
                <Spinner />
              )}
            </div>
            <div className="px-3 py-2 text-xs">
              {gate.data?.actionable ? (
                <p className="text-fg-muted">
                  This target has cleared every gate. A deterministic engine action would be allowed.
                </p>
              ) : (
                <ul className="space-y-1">
                  {(gate.data?.reasons ?? []).map((r) => (
                    <li key={r} className="flex items-start gap-1.5 text-fg-muted">
                      <X className="mt-0.5 size-3 shrink-0 text-danger" />
                      {r}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Scan + findings, once the target is actionable */}
          {gate.data?.actionable && canRun && (
            <div className="flex items-center justify-between rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2.5">
              <div>
                <div className="text-sm font-medium text-fg">Run a scan</div>
                <div className="text-xs text-fg-subtle">Non-destructive · all traffic scope-enforced</div>
              </div>
              <RunScanDialog
                target={target}
                trigger={
                  <DialogPrimitive.Trigger asChild>
                    <Button size="sm" variant="primary">
                      <Radar /> Run scan
                    </Button>
                  </DialogPrimitive.Trigger>
                }
              />
            </div>
          )}

          {/* Function catalog — Focus scan scope (Phase 4) */}
          {canRun && (
            <div className="flex items-center justify-between rounded-[var(--radius-md)] border border-border px-3 py-2.5">
              <div>
                <div className="text-sm font-medium text-fg">Function catalog</div>
                <div className="text-xs text-fg-subtle">
                  {specs.data && specs.data.length > 0
                    ? `${specs.data.reduce((n, s) => n + s.approved_count, 0)} approved · ${specs.data.length} spec${specs.data.length !== 1 ? "s" : ""}`
                    : "Ingest a spec to scope a Focus scan"}
                </div>
              </div>
              <Button size="sm" variant="secondary" onClick={() => setCatalogOpen(true)}>
                <ListChecks /> {specs.data?.length ? "Manage catalog" : "Build catalog"}
              </Button>
            </div>
          )}

          {targetFindings.data && targetFindings.data.length > 0 && (
            <div className="rounded-[var(--radius-md)] border border-border">
              <div className="flex items-center justify-between border-b border-border px-3 py-2">
                <span className="label-mono">Findings</span>
                <Badge tone="outline" mono>{targetFindings.data.length}</Badge>
              </div>
              <ul className="divide-y divide-border">
                {targetFindings.data.slice(0, 6).map((f) => (
                  <li key={f.id} className="flex items-center gap-2 px-3 py-1.5">
                    <SeverityBadge severity={f.severity} />
                    <span className="min-w-0 flex-1 truncate text-xs text-fg">{f.title}</span>
                    <span className="font-mono text-2xs text-fg-subtle">{f.cve || f.cwe}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Verification actions */}
          {!verified && canVerify && (
            <div className="space-y-3">
              <Segmented<VerificationMethod>
                label="Verification method"
                value={method}
                onChange={setMethod}
                options={[
                  { value: "dns_txt", label: "DNS TXT" },
                  { value: "well_known", label: "Well-known" },
                  { value: "signed_letter", label: "Letter" },
                ]}
              />

              {instructions.isPending ? (
                <LoadingState label="Loading instructions" />
              ) : method === "dns_txt" ? (
                <div className="space-y-3">
                  <p className="text-xs text-fg-muted">
                    Add this TXT record, then run the check. We look it up and never touch the
                    application itself.
                  </p>
                  <CopyField label="Record name" value={instructions.data?.dns_record_name ?? ""} />
                  <CopyField label="Record value" value={instructions.data?.dns_record_value ?? ""} />
                  <Button
                    variant="primary"
                    className="w-full"
                    loading={runCheck.isPending && runCheck.variables === "dns"}
                    onClick={() => runCheck.mutate("dns")}
                  >
                    <ScanLine /> Check DNS record
                  </Button>
                </div>
              ) : method === "well_known" ? (
                <div className="space-y-3">
                  <p className="text-xs text-fg-muted">
                    Serve this exact text at the URL below, then run the check.
                  </p>
                  <CopyField label="File URL" value={instructions.data?.well_known_url ?? ""} />
                  <CopyField label="File contents" value={instructions.data?.well_known_body ?? ""} />
                  <Button
                    variant="primary"
                    className="w-full"
                    loading={runCheck.isPending && runCheck.variables === "well-known"}
                    onClick={() => runCheck.mutate("well-known")}
                  >
                    <Globe /> Fetch and check file
                  </Button>
                </div>
              ) : (
                <div className="space-y-3">
                  <p className="text-xs text-fg-muted">
                    Upload a signed authorization letter. A second reviewer must approve it — the
                    person who registered the target cannot.
                  </p>
                  <input
                    ref={fileRef}
                    type="file"
                    accept=".pdf,.png,.jpg,.jpeg,.txt"
                    className="block w-full text-xs text-fg-muted file:mr-3 file:rounded-[var(--radius-md)] file:border file:border-border file:bg-surface file:px-3 file:py-1.5 file:text-sm file:text-fg hover:file:bg-surface-hover"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) uploadLetter.mutate(f);
                    }}
                  />
                  {uploadLetter.isPending && <LoadingState label="Uploading" />}
                </div>
              )}
            </div>
          )}

          {pendingReview && canVerify && (
            <div className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
              <div className="flex items-center gap-2 text-sm text-fg">
                <FileCheck2 className="size-4 text-fg-muted" />
                A signed letter is awaiting review.
              </div>
              <Button
                variant="primary"
                size="sm"
                className="mt-3"
                loading={approveLetter.isPending}
                onClick={() => approveLetter.mutate()}
              >
                <Check /> Approve letter
              </Button>
              <p className="mt-2 text-xs text-fg-subtle">
                Only a reviewer other than the one who uploaded it can approve.
              </p>
            </div>
          )}

          {/* Readiness */}
          {verified && (
            <div className="flex items-center justify-between rounded-[var(--radius-md)] border border-border px-3 py-2.5">
              <div>
                <div className="text-sm font-medium text-fg">
                  {target.status === "ready" ? "Marked ready" : "Verified — not yet ready"}
                </div>
                <div className="text-xs text-fg-subtle">
                  {target.status === "ready"
                    ? "Inside an open window, downstream actions are allowed."
                    : "Mark ready to allow downstream actions."}
                </div>
              </div>
              {canManage &&
                (target.status === "ready" ? (
                  <Button size="sm" variant="danger" loading={revoke.isPending} onClick={() => revoke.mutate()}>
                    Revoke
                  </Button>
                ) : (
                  <Button size="sm" variant="primary" loading={markReady.isPending} onClick={() => markReady.mutate()}>
                    Mark ready
                  </Button>
                ))}
            </div>
          )}

          {/* Attempt history */}
          <div>
            <div className="label-mono mb-1.5">History</div>
            {attempts.isPending ? (
              <LoadingState label="Loading" />
            ) : attempts.data && attempts.data.length > 0 ? (
              <ul className="space-y-1.5">
                {attempts.data.map((a) => (
                  <li key={a.id} className="flex items-start gap-2 text-xs">
                    <span
                      className={cn(
                        "mt-1 size-1.5 shrink-0 rounded-full",
                        a.outcome === "verified"
                          ? "bg-accent-line"
                          : a.outcome === "failed"
                            ? "bg-danger"
                            : "bg-fg-subtle",
                      )}
                    />
                    <div className="min-w-0">
                      <span className="text-fg">
                        {VERIFICATION_METHOD[a.method]} · {a.outcome}
                      </span>
                      <span className="text-fg-subtle"> — {a.detail}</span>
                      <div className="font-mono text-2xs text-fg-subtle" title={absoluteTime(a.created_at)}>
                        {relativeTime(a.created_at)}
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-fg-subtle">No verification attempts yet.</p>
            )}
          </div>

          {canManage && (
            <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] px-3 py-2.5">
              <div>
                <div className="text-sm font-medium text-fg">Delete target</div>
                <div className="text-xs text-fg-subtle">Removes it with its scans, findings and history.</div>
              </div>
              <DeleteTargetButton target={target} onDeleted={() => onOpenChange(false)} />
            </div>
          )}
        </div>
      </DialogContent>
      <SpecCatalogDialog target={target} open={catalogOpen} onOpenChange={setCatalogOpen} />
    </Dialog>
  );
}
