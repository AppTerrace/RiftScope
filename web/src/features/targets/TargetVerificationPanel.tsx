import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, FileCheck2, FileText, Globe, ScanLine } from "lucide-react";
import { useRef, useState } from "react";

import {
  Button,
  LoadingState,
  Panel,
  PanelHeader,
  Segmented,
  StatusDot,
  Tooltip,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime, dateTime } from "@/lib/format";
import { VERIFICATION_METHOD, VERIFICATION_STATUS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type {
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

/** A bare IP has no DNS name to hold a TXT record. */
function isIpHost(hostname: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
}

/** Proving the right to test this target: the check or letter, the second
 *  reviewer's approval, marking it ready, and every attempt so far. */
export function TargetVerificationPanel({ target }: { target: Target }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canVerify = can("targets:verify");
  const canManage = can("targets:manage");
  const ipHost = isIpHost(target.hostname);
  const [method, setMethod] = useState<VerificationMethod>(
    target.verification_method ?? (ipHost ? "signed_letter" : "dns_txt"),
  );
  const fileRef = useRef<HTMLInputElement>(null);

  const instructions = useQuery({
    queryKey: ["target", target.id, "verification"],
    queryFn: () => api.get<VerificationInstructions>(`/targets/${target.id}/verification`),
  });
  const attempts = useQuery({
    queryKey: ["target", target.id, "attempts"],
    queryFn: () => api.get<VerificationAttempt[]>(`/targets/${target.id}/attempts`),
  });

  function invalidate() {
    qc.invalidateQueries({ queryKey: ["targets"] });
    qc.invalidateQueries({ queryKey: ["target", target.id] });
    qc.invalidateQueries({ queryKey: ["project-targets"] });
    qc.invalidateQueries({ queryKey: ["audit", "target", target.id] });
  }

  const runCheck = useMutation({
    mutationFn: (m: "dns" | "well-known") => api.post<Target>(`/targets/${target.id}/verify/${m}`),
    onSuccess: () => {
      invalidate();
      toast("Ownership verified", { tone: "success", description: target.hostname });
    },
    onError: (e) => {
      // A failed check is still recorded as an attempt and moves the status to
      // "Check failed", so the panel has to refetch as it does on success.
      invalidate();
      toast("Verification failed", { tone: "error", description: (e as ApiError).message });
    },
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
    onError: (e) => toast("Couldn't revoke", { tone: "error", description: (e as ApiError).message }),
  });

  const vs = VERIFICATION_STATUS[target.verification_status];
  const verified = target.verification_status === "verified";
  const pendingReview = target.verification_status === "pending_review";

  return (
    <Panel>
      <PanelHeader eyebrow="Ownership" title="Verification" actions={<StatusDot tone={vs.tone} label={vs.label} />} />
      <div className="space-y-4 px-3.5 py-3">
        {target.verified_at && (
          <p className="font-mono text-2xs text-fg-subtle">
            Verified via {VERIFICATION_METHOD[target.verification_method!]} · {dateTime(target.verified_at)}
          </p>
        )}

        {!verified && !pendingReview && canVerify && (
          <div className="space-y-3">
            <Segmented<VerificationMethod>
              label="Verification method"
              value={method}
              onChange={setMethod}
              options={[
                ...(ipHost ? [] : [{ value: "dns_txt" as const, label: "DNS TXT" }]),
                { value: "well_known", label: "Well-known" },
                { value: "signed_letter", label: "Letter" },
              ]}
            />

            {instructions.isPending ? (
              <LoadingState label="Loading instructions" />
            ) : method === "dns_txt" ? (
              <div className="space-y-3">
                <p className="text-xs text-fg-muted">
                  Add this TXT record, then run the check. We look it up and never touch the application itself.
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
                <p className="text-xs text-fg-muted">Serve this exact text at the URL below, then run the check.</p>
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
                  Upload a signed authorization letter. A second reviewer must approve it — the person who
                  registered the target cannot. To cover several targets with one letter, use{" "}
                  <span className="font-medium text-fg">Verify with letter</span> on the project page.
                </p>
                <input
                  ref={fileRef}
                  type="file"
                  accept=".pdf,.png,.jpg,.jpeg,.txt"
                  aria-label="Authorization letter"
                  className="block w-full text-xs text-fg-muted file:mr-3 file:rounded-[var(--radius-md)] file:border file:border-border file:bg-surface file:px-3 file:py-1.5 file:text-sm file:text-fg hover:file:bg-surface-hover"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) uploadLetter.mutate(f);
                    // Cleared so choosing the same file again (after a failed upload) still fires.
                    e.target.value = "";
                  }}
                />
                {uploadLetter.isPending && <LoadingState label="Uploading" />}
              </div>
            )}
            {ipHost && (
              <p className="text-2xs text-fg-subtle">DNS TXT isn't offered: a bare IP has no DNS name to hold the record.</p>
            )}
          </div>
        )}

        {pendingReview && (
          <div className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
            <div className="flex items-center gap-2 text-sm text-fg">
              <FileCheck2 className="size-4 text-fg-muted" />
              A signed letter is awaiting review.
            </div>
            {/* Whoever approves it, or waits for the approval, can read what was submitted. */}
            {target.letter_document_id && (
              <Button asChild size="sm" className="mt-3 mr-2">
                <a href={`/api/documents/${target.letter_document_id}`} target="_blank" rel="noreferrer">
                  <FileText /> View letter
                </a>
              </Button>
            )}
            {canVerify && (
              <>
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
                  Only a reviewer other than the one who registered the target can approve.
                </p>
              </>
            )}
          </div>
        )}

        {/* Readiness */}
        {verified && (
          <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border px-3 py-2.5">
            <div>
              <div className="text-sm font-medium text-fg">
                {target.status === "ready" ? "Marked ready" : "Verified — not yet ready"}
              </div>
              <div className="text-xs text-fg-subtle">
                {target.status === "ready"
                  ? "Inside an open window, scans are allowed."
                  : "Mark ready to allow scans."}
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
                      a.outcome === "verified" ? "bg-accent-line" : a.outcome === "failed" ? "bg-danger" : "bg-fg-subtle",
                    )}
                  />
                  <div className="min-w-0">
                    <span className="text-fg">
                      {VERIFICATION_METHOD[a.method]} · {a.outcome}
                    </span>
                    <span className="text-fg-subtle"> — {a.detail}</span>
                    <div className="font-mono text-2xs text-fg-subtle" title={absoluteTime(a.created_at)}>
                      {dateTime(a.created_at)}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-fg-subtle">No verification attempts yet.</p>
          )}
        </div>
      </div>
    </Panel>
  );
}
