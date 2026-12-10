import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, FileCheck2, FileText, Globe, ScanLine, ShieldOff } from "lucide-react";
import { useId, useRef, useState } from "react";

import {
  Checkbox,
  Button,
  CopyField,
  Dialog,
  DialogContent,
  InfoTip,
  LoadingState,
  Panel,
  PanelHeader,
  Segmented,
  StatusDot,
} from "@/components/ui";
import { Link } from "react-router-dom";

import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime, dateTime } from "@/lib/format";
import { VERIFICATION_METHOD, VERIFICATION_STATUS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type {
  ScanRow,
  Target,
  VerificationAttempt,
  VerificationInstructions,
  VerificationMethod,
} from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { LETTER_REVIEWER } from "./SharedLetter";

/** A target as its page has it: with whether its reader may approve its letter. */
type VerifiedTarget = Target & Partial<Pick<TargetRow, "can_approve_letter" | "letter_uploaded_by_name">>;

/** A bare IP has no DNS name to hold a TXT record. */
function isIpHost(hostname: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
}

/** Ticked unless whoever verifies wants to open the target for scans later. */
function ReadyToo({ checked, onChange }: { checked: boolean; onChange: (checked: boolean) => void }) {
  const id = useId();
  return (
    <div className="flex items-center gap-2 text-xs text-fg">
      <Checkbox id={id} checked={checked} onCheckedChange={(v) => onChange(v === true)} />
      <label htmlFor={id}>Mark it ready to scan once it is verified</label>
    </div>
  );
}

/** Proving the right to test this target: the check or letter, the second
 *  reviewer's approval, marking it ready, and every attempt so far. */
export function TargetVerificationPanel({ target }: { target: VerifiedTarget }) {
  // The practice target is the install's own: no proof is asked or taken.
  return target.is_sample ? <PracticeVerification target={target} /> : <Verification target={target} />;
}

function PracticeVerification({ target }: { target: VerifiedTarget }) {
  const vs = VERIFICATION_STATUS[target.verification_status];
  return (
    <Panel>
      <PanelHeader
        eyebrow="Ownership"
        title="Verification"
        info="The practice target comes with this install and is reachable only from inside it, so no proof of ownership is asked. It is scanned in the sample project only, and only at the address the install is configured with."
        actions={<StatusDot tone={vs.tone} label={vs.label} />}
      />
      <p className="px-3.5 py-3 text-sm text-fg-muted">Practice target of this install. No proof is needed.</p>
    </Panel>
  );
}

function Verification({ target }: { target: VerifiedTarget }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canVerify = can("targets:verify");
  const canManage = can("targets:manage");
  const [revoking, setRevoking] = useState(false);
  // Verifying is nearly always done in order to scan: ready in the same act,
  // unless whoever verifies wants to open it later. Marking ready is a
  // manager's act, so only a manager is asked.
  const [readyToo, setReadyToo] = useState(true);
  const withReady = canManage ? { mark_ready: readyToo } : undefined;
  const verifiedToast = (title: string, t: Target) =>
    toast(t.status === "ready" ? `${title} — ready to scan` : title, {
      tone: "success",
      description: t.status === "ready" ? target.hostname : `${target.hostname} · not marked ready yet`,
    });
  // A range is many hosts: only a letter that names it speaks for all of them.
  const range = target.type === "network_range";
  const ipHost = isIpHost(target.hostname);
  const [picked, setMethod] = useState<VerificationMethod | null>(target.verification_method ?? null);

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
    mutationFn: (m: "dns" | "well-known") => api.post<Target>(`/targets/${target.id}/verify/${m}`, withReady),
    onSuccess: (t) => {
      invalidate();
      verifiedToast("Ownership verified", t);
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
    mutationFn: () => api.post<Target>(`/targets/${target.id}/verify/letter/approve`, withReady),
    onSuccess: (t) => {
      invalidate();
      verifiedToast("Letter approved", t);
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
      // Running scans stopped: the runs follow.
      qc.invalidateQueries({ queryKey: ["target", target.id, "scans"] });
      setRevoking(false);
      toast("Verification revoked", { tone: "success", description: "Target returned to draft." });
    },
    onError: (e) => {
      setRevoking(false);
      toast("Couldn't revoke", { tone: "error", description: (e as ApiError).message });
    },
  });

  // The approval policy, as the API says it stands. A letter that needs a
  // second person, where there is nobody else who could be that person,
  // cannot be approved: the proofs that need nobody else come first.
  const secondPerson = instructions.data?.letter_second_approver !== false;
  const nobodyElse = secondPerson && instructions.data?.letter_other_reviewers === 0;
  const method = range ? "signed_letter" : (picked ?? (ipHost ? (nobodyElse ? "well_known" : "signed_letter") : "dns_txt"));

  const vs = VERIFICATION_STATUS[target.verification_status];
  const verified = target.verification_status === "verified";
  const pendingReview = target.verification_status === "pending_review";
  // The API answers for its reader: an older answer without it leaves the button to the API.
  const mayApprove = target.can_approve_letter !== false;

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
            {range ? (
              <p className="text-xs text-fg-muted">
                A range is verified by a signed authorization letter that names it.{" "}
                <InfoTip label="About verifying a range">
                  A DNS record or a file on one host says nothing about the others.
                </InfoTip>
              </p>
            ) : (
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
            )}

            {instructions.isPending ? (
              <LoadingState label="Loading instructions" />
            ) : method === "dns_txt" ? (
              <div className="space-y-3">
                <p className="text-xs text-fg-muted">
                  Add this TXT record, then run the check.{" "}
                  <InfoTip label="About the DNS check">We look it up and never touch the application itself.</InfoTip>
                </p>
                <CopyField label="Record name" value={instructions.data?.dns_record_name ?? ""} />
                <CopyField label="Record value" value={instructions.data?.dns_record_value ?? ""} />
                {canManage && <ReadyToo checked={readyToo} onChange={setReadyToo} />}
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
                {canManage && <ReadyToo checked={readyToo} onChange={setReadyToo} />}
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
                  {secondPerson
                    ? "Upload a signed authorization letter. A second reviewer must approve it."
                    : "Upload a signed authorization letter, then approve it."}{" "}
                  <InfoTip label="About the authorization letter">
                    {secondPerson ? (
                      <p>The person who uploaded the letter or registered the target cannot approve it.</p>
                    ) : (
                      <p>
                        The approval policy lets whoever uploaded a letter approve it. It is recorded as their own
                        approval.
                      </p>
                    )}
                    <p>
                      To cover several targets with one letter, use{" "}
                      <span className="font-medium text-fg">Verify with letter</span> on the project page.
                    </p>
                  </InfoTip>
                </p>
                {nobodyElse && (
                  <p role="note" className="border-l-2 border-warning bg-bg-subtle px-3 py-2 text-xs text-fg">
                    There is no other Lead or Admin to approve a letter.{" "}
                    {range ? "" : "The other methods need nobody else. "}
                    {can("users:manage") && (
                      <>
                        <Link to="/admin/users" className="text-accent-text underline underline-offset-2">
                          Add a Lead or Admin
                        </Link>
                        {can("system:manage") ? ", or " : "."}
                      </>
                    )}
                    {can("system:manage") && (
                      <>
                        <Link
                          to="/admin/scan-configuration?tab=approval"
                          className="text-accent-text underline underline-offset-2"
                        >
                          {can("users:manage") ? "change the approval policy" : "Change the approval policy"}
                        </Link>
                        .
                      </>
                    )}
                  </p>
                )}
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
            {ipHost && !range && (
              <p className="text-2xs text-fg-subtle">DNS TXT isn't offered: a bare IP has no DNS name to hold the record.</p>
            )}
          </div>
        )}

        {pendingReview && (
          <div className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-fg">
              <FileCheck2 className="size-4 text-fg-muted" />
              Letter in review
              {target.letter_uploaded_by_name && (
                <span className="text-fg-muted">· uploaded by {target.letter_uploaded_by_name}</span>
              )}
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
                {canManage && mayApprove && (
                  <div className="mt-3">
                    <ReadyToo checked={readyToo} onChange={setReadyToo} />
                  </div>
                )}
                <Button
                  variant="primary"
                  size="sm"
                  className="mt-3"
                  disabled={!mayApprove}
                  loading={approveLetter.isPending}
                  onClick={() => approveLetter.mutate()}
                >
                  <Check /> Approve letter
                </Button>
                {mayApprove && !secondPerson && (
                  <p className="mt-2 text-xs text-fg-muted">
                    No second approver is asked for: if you uploaded it, the approval is recorded as your own.
                  </p>
                )}
                {!mayApprove && (
                  <p className="mt-2 text-xs text-fg-muted">
                    {LETTER_REVIEWER} They find it under{" "}
                    <Link to="/approvals?kind=letter" className="text-accent-text underline underline-offset-2">
                      Approvals
                    </Link>
                    .
                    {can("users:manage") && (
                      <>
                        {" "}
                        Nobody else to ask?{" "}
                        <Link to="/admin/users" className="text-accent-text underline underline-offset-2">
                          Add a Lead or Admin
                        </Link>
                        .
                      </>
                    )}
                  </p>
                )}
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
            <div className="flex shrink-0 flex-wrap justify-end gap-2">
              {canManage && target.status !== "ready" && (
                <Button size="sm" variant="primary" loading={markReady.isPending} onClick={() => markReady.mutate()}>
                  Mark ready
                </Button>
              )}
              {canVerify && (
                <Button size="sm" variant="danger" onClick={() => setRevoking(true)}>
                  Revoke verification…
                </Button>
              )}
            </div>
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
      {canVerify && (
        <RevokeDialog
          target={target}
          open={revoking}
          pending={revoke.isPending}
          onOpenChange={setRevoking}
          onRevoke={() => revoke.mutate()}
        />
      )}
    </Panel>
  );
}

/** The confirmation of "Revoke verification…": consent is withdrawn, so the
 *  target goes back to draft and what is running on it stops. */
function RevokeDialog({
  target,
  open,
  pending,
  onOpenChange,
  onRevoke,
}: {
  target: Target;
  open: boolean;
  pending: boolean;
  onOpenChange: (open: boolean) => void;
  onRevoke: () => void;
}) {
  // The target page's own list of runs, by its key: what would stop.
  const scans = useQuery({
    queryKey: ["target", target.id, "scans", "page"],
    queryFn: () => api.getPage<ScanRow>(`/targets/${target.id}/scans`),
    enabled: open,
  });
  const items = scans.data?.items ?? [];
  const running = items.filter((s) => s.status === "running").length;
  const waiting = items.filter((s) => s.status === "approved" || s.status === "queued").length;
  const name = target.label || target.hostname;
  return (
    <Dialog open={open} onOpenChange={(o) => !pending && onOpenChange(o)}>
      <DialogContent
        title="Revoke the verification?"
        description={<span className="font-mono text-xs">{target.base_url}</span>}
        footer={
          <>
            <Button size="sm" disabled={pending} onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button size="sm" variant="danger" loading={pending} onClick={onRevoke}>
              <ShieldOff /> Revoke verification
            </Button>
          </>
        }
      >
        <div className="space-y-2 text-sm text-fg-muted">
          <p>
            <span className="font-medium text-fg">{name}</span> goes back to draft: nothing can be sent to it until its
            ownership is verified again.
          </p>
          <p className="font-medium text-fg">
            {running > 0
              ? `${running.toLocaleString()} running scan${running === 1 ? "" : "s"} stop${running === 1 ? "s" : ""} now.`
              : "A scan running on it would stop at once; none is running now."}
            {waiting > 0 &&
              ` ${waiting.toLocaleString()} approved or queued scan${waiting === 1 ? "" : "s"} will not start.`}
          </p>
        </div>
      </DialogContent>
    </Dialog>
  );
}
