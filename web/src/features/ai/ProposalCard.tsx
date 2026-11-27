/* A proposal on the AI agents page: one waiting for a decision, as a card
   that says what it is about, what approving would change and what it does,
   with the whole of what it applies; one decided, as a line that says who
   decided, what changed or why not, and opens to the same detail. */
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Bot, Check, ChevronDown, CircleCheck, CircleMinus, CircleX, LibraryBig, X } from "lucide-react";
import { useId, useState } from "react";
import { Link } from "react-router-dom";

import { Badge, Button, Dialog, DialogClose, DialogContent, Field, InfoTip, inputClass } from "@/components/ui";
import { stamp, waited } from "@/features/admin/when";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { toast } from "@/lib/toast";
import type { AiProposal, NamedProposal } from "@/lib/types_ext";

import { AGENT_ICON } from "./agentIcons";
import { ProposalDetails, ProposedValue } from "./ProposalDetails";
import { change, consequence, decision, NO_CHANGE_NOTE, proposes, subjectLink, type Change } from "./proposals";

/** Approve, reject or dismiss, and what the toast says it came to. */
function useDecide(p: NamedProposal) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (v: { action: "approve" | "reject"; note?: string }) =>
      api.post<AiProposal>(`/ai/proposals/${p.id}/${v.action}`, v.action === "reject" ? { note: v.note ?? "" } : undefined),
    onSuccess: (updated, v) => {
      qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      // The applied change may touch findings/scans/resolutions — refresh broadly.
      for (const key of [["findings"], ["scans"], ["resolutions"], ["ai-status"], ["ai-stats"], ["pentests"]]) {
        qc.invalidateQueries({ queryKey: key });
      }
      const name = p.subject_name || p.title;
      if (v.note === NO_CHANGE_NOTE) {
        toast("Dismissed", { description: `${name}: nothing would have changed.` });
      } else if (updated.status === "rejected") {
        toast("Rejected", { description: `${name} stays as it is.` });
      } else {
        toast("Approved", { tone: "success", description: updated.apply_ref ? `${name}: ${updated.apply_ref}` : name });
      }
    },
    onError: (e) => toast("Couldn't record the decision", { tone: "error", description: (e as ApiError).message }),
  });
}

/** The subject, linked where it has a page. */
function SubjectName({ proposal: p }: { proposal: NamedProposal }) {
  const about = subjectLink(p);
  return about.to ? (
    <Link to={about.to} className="hover:underline">
      {about.name}
    </Link>
  ) : (
    <>{about.name}</>
  );
}

/** "finding · Shipment tracking · Shipment Tracking & Partner API": what the
 *  subject is, the target it belongs to and the project. */
function whereItIs(p: NamedProposal): string {
  const { context } = subjectLink(p);
  const project = p.project_name ?? "";
  const named = !project || p.subject_type === "project" || context.includes(project) || p.subject_name === project;
  return named ? context : `${context} · ${project}`;
}

/** What approving would change, in a line: the thing, now → proposed. */
function ChangeLine({ change: c }: { change: Change }) {
  return (
    <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2">
      <span className="label-mono shrink-0">{c.what}</span>{" "}
      {c.same ? (
        <span className="min-w-0 text-sm text-fg-muted [overflow-wrap:anywhere]">No change: {c.to}</span>
      ) : (
        <span className="min-w-0 text-sm [overflow-wrap:anywhere]">
          {c.from !== null && <span className="text-fg-muted">{c.from} → </span>}
          <span className="font-medium text-fg">{c.to}</span>
        </span>
      )}
    </p>
  );
}

/** A proposal that waits for a decision. It starts open: approving applies
 *  what it proposes, so all of that is on screen above Approve. */
export function WaitingCard({
  proposal: p,
  agent,
  canApprove,
}: {
  proposal: NamedProposal;
  agent: string;
  canApprove: boolean;
}) {
  const id = useId();
  const [open, setOpen] = useState(true);
  const decide = useDecide(p);
  const Icon = AGENT_ICON[p.agent] ?? Bot;
  const then = consequence(p);
  const ago = waited(p.created_at);
  const c = change(p);
  // A change this cannot read is named by the proposal's title: under a heading that already says it, it would only repeat it.
  const repeats = !c.same && c.from === null && c.to === subjectLink(p).name;

  return (
    <article aria-labelledby={id} className="rounded-[var(--radius-lg)] border border-border bg-surface">
      <div className="space-y-3 px-4 pt-3.5 pb-4">
        <header className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1.5">
          <div className="min-w-0 space-y-1">
            <p className="label-mono flex items-center gap-1.5">
              <Icon aria-hidden className="size-3.5 text-accent-text" />
              {agent}
            </p>
            <h2 id={id} className="text-base/6 font-semibold text-fg [overflow-wrap:anywhere]">
              <SubjectName proposal={p} />
            </h2>
            <p className="text-xs text-fg-muted [overflow-wrap:anywhere]">{whereItIs(p)}</p>
          </div>
          <p className="text-xs text-fg-muted">
            Asked by {p.created_by_name}{" "}
            <time dateTime={p.created_at} title={stamp(p.created_at)} className="tabular-nums">
              {ago === "just now" ? ago : `${ago} ago`}
            </time>
          </p>
        </header>
        {!repeats && <ChangeLine change={c} />}
        {open && <ProposalDetails proposal={p} asked={false} />}
      </div>
      <footer className="flex flex-wrap items-center justify-end gap-2 rounded-b-[var(--radius-lg)] border-t border-border bg-bg-subtle px-4 py-2.5">
        <p className="mr-auto flex min-w-0 basis-full items-center gap-1.5 text-xs text-fg-muted sm:flex-1 sm:basis-auto">
          <span className="min-w-0">{p.no_change ? "Approving would change nothing." : then.text}</span>
          {then.tip && !p.no_change && <InfoTip label="About approving">{then.tip}</InfoTip>}
        </p>
        <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
          {open ? "Hide details" : "Show details"}
          <ChevronDown aria-hidden className={cn("transition-transform", open && "rotate-180")} />
        </Button>
        {canApprove &&
          (p.no_change ? (
            <Button size="sm" loading={decide.isPending} onClick={() => decide.mutate({ action: "reject", note: NO_CHANGE_NOTE })}>
              Dismiss
            </Button>
          ) : (
            <>
              <RejectButton
                title={p.subject_name || p.title}
                loading={decide.isPending && decide.variables?.action === "reject"}
                onReject={(note) => decide.mutate({ action: "reject", note })}
              />
              {!then.nothing && (
                <Button
                  size="sm"
                  variant="primary"
                  loading={decide.isPending && decide.variables?.action === "approve"}
                  onClick={() => decide.mutate({ action: "approve" })}
                >
                  <Check /> Approve
                </Button>
              )}
            </>
          ))}
      </footer>
    </article>
  );
}

/** A decided proposal, in a line: what it was about, what it changed or why
 *  it was rejected, who decided and when. It opens to what it proposed. */
export function DecidedRow({ proposal: p, agent }: { proposal: NamedProposal; agent: string }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const d = decision(p);
  const rejected = p.status === "rejected";
  const Icon = AGENT_ICON[p.agent] ?? Bot;
  const Mark = d.dismissed ? CircleMinus : rejected ? CircleX : CircleCheck;

  return (
    <article aria-labelledby={id} className="px-4 py-3">
      <div className="flex items-start gap-3">
        <Mark
          aria-hidden
          className={cn(
            "mt-0.5 size-4 shrink-0",
            d.dismissed ? "text-fg-subtle" : rejected ? "text-danger" : "text-accent-text",
          )}
        />
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
            <h2 id={id} className="text-sm font-medium text-fg [overflow-wrap:anywhere]">
              <SubjectName proposal={p} />
            </h2>
            <span className="text-xs text-fg-subtle [overflow-wrap:anywhere]">{whereItIs(p)}</span>
          </div>
          <p className="text-sm text-fg-muted [overflow-wrap:anywhere]">{proposes(p)}</p>
          {d.reason && <p className="text-sm text-fg [overflow-wrap:anywhere]">{d.reason}</p>}
          <p className="flex flex-wrap items-center gap-x-1.5 pt-0.5 text-xs text-fg-subtle">
            <Icon aria-hidden className="size-3" />
            <span>{agent}</span>
            <span aria-hidden>·</span>
            <span className={cn(rejected && !d.dismissed && "text-danger")}>{d.who}</span>
            {p.reviewed_at && (
              <>
                <span aria-hidden>·</span>
                <time dateTime={p.reviewed_at} className="tabular-nums">
                  {stamp(p.reviewed_at)}
                </time>
              </>
            )}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          <PromoteToLibrary proposal={p} />
          <Button
            size="icon-sm"
            variant="ghost"
            aria-expanded={open}
            aria-label={open ? "Hide details" : "Show details"}
            onClick={() => setOpen((o) => !o)}
          >
            <ChevronDown aria-hidden className={cn("transition-transform", open && "rotate-180")} />
          </Button>
        </div>
      </div>
      {open && (
        <div className="mt-3 sm:pl-7">
          <ProposalDetails proposal={p} decided={false} />
        </div>
      )}
    </article>
  );
}

/** Reasons a reviewer can pick in one click; the note stays free text. */
const REJECT_REASONS = [
  "Not supported by the evidence",
  "The rating is wrong",
  "Already handled another way",
  "Does not apply to this target",
];

/** Rejecting asks why, once. The reason is optional, is kept on the proposal
 *  and goes into the oversight record: what people decline, and why, is how
 *  the agents' prompts and rules get better. */
function RejectButton({ title, loading, onReject }: { title: string; loading: boolean; onReject: (note: string) => void }) {
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) setNote("");
      }}
    >
      <Button size="sm" variant="danger" loading={loading} onClick={() => setOpen(true)}>
        <X /> Reject
      </Button>
      <DialogContent
        title="Reject this proposal"
        description={`“${title}” will change nothing. A reason is optional; it is kept with the decision.`}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="danger"
              onClick={() => {
                onReject(note.trim());
                setOpen(false);
                setNote("");
              }}
            >
              Reject proposal
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div role="group" aria-label="Common reasons" className="flex flex-wrap gap-1.5">
            {REJECT_REASONS.map((r) => (
              <Button key={r} size="sm" aria-pressed={note === r} onClick={() => setNote(note === r ? "" : r)}>
                {r}
              </Button>
            ))}
          </div>
          <Field id="ai-reject-note" label="Reason">
            <textarea
              id="ai-reject-note"
              rows={3}
              maxLength={2000}
              className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5")}
              placeholder="What was wrong with it"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** Approving a remediation proposal records the fix on that one finding. Filing
 *  the same guidance in the shared resolution library — which every project
 *  reads — is this separate, deliberate step, for whoever manages the system. */
function PromoteToLibrary({ proposal: p }: { proposal: AiProposal }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  // Set when the library already has an entry: the server's description of it.
  const [existing, setExisting] = useState<string | null>(null);

  const promote = useMutation({
    mutationFn: (replace: boolean) => api.post<AiProposal>(`/ai/proposals/${p.id}/promote`, { replace }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      qc.invalidateQueries({ queryKey: ["resolutions"] });
      setOpen(false);
      setExisting(null);
      toast("Added to the resolution library", {
        tone: "success",
        description: "Every project will now see this guidance for the weakness.",
      });
    },
    onError: (e) => {
      const err = e as ApiError;
      const detail = err.detail as { code?: unknown } | null | undefined;
      if (err.status === 409 && detail && typeof detail === "object" && detail.code === "guide_exists") {
        setExisting(err.message);
      }
    },
  });

  if (p.agent !== "remediation" || p.status !== "applied") return null;
  if (p.apply_ref.includes("resolution:"))
    return (
      <Badge tone="outline" mono>
        <LibraryBig /> in library
      </Badge>
    );
  if (!can("system:manage")) return null;

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) {
          setExisting(null);
          promote.reset();
        }
      }}
    >
      <Button size="sm" onClick={() => setOpen(true)}>
        <LibraryBig /> Promote to library
      </Button>
      <DialogContent
        title="Promote to the resolution library"
        description="Files this approved guidance as the library entry for the finding's weakness (CWE) on its target's technology stack. The library is shared: every project's findings and reports read it."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            {existing ? (
              <Button size="sm" variant="danger" loading={promote.isPending} onClick={() => promote.mutate(true)}>
                Replace existing entry
              </Button>
            ) : (
              <Button size="sm" variant="primary" loading={promote.isPending} onClick={() => promote.mutate(false)}>
                Promote
              </Button>
            )}
          </>
        }
      >
        <div className="space-y-3">
          <dl className="space-y-1.5">
            {(["summary", "short_term", "permanent_fix"] as const).map((k) => (
              <div key={k} className="min-w-0">
                <dt className="label-mono">{k.replace(/_/g, " ")}</dt>
                <dd className="text-sm text-fg">
                  <ProposedValue value={p.proposed[k]} />
                </dd>
              </div>
            ))}
          </dl>
          {existing ? (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {existing}. Replacing it is recorded in the audit log together with the text it replaces.
            </p>
          ) : (
            promote.isError && (
              <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
                {(promote.error as ApiError).message}
              </p>
            )
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
