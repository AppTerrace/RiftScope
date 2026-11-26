import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Sparkles } from "lucide-react";
import { useState } from "react";

import { Button, Dialog, DialogClose, DialogContent, Field, InfoTip } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { UNRESOLVED_STATUSES } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Finding } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { AGENT_NAME, canDecide, isFindingAgent, proposalLine, type FindingAgent } from "./ai";
import { TextArea } from "./fields";
import { invalidateFindings, useFindingProposals } from "./useFindingActions";

/** AI on a finding: what an agent proposes about it and waits for a decision
 *  (Approve and Reject for those who decide), and the buttons that ask the
 *  triage and remediation agents for a proposal. Nothing an agent proposes
 *  changes the finding until a person approves it. */
export function FindingAiStrip({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canPropose = can("ai:propose");
  const proposals = useFindingProposals(f.id, canPropose);
  // About this finding, whatever an older server does with the filter.
  const pending = (proposals.data ?? []).filter(
    (p) => p.status === "pending" && p.subject_id === f.id && isFindingAgent(p.agent),
  );
  const waiting = new Set(pending.map((p) => p.agent));
  const open = UNRESOLVED_STATUSES.includes(f.status);

  const propose = useMutation({
    mutationFn: (agent: FindingAgent) => api.post<AiProposal>("/ai/proposals", { agent, subject_id: f.id }),
    onSuccess: (p) => {
      void qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      void qc.invalidateQueries({ queryKey: ["ai-stats"] });
      toast(`${AGENT_NAME[p.agent as FindingAgent] ?? "The agent"} proposed`, {
        tone: "success",
        description: canDecide(p, can)
          ? "Approve or reject it on this page. The finding is unchanged until then."
          : "It waits for a Lead or Admin. The finding is unchanged until then.",
      });
    },
    onError: (e) => toast("Couldn't ask the agent", { tone: "error", description: (e as ApiError).message }),
  });

  if (!canPropose) return null;
  // A rating proposal for a rating a person confirmed would be refused.
  const offerTriage = open && !f.severity_confirmed && !waiting.has("triage");
  // The remediation agent works from the weakness class.
  const offerFix = open && !!f.cwe && !waiting.has("remediation");
  if (pending.length === 0 && !offerTriage && !offerFix) return null;

  return (
    <section aria-label="AI agents" className="space-y-2 pb-4">
      {pending.map((p) => (
        <ProposalLine key={p.id} proposal={p} finding={f} />
      ))}
      {(offerTriage || offerFix) && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs text-fg-muted">
          <Sparkles className="size-3.5 text-fg-subtle" aria-hidden />
          <span>AI agents</span>
          <InfoTip label="About AI agents">
            An agent reads the finding (secrets redacted) and proposes. Nothing changes until a Lead or Admin approves
            the proposal.
          </InfoTip>
          {offerTriage && (
            <Button
              size="sm"
              variant="ghost"
              loading={propose.isPending && propose.variables === "triage"}
              disabled={propose.isPending}
              onClick={() => propose.mutate("triage")}
            >
              Propose triage
            </Button>
          )}
          {offerFix && (
            <Button
              size="sm"
              variant="ghost"
              loading={propose.isPending && propose.variables === "remediation"}
              disabled={propose.isPending}
              onClick={() => propose.mutate("remediation")}
            >
              Propose fix guidance
            </Button>
          )}
        </div>
      )}
    </section>
  );
}

/** One proposal waiting: the agent, what it proposes, who asked and when,
 *  and the decision, or who it waits for. */
function ProposalLine({ proposal: p, finding: f }: { proposal: AiProposal; finding: Finding }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [details, setDetails] = useState(false);
  const [rejecting, setRejecting] = useState(false);
  const decider = canDecide(p, can);
  const agent = AGENT_NAME[p.agent as FindingAgent];
  const done = () => {
    void qc.invalidateQueries({ queryKey: ["ai-proposals"] });
    void qc.invalidateQueries({ queryKey: ["remediation", f.id] });
    invalidateFindings(qc, f.id);
  };
  const approve = useMutation({
    mutationFn: () => api.post<AiProposal>(`/ai/proposals/${p.id}/approve`),
    onSuccess: () => {
      done();
      toast("Approved", { tone: "success", description: `${agent}: ${proposalLine(p, f)}` });
    },
    onError: (e) => toast("Not approved", { tone: "error", description: (e as ApiError).message }),
  });
  const detailsId = `proposal-${p.id}`;

  return (
    <div
      aria-label={`${agent} proposal`}
      role="group"
      className="rounded-[var(--radius-md)] border border-accent-line/50 bg-accent-weak/60 px-3 py-2 text-sm"
    >
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
        <Sparkles className="size-3.5 shrink-0 text-accent-text" aria-hidden />
        <span className="line-clamp-2 min-w-0 flex-1">
          <span className="font-medium text-fg">{agent} proposes:</span> <span className="text-fg">{proposalLine(p, f)}</span>
          <span className="text-xs text-fg-muted">
            {" "}
            · asked by {p.created_by_name || "someone"} {relativeTime(p.created_at).toLowerCase()}
            {!decider && " · waiting for a Lead or Admin"}
          </span>
        </span>
        <span className="flex shrink-0 items-center gap-1.5">
          <Button size="sm" variant="ghost" aria-expanded={details} aria-controls={detailsId} onClick={() => setDetails((d) => !d)}>
            Details
          </Button>
          {decider && (
            <>
              <Button size="sm" disabled={approve.isPending} onClick={() => setRejecting(true)}>
                Reject…
              </Button>
              <Button size="sm" variant="primary" loading={approve.isPending} onClick={() => approve.mutate()}>
                Approve
              </Button>
            </>
          )}
        </span>
      </div>
      {details && (
        <div id={detailsId} className="mt-2 space-y-1 border-t border-accent-line/40 pt-2 text-xs text-fg-muted">
          {p.summary && <p className="text-fg">{p.summary}</p>}
          {p.rationale && <p>{p.rationale}</p>}
          {!p.summary && !p.rationale && <p>{p.title}</p>}
        </div>
      )}
      {rejecting && <RejectDialog proposal={p} agent={agent} onClose={() => setRejecting(false)} onDone={done} />}
    </div>
  );
}

function RejectDialog({
  proposal: p,
  agent,
  onClose,
  onDone,
}: {
  proposal: AiProposal;
  agent: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const [note, setNote] = useState("");
  const reject = useMutation({
    mutationFn: () => api.post<AiProposal>(`/ai/proposals/${p.id}/reject`, { note: note.trim() }),
    onSuccess: () => {
      onDone();
      toast("Rejected", { tone: "success", description: `${agent}: ${p.title}` });
      onClose();
    },
    onError: (e) => toast("Not rejected", { tone: "error", description: (e as ApiError).message }),
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title="Reject the proposal"
        description={`${agent}: ${p.title}`}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => reject.mutate()}>
              Reject
            </Button>
          </>
        }
      >
        <Field id="reject-why" label="Why?" hint="Optional · the agent's asker reads it">
          <TextArea id="reject-why" maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
      </DialogContent>
    </Dialog>
  );
}
