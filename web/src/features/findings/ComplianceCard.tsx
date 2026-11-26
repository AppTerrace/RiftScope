import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Sparkles } from "lucide-react";

import { Button, Panel, PanelBody, PanelHeader } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { ComplianceControl, Finding } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";

import { canDecide } from "./ai";
import { byFramework } from "./compliance";
import { useFindingProposals } from "./useFindingActions";

/** The compliance controls a person mapped this finding to. A mapping is never
 *  set here: the compliance agent proposes it (from the finding's
 *  classification, not its evidence) and a Lead or Admin approves it, at the
 *  top of this page or in Approvals, like every other AI proposal. */
export function ComplianceCard({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const controls: ComplianceControl[] = f.compliance ?? [];
  const canPropose = can("ai:propose");
  const proposals = useFindingProposals(f.id, canPropose);
  // One proposal at a time: asking again would only store a second one.
  const waiting = (proposals.data ?? []).some(
    (p) => p.agent === "compliance" && p.status === "pending" && p.subject_id === f.id,
  );

  const propose = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent: "compliance", subject_id: f.id }),
    onSuccess: (p) => {
      for (const key of [["ai-proposals"], ["ai-stats"]]) void qc.invalidateQueries({ queryKey: key });
      toast("Mapping proposed", {
        tone: "success",
        description: `${p.title}. ${
          canDecide(p, can) ? "Approve or reject it at the top of this page." : "It waits for a Lead or Admin."
        } The finding is unchanged until then.`,
      });
    },
    onError: (e) => toast("Couldn't propose a mapping", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Panel aria-label="Compliance">
      <PanelHeader
        title="Compliance"
        info={
          <>
            <p>
              Whether a requirement applies depends on the system&apos;s scope. This is the assessment team&apos;s
              mapping.
            </p>
            <p>The compliance agent proposes a mapping; a Lead or Admin approves it on this page or in Approvals.</p>
          </>
        }
      />
      <PanelBody className="space-y-2.5">
        {controls.length === 0 ? (
          <p className="text-sm text-fg-muted">Not mapped to a compliance control yet</p>
        ) : (
          byFramework(controls).map(([framework, items]) => (
            <div key={framework}>
              <div className="text-xs font-medium text-fg">{framework}</div>
              <ul aria-label={framework} className="mt-1 space-y-0.5">
                {items.map((c) => (
                  <li key={c.control} className="flex gap-2 text-xs">
                    <span className="w-24 shrink-0 font-mono text-fg">{c.control}</span>
                    <span className="min-w-0 text-fg-muted">{c.title || "No longer in the catalog"}</span>
                  </li>
                ))}
              </ul>
            </div>
          ))
        )}
        {canPropose &&
          (waiting ? (
            <p className="text-xs text-fg-muted">A mapping proposal waits for a decision.</p>
          ) : (
            <Button size="sm" loading={propose.isPending} onClick={() => propose.mutate()}>
              <Sparkles /> {controls.length ? "Propose again" : "Propose a mapping"}
            </Button>
          ))}
      </PanelBody>
    </Panel>
  );
}
