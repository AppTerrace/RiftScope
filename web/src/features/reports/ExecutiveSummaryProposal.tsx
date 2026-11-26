import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Sparkles } from "lucide-react";
import { Link } from "react-router-dom";

import { Button, InfoTip } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { dayTime, relativeTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { AiProposal, AiStatus } from "@/lib/types_ext";

/** The reporter agent's executive summary for the project: propose one, or
 *  see where the one proposed stands. A proposal changes nothing until a Lead
 *  or Admin approves it, in Approvals. For whoever may propose. */
export function ExecutiveSummaryProposal({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const canPropose = can("ai:propose");
  const qc = useQueryClient();
  const status = useQuery({
    queryKey: ["ai-status"],
    queryFn: () => api.get<AiStatus>("/ai"),
    enabled: canPropose,
    staleTime: 60_000,
  });
  const proposals = useQuery({
    queryKey: ["ai-proposals", "reporter", projectId],
    queryFn: () => api.get<AiProposal[]>(`/ai/proposals?agent=reporter&project_id=${projectId}&limit=5`),
    enabled: canPropose,
  });
  const propose = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent: "reporter", subject_id: projectId }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      void qc.invalidateQueries({ queryKey: ["ai-stats"] });
      toast("Executive summary proposed", {
        tone: "success",
        description: "It waits in Approvals for a Lead or Admin.",
      });
    },
    onError: (e) => toast("Couldn't propose a summary", { tone: "error", description: (e as ApiError).message }),
  });

  // Nothing to offer where the AI agents are switched off.
  if (!canPropose || status.data?.enabled === false) return null;
  const pending = proposals.data?.find((p) => p.status === "pending");

  return (
    <div
      aria-label="AI executive summary"
      role="group"
      className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-t border-border px-3.5 py-2.5"
    >
      {pending ? (
        <>
          <p className="flex min-w-0 items-center gap-1.5 text-sm text-fg-muted">
            <Sparkles className="size-3.5 shrink-0 text-fg-subtle" aria-hidden />
            <span>
              Executive summary proposed
              {pending.created_by_name && ` by ${pending.created_by_name}`},{" "}
              <time dateTime={pending.created_at} title={dayTime(pending.created_at)}>
                {relativeTime(pending.created_at).toLowerCase()}
              </time>
              {" · "}
              <span className="text-fg">waiting for a decision</span>
            </span>
          </p>
          {can("ai:approve") ? (
            <Button asChild size="sm">
              <Link to="/approvals?kind=ai">Review in Approvals</Link>
            </Button>
          ) : (
            <span className="text-xs text-fg-subtle">A Lead or Admin decides</span>
          )}
        </>
      ) : (
        <>
          <span className="flex items-center gap-1.5 text-sm text-fg-muted">
            <Sparkles className="size-3.5 shrink-0 text-fg-subtle" aria-hidden />
            Executive summary
            <InfoTip label="About the AI executive summary">
              The reporter agent drafts an executive summary from the project&apos;s finding counts by severity and
              status; it never sees evidence. Nothing changes until a Lead or Admin approves it in Approvals.
            </InfoTip>
          </span>
          <Button size="sm" loading={propose.isPending} onClick={() => propose.mutate()}>
            <Sparkles /> Propose an executive summary
          </Button>
        </>
      )}
    </div>
  );
}
