import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Sparkles } from "lucide-react";
import { Link } from "react-router-dom";

import { Button, Panel, PanelBody, PanelHeader } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { ComplianceControl, Finding } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";

import { byFramework } from "./compliance";

/** The compliance controls a person mapped this finding to. A mapping is never
 *  set here: it is proposed (from the finding's classification, not its
 *  evidence) and approved in the AI Console, like every other AI suggestion. */
export function ComplianceCard({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const controls: ComplianceControl[] = f.compliance ?? [];

  const propose = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent: "compliance", subject_id: f.id }),
    onSuccess: (p) => {
      for (const key of [["ai-proposals"], ["ai-stats"]]) qc.invalidateQueries({ queryKey: key });
      toast("Mapping proposed", {
        tone: "success",
        description: `${p.title}. It waits in the AI Console for a decision; the finding is unchanged until then.`,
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
            <p>
              A mapping is proposed here and approved in the{" "}
              <Link to="/system/ai" className="text-fg underline underline-offset-2">
                AI Console
              </Link>
              .
            </p>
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
        {can("ai:propose") && (
          <Button size="sm" loading={propose.isPending} onClick={() => propose.mutate()}>
            <Sparkles /> {controls.length ? "Propose again" : "Propose a mapping"}
          </Button>
        )}
      </PanelBody>
    </Panel>
  );
}
