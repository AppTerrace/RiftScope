import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { Button, Dialog, DialogClose, DialogContent, InfoTip } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { MappingDrift as Drift } from "@/lib/types";

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** "owasp_top10 2025 A05:2025" as a person reads it. */
const said = (rows: string[]) =>
  rows
    .map((row) =>
      row
        .replace(/^owasp_top10 /, "Top 10 ")
        .replace(/^owasp_api_top10 /, "API Top 10 ")
        .replace(/^owasp_llm_top10 /, "LLM Top 10 ")
        .replace(/^owasp_agentic_top10 /, "Agentic Top 10 ")
        .replace(/^owasp_aitg /, "AI Testing Guide "),
    )
    .join(", ") || "nothing";

/** A release can ship a changed mapping table. Findings keep the mapping
 *  they were filed under, so nothing moves by itself: this row appears only
 *  when this release's tables would file some findings otherwise, says how
 *  many, and lets someone who releases reports look and file them again. */
export function MappingDrift({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const drift = useQuery({
    queryKey: ["mapping-drift", projectId],
    queryFn: () => api.get<Drift>(`/projects/${projectId}/mappings/drift`),
    staleTime: 5 * 60_000,
  });
  const reissue = useMutation({
    mutationFn: () => api.post<Drift>(`/projects/${projectId}/mappings/reissue`),
    onSuccess: (done) => {
      void qc.invalidateQueries({ queryKey: ["mapping-drift", projectId] });
      void qc.invalidateQueries({ queryKey: ["findings"] });
      void qc.invalidateQueries({ queryKey: ["finding"] });
      toast("Findings filed again", {
        tone: "success",
        description: `${count(done.moved + done.never_issued, "finding", "findings")} · generate a report again to issue it under the new mappings`,
      });
    },
    onError: (e) => toast("Couldn't file the findings again", { tone: "error", description: (e as ApiError).message }),
    onSettled: () => setOpen(false),
  });
  const moved = drift.data?.moved ?? 0;
  const never = drift.data?.never_issued ?? 0;
  if (!moved && !never) return null;
  const moves = drift.data?.moves ?? [];
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-border px-3.5 py-2.5 text-sm text-fg-muted">
      <span className="inline-flex items-center gap-1.5">
        {[
          moved ? count(moved, "finding is", "findings are") + " filed otherwise by this release's tables" : "",
          never ? count(never, "finding has", "findings have") + " no mapping on record" : "",
        ]
          .filter(Boolean)
          .join(" · ")}
        <InfoTip label="About mappings and this release's tables" title="Mappings on record" align="start">
          <p className="text-xs text-fg-muted">
            A finding keeps the standard, version and item it was filed under. A release that changes a mapping
            table moves no finding and no report by itself. Filing the findings again reads them under this
            release's tables; each finding that moves gets an entry in the audit log with what it was and what it
            is now. Reports already stored stay as they are.
          </p>
        </InfoTip>
      </span>
      <Button size="sm" variant="secondary" onClick={() => setOpen(true)}>
        Review
      </Button>
      {open && (
        <Dialog open onOpenChange={(o) => !o && setOpen(false)}>
          <DialogContent
            title="File the findings again?"
            description={[
              moved ? count(moved, "finding moves", "findings move") : "",
              never ? count(never, "finding gets its first mapping on record", "findings get their first mapping on record") : "",
            ]
              .filter(Boolean)
              .join(" · ")}
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                {can("reports:release") && (
                  <Button size="sm" variant="primary" loading={reissue.isPending} onClick={() => reissue.mutate()}>
                    File again
                  </Button>
                )}
              </>
            }
          >
            {moves.length > 0 && (
              <ul className="max-h-72 space-y-2 overflow-y-auto text-sm">
                {moves.map((m) => (
                  <li key={m.id}>
                    <span className="text-fg">{m.title}</span>
                    <span className="block text-xs text-fg-muted">
                      {said(m.before)} → {said(m.after)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {moved > moves.length && (
              <p className="mt-2 text-xs text-fg-muted">The first {moves.length} are listed.</p>
            )}
            <p className="mt-3 text-sm text-fg-muted">
              Your name and the time are recorded with each finding that moves. Reports already stored are not
              changed: generate a report again to issue it under the new mappings.
              {!can("reports:release") && " Filing again takes the permission to release reports."}
            </p>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
