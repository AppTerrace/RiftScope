import { useMutation, useQueryClient } from "@tanstack/react-query";

import { api, ApiError } from "@/lib/api";
import { REPORT_FORMAT, REPORT_KIND } from "@/lib/labels";
import { toast, type ToastAction } from "@/lib/toast";
import type { Report } from "@/lib/types";

/** The toast's offer to download what was just generated. */
export function downloadAction(r: Pick<Report, "id">): ToastAction {
  return { label: "Download", href: `/api/reports/${r.id}/download`, download: true };
}

/** The same report again, of the findings as they are now: its kind, format,
 *  language, base and targets. From the project's Reports panel and from the
 *  Reports page alike. */
export function useRegenerateReport() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (r: Report) =>
      api.post<Report>(`/projects/${r.project_id}/reports`, {
        kind: r.kind,
        format: r.format,
        lang: r.lang,
        base_report_id: r.kind === "delta" ? r.base_report_id : null,
        target_ids: r.targets.length ? r.targets.map((t) => t.id) : null,
      }),
    onSuccess: (r) => {
      // The project's list, and the Reports page's list of every project.
      void qc.invalidateQueries({ queryKey: ["reports"] });
      toast("Report generated", {
        tone: "success",
        description: `${REPORT_KIND[r.kind].label} · ${REPORT_FORMAT[r.format]}`,
        action: downloadAction(r),
      });
    },
    onError: (e) => toast("Couldn't regenerate", { tone: "error", description: (e as ApiError).message }),
  });
}
