import { useMutation, useQueryClient } from "@tanstack/react-query";

import { api, ApiError } from "@/lib/api";
import { REPORT_FORMAT, REPORT_KIND } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Report } from "@/lib/types";

/** What a report is called in a list. The letter is a closure letter only
 *  when no finding was open; otherwise the document is headed a status
 *  letter, and so is its row. */
export function reportLabel(r: Pick<Report, "kind" | "title">): string {
  if (r.kind === "closure" && /status/i.test(r.title)) return "Status letter";
  return REPORT_KIND[r.kind].label;
}

/** "Technical report · PDF · v2": which file a message is about. */
export function reportFile(r: Pick<Report, "kind" | "title" | "format" | "version">): string {
  return `${reportLabel(r)} · ${REPORT_FORMAT[r.format]}${r.version > 1 ? ` · v${r.version}` : ""}`;
}

/** Releases a report: from then on a client viewer can read it. */
export function useReleaseReport() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (r: Report) => api.post<Report>(`/reports/${r.id}/release`),
    onSuccess: (r) => {
      // The project's list, and the Reports page's list of every project.
      void qc.invalidateQueries({ queryKey: ["reports"] });
      toast("Report released", { tone: "success", description: reportFile(r) });
    },
    onError: (e) => toast("Couldn't release", { tone: "error", description: (e as ApiError).message }),
  });
}
