import type { QueryClient } from "@tanstack/react-query";

import { ENTITLEMENTS_KEY } from "@/features/licensing/useEntitlements";
import { toast } from "@/lib/toast";
import type { ApkAnalysisDetail } from "@/lib/types_apk";

/** After an APK was analysed: refresh everything that shows it or what it
 *  found, and say what came of it. */
export function apkAnalysed(qc: QueryClient, a: ApkAnalysisDetail): void {
  qc.invalidateQueries({ queryKey: ["apk"] });
  qc.invalidateQueries({ queryKey: ["target", a.target_id] });
  qc.invalidateQueries({ queryKey: ["audit", "target", a.target_id] });
  qc.invalidateQueries({ queryKey: ["findings"] });
  // The app may be a new target of its project.
  qc.invalidateQueries({ queryKey: ["project-targets", a.project_id] });
  qc.invalidateQueries({ queryKey: ["targets"] });
  qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // active targets in use
  qc.setQueryData(["apk", a.id], a);
  const n = a.findings_total;
  toast(`Analysed ${a.app_label || a.package}`, {
    tone: a.partial_reason ? "default" : "success",
    description:
      `${n} finding${n === 1 ? "" : "s"}, ${a.findings_new} new` +
      (a.findings_reopened ? `, ${a.findings_reopened} reopened` : "") +
      (a.partial_reason ? " — some checks could not look at everything" : ""),
  });
}
