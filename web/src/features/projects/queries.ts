/* The project page's reads, each under one key: the page counts its tabs
   from them, and the tabs and panels that list the same read the same cache. */
import type { QueryClient } from "@tanstack/react-query";

import { api } from "@/lib/api";
import type { Authorization, FindingRow, Report, ScanRow } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";

/** The project's targets, oldest first, each with its state, open findings and last run. */
export function projectTargetsQuery(projectId: string) {
  return {
    queryKey: ["project-targets", projectId],
    queryFn: () => api.get<TargetSummary[]>(`/projects/${projectId}/targets`),
  };
}

/** The project's scans, newest first (the newest page, with the server's total). */
export function projectScansQuery(projectId: string) {
  return {
    queryKey: ["project", projectId, "scans"],
    queryFn: () => api.getPage<ScanRow>(`/projects/${projectId}/scans`),
  };
}

/** Every finding of the project. */
export function projectFindingsQuery(projectId: string) {
  return {
    queryKey: ["project", projectId, "findings"],
    queryFn: () => api.get<FindingRow[]>(`/projects/${projectId}/findings`),
  };
}

/** The project's reports, newest first: the key the Reports panel reads. */
export function projectReportsQuery(projectId: string) {
  return {
    queryKey: ["reports", projectId],
    queryFn: () => api.get<Report[]>(`/projects/${projectId}/reports`),
  };
}

/** Every version of the project's authorization record, newest first.
 *  Under the project's key, so a change to the project reads it again. */
export function projectAuthorizationsQuery(projectId: string) {
  return {
    queryKey: ["project", projectId, "authorizations"],
    queryFn: () => api.get<Authorization[]>(`/projects/${projectId}/authorizations`),
  };
}

/** Whether a target can be acted on depends on its project (active, RoE on
 *  file, its window), so a change to the project refreshes its targets too:
 *  the lists on this page, the Targets page, and any open target page. */
export function invalidateProject(qc: QueryClient, id: string) {
  void qc.invalidateQueries({ queryKey: ["project", id] });
  void qc.invalidateQueries({ queryKey: ["projects"] });
  void qc.invalidateQueries({ queryKey: ["project-targets", id] });
  void qc.invalidateQueries({ queryKey: ["targets"] });
  void qc.invalidateQueries({ queryKey: ["target"] });
}
