import type { ApkAnalysis } from "@/lib/types_apk";

/** "1.4.2 (87)" — the version users see and the build number behind it. */
export function versionLabel(a: Pick<ApkAnalysis, "version_name" | "version_code">): string {
  if (a.version_name && a.version_code) return `${a.version_name} (${a.version_code})`;
  return a.version_name || a.version_code || "—";
}

/** Is the deep analysis of this build (MobSF, decompiling, the AI review)
 *  still to finish? */
export function deepAnalysisActive(a: { job_status?: string } | undefined): boolean {
  return a?.job_status === "queued" || a?.job_status === "running";
}

/** How often a screen that shows a build asks again while its deep analysis runs. */
export const FOLLOW_MS = 4000;
