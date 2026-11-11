import type { ApkAnalysis } from "@/lib/types_apk";

/** "1.4.2 (87)" — the version users see and the build number behind it. */
export function versionLabel(a: Pick<ApkAnalysis, "version_name" | "version_code">): string {
  if (a.version_name && a.version_code) return `${a.version_name} (${a.version_code})`;
  return a.version_name || a.version_code || "—";
}
