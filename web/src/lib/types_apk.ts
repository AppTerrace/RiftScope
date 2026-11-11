/* Types for the APK static analysis (api/app/routers/apk.py). */
import type { ScanFindingBrief } from "./types_scans";

/** One analysed build of an Android app, as a list shows it. */
export interface ApkAnalysis {
  id: string;
  project_id: string;
  target_id: string;
  /** The target the app belongs to, for the list that spans targets. */
  target_hostname: string;
  target_label: string;
  project_name: string;
  filename: string;
  size: number;
  sha256: string;
  package: string;
  app_label: string;
  version_name: string;
  version_code: string;
  min_sdk: number | null;
  target_sdk: number | null;
  /** Why the results are incomplete; "" when every check looked at everything. */
  partial_reason: string;
  findings_new: number;
  findings_total: number;
  findings_reopened: number;
  uploaded_by_name: string;
  created_at: string;
}

export interface ApkCheckCoverage {
  findings: number;
  /** False when the check could not look at everything. */
  complete: boolean;
  detail: string;
  notes: string[];
  failed?: boolean;
  /** It had nothing to check against (no CVE feed imported): not clean, not failed. */
  skipped?: boolean;
}

/** A third-party library an APK bundles, by a marker its build left. */
export interface ApkLibrary {
  name: string;
  version: string;
  /** The file that says so. */
  source: string;
}

export interface ApkCertificate {
  subject: string;
  issuer: string;
  sha256: string;
  not_before: string;
  not_after: string;
  signature_hash: string;
  key_type: string;
  key_bits: number;
  debug: boolean;
}

export interface ApkComponent {
  kind: "activity" | "service" | "receiver" | "provider";
  name: string;
  exported: boolean;
  enabled: boolean;
  permission: string;
  launcher: boolean;
  schemes: string[];
}

/** What the app is, read from the file. */
export interface ApkReport {
  flags: {
    debuggable: boolean;
    allow_backup: boolean | null;
    test_only: boolean;
    uses_cleartext_traffic: boolean | null;
  };
  network_security_config: {
    path: string;
    cleartext_base: boolean | null;
    cleartext_domains: string[];
    user_ca: boolean;
  } | null;
  permissions: string[];
  components: ApkComponent[];
  component_count: number;
  signing: { schemes: string[]; certificates: ApkCertificate[] };
  files: number;
  files_scanned: number;
  dex_files: number;
  native_abis: string[];
  /** Absent on analyses made before libraries were identified. */
  libraries?: ApkLibrary[];
  library_count?: number;
  hosts: string[];
  host_count: number;
  cleartext_hosts: string[];
}

/** What this build changed against the previous analysis of the same app. */
export interface ApkSummary {
  previous_analysis_id: string;
  previous_version_name: string;
  previous_version_code: string;
  previous_created_at: string | null;
  counts: {
    new: number;
    reopened: number;
    no_longer_observed: number;
    unchanged: number;
    not_checked: number;
  };
  new: ScanFindingBrief[];
  reopened: ScanFindingBrief[];
  no_longer_observed: ScanFindingBrief[];
}

export interface ApkAnalysisDetail extends ApkAnalysis {
  report: ApkReport;
  checks: Record<string, ApkCheckCoverage>;
  /** null for the first analysis of an app. */
  summary: ApkSummary | null;
  finding_ids: string[];
}

/** One rule of the APK analysis, as it applies now (System → Scan configuration). */
export interface ApkRule {
  id: string;
  /** The check it belongs to: apk_manifest, apk_network, … */
  check: string;
  title: string;
  cwe: string;
  owasp: string;
  enabled: boolean;
  default_cwe: string;
  default_owasp: string;
  origin: "builtin" | "overridden" | "disabled";
}
