/* Types for the static analysis of a mobile app from its file: an Android
 * APK or an iOS IPA (api/app/routers/apk.py, api/app/ipa). */
import type { ScanFindingBrief } from "./types_scans";

/** One analysed build of a mobile app, as a list shows it. */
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
  /** An APK's application id, or an IPA's bundle identifier. */
  package: string;
  /** Absent on older responses: every analysis was of an APK then. */
  platform?: "android" | "ios";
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
  /** The deep analysis after the built-in checks. Absent on older responses. */
  job_status?: "none" | "queued" | "running" | "done";
}

export type ApkStageStatus = "queued" | "running" | "done" | "failed" | "unavailable" | "skipped";

/** One stage of the deep analysis: MobSF, decompiling, the AI review. */
export interface ApkStage {
  status: ApkStageStatus;
  /** What came of it, or why it did not run. */
  detail: string;
  seconds?: number;
  info?: {
    security_score?: number | null;
    version?: string;
    proposal_id?: string;
    proposed?: number;
    [key: string]: unknown;
  };
}

export interface ApkEndpointPath {
  path: string;
  /** Empty when the app's code does not say. */
  methods: string[];
  params: string[];
  /** The files it was found in. */
  sources: string[];
}

export interface ApkEndpointHost {
  host: string;
  schemes: string[];
  /** Set when the host is one of the project's own targets. */
  target_id: string | null;
  paths: ApkEndpointPath[];
}

/** The URLs and API paths the app names, by host. */
export interface ApkEndpoints {
  hosts: ApkEndpointHost[];
  /** Paths with no host of their own: what the app's API client appends to its base URL. */
  relative: ApkEndpointPath[];
  host_count: number;
  path_count: number;
  dropped: number;
}

/** Which deep-analysis stages can run on this installation. */
export interface ApkEngines {
  stages: Record<string, { status: ApkStageStatus; detail: string }>;
  mobsf: { configured: boolean; reachable: boolean | null; detail: string };
  jadx: boolean;
  apktool: boolean;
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
  /** It reads a choice of the app (a code review): what it did not report is not fixed. */
  sampled?: boolean;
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

/** What an iOS app is, read from its IPA (`platform` "ios"). */
export interface IosReport {
  platform: "ios";
  bundle_id: string;
  executable: string;
  minimum_os: string;
  built_with_sdk: string;
  device_families: string[];
  url_schemes: string[];
  /** The Info.plist keys under which the app asks the user's permission. */
  asks_permission_for: string[];
  queried_schemes: string[];
  signing: {
    /** "none" (no profile: an App Store build), "development", "ad_hoc", "enterprise" or "app_store". */
    profile: string;
    profile_name: string;
    team: string;
    expires: string;
    devices: number;
    signed: boolean;
  };
  entitlements: string[];
  binary: {
    architectures: string[];
    position_independent: boolean;
    /** An App Store download: its code could not be read. */
    encrypted: boolean;
    libraries: string[];
  };
  frameworks: { name: string; version: string; id: string }[];
  hosts: string[];
  cleartext_hosts: string[];
  files_scanned: number;
  /** What was kept for a review to read. */
  review?: { excerpts: number; strings: number; secrets_masked: number; executable_read: boolean };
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
  stages?: Record<string, ApkStage>;
  endpoints?: ApkEndpoints;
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
  /** The apk-rules release that classifies this rule; null = built in. */
  source?: { package: string; version: string; released_at: string } | null;
}
