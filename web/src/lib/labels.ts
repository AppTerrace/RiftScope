import type {
  Criticality,
  EngagementStatus,
  TargetStatus,
  TargetType,
  VerificationMethod,
  VerificationStatus,
} from "./types";

export const CRITICALITY: Record<Criticality, { label: string; severity: Criticality }> = {
  low: { label: "Low", severity: "low" },
  medium: { label: "Medium", severity: "medium" },
  high: { label: "High", severity: "high" },
  critical: { label: "Critical", severity: "critical" },
};

export const ENGAGEMENT_STATUS: Record<
  EngagementStatus,
  { label: string; tone: "accent" | "neutral" | "pending" }
> = {
  draft: { label: "Draft", tone: "pending" },
  active: { label: "Active", tone: "accent" },
  closed: { label: "Closed", tone: "neutral" },
};

export const TARGET_STATUS: Record<TargetStatus, string> = {
  draft: "Draft",
  ready: "Ready",
  retired: "Retired",
};

export const TARGET_TYPE: Record<TargetType, string> = {
  web_app: "Web app",
  api: "API",
  host: "Host",
};

export const VERIFICATION_STATUS: Record<
  VerificationStatus,
  { label: string; tone: "accent" | "neutral" | "danger" | "pending" }
> = {
  unverified: { label: "Unverified", tone: "pending" },
  pending: { label: "Check failed", tone: "danger" },
  pending_review: { label: "Awaiting review", tone: "pending" },
  verified: { label: "Verified", tone: "accent" },
  revoked: { label: "Revoked", tone: "danger" },
};

export const VERIFICATION_METHOD: Record<VerificationMethod, string> = {
  dns_txt: "DNS TXT",
  well_known: "Well-known file",
  signed_letter: "Signed letter",
};

export function auditActionLabel(action: string): string {
  return action
    .replace(/[._]/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .replace("Roe", "RoE")
    .replace("Dns", "DNS");
}


// ── Phase 2 ──────────────────────────────────────────────────────────────

import type {
  Confidence,
  FindingStatus,
  ScanEngine,
  ScanIntensity,
  ScanStatus,
  Severity,
  TestClass,
} from "./types";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SCAN_STATUS: Record<ScanStatus, { label: string; tone: "accent" | "neutral" | "danger" | "pending" }> = {
  awaiting_approval: { label: "Awaiting approval", tone: "pending" },
  approved: { label: "Approved", tone: "accent" },
  running: { label: "Running", tone: "pending" },
  awaiting_triage: { label: "Awaiting triage", tone: "pending" },
  completed: { label: "Completed", tone: "accent" },
  rejected: { label: "Rejected", tone: "neutral" },
  cancelled: { label: "Cancelled", tone: "neutral" },
  killed: { label: "Killed", tone: "danger" },
  failed: { label: "Failed", tone: "danger" },
  blocked: { label: "Blocked by gate", tone: "danger" },
  queued: { label: "Queued", tone: "pending" },
};

export const SCAN_PROFILE: Record<import("./types").ScanProfile, { label: string; hint: string }> = {
  quick: { label: "Quick", hint: "Report High/Critical findings only" },
  full: { label: "Full", hint: "Report findings at every severity" },
  focus: { label: "Focus", hint: "Scope to approved spec functions" },
};

export const SCAN_INTENSITY: Record<ScanIntensity, { label: string; hint: string }> = {
  passive: { label: "Passive", hint: "Header reads only — a handful of requests" },
  active: { label: "Active", hint: "Adds error and reflection probes (default)" },
  thorough: { label: "Thorough", hint: "Adds directory enumeration, higher rate" },
  safe: { label: "Active", hint: "Adds error and reflection probes" },
};

export const CONFIDENCE: Record<Confidence, string> = { low: "Low", medium: "Medium", high: "High" };

export const FINDING_STATUS: Record<
  FindingStatus,
  { label: string; tone: "accent" | "neutral" | "danger" | "pending" }
> = {
  open: { label: "Open", tone: "pending" },
  confirmed: { label: "Confirmed", tone: "danger" },
  false_positive: { label: "False positive", tone: "neutral" },
  remediated: { label: "Remediated", tone: "accent" },
  risk_accepted: { label: "Risk accepted", tone: "neutral" },
};

export const ENGINE_LABEL: Record<ScanEngine, string> = {
  baseline: "Baseline",
  nuclei: "Nuclei",
  zap: "ZAP",
};

export const TEST_CLASS: Record<TestClass, { label: string; hint: string; engine?: boolean }> = {
  security_headers: { label: "Security headers", hint: "HSTS, CSP, X-Content-Type-Options, …" },
  banner_disclosure: { label: "Version disclosure", hint: "Server / X-Powered-By banners" },
  verbose_errors: { label: "Verbose errors", hint: "Stack traces on error paths" },
  directory_listing: { label: "Directory listing", hint: "Auto-indexed directories" },
  input_reflection: { label: "Input reflection", hint: "Unescaped reflection — flag only" },
  nuclei: { label: "Nuclei", hint: "External engine (non-destructive templates)", engine: true },
  zap: { label: "ZAP baseline", hint: "External engine (passive scan)", engine: true },
};


// ── Phase 4 ──────────────────────────────────────────────────────────────

import type { CatalogFunctionStatus, DataSensitivity, SpecFormat } from "./types";

// Data sensitivity is NOT severity — keep it to neutral chrome, never severity color.
export const DATA_SENSITIVITY: Record<DataSensitivity, { label: string; hint: string; dots: number }> = {
  public: { label: "Public", hint: "No sensitive data", dots: 1 },
  internal: { label: "Internal", hint: "Internal-only data", dots: 2 },
  confidential: { label: "Confidential", hint: "PII / user data", dots: 3 },
  restricted: { label: "Restricted", hint: "Credentials, payment, secrets", dots: 4 },
};

export const CATALOG_STATUS: Record<
  CatalogFunctionStatus,
  { label: string; tone: "accent" | "neutral" | "pending" }
> = {
  pending: { label: "Pending", tone: "pending" },
  approved: { label: "Approved", tone: "accent" },
  excluded: { label: "Excluded", tone: "neutral" },
};

export const SPEC_FORMAT: Record<SpecFormat, string> = {
  markdown: "Markdown",
  openapi: "OpenAPI",
  postman: "Postman",
  docx: "DOCX",
  pdf: "PDF",
};
