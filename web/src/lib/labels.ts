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
  queued: { label: "Queued", tone: "pending" },
  running: { label: "Running", tone: "pending" },
  completed: { label: "Completed", tone: "accent" },
  failed: { label: "Failed", tone: "danger" },
  blocked: { label: "Blocked by gate", tone: "danger" },
};

export const SCAN_INTENSITY: Record<ScanIntensity, { label: string; hint: string }> = {
  passive: { label: "Passive", hint: "Header inspection only — a handful of requests" },
  safe: { label: "Safe", hint: "Baseline checks, low request volume (default)" },
  thorough: { label: "Thorough", hint: "All baseline checks, higher request rate" },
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
