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
