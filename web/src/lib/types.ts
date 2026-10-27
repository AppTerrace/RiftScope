export type Role = "Admin" | "Lead" | "Tester" | "Developer" | "ClientViewer";

export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
  is_active: boolean;
  has_password: boolean;
  sso_linked: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface Me extends User {
  permissions: string[];
}

export interface AuthConfig {
  password_login_enabled: boolean;
  oidc_enabled: boolean;
  oidc_provider_name: string;
}

export interface RoleInfo {
  role: Role;
  permissions: string[];
}

// ── Phase 1 ──────────────────────────────────────────────────────────────

export type Criticality = "low" | "medium" | "high" | "critical";
export type EngagementStatus = "draft" | "active" | "closed";
export type TargetType = "web_app" | "api" | "host";
export type TargetStatus = "draft" | "ready" | "retired";
export type VerificationStatus =
  | "unverified"
  | "pending"
  | "pending_review"
  | "verified"
  | "revoked";
export type VerificationMethod = "dns_txt" | "well_known" | "signed_letter";

export interface Organization {
  id: string;
  name: string;
  notes: string;
  created_at: string;
}

export interface DocumentMeta {
  id: string;
  kind: "roe" | "authorization_letter";
  filename: string;
  content_type: string;
  size: number;
  sha256: string;
  uploaded_at: string;
}

export interface Engagement {
  id: string;
  organization_id: string;
  organization_name: string;
  name: string;
  description: string;
  status: EngagementStatus;
  criticality: Criticality;
  window_start: string;
  window_end: string;
  roe_document: DocumentMeta | null;
  roe_signed_by: string;
  roe_signed_on: string | null;
  window_open: boolean;
  created_at: string;
}

export interface Target {
  id: string;
  engagement_id: string;
  type: TargetType;
  label: string;
  base_url: string;
  hostname: string;
  status: TargetStatus;
  verification_status: VerificationStatus;
  verification_method: VerificationMethod | null;
  verified_at: string | null;
  created_at: string;
}

export interface VerificationInstructions {
  method: VerificationMethod;
  token: string;
  dns_record_name: string | null;
  dns_record_value: string | null;
  well_known_url: string | null;
  well_known_body: string | null;
}

export interface VerificationAttempt {
  id: string;
  method: VerificationMethod;
  outcome: string;
  detail: string;
  created_at: string;
}

export interface GateDecision {
  actionable: boolean;
  reasons: string[];
}

export interface AuditEntry {
  id: number;
  created_at: string;
  actor_email: string;
  action: string;
  entity_type: string;
  entity_id: string;
  engagement_id: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
  hash: string;
}

export interface AuditVerification {
  ok: boolean;
  entries: number;
  first_bad_id: number | null;
}
