// Types for the platform features: API tokens, notifications, scan
// configuration history, false-positive rules and issue-tracker sync.

export type ApiTokenStatus = "active" | "expired" | "revoked";

export interface ApiToken {
  id: string;
  name: string;
  /** The first characters of the token — enough to tell tokens apart. */
  prefix: string;
  read_only: boolean;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  status: ApiTokenStatus;
  user_id: string;
  user_email: string;
  user_name: string;
}

/** Returned once, by the create call only. */
export interface ApiTokenCreated extends ApiToken {
  token: string;
}

// ── Scan configuration history ───────────────────────────────────────────

export interface ScanConfigVersion {
  id: number;
  created_at: string;
  actor_email: string;
  actor_name: string;
  action: string;
  action_label: string;
  /** What changed relative to the version before it. */
  summary: string[];
  details: Record<string, unknown>;
  /** The newest version: the configuration in force. */
  current: boolean;
}

export interface ScanConfigRevertPreview {
  id: number;
  changes: string[];
  identical: boolean;
}

// ── Notifications ────────────────────────────────────────────────────────

export type NotificationChannelKind = "webhook" | "email";
export type NotificationDeliveryStatus = "pending" | "delivered" | "failed";

export interface NotificationChannel {
  id: string;
  name: string;
  kind: NotificationChannelKind;
  url: string;
  recipients: string[];
  /** A signing secret is set. The secret itself is never returned. */
  has_secret: boolean;
  events: string[];
  enabled: boolean;
  /** False for an email channel while no SMTP relay is configured. */
  configured: boolean;
  created_at: string;
  updated_at: string;
}

export interface NotificationDelivery {
  id: string;
  channel_id: string;
  channel_name: string;
  channel_kind: NotificationChannelKind;
  event: string;
  status: NotificationDeliveryStatus;
  attempts: number;
  max_attempts: number;
  response_status: number | null;
  last_error: string;
  created_at: string;
  last_attempt_at: string | null;
  next_attempt_at: string | null;
  delivered_at: string | null;
}

export interface NotificationMeta {
  events: { id: string; label: string }[];
  smtp_configured: boolean;
  smtp_from: string;
  allow_http: boolean;
  allow_private: boolean;
  max_attempts: number;
}
