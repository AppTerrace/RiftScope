// Types for the platform features: API tokens, notifications, scan
// configuration history, false-positive rules and issue-tracker sync.

import type { Finding, Severity } from "./types";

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

// ── Sessions ─────────────────────────────────────────────────────────────

/** Where an account is signed in: one open session. */
export interface SessionRow {
  id: string;
  /** How it began: "password", "sso", "saml", or "confirmed" (a new session
   *  after confirming who is signed in, or changing a password or factor). */
  method: string;
  ip: string;
  user_agent: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  /** The session this page is in. */
  current: boolean;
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
/** How a webhook's body is laid out: RiftScope's own JSON, or the message a
 *  chat tool's incoming webhook displays. */
export type NotificationChannelFormat = "plain" | "slack" | "teams";
export type NotificationDeliveryStatus = "pending" | "delivered" | "failed";

export interface NotificationChannel {
  id: string;
  name: string;
  kind: NotificationChannelKind;
  /** "plain" for an email channel, and for every webhook that says nothing else. */
  format: NotificationChannelFormat;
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
  /** The formats a webhook channel can have, plain first. */
  formats: { id: NotificationChannelFormat; label: string }[];
  smtp_configured: boolean;
  smtp_from: string;
  allow_http: boolean;
  allow_private: boolean;
  max_attempts: number;
}

// ── False-positive memory ────────────────────────────────────────────────

/** How far a false-positive rule reaches. */
export type SuppressionScope = "target" | "project" | "organization";

export interface SuppressionRule {
  id: string;
  organization_id: string;
  organization_name: string;
  scope: SuppressionScope;
  /** Set for a rule limited to one project, with its name. */
  project_id: string | null;
  project_name: string | null;
  /** Set for a rule limited to one target, with its label. */
  target_id: string | null;
  target_label: string | null;
  /** Only endpoints that start with this ("" = any). */
  endpoint_prefix: string;
  test_class: string;
  cwe: string;
  param: string;
  title: string;
  reason: string;
  enabled: boolean;
  expires_on: string | null;
  /** Enabled and not past its expiry: it is matching new findings. */
  active: boolean;
  source_finding_id: string | null;
  created_by_name: string;
  created_at: string;
  /** Findings this rule currently holds as false positive. */
  suppressed_findings: number;
}

export interface FalsePositiveRuleResult {
  finding: Finding;
  rule: SuppressionRule;
  /** Other open findings within the rule's scope that it marked. */
  also_marked: number;
}

// ── Issue-tracker sync ───────────────────────────────────────────────────

export type TrackerProvider = "jira" | "github";

export interface TrackerConnection {
  provider: TrackerProvider;
  /** Non-secret settings: base_url/project_key/email/issue_type, or repo. */
  config: Record<string, string>;
  /** An API token is stored. The token itself is never returned. */
  has_token: boolean;
  linked_findings: number;
  created_at: string;
  updated_at: string;
}

export interface IssueLink {
  provider: TrackerProvider;
  external_key: string;
  url: string;
  state: "open" | "closed" | "unknown";
  state_detail: string;
  last_synced_at: string | null;
  sync_error: string;
  closed_comment_at: string | null;
  created_at: string;
}

export interface FindingIssue {
  /** The tracker this finding's project is connected to, if any. */
  tracker: TrackerProvider | null;
  link: IssueLink | null;
}

export interface TrackerSyncResult {
  links: number;
  synced: number;
  closed_externally: number;
  moved_to_fix_claimed: number;
  comments_posted: number;
  errors: number;
}

// ── Agent access ─────────────────────────────────────────────────────────

/** One tool an agent's client is offered: it reads, or it prepares work a
 *  person decides on. */
export interface AgentTool {
  name: string;
  title: string;
  kind: "read" | "propose";
  /** The permission its caller needs, as the page it stands for needs it. */
  permission: string;
}

/** GET /system/agent-access. */
export interface AgentAccess {
  /** What an administrator saved. */
  enabled: boolean;
  /** Whether the endpoint answers now. */
  on: boolean;
  /** Why the server holds it off whatever is saved ("" when it does not). */
  held_off: string;
  licensed: boolean;
  /** The endpoint's path on this installation's address. */
  endpoint: string;
  calls_per_minute: number;
  updated_at: string | null;
  updated_by_name: string;
  tools: AgentTool[];
}

/** A finding written through an agent, waiting for its owner to confirm or
 *  discard it (GET /finding-drafts). It is not a finding until confirmed. */
export interface FindingDraft {
  id: string;
  project_id: string;
  project_name: string;
  target_id: string;
  target_label: string;
  target_hostname: string;
  /** The first characters of the API token it was written with. */
  via_token: string;
  created_at: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: string;
  cwe: string;
  cve: string;
  owasp_category: string;
  endpoint: string;
  param: string;
  evidence: string;
  steps_to_reproduce: string;
  impact: string;
  tester_remediation: string;
}
