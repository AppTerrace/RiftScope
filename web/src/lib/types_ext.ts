import type { ScanStatus, Severity, Target } from "./types";

export interface TargetRow extends Target {
  project_name: string;
  project_status: "draft" | "active" | "closed";
  window_open: boolean;
  actionable: boolean;
  gate_reasons: string[];
}

/** A project's target with what the project overview shows about it. */
export interface TargetSummary extends TargetRow {
  /** Findings still needing work, by severity (every severity present). */
  open_findings: Record<Severity, number>;
  last_scan_at: string | null;
  last_scan_status: ScanStatus | null;
}

/* ── Phase 7: on-prem & offline ────────────────────────────────────────── */

export type LicenseState = "valid" | "grace" | "expired" | "invalid" | "unlicensed";

/** The state the entitlements report: the license's, or "unactivated" when a
 *  license that must be activated was not within its 30 days, so the install
 *  runs as Community until it is (docs/licensing.md §8). */
export type EntitlementState = LicenseState | "unactivated";

/** Binding the license to this installation (docs/licensing.md §8): "none"
 *  without a license in force; "pending" works for some days more; "overdue"
 *  runs as Community until activated; "activated" is bound to this one. */
export type ActivationState = "none" | "not_required" | "pending" | "overdue" | "activated";

/** The edition in force. "legacy" is a license issued before editions: its
 *  modules and target cap decide (docs/licensing.md §6). */
export type Edition = "community" | "standard" | "professional" | "enterprise" | "legacy";

export type LicenseTerm = "subscription" | "perpetual" | "trial" | "engagement";

/** A gated capability (api/app/entitlements.py). */
export type Feature =
  | "scan"
  | "reports"
  | "reports.unwatermarked"
  | "scan.authenticated"
  | "scan.nuclei"
  | "scan.zap"
  | "scan.destructive"
  | "scan.schedules"
  | "api_tokens"
  | "agent_access"
  | "notifications"
  | "content.updates"
  | "focus"
  | "trackers"
  | "ai.models"
  | "sso.provisioning"
  | "client_portal"
  | "mobile";

export type LimitKey = "seats" | "active_targets" | "concurrent_scans" | "organizations";

export interface LicenseStatus {
  installed: boolean;
  state: LicenseState;
  org: string | null;
  license_id: string | null;
  /** The edition in force: community without a license in force. */
  edition: Edition;
  edition_label: string;
  term: LicenseTerm | null;
  add_ons: string[];
  /** Each limit's maximum; 0 = unlimited. */
  limits: Partial<Record<LimitKey, number>>;
  /** The installation the license is bound to, if it is bound. */
  instance: string | null;
  /** When "overdue", the edition is community and `state` is still the license's own. */
  activation: ActivationState;
  /** Days left to activate, while "pending". */
  activation_days_left: number | null;
  /** The active-target limit; 0 = unlimited. */
  target_cap: number | null;
  /** Active targets: those in projects that are not closed. */
  targets_used: number;
  modules: string[];
  issued_at: string | null;
  /** null for a perpetual license. */
  expires_at: string | null;
  /** Content updates are accepted up to this date. */
  updates_until: string | null;
  days_to_expiry: number | null;
  grace_days_left: number | null;
  message: string;
}

/** A limit and how much of it is in use. */
export interface LimitUsage {
  used: number;
  /** 0 = unlimited. */
  max: number;
}

/** What the license in force allows (GET /system/entitlements). */
export interface Entitlements {
  edition: Edition;
  edition_label: string;
  term: LicenseTerm | null;
  state: EntitlementState;
  licensed: boolean;
  activation: ActivationState;
  /** Days left to activate, while "pending". */
  activation_days_left: number | null;
  features: string[];
  limits: Partial<Record<LimitKey, LimitUsage>>;
  /** The first edition that includes each feature. */
  needs: Partial<Record<string, Edition>>;
  /** What PDF and Word reports are marked with; null when they are not. */
  watermark: string | null;
  message: string;
  expires_at: string | null;
  updates_until: string | null;
  days_to_expiry: number | null;
  grace_days_left: number | null;
}

export interface OfflineBundle {
  id: string;
  bundle_version: string;
  bundle_date: string;
  key_id: string;
  sha256: string;
  counts: Record<string, number>;
  kinds: string[];
  active: boolean;
  created_at: string;
}

/** One release of a definition package this install has taken (a v2 bundle). */
export interface DefinitionPackage {
  id: string;
  /** cve-db | web-rules | probe-lists | apk-rules | nuclei-templates */
  package: string;
  title: string;
  version: string;
  sequence: number;
  released_at: string;
  key_id: string;
  sha256: string;
  counts: Record<string, number>;
  notes: string;
  /** The release of its package in use. */
  active: boolean;
  /** Withdrawn by the vendor. */
  revoked: boolean;
  revoked_reason: string;
  /** Its files are still here: an earlier release kept to fall back to. */
  on_disk: boolean;
  created_at: string;
}

export interface PackageResult {
  package: string;
  title: string;
  version: string;
  sequence: number;
  outcome: "installed" | "unchanged" | "refused";
  /** Why it was refused: unsupported, signature, hash, revoked, engine, entitlement, downgrade, schema, validation. */
  code: string;
  message: string;
  /** Kinds of definition it carries that this RiftScope does not read yet. */
  unused: string[];
}

/** The answer to importing a v2 bundle: each package on its own. */
export interface DefinitionsImport {
  format: "v2";
  license_id: string;
  created_at: string;
  packages: PackageResult[];
  withdrawn: { package: string; version: string; reason: string; now: string | null }[];
}

/** The answer to checking the vendor's Update Server: what its catalog
 *  offered, each package on its own. */
export interface DefinitionsCheck extends DefinitionsImport {
  source: "online";
  channel: string;
  /** "active": new releases arrive; "ended": only those from before the update subscription ended. */
  updates_state: string;
  updates_until: string | null;
  /** A newer document of the license came with the check and was installed. */
  license_refreshed: boolean;
  license_note: string;
  reported: boolean;
}

/** The release of a definition package a part of the scan configuration comes from. */
export interface DefinitionSource {
  package: string;
  version: string;
  released_at: string;
}

export interface OfflineStatus {
  air_gapped: boolean;
  /** The first trusted key; "" when none is trusted. */
  vendor_key_id: string;
  /** Every trusted vendor key and where it comes from. Absent from older servers. */
  vendor_keys?: { key_id: string; source: "built_in" | "configured" | "development" }[];
  dev_vendor_key: boolean;
  /** This installation's id (rsi_…): the vendor binds an offline license to it. */
  installation_id: string;
  license: LicenseStatus;
  active_bundle: OfflineBundle | null;
  /** The vendor's Update Server can be reached from here: one is configured
   *  and this install is not air-gapped. Absent from older servers. */
  online_updates?: boolean;
  /** How definitions are checked for. "off" whenever online_updates is false.
   *  Absent from older servers, which check only when asked. */
  update_mode?: UpdateMode;
  /** Hours between automatic checks. */
  update_interval_hours?: number;
}

/** off: bundle files only. manual: a check when an administrator asks.
 *  automatic: that, and a check on a schedule. */
export type UpdateMode = "off" | "manual" | "automatic";

/** What the checks of the Update Server last said of one package. */
export interface PackageUpdateStatus {
  package: string;
  title: string;
  last_check_at: string;
  last_success_at: string | null;
  last_error_at: string | null;
  last_error_code: string;
  last_error: string;
  /** The release the catalog last listed for this license. */
  offered_version: string;
  /** That release is newer than the one in use: it was refused, or not fetched. */
  update_available: boolean;
}

/** GET, PUT /system/definitions/updates (Admin): the update settings and what
 *  the last check did, whoever or whatever started it. */
export interface UpdateStatus {
  /** The mode in force: "off" on an install that is air-gapped or has no Update Server. */
  mode: UpdateMode;
  configured_mode: UpdateMode;
  forced_off: "" | "air_gapped" | "no_server";
  interval_hours: number;
  /** The administrator who last changed the settings. */
  changed_by: string;
  changed_at: string | null;
  /** When the next automatic check is due; null unless the mode is automatic. */
  next_check_at: string | null;
  /** That time passed a while ago and no process made the check. */
  overdue?: boolean;
  /** Automatic checks that failed in a row. */
  failures: number;
  last_check_at: string | null;
  last_trigger: "" | "manual" | "automatic";
  /** partial: a package was refused. failed: the check could not be made. */
  last_outcome: "" | "ok" | "partial" | "failed";
  last_error: string;
  last_success_at: string | null;
  last_summary: { offered?: number; installed?: number; refused?: number; withdrawn?: number; channel?: string };
  packages: PackageUpdateStatus[];
}

/** GET /system/license/activation (Admin): whether the installed license must
 *  be bound to this installation, and the request to send the vendor for it. */
export interface ActivationStatus {
  status: ActivationState;
  /** Days left to activate, while "pending". */
  days_left: number | null;
  /** The RSR1-… request, while "pending" or "overdue". */
  request: string | null;
  installation_id: string;
  license_id: string | null;
  /** Activate online is available: the vendor's server is configured and this
   *  install is not air-gapped. Absent from older servers. */
  online?: boolean;
}

/* ── Phase 8: AI layer (propose-only) ──────────────────────────────────── */

export type AgentKind =
  | "spec"
  | "planner"
  | "triage"
  | "reporter"
  | "remediation"
  | "apk_review"
  | "compliance"
  | "input_tests"
  | "round_designer"
  | "design_brief";
export type ProposalStatus = "pending" | "applied" | "approved" | "rejected";

export interface AiStatus {
  enabled: boolean;
  mode: string; // heuristic | self_hosted | hosted | disabled | misconfigured
  configured_mode: string;
  model_label: string;
  offline: boolean;
  air_gapped: boolean;
  redact_pii: boolean;
  base_url_set: boolean;
  /** Whether the license includes model-backed proposals. Without them a
   *  configured model is not used: the built-in proposer answers instead. */
  models_licensed: boolean;
  /** How much of the agents' work a model does, where one is configured. */
  level?: AiLevel;
  error: string | null;
}

export type AiMode = "heuristic" | "hosted" | "self_hosted" | "disabled";

/** How much of the AI agents' work a model does. What an agent costs is how
 *  often it asks: planning asks a few times a pentest, the agents that read
 *  findings ask once for each. */
/** What a model was sent for one proposal and what it answered
 *  (GET /ai/proposals/{id}/exchange; for whoever manages the system). */
export interface AiExchange {
  held: boolean;
  /** Recorded once, and emptied when the AI log's retention period passed. */
  removed: boolean;
  prompt: string;
  answer: string;
  prompt_sha256: string;
  prompt_version: string;
  mode: string;
  model: string;
  seat: string;
}

export type AiLevel = "none" | "less" | "half" | "full";

/** What models were asked this calendar month (UTC). */
export interface AiMonth {
  since: string;
  /** Proposals a model answered. */
  proposals: number;
  /** Tokens taken in and given out. */
  tokens: number;
  /** The same tokens by the kind of role that asked: plans, reads_findings,
   *  reads_whole, answers (questions asked in words). */
  by_role: Record<string, number>;
  /** 0: no cap. */
  cap: number;
  /** The same in money (US dollars), at each model's price. */
  cost?: number;
  cost_by_role?: Record<string, number>;
  /** By the seat that was asked: planning, run, reading. */
  cost_by_seat?: Record<string, number>;
  /** The month's cap in money; 0: none. */
  cost_cap?: number;
  /** Models that were asked and have no price: their tokens count as nothing in the sum. */
  unpriced?: string[];
  reached: boolean;
  /** The caps one project is held to in a month, set on the server; 0: none. */
  project_cap?: number;
  project_cost_cap?: number;
}

export type AiSeatKey = "planning" | "run" | "reading";

/** One of the three seats and the model in it. */
export interface AiSeat {
  seat: AiSeatKey;
  title: string;
  does: string;
  /** What was put in it; "" = the planning seat's model answers it. */
  own: string;
  model: string;
  own_address: boolean;
}

/** One role of the table: where it sits, and where the table puts it. */
export interface AiRole {
  role: string;
  title: string;
  often: string;
  seat: AiSeatKey;
  effort: string;
  default_seat: AiSeatKey;
  default_effort: string;
  moved: boolean;
  model: string;
}

export interface AiPreset {
  key: string;
  title: string;
  does: string;
  planning: string;
  run: string;
  reading: string;
}

/** A model's price, US dollars a million tokens. */
export interface AiPrice {
  model: string;
  input: number;
  output: number;
  cache_read: number;
  cache_write: number;
  source: "saved" | "built-in" | "none";
  in_use: boolean;
}

/** `PUT /ai/settings/models`. A member left out keeps what is saved. */
export interface AiModelsChange {
  run_model?: string;
  reading_model?: string;
  roles?: Record<string, { seat?: AiSeatKey; effort?: string }>;
  prices?: Record<string, { input: number; output: number }>;
  monthly_cost_cap?: number;
}

/** Admin › AI settings (`GET /ai/settings`). The API key is write-only: this
 *  says whether one is saved and shows its last characters, never the key. */
export interface AiSettings {
  mode: string;
  /** "saved": chosen on the screen. "environment": the server's RS_AI_* settings. */
  mode_source: "saved" | "environment";
  model: string;
  model_source: "saved" | "environment";
  has_saved_key: boolean;
  key_hint: string;
  /** A key is stored that the server can no longer read (its secret key changed). */
  key_unreadable: boolean;
  key_source: "saved" | "environment" | "none";
  environment: { mode: string; model: string; has_key: boolean; base_url_set: boolean };
  /** False: the layer is switched off on the server, whatever is saved. */
  enabled: boolean;
  air_gapped: boolean;
  models_licensed: boolean;
  /** Each mode, and why it cannot be chosen here ("" when it can). */
  modes: { value: AiMode; unavailable: string }[];
  hosted_models: string[];
  /** The provider the hosted mode asks, by name; the version of the model
   *  catalog in force; whether that catalog is the installation's own file. */
  hosted_backend?: string;
  catalog_version?: string;
  catalog_own?: boolean;
  level: AiLevel;
  level_source: "saved" | "environment";
  /** A second model for the agents that read findings; "" = the one model. */
  bulk_model: string;
  /** The most tokens a month may spend on models; 0 = no cap. */
  monthly_token_cap: number;
  /** A model for each kind of work: the seats, the role table, the presets
   *  on offer, each model's price, and the month's cap in money (0 = none). */
  seats?: AiSeat[];
  roles?: AiRole[];
  presets?: AiPreset[];
  prices?: AiPrice[];
  monthly_cost_cap?: number;
  month: AiMonth;
  status: AiStatus;
  updated_at: string | null;
  updated_by_name: string | null;
}

/** `PUT /ai/settings/level`. */
export interface AiLevelChange {
  /** null: the server's own level (RS_AI_LEVEL) again. */
  level: AiLevel | null;
  /** "" = the one model answers all. Left out: as it is. */
  bulk_model?: string;
  /** 0 = no cap; null: the server's own again. */
  monthly_token_cap: number | null;
}

export interface AiSettingsChange {
  /** null: the mode and the model follow the server's settings again. */
  mode: AiMode | null;
  model?: string | null;
  /** Left out: the saved key stays. */
  api_key?: string;
  clear_api_key?: boolean;
}

export interface AiSettingsTest {
  ok: boolean;
  message: string;
}

export interface AiAgent {
  kind: AgentKind;
  title: string;
  description: string;
  subject_type: string;
  /** Whether it can propose for every eligible subject of a project at once.
   *  Absent from older servers. */
  batchable?: boolean;
  /** Minutes of a person's work one accepted proposal is taken to stand in
   *  for: what the "time saved" estimate multiplies. Absent from older servers. */
  minutes_saved?: number;
}

export interface AiAgentStats {
  kind: AgentKind;
  proposed: number;
  pending: number;
  accepted: number;
  rejected: number;
  /** accepted / decided, 0 to 1; null before anything was decided. */
  acceptance_rate: number | null;
  minutes_each: number;
  minutes_saved: number;
}

/** What became of the proposals made in the last `days` days. Everything is
 *  counted from stored proposals except `minutes_saved`, an estimate. */
export interface AiStats {
  days: number;
  since: string;
  proposed: number;
  pending: number;
  accepted: number;
  rejected: number;
  acceptance_rate: number | null;
  median_decision_minutes: number | null;
  /** Secrets, credentials and personal data masked before any model. */
  masked: number;
  kept_local: number;
  sent_hosted: number;
  input_tokens: number;
  output_tokens: number;
  minutes_saved: number;
  agents: AiAgentStats[];
}

/** What a proposal would hand a model, as it would be sent. */
export interface AiPreview {
  agent: AgentKind;
  mode: string;
  model_called: boolean;
  leaves_installation: boolean;
  system: string;
  user: string;
  /** Model calls the proposal would take; `system` and `user` are the first. */
  calls: number;
  redaction: Record<string, number>;
  /** Why the built-in proposer would answer although a model is configured. */
  note?: string;
}

export interface AiBatchResult {
  created: AiProposal[];
  failed: { subject_id: string; error: string }[];
  eligible: number;
  remaining: number;
  /** Why the batch ended early; empty when it did not. */
  stopped: string;
}

/** One row in the record of human oversight: a proposal of RiftScope's own
 *  agents, one tool call an outside assistant made through agent access, or
 *  one question a model was asked in words (Ask). */
export interface AiOversightRow {
  id: string;
  /** "agent_access" for a tool call through agent access; "ask" for a question. */
  source?: "proposal" | "agent_access" | "ask";
  created_at: string;
  /** The agent that proposed; for agent access, the tool that was called; "ask". */
  agent: string;
  subject_type: string;
  subject_id: string;
  project: string;
  title: string;
  mode: string;
  model: string;
  left_installation: boolean;
  masked: number;
  masked_kinds: string;
  requested_by: string;
  /** The first characters of the API token a tool call was made with. */
  via_token?: string;
  /** A tool call is "read", or "proposed" where it left something a person
   *  decides. A question is "answered", "stopped" (a cap ended it) or "failed". */
  status: ProposalStatus | "read" | "proposed" | "answered" | "stopped" | "failed";
  decided_by: string;
  decided_at: string | null;
  minutes_to_decision: number | null;
  decision_note: string;
  applied_as: string;
}

export interface AiProposal {
  id: string;
  agent: AgentKind;
  status: ProposalStatus;
  subject_type: string;
  subject_id: string;
  project_id: string | null;
  title: string;
  summary: string;
  proposed: Record<string, unknown>;
  rationale: string;
  mode: string;
  model: string;
  /** The version of the agent's prompt that asked the model, as
   *  "<version>@<start of its digest>" ("" where no model was asked, or the
   *  proposal is older than the record). */
  prompt_version?: string;
  /** Whether what the model was sent and what it answered were recorded. */
  has_exchange?: boolean;
  /** The AI level in force when it was made ("" where no model was configured). */
  level?: string;
  /** Why the built-in proposer answered although a model is configured ("" where it did not). */
  note?: string;
  redaction: Record<string, number>;
  usage: Record<string, number>;
  apply_ref: string;
  created_by_name: string;
  reviewed_by_name: string | null;
  reviewed_at: string | null;
  decision_note: string;
  created_at: string;
}

// ── Scan tuning: operator-editable probe wordlists ──────────────────────────
export interface WordlistEntry {
  id: string;
  category: string;
  value: string;
  signature: string | null;
  enabled: boolean;
  created_at: string;
}

export interface WordlistCategory {
  category: string;
  label: string;
  /** What the list drives, in one line. */
  hint: string;
  /** The base entries: the vendor's (see `vendor`) or the built-in ones. */
  defaults: string[];
  effective: string[];
  entries: WordlistEntry[];
  /** The base entries of this category come from the installed package. */
  vendor?: boolean;
}

export interface Wordlists {
  categories: WordlistCategory[];
  /** The probe-lists release in use; null = every list is built in. */
  source?: DefinitionSource | null;
}

// ── Editable security-header rules (Scan configuration) ─────────────────────
/** builtin = a base rule, unchanged; retired = an override of a rule the vendor removed. */
export type HeaderRuleOrigin = "builtin" | "overridden" | "disabled" | "custom" | "retired";

/** A field the operator changed that the vendor has changed since. */
export interface HeaderRuleDrift {
  field: string;
  was: string | boolean | null;
  now: string | boolean | null;
  mine: string | boolean | null;
}

export interface HeaderRuleValues {
  header: string;
  title: string;
  severity: Severity;
  cwe: string;
  owasp: string;
  cvss: string;
  description: string;
  requires_https: boolean;
}

export interface HeaderRule extends HeaderRuleValues {
  enabled: boolean;
  origin: HeaderRuleOrigin;
  /** The base values for this header (the vendor's, or built in), for reset/compare, if any. */
  default: HeaderRuleValues | null;
  drift?: HeaderRuleDrift[];
}

export interface HeaderRules {
  rules: HeaderRule[];
  /** The web-rules release the base rules come from; null = built in. */
  source?: DefinitionSource | null;
}

// ── Engine settings (Scan configuration) ────────────────────────────────────
export type SecondApprover = "off" | "destructive" | "always";

export interface ScanSettings {
  rate_passive: number;
  rate_active: number;
  rate_thorough: number;
  request_timeout_seconds: number;
  /** 0 = no cap. */
  max_requests_per_scan: number;
  /** Minutes one scan may run; 0 = no limit. */
  max_scan_minutes: number;
  user_agent: string;
  nuclei_rate_limit: number;
  /** Seconds a Nuclei run may take before it is stopped and its findings kept. */
  nuclei_timeout_seconds: number;
  /** Seconds one ZAP passive scan may take before it is stopped. */
  zap_timeout_seconds: number;
  /** Seconds one ZAP active scan may take: what it starts from, the attack, the report. */
  zap_active_timeout_seconds: number;
  /** Whether an active scan runs ZAP's persistent cross-site-scripting rules,
   *  which leave script text on the target. Off unless an Admin switches it on. */
  zap_active_stored_xss: boolean;
  /** Scans that may run at once (never two on one target); the rest queue. */
  max_concurrent_scans: number;
  /** An opted-in crawl stops after this many pages, this many links from the base URL. */
  crawl_max_pages: number;
  crawl_max_depth: number;
  crawl_max_pages_passive: number;
  crawl_max_depth_passive: number;
  crawl_max_pages_thorough: number;
  crawl_max_depth_thorough: number;
  disabled_checks: string[];
  second_approver: SecondApprover;
  /** A signed letter is approved by someone other than its uploader. Left
   *  out by an older API, which always asked for a second person. */
  letter_second_approver?: boolean;
}

export interface ScanSettingsPayload {
  settings: ScanSettings;
  defaults: ScanSettings;
  checks: { id: string; label: string }[];
  updated_at: string | null;
}

export interface WordlistBulkResult {
  added: number;
  skipped: string[];
  invalid: { value: string; reason: string }[];
}

/** The whole scan configuration as one portable document. */
export interface ScanConfigDocument {
  version: number;
  settings: Partial<ScanSettings>;
  wordlists: { category: string; value: string; signature: string | null; enabled: boolean }[];
  header_rules: Record<string, unknown>[];
  /** Absent in documents exported before presets existed: importing one keeps the presets. */
  presets?: Record<string, unknown>[] | null;
  /** The rule packages the document was made over, package → version; absent = what is built in. */
  based_on?: Record<string, string> | null;
}

export interface ScanConfigImportResult {
  settings_changed: number;
  wordlist_entries: number;
  header_rules: number;
}

/** Where a target stands on one test case of the coverage matrix. */
export type MethodologyStatus =
  | "finding"
  | "incomplete"
  | "not_tested"
  | "person"
  | "partly"
  | "by_hand"
  | "tested"
  | "not_applicable";

/** Something a scan does that tests a case, and what the target's scans say of it. */
export interface MethodologySource {
  kind: "check" | "attack" | "input" | "engine" | "crawl" | "model" | "design";
  label: string;
  key: string;
  /** The part of a class that is this case's ("" for the whole of it), and the two as one name. */
  subtest?: string;
  name?: string;
  depth: "full" | "partly";
  state: "ran" | "cut_short" | "not_run";
  scan_id: string | null;
  at: string | null;
  detail: string;
}

export type MarkReviewReason = "missing_note" | "finding_conflict" | "newer_record";

export interface MethodologyMark {
  revision?: string;
  review_reasons?: MarkReviewReason[];
  status: "tested" | "not_applicable";
  note: string;
  finding_id: string | null;
  marked_by: string | null;
  marked_by_name: string;
  marked_at: string | null;
}

export interface MethodologyItem {
  id: string;
  framework: string;
  area: string;
  area_title: string;
  title: string;
  status: MethodologyStatus;
  status_label: string;
  /** What a scan leaves for a person, even when its checks ran. */
  left: string;
  /** What a scan would have to be for the sources that have not run to the end. */
  needs: string[];
  sources: MethodologySource[];
  finding_count: number;
  findings: { id: string; title: string; severity: string; status: string }[];
  mark: MethodologyMark | null;
}

/** A target's coverage matrix (GET /targets/{id}/methodology). */
export interface MethodologyMatrix {
  target_id: string;
  applies: boolean;
  frameworks: Record<string, string>;
  summary: Record<MethodologyStatus | "total", number>;
  items: MethodologyItem[];
}

/* ── Pentests: a target's chain of scans, its rounds ───────────────────── */

export interface PentestCheckCounts {
  total: number;
  done: number;
  partial: number;
  incomplete: number;
  failed: number;
  stopped: number;
  unavailable: number;
  not_run: number;
  unknown: number;
}

/** One round of a pentest: a scan, with the families of tests its plan holds. */
export interface PentestRound {
  scan_id: string;
  result_revision?: string;
  checks?: PentestCheckCounts;
  can_verify?: boolean;
  review_status?: "waiting" | "pending" | "reviewed" | "follow_up" | "inconclusive" | "changed";
  review?: {
    outcome: "reviewed" | "follow_up" | "inconclusive";
    note: string;
    reviewer_name: string;
    reviewed_at: string;
    revision: string;
    verification?: {
      decision: "agree" | "return";
      note: string;
      reviewer_name: string;
      verified_at: string;
    } | null;
  } | null;
  round: number | null;
  status: string;
  families: { key: string; title: string }[];
  destructive: boolean;
  estimated_requests: number;
  requests_made: number;
  findings_total: number;
  findings_new: number;
  partial_reason: string;
  requested_by_name: string;
  approved_by_name: string;
  created_at: string | null;
  approved_at: string | null;
  started_at: string | null;
  finished_at: string | null;
}

/** A family of tests a round can hold, and how far the pentest has taken it. */
export interface PentestFamily {
  key: string;
  title: string;
  /** What it does, and what that does to the target. */
  does: string;
  effects: string;
  /** Sends state-changing requests: needs the destructive authorization. */
  both_keys: boolean;
  available: boolean;
  /** Why it cannot run for this target now; empty when it can. */
  reason: string;
  tries: number;
  done: boolean;
  last_round: number | null;
  last_detail: string;
  findings: number;
  /** What the built-in proposer would put into the next round. */
  suggested: boolean;
}

export interface Pentest {
  id: string;
  target_id: string;
  project_status?: TargetRow["project_status"];
  status: "open" | "closed";
  note: string;
  started_by_name: string;
  closed_by_name: string;
  created_at: string | null;
  closed_at: string | null;
  rounds: PentestRound[];
  quality?: {
    rounds: {
      total: number;
      completed: number;
      partial: number;
      failed: number;
      stopped: number;
      blocked: number;
      rejected: number;
      waiting: number;
    };
    checks: PentestCheckCounts;
    timing: {
      samples: number;
      missing: number;
      invalid: number;
      median_seconds: number | null;
      longest_seconds: number | null;
    };
    verification: { pending: number; agreed: number; returned: number };
  };
  review_summary?: {
    waiting: number;
    pending: number;
    reviewed: number;
    follow_up: number;
    inconclusive: number;
    changed: number;
    revision: string;
  };
  /* For the open one only. */
  families?: PentestFamily[];
  waiting_round?: number | null;
  next_round?: number;
  /** Why no round can be planned now; empty when one can. */
  blocked?: string;
  proposal?: { id: string; title: string; summary: string } | null;
  pages_found?: number;
  forms_found?: number;
}

/** The plan a round proposal would make, as things stand now: what a person
 *  reads before approving and starting it in one step. */
export interface RoundPlanPreview {
  proposal_id: string;
  /** Handed back with "approve and start": the plan made then must match. */
  digest: string;
  round: number;
  destructive: boolean;
  families: { key: string; title: string }[];
  left_out: string[];
  plan: {
    test_classes: string[];
    destructive_classes: string[];
    notes: string[];
    estimated_requests: number;
    rate_per_second: number;
  };
  /** The approval policy asks for a second person: this user can approve the
   *  proposal, and the round then waits for someone else. */
  second_person: boolean;
}

export interface RoundStartResult {
  proposal: AiProposal;
  scan_id: string | null;
  started: boolean;
  /** Why the round was planned but not started; empty when it started. */
  detail: string;
}

// ── Area F (UX review 2): AI proposals named by what they are about ────────

/** What a finding holds now, of what a proposal about it would change. */
export interface ProposalSubjectNow {
  status?: string;
  severity?: string;
  priority?: string | null;
  cvss4_score?: number;
  severity_confirmed?: boolean;
  has_fix_note?: boolean;
  compliance?: { framework: string; control: string }[];
}

/** A proposal as the API returns it: with its subject named, the target it
 *  belongs to, and whether approving would change anything. */
export interface NamedProposal extends AiProposal {
  subject_name?: string;
  subject_target_id?: string | null;
  subject_target_name?: string;
  project_name?: string;
  subject_now?: ProposalSubjectNow;
  /** What the subject held when the proposal was made (its agent's own facts). */
  subject_before?: Record<string, unknown>;
  no_change?: boolean;
}

// ── Area C: targets ─────────────────────────────────────────────────────────

/** What the Rules of Engagement must cover before a target can be tested at
 *  all (api/app/gate.py): port scans for a network range, private addresses
 *  or the cloud metadata address for a target written as one. */
export type RoeNeed = "port_scans" | "private_addresses" | "metadata_address";

/** A target's newest run of any kind, as the target lists give it. */
export interface TargetLastRun {
  kind: "scan" | "round" | "build";
  id: string;
  status: ScanStatus;
  profile: import("./types").ScanProfile | null;
  round: number | null;
  /** A build's version, "3.4.1 (341)"; empty for a scan. */
  version: string;
  created_at: string;
  finished_at: string | null;
  findings_total: number;
  findings_new: number;
  findings_reopened: number;
}

// What GET /targets/:id and the target lists add for whoever reads them
// (declared here, merged into the interfaces above).
export interface TargetRow {
  /** What its RoE must cover, and which of that the project does not record. */
  roe_needs?: RoeNeed[];
  roe_gaps?: RoeNeed[];
  /** Who uploaded its signed letter (under review, or that verified it). */
  letter_uploaded_by_name?: string | null;
  /** The reader may approve that letter now (four eyes: neither its uploader
   *  nor whoever registered the target). */
  can_approve_letter?: boolean;
}

export interface TargetSummary {
  /** The newest scan, round of a pentest or analysed build; null when nothing ran. */
  last_run?: TargetLastRun | null;
  /** Where its watch stands; null or absent when it is not watched. */
  watch?: "awaiting_approval" | "active" | "paused" | null;
}

/** The limits of a pentest, approved once (app/engagements.py): inside them
 *  the next round is designed and started without a person's click. */
export interface Engagement {
  revision?: string;
  id: string;
  pentest_id: string;
  status: "draft" | "approved" | "paused" | "done" | "cancelled";
  /** Why it paused or ended, in a sentence. */
  paused_reason: string;
  max_rounds: number;
  max_requests: number;
  both_keys: boolean;
  families: string[];
  ai_level: string | null;
  stop_on_critical: boolean;
  expires_at: string | null;
  used: { rounds: number; requests: number };
  resolved_ips: string[];
  created_by_name?: string | null;
  approved_by_name?: string | null;
  approved_at: string | null;
}

/** What a pentest's rounds have come to, in counts. */
export interface PentestKnows {
  places: { found: number; by_kind: Record<string, number>; left_out: number; scan_id: string | null };
  /** Of those places, over every round: how many a test got through at,
   *  and why not at the others (reason → how many). */
  coverage?: { places: number; tested: number; not_tested: number; why_not: Record<string, number> };
  /** Where a round let a model write requests: its steps, the requests that
   *  went out, those refused, and those an oracle held for. */
  written?: { steps: number; requests: number; refused: number; held: number; notes: number };
  facts: { total: number; by_kind: Record<string, number> };
  next_steps: { total: number; steps: { then: string; needs: string; family: string }[]; scan_id: string | null };
  decisions: {
    total: number;
    by_model: number;
    last: { family: string; by: string; why: string; fell_back: string } | null;
  };
}


// ── design documents (features/design) ───────────────────────────────────────

/** A design document of a target: states and counts, never its text. */
export interface DesignDocument {
  id: string;
  target_id: string;
  filename: string;
  source_format: string;
  size: number;
  pages: number;
  replaces_id: string | null;
  read_state: "none" | "queued" | "reading" | "read" | "failed";
  /** Who reads it: "model", "built-in", or "" before it is read. */
  reader: string;
  /** Why the built-in reader answers where a model is configured. */
  reader_note: string;
  note: string;
  read_at: string | null;
  created_at: string;
  uploaded_by_name: string;
  sections: number;
  sections_read: number;
  sections_carried: number;
  sections_by_model: number;
  sections_fell_back: number;
  items: number;
  items_pending: number;
  items_approved: number;
  items_excluded: number;
  /** Items a reader gave whose sentence is not in the section: not kept. */
  dropped: number;
}

export type DesignItemStatus = "pending" | "approved" | "excluded";

/** One thing a design document says, with the sentence it came from. */
export interface DesignItem {
  id: string;
  target_id: string;
  document_id: string | null;
  number: number;
  kind: string;
  statement: string;
  quote: string;
  section_title: string;
  page: number;
  attributes: Record<string, string>;
  links: { account?: string; account_confirmed?: boolean; function_ids?: string[]; functions_by?: string };
  status: DesignItemStatus;
  source: "model" | "built-in" | "person";
  stale: boolean;
}

export interface DesignOverview {
  documents: DesignDocument[];
  /** By kind and by status. */
  counts: Record<string, Partial<Record<DesignItemStatus, number>>>;
  accounts: { label: string; title: string; rank: number }[];
  reader: "model" | "built-in";
  reader_note: string;
  leaves_installation: boolean;
  allow_design_to_model: boolean;
  kinds: string[];
  rules: Record<string, string[]>;
}

export type DesignVerdict = "broken" | "held" | "partly" | "not_tested" | "for_person";

/** One approved rule of a target's design and how it stands. */
export interface DesignRule {
  id: string;
  number: number;
  kind: string;
  statement: string;
  quote: string;
  section: string;
  page: number;
  role: string;
  account: string;
  verdict: DesignVerdict;
  why: string;
  where: string;
  finding_ids: string[];
}

export interface DesignRuleLedger {
  rules: DesignRule[];
  total: number;
  tested: number;
  counts: Partial<Record<DesignVerdict, number>>;
}

export interface DesignCatalogProposal {
  functions: { function_id: string; method: string; path: string; role: string | null; sensitivity: string | null; fields: unknown[]; rules: string[] }[];
  new: { method: string; path: string; name: string }[];
  functions_changed: number;
  functions_added: number;
}

export interface DesignCompare {
  never_seen: { method: string; path: string; rule: number; statement: string }[];
  undocumented: { method: string; path: string; from: string }[];
  undocumented_left_out: number;
  roles_without_account: { item_id: string; role: string; suggested: string; rules: number[] }[];
  scanned: boolean;
}

// ── Ask: a question about a project, answered from its records ──────────────

/** Why no model answers a question now; "ready" when one does. */
export type AskState =
  | "ready"
  | "disabled"
  | "misconfigured"
  | "no_model"
  | "not_licensed"
  | "level"
  | "project_level"
  | "cap";

/** Whether a question about a project would be answered now, and by which model. */
export interface AskStatus {
  state: AskState;
  /** Why not, in the server's words; "" when ready. */
  says: string;
  /** The setting that would change it. */
  setting: string;
  mode: string;
  model: string;
  level: string;
  /** The model is outside this installation. */
  leaves_installation: boolean;
  /** What the target's design document says is held back from that model. */
  design_withheld: boolean;
  turns_at_most: number;
  tool_calls_at_most: number;
  seconds_at_most: number;
  questions_an_hour: number;
  question_chars: number;
}

export type AskRecordKind = "finding" | "scan" | "target" | "pentest" | "project";

/** A record the tools returned for a question. */
export interface AskRecord {
  kind: AskRecordKind;
  id: string;
  label: string;
  /** The answer names it. */
  cited: boolean;
  /** A pentest's target: a pentest is on that target's page. */
  target_id?: string | null;
}

/** A proposal an answer suggests. Nothing is proposed until a person asks. */
export interface AskSuggestion {
  agent: AgentKind;
  subject_type: string;
  subject_id: string;
  label: string;
  target_id?: string | null;
}

export interface AskMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  created_at: string;
  /** An answer only, from here on: answered, stopped (a cap ended it) or failed. */
  status: "" | "answered" | "stopped" | "failed";
  note: string;
  records: AskRecord[];
  records_read: number;
  suggestions: AskSuggestion[];
  /** Claims removed for naming a record no tool returned. */
  left_out: number;
  /** Parts of the design document held back from the model. */
  withheld: number;
  mode: string;
  model: string;
  left_installation: boolean;
  /** Values masked before the model read them. */
  masked: number;
  tool_calls: number;
}

export interface AskConversationRow {
  id: string;
  project_id: string;
  target_id: string | null;
  title: string;
  questions: number;
  created_at: string;
  updated_at: string;
}

export interface AskConversation extends AskConversationRow {
  messages: AskMessage[];
}

/** What a question would hand the model first. Nothing was sent to produce it. */
export interface AskPreview {
  state: AskState;
  says: string;
  setting: string;
  model_called: boolean;
  mode: string;
  model: string;
  leaves_installation: boolean;
  design_withheld: boolean;
  system: string;
  history: { role: string; text: string }[];
  user: string;
  tools: { name: string; description: string }[];
  turns_at_most: number;
  tool_calls_at_most: number;
  redaction: Record<string, number>;
}
