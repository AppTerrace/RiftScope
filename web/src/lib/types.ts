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
  /** The one organization a client viewer may see; null for staff roles. */
  organization_id: string | null;
  organization_name: string | null;
  /** A code from an authenticator app is asked after the password. */
  second_factor?: boolean;
}

export interface Me extends User {
  permissions: string[];
  /** The installation requires a second factor and this account, which has a
   *  password, has none yet: it can do nothing else until it sets one up. */
  must_enrol_second_factor?: boolean;
  /** Not required, but this account runs scans or manages the installation
   *  and has no second factor. */
  second_factor_suggested?: boolean;
  /** The password was made for this account by someone else: it can do
   *  nothing but change it until it has. */
  must_change_password?: boolean;
  /** Unused recovery codes of the second factor. */
  recovery_codes_left?: number;
}

export interface AuthConfig {
  password_login_enabled: boolean;
  oidc_enabled: boolean;
  oidc_provider_name: string;
  saml_enabled?: boolean;
  saml_provider_name?: string;
}

/** `POST /auth/login` for an account with a second factor: no session yet. */
export interface SecondStep {
  second_step: "code";
}

/** The shared secret of an enrolment, shown once. */
export interface SecondFactorStart {
  secret: string;
  secret_grouped: string;
  uri: string;
}

export interface RecoveryCodes {
  recovery_codes: string[];
}

export interface GroupRole {
  group: string;
  role: Role;
  organization_id: string | null;
  organization_name?: string | null;
}

export interface GroupMapping {
  enabled: boolean;
  claim: string;
  entries: GroupRole[];
}

/** Admin › Sign-in (`GET /sign-in/settings`): what the environment sets, and
 *  the group mapping set here. */
export interface SignInSettings {
  password_login_enabled: boolean;
  require_second_factor: boolean;
  /** The roles a second factor is required of (RS_SECOND_FACTOR_ROLES). */
  second_factor_roles?: string[];
  max_failed_logins: number;
  lockout_minutes: number;
  local_accounts: number;
  local_accounts_with_second_factor: number;
  oidc: {
    enabled: boolean;
    provider_name: string;
    issuer: string | null;
    callback_url: string;
    auto_provision: boolean;
    default_role: string;
  };
  saml: {
    enabled: boolean;
    provider_name: string;
    idp_entity_id: string | null;
    idp_sso_url: string | null;
    certificates: { subject: string; not_after: string; sha256: string }[];
    sp_entity_id: string;
    acs_url: string;
    metadata_url: string;
    auto_provision: boolean;
    default_role: string;
  };
  group_mapping: GroupMapping;
}

export interface RoleInfo {
  role: Role;
  permissions: string[];
}

// ── Phase 1 ──────────────────────────────────────────────────────────────

export type Criticality = "low" | "medium" | "high" | "critical";
export type ProjectStatus = "draft" | "active" | "closed";
/** "mobile_app" is an Android app: added by uploading its APK, analysed from
 *  that file, and never scanned over the network. "network_range" is a CIDR
 *  (10.0.0.0/24): its `base_url` and `hostname` are that text, not a URL, and
 *  it is scanned for its hosts and their services only. */
export type TargetType = "web_app" | "api" | "host" | "mobile_app" | "network_range";
export type TargetStatus = "draft" | "ready" | "retired";
export type VerificationStatus =
  | "unverified"
  | "pending"
  | "pending_review"
  | "verified"
  | "revoked";
export type VerificationMethod = "dns_txt" | "well_known" | "signed_letter" | "practice";

/** The sample project of this install (GET /sample): whether one can be made
 *  — the install has a practice target — and the one there is. */
export interface Sample {
  available: boolean;
  /** For an Admin: why the configured practice target is not used. */
  problem: string | null;
  project_id: string | null;
  target_id: string | null;
}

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

/** One version of a project's authorization record: what the client's
 *  signatory permitted, and the document that says so. Never changed once
 *  recorded; an amendment is the next version. */
export interface Authorization {
  id: string;
  project_id: string;
  version: number;
  /** How the version came to be: at activation, by an amendment, or from the
   *  project's own fields when records were introduced. */
  origin: "activation" | "amendment" | "migration";
  in_force: boolean;
  project_name?: string;
  organization_name?: string;
  project_exists?: boolean;
  approver_name: string;
  approver_title: string;
  approver_organization: string;
  approver_contact: string;
  signed_on: string | null;
  window_start: string;
  window_end: string;
  timezone: string;
  /** Hours of the day testing is allowed in, in `timezone`; null: any hour.
   *  `days`: ISO weekdays, 1 (Monday) to 7. */
  daily_hours: { from: string; to: string; days: number[] } | null;
  scope: { target_id: string; type: string; hostname: string; base_url: string }[];
  out_of_scope: string[];
  sign_in_hosts: string[];
  /** What the document permits, by technique (see features/projects/authorization.ts). */
  techniques: Record<string, boolean>;
  rate_ceiling: number | null;
  emergency_contact: string;
  data_handling: string;
  document_id: string | null;
  document_sha256: string;
  document_filename: string;
  note: string;
  created_by_name: string;
  created_at: string;
}

/** Someone who is, or could be, a member of a restricted project. */
export interface ProjectPerson {
  id: string;
  name: string;
  email: string;
  role: Role;
}

/** GET/PUT /projects/:id/access. */
export interface ProjectAccess {
  restricted: boolean;
  members: ProjectPerson[];
  /** Every account that could be named, members included. */
  candidates: ProjectPerson[];
}

export interface Project {
  id: string;
  organization_id: string;
  organization_name: string;
  name: string;
  description: string;
  /** The project's person in charge (PIC), as free text; "" when no one is named. */
  pic: string;
  status: ProjectStatus;
  criticality: Criticality;
  window_start: string;
  window_end: string;
  /** The zone the window was agreed in (IANA, "Asia/Jakarta"): the clock its
   *  two moments are entered and shown on. "UTC" where none was given. */
  timezone?: string;
  /** The sample project: around the install's practice target, with no RoE,
   *  no client and no report. It cannot be edited, only removed. */
  is_sample?: boolean;
  /** Only its named members and administrators can open it. */
  restricted?: boolean;
  roe_document: DocumentMeta | null;
  roe_signed_by: string;
  roe_signed_on: string | null;
  allow_destructive: boolean;
  destructive_authorized_by: string | null;
  destructive_authorized_at: string | null;
  /** The RoE authorizes scanning private, internal and loopback addresses. */
  allow_private_ips: boolean;
  /** The RoE authorizes testing a cloud metadata address. */
  allow_metadata_ip?: boolean;
  /** The RoE authorizes a port scan of the targets' hosts. */
  allow_port_scan: boolean;
  /** The RoE allows proof of impact: one harmless fact read where a weakness is proven. */
  allow_proof?: boolean;
  /** The RoE puts the filters in front of the application in scope. */
  filters_in_scope?: boolean;
  /** The RoE lets a model write requests, where a round asks for it. */
  allow_model_requests?: boolean;
  /** A design document may be read by a model outside the installation. */
  allow_design_to_model?: boolean;
  /** A finding the scan's browser witnessed keeps a picture of the page. */
  keep_screenshots: boolean;
  /** The project's own AI level; null follows the installation's. */
  ai_level?: "none" | "less" | "half" | "full" | null;
  /** The compliance frameworks this project is held to (catalog keys). */
  compliance_frameworks: string[];
  /** The edition of the OWASP Top 10 its reports count findings by. */
  /** The edition of the OWASP Top 10 its reports count by: one of those
   *  installed (GET /system/standards). */
  owasp_top10?: string;
  window_open: boolean;
  created_at: string;
  /** The version of its authorization record in force: none on a draft and
   *  on the sample project. */
  authorization?: Authorization | null;
  /** Set while the project's testing is halted: no scan of its targets
   *  starts or goes on until the halt is lifted. */
  halted_at?: string | null;
  /** Who halted it: the account, and the name as it was then. */
  halted_by?: string | null;
  halted_by_name?: string;
  halt_reason?: string;
}

export interface Target {
  id: string;
  project_id: string;
  type: TargetType;
  label: string;
  base_url: string;
  hostname: string;
  status: TargetStatus;
  verification_status: VerificationStatus;
  verification_method: VerificationMethod | null;
  verified_at: string | null;
  /** The practice target of the sample project. */
  is_sample?: boolean;
  /** The signed letter submitted for this target; one letter can cover several. */
  letter_document_id: string | null;
  created_at: string;
  /** How the scanner authenticates to this target ("none" = anonymous). */
  auth_kind: TargetAuthKind;
  /** The technology it is built on; picks stack-specific remediation examples. */
  tech_stack: ResolutionStack;
  /** The target's own scan settings: only what differs from the defaults. */
  scan_settings?: TargetScanSettings;
  scan_settings_updated_at?: string | null;
}

/** What every scan of one target must respect (absent = the default). */
export interface TargetScanSettings {
  /** Path prefixes the scanner never requests. */
  excluded_paths?: string[];
  /** Caps a plan's request rate; null = no ceiling. */
  max_rate_per_second?: number | null;
  /** Non-secret headers sent on every request. */
  extra_headers?: Record<string, string>;
  /** Words that mark a link of this target as doing something when it is
   *  asked for, beside the built-in list. */
  action_words?: string[];
  /** The scanner's requests skip certificate verification for this target. */
  accept_invalid_certificate?: boolean;
  /** The one password-reset test: the reset form's path, the field the
   *  account goes in, an account whose mailbox the tester owns. All or none. */
  reset_url?: string;
  reset_field?: string;
  reset_account?: string;
  /** The reset form is sent as JSON rather than as a form. */
  reset_json?: boolean;
  /** The idle-session test: minutes after which a session nobody uses should
   *  have ended (0 or absent: not tested; 60 at most). */
  idle_session_minutes?: number;
  /** A person's word that the target is an AI application: a scan with both
   *  keys asks its functions marked as taking a prompt the probes for one. */
  ai_application?: boolean;
}

/** A compliance framework a project can be held to. */
export interface ComplianceFramework {
  key: string;
  label: string;
  short: string;
  /** Among the four a project is held to that chose nothing. */
  default: boolean;
  controls: number;
  /** For a regulator's rules: the instruments it was read in. */
  instruments: { title: string; url: string }[];
}

/** What a reviewer said the tests of a flow may rest on. */
export interface FlowMarks {
  /** Requests of the chain (by index) that must not be left out. */
  must: number[];
  /** …that may happen only once. */
  once: number[];
  /** Numbers an earlier step settled: a request and one of its fields. */
  values: { link: number; field: string }[];
  /** A few words the flow's end shows when it went through. */
  success: string;
}

/** One request of a flow's chain, as a person reviews it. */
export interface FlowLink {
  index: number;
  /** e.g. "POST /checkout/pay". */
  request: string;
  writes: boolean;
  fields: {
    name: string;
    kind: string;
    /** "" for a value an earlier answer gives, and for a secret. */
    value: string;
    comes_from: string;
    secret: boolean;
    number: boolean;
  }[];
  status: number;
  led_to: string;
}

/** A recorded flow of a target: walked, reviewed, approved, tested. */
export interface Flow {
  id: string;
  target_id: string;
  name: string;
  status: "recorded" | "learned" | "approved";
  recording: { steps: number; starts_at: string; clicks: number; typed_into: string[] };
  chain: FlowLink[];
  /** What the last page said when the flow was walked. */
  shows: string;
  marks: FlowMarks;
  tests: { kind: string; title: string; sends: string[]; then_if_not_through: string[] }[];
  left_out: string[];
  learned_at: string | null;
  approved_at: string | null;
  created_at: string;
}

export type TargetAuthKind =
  | "none"
  | "header"
  | "cookie"
  | "api_key"
  | "form"
  | "browser"
  | "digest"
  | "certificate";

/** A target's auth configuration, with every secret value withheld. */
export interface TargetAuth {
  kind: TargetAuthKind;
  config: Record<string, unknown>;
  secret_set: boolean;
  updated_at: string | null;
  /** What the account may do, against the target's other accounts: higher is more. */
  rank?: number;
}

/** A further account of a target: the same login shapes, with a label. */
export interface TargetIdentity extends TargetAuth {
  id: string;
  label: string;
  rank: number;
}

export interface TargetAuthTestResult {
  ok: boolean;
  detail: string;
}

export type TargetBulkOutcome = "ok" | "created" | "duplicate" | "exists" | "invalid";

export interface TargetBulkRow {
  /** 1-based line in the paste, blank lines included. */
  line: number;
  input: string;
  base_url: string | null;
  hostname: string | null;
  label: string;
  outcome: TargetBulkOutcome;
  message: string;
  warning: string | null;
  target_id: string | null;
}

export interface TargetBulkResult {
  rows: TargetBulkRow[];
  created: number;
}

export interface VerificationInstructions {
  method: VerificationMethod;
  token: string;
  dns_record_name: string | null;
  dns_record_value: string | null;
  well_known_url: string | null;
  well_known_body: string | null;
  /** A letter is approved by a second person (the approval policy). */
  letter_second_approver?: boolean;
  /** How many other people could approve a letter: none, and one that needs
   *  a second person cannot be approved. */
  letter_other_reviewers?: number;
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
  /** The actor's address as it is now; "" for the system, and for an account
   *  that was deleted or whose personal data was erased. */
  actor_email: string;
  /** The account that did it (null: the system). An entry names its actor by
   *  this and by `actor_pseudonym`, not by an address. */
  actor_id?: string | null;
  actor_pseudonym?: string;
  action: string;
  entity_type: string;
  entity_id: string;
  project_id: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
  hash: string;
}

export interface AuditPage {
  items: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditFacets {
  actions: string[];
  entity_types: string[];
  /** Actor emails; "" is the system actor. */
  actors: string[];
}

/** How the signed checkpoints of the audit log stand against it. */
export interface AuditCheckpoints {
  ok: boolean;
  count: number;
  newest_seq: number | null;
  newest_at: string | null;
  newest_through_id: number | null;
  /** Entries after the newest checkpoint: the chain alone covers them. */
  entries_after: number;
  /** SHA-256 of the key checkpoints are signed with now. */
  key_fingerprint: string;
  /** One sentence for each checkpoint that does not hold. */
  problems: string[];
  /** Stretches without a checkpoint. */
  gaps: { after: string; before: string }[];
}

export interface AuditVerification {
  /** The chain verifies and every checkpoint holds. */
  ok: boolean;
  /** The chain alone. Absent from an older server: read as `ok`. */
  chain_ok?: boolean;
  entries: number;
  first_bad_id: number | null;
  checkpoints?: AuditCheckpoints | null;
}

// ── Phase 2 ──────────────────────────────────────────────────────────────

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Confidence = "low" | "medium" | "high";
export type ScanStatus =
  | "awaiting_approval"
  | "approved"
  | "running"
  | "awaiting_triage"
  | "completed"
  | "rejected"
  | "cancelled"
  | "killed"
  | "failed"
  | "blocked"
  | "queued";
export type ScanIntensity = "passive" | "active" | "thorough" | "safe";
export type ScanProfile = "quick" | "full" | "focus";
export type ScanEngine = "baseline" | "nuclei" | "zap" | "apk";
export type EvidenceState = "recorded" | "described" | "none";
/** Why a finding holds a report back from release. */
export type Awaiting = "evidence" | "sign_off" | "";

export type FindingStatus =
  | "open"
  | "confirmed"
  | "assigned"
  | "in_progress"
  | "fix_claimed"
  | "retest"
  | "closed"
  | "reopened"
  | "risk_accepted"
  | "false_positive"
  | "remediated";

/** Who retests a finding: the engine by itself, a plan a person approves (a
 *  class that changes the target), or a person by hand. */
export type RetestKind = "engine" | "plan" | "person";

export type Priority = "p1" | "p2" | "p3" | "p4";
export type ResolutionStack =
  | "generic"
  | "node"
  | "python"
  | "java"
  | "dotnet"
  | "php"
  | "go"
  | "ruby";
export type TestClass =
  | "security_headers"
  | "banner_disclosure"
  | "verbose_errors"
  | "directory_listing"
  | "input_reflection"
  | "insecure_cookies"
  | "sensitive_files"
  | "open_redirect"
  | "cors_misconfig"
  | "http_methods"
  | "transport_security"
  | "tls_certificate"
  | "well_known_files"
  | "page_content"
  | "api_exposure"
  | "client_scripts"
  | "host_header"
  | "injection_probes"
  | "out_of_band"
  | "graphql"
  | "input_validation"
  | "access_matrix"
  | "session_management"
  | "host_discovery"
  | "network_services"
  | "nuclei"
  | "zap";

export interface Scan {
  id: string;
  project_id: string;
  target_id: string;
  /** Who planned it — the approval policy may require a different approver. */
  requested_by: string;
  status: ScanStatus;
  profile: ScanProfile;
  intensity: ScanIntensity;
  severity_floor: Severity;
  test_classes: string[];
  destructive: boolean;
  /** Empty ({}) for a scan the gate blocked before a plan was built. */
  plan: Partial<ScanPlan>;
  /** Per-check coverage, keyed by test class. requests/below_floor/complete are absent on older runs. */
  engines: Record<
    string,
    {
      available: boolean;
      findings: number;
      detail: string;
      requests?: number;
      below_floor?: number;
      /** False when the check did not run to the end (halt, budget, failure). */
      complete?: boolean;
      /** The check crashed part-way; its result is incomplete, not clean. */
      failed?: boolean;
      /** An engine stopped at its time limit: what it found is kept, the rest was not tested. */
      partial?: boolean;
      /** Connections an engine tried outside the scope, which the scope proxy refused (count, and the first). */
      refused?: number;
      refused_example?: string;
      /** An engine that was started in a network of its own, whose only way out was the scope proxy. */
      confined?: boolean;
      /** Templates an engine left out on purpose, in a sentence: it ran all it was allowed to. */
      held_back?: string;
      /** What an engine said that is no finding: ZAP's informational alerts, each kind once
       *  with how many places, and a pause it reported that was not there when asked again. */
      noted?: string[];
      /** A destructive class's entry: what it says beside its findings, and
       *  the places it attacked — per path, the parameters it tried there. */
      said?: string;
      asked?: Record<string, string[]>;
      /** The "crawl" entry only: paths handed to the per-page checks, and whether the page cap cut it short. */
      pages?: string[];
      truncated?: boolean;
      /** The network checks of a range's scan only: the hosts discovery found. */
      hosts?: string[];
      /** The "api_exposure" entry: where the scan was served the target's own
       *  machine-readable API specification, which it kept. */
      spec?: string;
      /** The "crawl" entry: how many inputs its pages ask a visitor to fill
       *  in, and how each is sent. The inventory itself is asked for by
       *  itself (`GET /scans/{id}/inputs`): this travels with every scan. */
      inputs?: { found: number; http?: number; script?: number; elsewhere?: number };
      inputs_truncated?: boolean;
      /** The "crawl" entry of a rendering crawl: how many different calls to
       *  the application's own API the scan's browser saw its scripts make.
       *  Their shape is kept on the scan (`POST /scans/{id}/seen-api/import`
       *  sends them to the Function Catalog). */
      seen_api?: number;
      /** The "input_validation" entry: each test, and how the server answered it. */
      cases?: InputTestCase[];
      /** …and the forms (by path) whose page's own values were sent again after their tests. */
      put_back?: string[];
    }
  >;
  requests_made: number;
  requests_blocked: number;
  findings_new: number;
  findings_total: number;
  /** Findings closed as fixed that this run observed again. */
  findings_reopened: number;
  blocked_reasons: string[];
  error: string;
  /** Why the results are incomplete (kill switch, request budget, a failed check). */
  partial_reason: string;
  approved_at: string | null;
  decision_note: string;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  /** While running: the check or engine at work; Nuclei adds its own counters. */
  progress?: ScanProgress | null;
  /** 1-based place in line while the scan waits for a free slot. */
  queue_position?: number | null;
  /** A stop was asked for; a running scan ends at its next request. */
  stop_requested?: boolean;
  /** The schedule that created this run under its standing approval, if any. */
  schedule_id?: string | null;
  /** A round of a pentest: which pentest, and which round of it. */
  pentest_id?: string | null;
  round?: number | null;
  /** What changed against the target's previous completed scan (completed runs). */
  summary?: import("./types_scans").ScanSummary | null;
  /** The stages the run went through, once it has ended (absent on older runs). */
  timeline?: import("./types_scans").ScanStage[];
  /** Which executor claimed the run: "api", or a worker's id. */
  claimed_by?: string | null;
}

/** One input of a scan's inventory (api/app/scanning/inputs.py). Every word
 *  of it was written by the target's pages. */
export interface ScanInput {
  key: string;
  /** The first page that showed it. */
  page: string;
  /** What it is sent as ("" for a control without a name). */
  name: string;
  /** Its id on the page. */
  id?: string;
  /** For a control without a name in a form its page's script sends: how the
   *  scan's browser finds it again (#id, @label:…, @placeholder:…, @nth:3).
   *  It is then also `name`: what the engine calls the field. */
  handle?: string;
  tag: string;
  /** An input's type, or the tag (select, textarea). */
  kind: string;
  form_method: string;
  form_action: string;
  /** How it can be tested: its form is sent by the engine ("http"), by the
   *  page's own script ("script"), or to another site ("elsewhere"). */
  submit: "http" | "script" | "elsewhere";
  label: string;
  placeholder: string;
  required: boolean;
  pattern: string;
  minlength: number | null;
  maxlength: number | null;
  min: string;
  max: string;
  step: string;
  readonly: boolean;
  disabled: boolean;
  /** Whether a visitor sees it. A browser says so either way; the HTML alone
   *  can only say no. An input kept from the visitor is not tested. */
  visible: boolean | null;
  autocomplete: string;
  inputmode: string;
  options: string[];
  /** For a field the page keeps from its visitor (hidden, read-only,
   *  disabled): the kind of value its page wrote there — "number", "word",
   *  "generated", "empty" — never the value. "" for every other field. */
  value_shape?: string;
  /** "html", "browser", or both. */
  source: string;
  /** How many of the crawl's pages showed it. */
  pages: number;
}

/** A scan's input inventory, as `GET /scans/{id}/inputs` answers. */
export interface ScanInputs {
  inputs: ScanInput[];
  truncated: boolean;
  /** Per input key, the tests of the catalog that apply to it (none for an
   *  input the engine does not send). */
  tests: Record<string, string[]>;
  /** Per input key, why an input a form of the target sends has no test. */
  untested?: Record<string, string>;
}

export type InputTestOutcome =
  | "accepted"
  | "refused"
  | "server_error"
  | "reflected"
  /** A test that breaks no rule of the page, taken without a failure or an echo. */
  | "handled"
  | "inconclusive"
  | "not_sent";

/** One input test as a run recorded it (api/app/scanning/input_tests.py). */
export interface InputTestCase {
  key: string;
  name: string;
  test: string;
  method: string;
  /** The path the form sends to. */
  action: string;
  /** What was sent, as the evidence shows it (a long value by its length). */
  value: string;
  outcome: InputTestOutcome;
  why: string;
  status?: number;
  /** What the page's own script said in refusing the value, where the scan's
   *  browser saw it refuse ("" when it refused and said nothing). Absent when
   *  it was not seen to. */
  page_says?: string;
}

export interface ScanProgress {
  /** "starting", "auth", "crawl", "checks", "destructive", "store", or an engine ("nuclei", "zap"). */
  phase: string;
  /** Crawl phase: pages fetched so far. */
  pages?: number;
  check?: string;
  started_at?: string;
  /** An engine's own counters. */
  requests?: number;
  total?: number;
  percent?: number;
  templates?: number;
  /** Every stage of the run and how it stands; the one at work is "running". */
  stages?: import("./types_scans").ScanStage[];
  /** 1-based number of the stage at work, of `steps`. */
  step?: number;
  steps?: number;
  /** Requests the built-in checks have sent so far, and the plan's budget (0 = none). */
  sent?: number;
  budget?: number;
  /** When the run last did anything it reports. */
  active_at?: string;
  /** A wait for a person: "code" while the sign-in waits for a code someone
   *  types on the scan's page ("" otherwise), as which account, until when,
   *  and whether the code typed last for that sign-in was turned down. */
  waiting_for?: string;
  waiting_as?: string;
  waiting_until?: string;
  waiting_again?: boolean;
}

export interface ScopedEndpoint {
  function_id: string;
  path: string;
  method: string;
  name: string;
}

export interface ScanPlan {
  test_classes: string[];
  /** The impact classes the plan carries, least first (features/scans/impact.ts);
   *  absent on plans made before they were listed. */
  impact?: string[];
  severity_floor: Severity;
  scope_hosts: string[];
  estimated_requests: number;
  rate_per_second: number;
  scoped_endpoints: ScopedEndpoint[];
  destructive_classes: string[];
  notes: string[];
  // Engine settings frozen into the plan (absent on plans made before they existed).
  timeout_seconds?: number;
  max_requests?: number;
  user_agent?: string;
  nuclei_rate_limit?: number;
  nuclei_timeout_seconds?: number;
  zap_timeout_seconds?: number;
  /** ZAP attacks in this plan (both keys): the rules it runs, by id, and
   *  whether the persistent cross-site-scripting ones are among them. */
  zap_active?: boolean;
  zap_active_rules?: number[];
  zap_active_stored_xss?: boolean;
  /** Checks the selection asked for but Scan configuration has switched off. */
  skipped_checks?: string[];
  /** The approval policy requires someone other than the requester. */
  second_approver_required?: boolean;
  /** Present on a run a schedule created. */
  schedule?: { id: string; name: string; trigger: "schedule" | "manual" };
  /** An opted-in same-origin crawl runs first, with these caps. */
  crawl?: boolean;
  /** A separately recorded check on some saved plans. */
  model_requests?: boolean;
  crawl_max_pages?: number;
  crawl_max_depth?: number;
  /** The TCP ports a port scan asks (absent on a plan without one). */
  ports?: number[];
  /** The UDP services a port scan sends one query each (absent on a plan made
   *  before it did, which opens TCP connections and sends nothing). */
  udp_ports?: number[];
  /** A service that says nothing first is sent a short greeting to learn what it is. */
  service_probes?: boolean;
  /** Host discovery also sends an ICMP echo, where the scanner's host permits it. */
  icmp_discovery?: boolean;
  /** Default credentials are tried at the network services found (both keys
   *  of the destructive authorization). */
  network_logins?: boolean;
  /** Approved input tests: the forms and the tests of their fields; those
   *  the plan cannot run, and why (absent on a plan without any). */
  input_tests?: {
    forms: PlannedInputForm[];
    /** POST forms kept aside by a plan that may not send them. */
    held?: PlannedInputForm[];
    left_out?: { key: string; name: string; test: string; reason: string }[];
    /** The pages read once more when the tests are done, for a value a form
     *  kept that is written back somewhere else. */
    sweep?: string[];
  };
}

/** One form of an input-test plan. `samples` and a case's `value` are the
 *  plan's own values — the only ones the engine did not make itself. */
export interface PlannedInputForm {
  page: string;
  method: string;
  action: string;
  cases: { key: string; name: string; test: string; value?: string }[];
  samples?: Record<string, string>;
  purposes?: Record<string, string>;
  conceal?: string[];
  /** Tests of the form as a whole: "csrf" — sent as another site would send it. */
  form_tests?: string[];
}

export interface ScanRow extends Scan {
  target_hostname: string;
  /** Who asked for it, by name only ("" from an older server). */
  requested_by_name?: string;
  /** For a round of a pentest: the findings its rounds reported between
   *  them, each counted once. */
  pentest_findings?: number | null;
}

/** One request a scan sent (or the egress policy refused), in send order. */
export interface ScanRequest {
  seq: number;
  check: string;
  method: string;
  url: string;
  allowed: boolean;
  status: number | null;
  reasons: string[];
  elapsed_ms: number | null;
  created_at: string;
}

export interface SystemState {
  scanning_halted: boolean;
  halted_at: string | null;
  halt_reason: string;
  /** Who pressed the kill switch, by name ("" from an older server). */
  halted_by_name?: string;
  /** Whether the reader may resume: a Lead, an Admin, or whoever halted. */
  can_resume?: boolean;
}

/** One compliance control a finding is mapped to, resolved against the catalog. */
export interface ComplianceControl {
  framework: string;
  /** As a report names it, with its version: "PCI DSS v4.0.1". */
  framework_label: string;
  framework_short: string;
  control: string;
  /** Empty when the catalog no longer holds the control. */
  title: string;
}

/** What the vulnerability feed in use says of a finding's CVEs today, given
 *  only where that is not what the finding keeps. */
export interface FindingEpssNow {
  /** The CVE scored: the highest of those the finding names. */
  cve: string;
  score: number;
  percentile: number;
  scored_on: string | null;
  model_version: string;
}

/** EPSS (FIRST) for a finding that names a CVE: the score the finding keeps,
 *  as it stood when the finding was last stored. `known` false: it keeps none
 *  (no feed scored its CVEs then): "not known", never zero. */
export interface FindingEpss {
  known: boolean;
  /** The CVE scored: the one the finding names or, of several, the one the
   *  feed in use still gives that score to; "" where it has moved on since
   *  (the score is the highest of theirs). */
  cve: string;
  /** Probability of exploitation activity in the next 30 days, 0 to 1. */
  score: number | null;
  /** Share of all scored CVEs at or below it, 0 to 1. */
  percentile: number | null;
  /** The day of the scores it came from: "as of". */
  scored_on: string | null;
  /** The EPSS model that made it ("v2026.06.15"). */
  model_version?: string;
  age_days: number | null;
  /** Older than `stale_after_days`. */
  stale: boolean;
  stale_after_days: number;
  /** The feed in use today, where it says something else. */
  now?: FindingEpssNow | null;
}

export interface Finding {
  id: string;
  project_id: string;
  target_id: string;
  fingerprint: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  cvss_vector: string;
  cvss_score: number;
  /** The CVSS version `cvss_vector` is written in ("3.1", "3.0", "2.0",
   *  "4.0"), as the vector declares it; "" with no vector. */
  cvss_version?: string;
  owasp_category: string;
  /** Its category of the Top 10 of 2021 and of 2025, and of the API Security
   *  Top 10 of 2023 on a target that is an API; "" where none applies. */
  owasp_2021?: string;
  owasp_2025?: string;
  owasp_api?: string;
  /** Every mapping it was issued under, with the standard's version and
   *  where each came from. A list never has it; one finding read alone does. */
  mappings?: FindingMapping[];
  /** What the installed CWE list says of `cwe`: its name there, whether the
   *  list allows classifying a vulnerability by it (none, unknown, grouping,
   *  view, deprecated, prohibited, discouraged, allowed_with_review, allowed),
   *  which version of the list said so, and its reason where it does not. */
  cwe_listed?: { name: string; state: string; list_version: string; why_not: string } | null;
  cwe: string;
  /** CVE ids, ", "-separated ("CVE-2021-41773, CVE-2021-42013"); "" when none. */
  cve: string;
  endpoint: string;
  param: string;
  evidence: string;
  engine: ScanEngine;
  status: FindingStatus;
  times_seen: number;
  /** The other addresses this finding stands for: the same property of an
   *  answer, read at each of them by the scan that last reported it. */
  affected?: string[];
  last_seen_at: string;
  triage_note: string;
  created_at: string;
  catalog_function_id: string | null;
  trace: FindingTrace | null;
  // Phase 5
  cvss4_vector: string;
  cvss4_score: number;
  cvss4_proposed_vector: string;
  severity_confirmed: boolean;
  priority: Priority | null;
  /** One of its CVEs is known to be exploited: why the priority is a step higher. */
  known_exploited?: boolean;
  /** The day CISA added the CVE to its catalogue, and the version and release
   *  day of the catalogue that was read, where the feed carried it. */
  kev_added_on?: string | null;
  kev_catalog_version?: string;
  kev_catalog_date?: string | null;
  /** When a newer CVE feed matched a version on record and filed it, with no
   *  request sent; null once a scan, a build or a retest has seen it, and for
   *  every finding that was observed. */
  feed_matched_at?: string | null;
  /** EPSS for a finding that names a CVE, as the finding keeps it; null when
   *  it names none. It changes neither severity nor priority. */
  epss?: FindingEpss | null;
  assignee: FindingAssignee | null;
  fix_note: string;
  test_class: string;
  is_manual: boolean;
  last_retest_at: string | null;
  retest_reproduced: boolean | null;
  /** What the last retest or verification saw — for a Nuclei finding the
   *  request and the answer, credentials masked — or "". */
  retest_evidence?: string;
  /** Who retests it: the engine at the press of a button, a plan a person
   *  approves, or a person by hand — and, for a person's, why the engine
   *  cannot (api/app/retests.py `how`). */
  retest_kind?: RetestKind | "";
  retest_reason?: string;
  risk_accepted_until: string | null;
  risk_accepted_by: string | null;
  /** The client's person the risk was accepted on behalf of, as stated to
   *  whoever recorded it; "" where none was named. */
  risk_accepted_on_behalf_of?: string;
  /** Set while a false-positive rule (not a person) holds this as false positive. */
  suppressed_by_rule_id?: string | null;
  /** A lead, not yet a finding (see FindingRow.lead). */
  lead?: boolean;
  /** What stands behind it: a kept request and answer, a screenshot or an
   *  attached file ("recorded"), text only ("described"), or nothing. */
  evidence_state?: EvidenceState;
  /** The person who vouched for it, and when; null until someone has.
   *  `signed_off_origin` is "migration" for a sign-off read from the audit
   *  log when sign-offs began to be recorded. */
  signed_off_at?: string | null;
  signed_off_by?: string | null;
  signed_off_by_name?: string;
  signed_off_origin?: "person" | "migration" | "";
  /** Why a report with this finding in its body is not released: nothing is
   *  on record behind it, or nobody signed it off. "" where nothing holds. */
  awaiting?: Awaiting;
  allowed_transitions: FindingStatus[];
  /** Where it is and which runs report it (GET /findings/{id}). */
  target_label?: string;
  target_hostname?: string;
  found_by?: RunRef | null;
  last_seen_by?: RunRef | null;
  /** How it stands with its target's latest run. */
  latest_run?: LatestRun | null;
  /** The compliance controls a person mapped it to. Absent from older servers. */
  compliance?: ComplianceControl[];
  /** What a person added (PATCH /findings/{id}/text). `title` stays the title
   *  it was filed under; `title_override` is shown in its place where set. */
  title_override?: string;
  steps_to_reproduce?: string;
  impact?: string;
  tester_remediation?: string;
  tester_references?: FindingReference[];
  /** The testing-guide case it belongs to ("WSTG-INPV-05"), or "". */
  test_case_id?: string;
  /** A CVSS 3.1 rating a person gave it; `cvss_vector` is the engine's own. */
  person_cvss3_vector?: string;
  person_cvss3_score?: number;
  /** An imported finding: the tool it came from ("burp", "zap", "nuclei",
   *  "nessus") and who imported it ("" for a client viewer). */
  source_tool?: string;
  imported_by_name?: string;
  /** Other tools whose imported results named this finding too. */
  also_reported_by?: { tool: string; at: string }[];
  /** Which of its text may be changed: everything a person wrote, or only
   *  what a person adds to an engine's finding. */
  editable_fields?: string[];
}

/** A reference a person names for a finding. */
export interface FindingReference {
  title: string;
  url: string;
}

export interface Assignee {
  id: string;
  name: string;
  email: string;
  role: Role;
}

/** Who a finding is assigned to, as the API shows it to the signed-in user: a
 *  client viewer is given the name only (address and role are null). */
export type FindingAssignee = Pick<Assignee, "id" | "name"> & {
  email: string | null;
  role: Role | null;
};

export interface FindingRow {
  id: string;
  project_id: string;
  target_id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  cvss_score: number;
  cvss4_score: number;
  severity_confirmed: boolean;
  priority: Priority | null;
  known_exploited?: boolean;
  /** From the CVE feed, not observed yet (see Finding). */
  feed_matched_at?: string | null;
  cwe: string;
  cve: string;
  owasp_category: string;
  /** Its category of the 2025 list, from its weakness; "" where none applies. */
  owasp_2025?: string;
  endpoint: string;
  param: string;
  engine: ScanEngine;
  status: FindingStatus;
  is_manual: boolean;
  /** A lead, not yet a finding: an engine reported it without being sure, and
   *  no person has looked at it. Reports list it apart and count it in nothing
   *  until someone confirms it. Absent from a server older than leads. */
  lead?: boolean;
  /** As on a finding (see Finding.evidence_state, Finding.awaiting). */
  evidence_state?: EvidenceState;
  signed_off?: boolean;
  awaiting?: Awaiting;
  last_seen_at: string;
  target_hostname: string;
  /** Still current as of its target's latest completed scan — or, for a
   *  finding from an APK analysis, the latest analysis of its app: false once
   *  that run looked for it and no longer observes it. What reports count. */
  in_latest_scan: boolean;
  /** How it stands with that latest run. The Results panel's "Latest" shows
   *  what it `reported` (manual findings always count as reported). */
  latest_run: LatestRun;
  /** The target's name ("" when it has none: show the hostname). */
  target_label?: string;
  assignee_id?: string | null;
  /** Whoever it is assigned to, by name only ("" when nobody). */
  assignee_name?: string;
  /** The run that first reported it; null for a manual finding. */
  found_by?: RunRef | null;
  /** The latest run that reported it. */
  last_seen_by?: RunRef | null;
  /** A title a person gave an engine's finding ("" shows `title`), and the
   *  tool an imported finding came from ("" = not imported). */
  title_override?: string;
  source_tool?: string;
}

/** A scan a finding points to (GET /findings, GET /findings/{id}): the run
 *  that first reported it, or the latest run that reported it. A round of a
 *  pentest carries the pentest and its round number. */
export interface RunRef {
  scan_id: string;
  profile: ScanProfile;
  intensity: ScanIntensity;
  pentest_id: string | null;
  round: number | null;
  finished_at: string | null;
}

/** The saved views of the findings queue (GET /findings?view=…). */
export type FindingView =
  | "open"
  | "triage"
  | "retest"
  | "developers"
  | "mine"
  | "not_retested"
  | "closed"
  | "all";

/** How many findings each saved view holds (GET /findings/views). */
export type FindingViewCounts = Record<FindingView, number>;

/** `not_checked`: the latest run did not report it, but could not have — its
 *  check did not run, not in full, or only reads a choice of the code. Not
 *  reported, and not taken as fixed either. */
export type LatestRun = "reported" | "not_checked" | "no_longer_observed";

/** One way to confirm a fix; `run` is empty for a step done in the app. */
export interface VerifyStep {
  run: string;
  expect: string;
}

/** How many findings pass a filter, by severity and by status
 *  (GET /findings/summary): the counts a page shows without the findings. */
export interface FindingSummary {
  total: number;
  by_severity: Record<Severity, number>;
  by_status: Record<FindingStatus, number>;
  /** How many of them are leads. */
  leads?: number;
}

/** Remediation advice tailored to one finding (GET /findings/{id}/remediation). */
export interface FindingRemediation {
  /** "tester": a fix a tester wrote for this finding, in place of the generated advice. */
  source: "header" | "component" | "playbook" | "library" | "engine" | "informational" | "generic" | "tester";
  source_label: string;
  title: string;
  summary: string;
  short_term: string;
  permanent_fix: string;
  code_example: string;
  code_language: string;
  /** The stack the example is written for, and the target's own. */
  stack: ResolutionStack;
  target_stack: ResolutionStack;
  verify: VerifyStep[];
  references: string[];
  action: string;
  /** The scan engine's own advice, when a more specific source was chosen. */
  engine_advice: string;
}

// ── Phase 6: reporting ─────────────────────────────────────────────────────

export type ReportKind = "executive" | "technical" | "tracker" | "delta" | "closure";
export type ReportFormat = "pdf" | "html" | "docx" | "sarif" | "json" | "csv" | "xlsx" | "jira" | "sysreptor";
export type ReportLang = "en" | "id";

/** One mapping a finding was issued under: the standard, its version, the
 *  item, and where it came from. `origin`: `filed` (the check's own
 *  category), `cwe` (the list's own weaknesses; `basis` names the one),
 *  `continued` (carried on from the 2021 category in `basis`), `ours` (this
 *  product's reading of a list that names no weaknesses), `person` (a person
 *  wrote or approved it), `ai_approved` (a model proposed it, a person
 *  approved), `migration` (worked out at an upgrade), `computed` (not on
 *  record: worked out now, from today's tables). */
export interface FindingMapping {
  standard: string;
  version: string;
  item: string;
  origin: "filed" | "cwe" | "continued" | "ours" | "person" | "ai_approved" | "migration" | "computed";
  basis: string;
  /** ISO time; "" for one that is not on record. */
  issued_at: string;
  /** An ATT&CK technique's name; absent or "" for every other mapping. */
  title?: string;
  /** For a Top 10 category that is not what the other edition would lead a
   *  reader to expect: why. Absent or "" otherwise. */
  note?: string;
}

/** One standards file this installation reads (GET /system/standards). */
export interface InstalledStandard {
  id: string;
  version: string;
  /** weakness_list, controls, requirements, catalogue, techniques, crosswalk… */
  kind: string;
  title: string;
  source: string;
  published_at: string;
  /** ISO date: the day the file was read from its source. */
  retrieved: string;
  file: string;
  sha256: string;
  /** A table of this product's own, not a publisher's list. */
  ours: boolean;
}

export interface InstalledStandards {
  standards: InstalledStandard[];
  top10: { editions: string[]; new_projects_count_by: string; a_project_that_chose_nothing: string };
}

/** One standard, in one version, that a stored report used. */
export interface StandardUsed {
  standard: string;
  version: string;
  title: string;
  /** Where the list was read, and when. */
  source?: string;
  retrieved?: string;
  /** The vendored file and its SHA-256, for a list this product ships. */
  file?: string;
  sha256?: string;
  /** Findings of the report mapped to it on record, and those worked out
   *  when the report was generated. */
  findings?: number;
  computed?: number;
  /** The report's Top 10 table counts by this list. */
  counted_by?: boolean;
  /** A framework the project is held to. */
  held_to?: boolean;
  note?: string;
  as_of?: string;
}

/** What today's mapping tables would move in a project, or did. */
export interface MappingDrift {
  findings: number;
  moved: number;
  /** Findings with no mapping on record that today's tables give one. */
  never_issued: number;
  /** The first hundred of `moved`. */
  moves: { id: string; title: string; before: string[]; after: string[] }[];
}

export interface Report {
  id: string;
  project_id: string;
  kind: ReportKind;
  format: ReportFormat;
  lang: ReportLang;
  title: string;
  filename: string;
  content_type: string;
  size: number;
  finding_count: number;
  /** The targets the report was narrowed to; empty = the whole project. */
  targets: { id: string; hostname: string }[];
  base_report_id: string | null;
  generated_by_name: string;
  created_at: string;
  /** The findings it lists, in their status, severity and priority, are still
   *  what a report of the same scope would list now. */
  up_to_date: boolean;
  /** Set where reports of several projects are listed together (GET /reports). */
  project_name?: string;
  /** Which issue of its deliverable it is, and the one it replaces. */
  version: number;
  replaces_report_id: string | null;
  /** A later version of the same deliverable exists. */
  superseded: boolean;
  /** A draft until a person releases it; a client viewer is shown released
   *  reports only. `released_by_name` is empty on a report from before
   *  releases were recorded. */
  status: "draft" | "released";
  released_at: string | null;
  released_by_name: string;
  /** The reader may release it now. */
  releasable: boolean;
  /** SHA-256 (hex) of the file a download hands out now: the marked draft
   *  until release, the released document after. Empty where none is on
   *  record. `digest_origin` says when it was taken: as the report was
   *  generated, or at an upgrade, after it was stored. */
  sha256: string;
  digest_origin: "" | "capture" | "migration";
  /** What holds a draft back from release, as it was generated: how many
   *  findings of its body nobody had signed off, and how many had nothing on
   *  record behind them. `regenerate`: a draft from before that was
   *  recorded. Null where nothing holds it, and for a released report. */
  held?: { sign_off: number; evidence: number; regenerate: boolean } | null;
  /** Every standard and version it used, as stored when it was generated.
   *  Null on a report from before that was recorded. */
  standards?: StandardUsed[] | null;
}

// ── Phase 4: Focus Scan — spec ingest & Function Catalog ───────────────────

export type SpecFormat =
  | "markdown"
  | "openapi"
  | "postman"
  | "docx"
  | "pdf"
  | "har"
  | "wsdl"
  | "graphql"
  | "grpc";
export type DataSensitivity = "public" | "internal" | "confidential" | "restricted";
export type CatalogFunctionStatus = "pending" | "approved" | "excluded";

export interface CatalogParam {
  name: string;
  /** "path", "query", "header" — or, for a field of the request body, "body"
   *  (a property of a JSON document) or "form". Kept and not written into a
   *  body by the engine yet: "multipart" (a part of a multipart form), "xml"
   *  (a leaf element of an XML body), "message" (a field of a gRPC message)
   *  and "argument" (of a GraphQL field). */
  in: string;
  required: boolean;
  /** A body field only: its type and the rules the specification states. */
  type?: string;
  min?: number;
  max?: number;
  min_length?: number;
  max_length?: number;
  enum?: string[];
  format?: string;
  /** A password, a token: never tested, and no example of it is kept. */
  secret?: boolean;
}

export interface CatalogFunction {
  id: string;
  spec_document_id: string;
  target_id: string;
  name: string;
  method: string;
  path: string;
  params: CatalogParam[];
  role_required: string;
  data_sensitivity: DataSensitivity;
  business_rules: string;
  source_section: string;
  status: CatalogFunctionStatus;
  /** A person said this function, sent by POST, only reads. */
  reads_only?: boolean;
  /** How it is spoken to: "http", or "grpc" / "graphql" for a function that
   *  is listed and that the engine does not send as a function. */
  transport?: string;
  /** The security schemes its description asks for. */
  security?: { name: string; kind: string }[];
  /** What its request is made of beside its parameters: an XML body's
   *  template, a SOAPAction. */
  request?: { kind?: string; media?: string; template?: string; headers?: Record<string, string> };
  /** A person said this function hands what it is sent to a language model. */
  takes_prompt?: boolean;
  created_at: string;
}

export interface SpecDocument {
  id: string;
  project_id: string;
  target_id: string;
  filename: string;
  source_format: SpecFormat;
  size: number;
  sha256: string;
  function_count: number;
  approved_count: number;
  approved_at: string | null;
  created_at: string;
  /** How many functions the description holds, and how many of them the
   *  catalog kept and dropped. Null: read before the counts were kept. */
  parsed_count?: number | null;
  kept_count?: number | null;
  dropped_count?: number | null;
  /** What a person should know about how it was read. */
  warnings?: string[];
  /** Functions that are listed and that the engine does not send. */
  not_sent_count?: number;
}

export interface SpecDocumentDetail extends SpecDocument {
  functions: CatalogFunction[];
}

export interface FindingTrace {
  function_id: string;
  function_name: string;
  method: string;
  path: string;
  source_section: string;
  spec_document_id: string;
  spec_filename: string;
}

/** A request a scan sent and its answer, kept as proof of a finding: masked
 *  before it was stored, and cut to size. */
export interface FindingExchange {
  id: string;
  scan_id: string | null;
  role: "proof" | "compared" | "observed" | "retest";
  /** "" the scan's own session, "anonymous", or another account's label. */
  who: string;
  method: string;
  url: string;
  request_headers: [string, string][];
  request_body: string;
  request_body_bytes: number;
  request_body_cut: boolean;
  status: number;
  response_headers: [string, string][];
  response_body: string;
  response_body_bytes: number;
  response_body_cut: boolean;
  elapsed_ms: number;
  note: string;
  /** When the record was stored. */
  created_at: string;
  /** When the request was sent; null where nobody recorded it. */
  sent_at?: string | null;
  /** SHA-256 of the stored record, the name of its form, and where it was
   *  taken: "capture", or "migration" for a record older than digests. */
  digest?: string;
  digest_alg?: string;
  digest_origin?: string;
  /** Whether the stored record still matches its digest; null: it has none. */
  intact?: boolean | null;
  /** Set on a record a newer scan or retest superseded. */
  superseded_at?: string | null;
  /** The same request as a command to send it again. */
  curl: string;
}

export interface FindingProof {
  exchanges: FindingExchange[];
  screenshot: {
    content_type: string;
    size: number;
    created_at: string;
    digest?: string;
    digest_alg?: string;
    digest_origin?: string;
    intact?: boolean | null;
  } | null;
  /** What a newer scan or retest superseded, newest first. */
  earlier?: FindingExchange[];
  /** How many records no longer match the digest taken when they were stored. */
  changed?: number;
}

// ── Area F (UX review 2): users, audit, about ─────────────────────────────

/** A user as the Users page lists them (`GET /users`). */
export interface UserRow extends User {
  /** While failed sign-ins keep the account locked: until when. */
  locked_until?: string | null;
  /** When the account's personal data was erased (null: it was not). The row
   *  stays because work records refer to it; it can never sign in again. */
  erased_at?: string | null;
}

/** What erasing an account's personal data did (`POST /users/{id}/erase`). */
export interface EraseResult {
  user: UserRow;
  removed: Record<string, number>;
  rewritten: Record<string, number>;
  kept: Record<string, number>;
  /** Where the address can still be read: table, column and rows. */
  address_still_found: { table: string; column: string; rows: number }[];
  not_searched: string[];
  /** What new audit entries carry in place of the address. */
  pseudonym: string;
}

/** Days each class of data is kept after its project was closed (`ai_log`:
 *  after it was written); 0 keeps the class for good. */
export interface RetentionPeriods {
  proof: number;
  report: number;
  finding: number;
  ai_log: number;
}

export interface Retention extends RetentionPeriods {
  updated_at: string | null;
  /** A change is acted on a day after it was made; null where no period is set. */
  in_force_at: string | null;
  /** Set on the server (RS_SCAN_REQUEST_LOG_DAYS), shown beside the others. */
  request_log_days: number;
  /** What the next sweep would remove: class, kind of record, rows. */
  due: RetentionDue;
}

export type RetentionDue = Partial<Record<keyof RetentionPeriods, Record<string, number>>>;

/** An audit entry with the names of what it is about, as they are now
 *  (`GET /audit`); "" when unknown or gone. */
export interface NamedAuditEntry extends AuditEntry {
  actor_name?: string;
  entity_name?: string;
  target_name?: string;
  project_name?: string;
}

export interface NamedAuditPage {
  items: NamedAuditEntry[];
  total: number;
  limit: number;
  offset: number;
}

/** This installation, for everyone signed in (`GET /system/about`). */
export interface AboutInfo {
  version: string;
  /** What the image was built from; "" when not recorded. */
  build: string;
  engines: { key: string; name: string; available: boolean }[];
}

// ── Area B (UX review 2): the projects list ─────────────────────────────────

/** A row of the projects list (GET /projects): the project, and what the list
 *  says of it. */
export interface ProjectRow extends Project {
  /** Findings still needing work, by severity (every severity present). */
  open_findings: Record<Severity, number>;
  /** For whoever may read targets and scans; null for anyone else: how many
   *  targets it has, how many of its network targets are not verified yet,
   *  and how many scan plans wait for approval. */
  target_count: number | null;
  unverified_targets: number | null;
  plans_waiting: number | null;
}
