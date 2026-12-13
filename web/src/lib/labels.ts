import type {
  Criticality,
  ProjectStatus,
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

export const PROJECT_STATUS: Record<
  ProjectStatus,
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
  mobile_app: "Mobile app",
  network_range: "Network range",
};

export const VERIFICATION_STATUS: Record<
  VerificationStatus,
  { label: string; tone: "accent" | "neutral" | "danger" | "pending" }
> = {
  unverified: { label: "Unverified", tone: "pending" },
  pending: { label: "Check failed", tone: "danger" },
  pending_review: { label: "Letter in review", tone: "pending" },
  verified: { label: "Verified", tone: "accent" },
  revoked: { label: "Revoked", tone: "danger" },
};

export const VERIFICATION_METHOD: Record<VerificationMethod, string> = {
  dns_txt: "DNS TXT",
  well_known: "Well-known file",
  signed_letter: "Signed letter",
  practice: "Practice target of this install",
};

export const TARGET_AUTH_KIND: Record<
  import("./types").TargetAuthKind,
  { label: string; hint: string }
> = {
  none: { label: "None (anonymous)", hint: "Scan as an unauthenticated visitor" },
  header: { label: "Request header", hint: "A static header, e.g. Authorization: Bearer <token>" },
  cookie: { label: "Session cookie", hint: "A Cookie header, e.g. a session pasted from a browser" },
  api_key: { label: "API key", hint: "A key sent as a header or a query parameter" },
  form: {
    label: "Login with username & password",
    hint: "Replay the sign-in — an HTML form or a JSON API — and carry the session",
  },
  browser: {
    label: "Sign in with a browser",
    hint: "For a login a request cannot replay — a page built by script, single sign-on: the scanner's own browser signs in, and the scan carries the session it is given",
  },
  digest: {
    label: "HTTP Digest",
    hint: "A user name and a password the server asks for with a Digest challenge: each request answers it with a hash, never the password",
  },
  certificate: {
    label: "Client certificate only",
    hint: "Mutual TLS and nothing beside it: every connection presents the certificate. A certificate can also be added to any other method",
  },
};

/** One-line summary of an audit entry's details, e.g. `profile=full  intensity=active`. */
export function summarizeAuditDetails(d: Record<string, unknown>): string {
  return Object.entries(d)
    .map(([k, v]) => [k, detailValue(v)] as const)
    // An empty note or error says nothing; `error=` on a clean scan reads like a failure.
    .filter(([, v]) => v !== "")
    .slice(0, 3)
    .map(([k, v]) => `${k}=${v}`)
    .join("  ");
}

/** One detail as text: a list joined with "/", and a set of counts (what a
 *  deletion removed) as its non-zero entries, `findings:14/reports:1`. */
function detailValue(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (Array.isArray(v)) return v.join("/");
  if (typeof v === "object") {
    return Object.entries(v)
      .filter(([, n]) => n !== 0 && n !== "" && n !== null && n !== undefined)
      .map(([k, n]) => `${k}:${String(n)}`)
      .join("/");
  }
  return String(v);
}

/** Entity types as shown; pre-rename "engagement" entries read as projects. */
export function auditEntityLabel(entityType: string): string {
  return entityType === "engagement" ? "project" : entityType;
}

export function auditActionLabel(action: string): string {
  return action
    // Entries recorded before projects were renamed from engagements are immutable.
    .replace(/^engagement\./, "project.")
    .replace(/[._]/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .replace("Roe", "RoE")
    .replace("Dns", "DNS");
}


// ── Phase 2 ──────────────────────────────────────────────────────────────

import type {
  Confidence,
  FindingStatus,
  InputTestOutcome,
  ScanEngine,
  ScanInput,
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
  quick: { label: "Quick", hint: "Report High/Critical findings only (CVSS 7.0 and above)" },
  full: { label: "Full", hint: "Report findings at every severity" },
  focus: { label: "Focus", hint: "Scope to approved spec functions" },
};

export const SCAN_INTENSITY: Record<ScanIntensity, { label: string; hint: string }> = {
  passive: { label: "Passive", hint: "Reads the base page only — a handful of requests" },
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
  assigned: { label: "Assigned", tone: "pending" },
  in_progress: { label: "In progress", tone: "pending" },
  fix_claimed: { label: "Fix claimed", tone: "pending" },
  retest: { label: "Retesting", tone: "pending" },
  closed: { label: "Closed", tone: "accent" },
  reopened: { label: "Reopened", tone: "danger" },
  risk_accepted: { label: "Risk accepted", tone: "neutral" },
  false_positive: { label: "False positive", tone: "neutral" },
  remediated: { label: "Remediated", tone: "accent" },
};

/** Findings that still need work; closed, remediated, risk-accepted and
 *  false-positive ones are done. */
export const UNRESOLVED_STATUSES: FindingStatus[] = [
  "open", "confirmed", "assigned", "in_progress", "fix_claimed", "retest", "reopened",
];

export const PRIORITY: Record<
  import("./types").Priority,
  /** `short` is when it is due, for a badge or a choice: "P1 · fix now". */
  { label: string; hint: string; short: string; tone: "danger" | "pending" | "neutral" }
> = {
  p1: { label: "P1", hint: "Urgent — fix now", short: "fix now", tone: "danger" },
  p2: { label: "P2", hint: "High — fix this cycle", short: "this cycle", tone: "danger" },
  p3: { label: "P3", hint: "Medium — scheduled", short: "scheduled", tone: "pending" },
  p4: { label: "P4", hint: "Low — backlog", short: "backlog", tone: "neutral" },
};

/** The saved views of the findings queue, in the order the tabs show them
 *  (GET /findings?view=…), with what each holds. */
export const FINDING_VIEW: Record<import("./types").FindingView, { label: string; hint: string }> = {
  open: { label: "Open work", hint: "Everything that still needs work" },
  triage: { label: "To triage", hint: "Open or reopened: nobody has decided about it yet" },
  retest: { label: "Fix to verify", hint: "A fix was claimed, or a retest is under way" },
  not_retested: {
    label: "Not checked by latest run",
    hint: "Still open, and the target's latest run did not check it again",
  },
  developers: { label: "With developers", hint: "Assigned, or a fix is in progress" },
  mine: { label: "Assigned to me", hint: "Open findings assigned to you" },
  closed: { label: "Closed", hint: "Fixed, a false positive, or a risk accepted" },
  all: { label: "All", hint: "Every finding you can see" },
};

export const FINDING_VIEW_ORDER: import("./types").FindingView[] = [
  "open", "triage", "retest", "not_retested", "developers", "mine", "closed", "all",
];

export const RESOLUTION_STACK: Record<import("./types").ResolutionStack, string> = {
  generic: "Generic",
  node: "Node.js",
  python: "Python",
  java: "Java",
  dotnet: ".NET",
  php: "PHP",
  go: "Go",
  ruby: "Ruby",
};


// ── Phase 6 ────────────────────────────────────────────────────────────────

import type { ReportFormat, ReportKind, ReportLang } from "./types";

export const REPORT_KIND: Record<ReportKind, { label: string; hint: string }> = {
  executive: { label: "Executive summary", hint: "Risk posture for leadership" },
  technical: { label: "Technical report", hint: "Every finding, in full" },
  tracker: { label: "Tracker export", hint: "Spreadsheet or issue tracker" },
  delta: { label: "Delta report", hint: "Change since a prior report" },
  closure: { label: "Closure letter", hint: "A status letter while findings are open" },
};

export const REPORT_FORMAT: Record<ReportFormat, string> = {
  pdf: "PDF",
  html: "HTML (one file)",
  docx: "Word (DOCX)",
  sarif: "SARIF",
  json: "JSON",
  csv: "CSV",
  xlsx: "Excel (XLSX)",
  jira: "Jira JSON",
  sysreptor: "SysReptor JSON",
};

export const REPORT_LANG: Record<ReportLang, string> = {
  en: "English",
  id: "Bahasa Indonesia",
};

// Mirrors the backend REPORT_FORMATS matrix.
export const REPORT_FORMATS: Record<ReportKind, ReportFormat[]> = {
  executive: ["pdf", "html", "docx", "json"],
  technical: ["pdf", "html", "docx", "sarif", "json", "sysreptor"],
  tracker: ["csv", "xlsx", "jira", "json"],
  delta: ["pdf", "html", "docx", "json"],
  closure: ["pdf", "html", "docx"],
};

export const ENGINE_LABEL: Record<ScanEngine, string> = {
  baseline: "Baseline",
  nuclei: "Nuclei",
  zap: "ZAP",
  apk: "APK analysis",
};

/** The checks of the APK analysis (a finding's `test_class`). */
export const APK_CHECK: Record<string, { label: string; hint: string }> = {
  apk_manifest: { label: "Manifest", hint: "App flags, SDK levels, exported components, permissions, link schemes" },
  apk_network: { label: "Network", hint: "Cleartext traffic, the network security configuration, URLs in the app" },
  apk_signing: { label: "Signing", hint: "Signature schemes and the signing certificate" },
  apk_secrets: { label: "Secrets", hint: "Credentials and key files shipped inside the app" },
  apk_code: { label: "Code", hint: "Switched-off TLS validation, WebView bridges, weak ciphers" },
  apk_components: {
    label: "Components",
    hint: "Bundled libraries with a known CVE, by the imported CVE feed",
  },
  apk_mobsf: { label: "MobSF", hint: "Manifest, code, certificate, network and binary analysis by MobSF" },
  apk_ai_review: {
    label: "Code review",
    hint: "Findings a person approved from the AI review of the decompiled code, or of what was read of an iOS app",
  },
  // An iOS app, from its IPA.
  ipa_bundle: { label: "Bundle", hint: "Info.plist: URL schemes, file sharing, the oldest iOS the app runs on" },
  ipa_transport: { label: "Transport", hint: "App Transport Security and the exceptions the app makes to it" },
  ipa_signing: { label: "Signing", hint: "The provisioning profile and the entitlements: a build that can be debugged" },
  ipa_binary: { label: "Executable", hint: "Position independence, stack protection — where the executable can be read" },
  ipa_secrets: { label: "Secrets", hint: "Credentials shipped in the bundle's files and the executable's strings" },
  ipa_components: { label: "Frameworks", hint: "The libraries the app bundles, listed; not yet matched against the CVE feed" },
};

/** The stages of the deep analysis, in the order they run. */
export const APK_STAGE: { id: string; label: string; hint: string }[] = [
  { id: "mobsf", label: "MobSF", hint: "The file is sent to this installation's MobSF and its report is read" },
  { id: "decompile", label: "Decompile", hint: "jadx and apktool turn an Android app back into code; its own classes are chosen for review. An iOS app is not decompiled" },
  { id: "ai_review", label: "AI code review", hint: "The chosen code — for an iOS app, its property lists and the strings of its executable — is reviewed; what it proposes waits for a person's approval" },
];

/** The APK checks in the order they run and are shown. */
export const APK_CHECK_ORDER = [
  "ipa_bundle",
  "ipa_transport",
  "ipa_signing",
  "ipa_binary",
  "ipa_secrets",
  "ipa_components",
  "apk_manifest",
  "apk_network",
  "apk_signing",
  "apk_secrets",
  "apk_code",
  "apk_components",
  "apk_mobsf",
  "apk_ai_review",
];

export const TEST_CLASS: Record<
  TestClass,
  /** `approved`: planned only with the input tests a person approved, never
   *  chosen as a check or part of an intensity. */
  { label: string; hint: string; engine?: boolean; network?: boolean; approved?: boolean; accounts?: boolean }
> = {
  security_headers: { label: "Security headers", hint: "Missing or weak HSTS, CSP, nosniff, …" },
  banner_disclosure: { label: "Version disclosure", hint: "Server / X-Powered-By banners" },
  verbose_errors: { label: "Verbose errors", hint: "Stack traces on error paths" },
  directory_listing: { label: "Directory listing", hint: "Auto-indexed directories" },
  input_reflection: { label: "Input reflection", hint: "Unescaped reflection by context, database errors — flag only" },
  insecure_cookies: { label: "Cookie flags", hint: "Secure / HttpOnly / SameSite" },
  sensitive_files: { label: "Sensitive files", hint: "/.env, /.git, backups, phpinfo" },
  open_redirect: { label: "Open redirect", hint: "Redirect parameters: header, in-page and //host forms" },
  cors_misconfig: { label: "CORS policy", hint: "Reflected, null, wildcard or look-alike origins" },
  http_methods: { label: "HTTP methods", hint: "TRACE, PUT, DELETE advertised — read only" },
  transport_security: { label: "Transport security", hint: "Cleartext HTTP, missing HTTPS redirect" },
  tls_certificate: { label: "TLS certificate", hint: "Expiry, host name, trust, weak signature, TLS 1.0/1.1" },
  well_known_files: { label: "security.txt & robots.txt", hint: "No security.txt; robots.txt naming sensitive paths" },
  page_content: { label: "Page content", hint: "Mixed content, missing SRI, forms without a CSRF token, cacheable signed-in pages" },
  api_exposure: { label: "API exposure", hint: "Swagger / OpenAPI docs, GraphQL introspection" },
  client_scripts: { label: "JavaScript files", hint: "Outdated libraries, credentials in scripts, exposed source maps" },
  host_header: { label: "Forwarded host", hint: "Links and redirects built from X-Forwarded-Host" },
  injection_probes: {
    label: "Injection probes",
    hint: "Template injection, header injection and path traversal in the parameters a page takes",
  },
  out_of_band: {
    label: "Out of band (SSRF)",
    hint: "Hands the target an address of the callback listener and hears whether it is fetched",
  },
  graphql: {
    label: "GraphQL fields",
    hint: "Query fields asked with a quote in a string argument: database errors, stack traces, batching",
  },
  input_validation: {
    label: "Input tests",
    hint: "The approved tests of the inputs a crawl found: what the server takes that the page refuses",
    approved: true,
  },
  access_matrix: {
    label: "Access matrix",
    hint: "What one account of the target, and nobody, reaches of what another account is shown — GET only",
    accounts: true,
  },
  session_management: {
    label: "Session handling",
    hint: "Whether signing in renews the session, logging out ends it, and a one-time code is waited for; tokens read offline",
    accounts: true,
  },
  host_discovery: {
    label: "Host discovery",
    hint: "Which addresses of a network range have a host behind them",
    network: true,
  },
  network_services: {
    label: "Network services",
    hint: "Which TCP ports of a host accept a connection, and what answers there",
    network: true,
  },
  nuclei: { label: "Nuclei", hint: "External engine (non-destructive templates)", engine: true },
  zap: { label: "ZAP baseline", hint: "External engine (passive scan)", engine: true },
};

/** The built-in checks. A finding from one of these can be retested
 *  automatically (the API's `is_retestable`), and so can a Nuclei finding, by
 *  its template; manual findings and ZAP's are verified by hand. The two
 *  network checks are not among
 *  them: a port scan is asked for as its own option, never chosen as a check
 *  or switched off in Scan configuration. */
export const BASELINE_TEST_CLASSES = (Object.keys(TEST_CLASS) as TestClass[]).filter(
  (t) => !TEST_CLASS[t].engine && !TEST_CLASS[t].network && !TEST_CLASS[t].approved,
);

/** The checks one finding's retest can run again: the built-in ones, less
 *  those that ask as an account — what they find rests on the target's
 *  accounts and on what each is shown, which a scan sets up and a retest
 *  does not (the API's `is_retestable`). */
export const RETESTABLE_TEST_CLASSES = BASELINE_TEST_CLASSES.filter((t) => !TEST_CLASS[t].accounts);

/** The input-test catalog (api/app/scanning/input_tests.py, `TESTS`), as a
 *  person reads it: what each test sends. */
export const INPUT_TEST: Record<string, string> = {
  required_empty: "Empty required field",
  too_long: "Longer than allowed",
  too_short: "Shorter than allowed",
  pattern_mismatch: "Breaks the pattern",
  wrong_type: "Wrong type",
  below_min: "Below the minimum",
  above_max: "Above the maximum",
  negative_number: "Negative number",
  not_an_option: "Choice not offered",
  special_characters: "Quotes and brackets",
  oversized: "5,000 characters",
  // By what the field holds, where the page states no rule.
  zero_amount: "Zero amount",
  huge_number: "Twenty digits",
  decimal_places: "Extra decimals",
  exponent_number: "Exponent notation",
  impossible_date: "Date that does not exist",
  unicode_text: "Unicode text",
  nul_byte: "NUL byte",
  duplicate_parameter: "Sent twice",
  array_parameter: "Sent as a list",
  // Rules only the page's script knows: sent where the page refused them.
  script_required: "Empty value, asked of the page",
  script_too_short: "One character, asked of the page",
  script_too_long: "300 characters, asked of the page",
  // A field the page keeps from its visitor, sent with another value.
  hidden_changed: "Hidden field changed",
  readonly_changed: "Read-only field changed",
  disabled_sent: "Disabled field sent",
  // The form as a whole, sent from somewhere other than its own page.
  csrf_no_token: "Without its token",
  csrf_cross_site: "From another site",
  csrf_forged: "Without its token, from another site",
};

/** The tests that change a field its page keeps from the visitor: where the
 *  application takes one, what the page fixed (a price, a state) is changed. */
export const KEPT_FIELD_TESTS = new Set(["hidden_changed", "readonly_changed", "disabled_sent"]);

/** How the server answered an input test. "Accepted" is the bad one: it took
 *  a value the page refuses. "No effect" is a test that breaks no rule of the
 *  page (quotes and brackets, an oversized value), taken without a failure
 *  and without being written back as sent. */
export const INPUT_TEST_OUTCOME: Record<
  InputTestOutcome,
  { label: string; tone: "danger" | "outline" | "neutral" }
> = {
  accepted: { label: "Accepted", tone: "danger" },
  server_error: { label: "Server error", tone: "danger" },
  reflected: { label: "Written back", tone: "danger" },
  refused: { label: "Refused", tone: "neutral" },
  handled: { label: "No effect", tone: "neutral" },
  inconclusive: { label: "Inconclusive", tone: "outline" },
  not_sent: { label: "Not sent", tone: "outline" },
};

/** How an input can be tested. */
export const INPUT_SUBMIT: Record<ScanInput["submit"], { label: string; hint: string }> = {
  http: { label: "form", hint: "Its form sends it: the engine can send it too" },
  script: {
    label: "script",
    hint:
      "The page's own script sends it: tested where the project authorizes state-changing tests " +
      "and the scanner has a browser to see what the script sends",
  },
  elsewhere: { label: "other site", hint: "Its form sends it to another site: out of scope" },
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
  har: "Recording (HAR)",
  wsdl: "WSDL (SOAP)",
  graphql: "GraphQL schema",
  grpc: "gRPC (.proto)",
};


/** How a role is named on screen. */
export const ROLE_LABEL: Record<string, string> = {
  Admin: "Admin",
  Lead: "Lead",
  Tester: "Tester",
  Developer: "Developer",
  ClientViewer: "Client viewer",
};

/** How a scan is named in a trail and a tab title: kind, target (by its name
 *  where the scan carries it, GET /scans/:id does), day. */
export function scanLabel(
  s: Pick<import("./types").ScanRow, "profile" | "target_hostname" | "created_at"> & {
    target_label?: string;
    round?: number | null;
  },
): string {
  const kind = s.round
    ? `Pentest round ${s.round}`
    : s.profile
      ? `${s.profile.charAt(0).toUpperCase()}${s.profile.slice(1)} scan`
      : "Scan";
  const day = new Date(s.created_at).toLocaleDateString("en-GB", { day: "numeric", month: "short" });
  return [kind, s.target_label || s.target_hostname, day].filter(Boolean).join(" · ");
}
