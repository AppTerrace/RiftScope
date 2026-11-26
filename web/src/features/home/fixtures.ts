/* Sample records for the Home and Approvals tests: a fictional client, Acme
   Retail, with one active project and one draft, three targets, and the
   roles' permissions as the API's matrix (api/app/rbac.py) gives them, as
   the second UX review decided: testers triage, developers fix what is
   assigned to them, leads accept risks. */
import type { LetterReview, ScheduleRow } from "@/features/approvals/types";
import type { FindingRow, Me, Project, Role, ScanRow, Severity } from "@/lib/types";
import type { AiProposal, Pentest, TargetSummary } from "@/lib/types_ext";

export const PERMISSIONS: Record<Role, string[]> = {
  Admin: [
    "users:read", "users:manage", "orgs:manage", "projects:read", "projects:manage", "projects:delete",
    "targets:read", "targets:manage", "targets:verify", "scans:run", "scans:resume", "findings:read",
    "findings:write", "findings:triage", "findings:fix", "findings:accept_risk", "reports:read",
    "reports:generate", "audit:read", "system:manage", "ai:propose", "ai:approve",
  ],
  Lead: [
    "users:read", "projects:read", "projects:manage", "targets:read", "targets:manage", "targets:verify",
    "scans:run", "scans:resume", "findings:read", "findings:write", "findings:triage", "findings:accept_risk",
    "reports:read", "reports:generate", "audit:read", "ai:propose", "ai:approve",
  ],
  Tester: [
    "projects:read", "targets:read", "scans:run", "findings:read", "findings:write", "findings:triage",
    "reports:read", "reports:generate", "ai:propose",
  ],
  Developer: ["projects:read", "targets:read", "findings:read", "findings:fix", "reports:read", "ai:propose"],
  ClientViewer: ["projects:read", "findings:read", "reports:read"],
};

const NAMES: Record<Role, [string, string]> = {
  Admin: ["u-admin", "Administrator"],
  Lead: ["u-lead", "Dana Lead"],
  Tester: ["u-tester", "Riko Tester"],
  Developer: ["u-dev", "Sam Developer"],
  ClientViewer: ["u-client", "Chris Client"],
};

export function me(role: Role): Me {
  const [id, name] = NAMES[role];
  return {
    id,
    email: `${name.split(" ")[0]!.toLowerCase()}@acme-review.test`,
    name,
    role,
    is_active: true,
    has_password: true,
    sso_linked: false,
    last_login_at: null,
    created_at: "2026-01-01T00:00:00Z",
    organization_id: role === "ClientViewer" ? "o1" : null,
    organization_name: role === "ClientViewer" ? "Acme Retail" : null,
    permissions: PERMISSIONS[role],
  };
}

export const USERS = (Object.keys(NAMES) as Role[]).map((r) => me(r));

const DAY = 86400_000;
export const at = (days: number) => new Date(Date.now() + days * DAY).toISOString();

export const ACTIVE: Project = {
  id: "pr1",
  organization_id: "o1",
  organization_name: "Acme Retail",
  name: "Q4 External Assessment",
  description: "",
  pic: "",
  status: "active",
  criticality: "medium",
  window_start: at(-13),
  window_end: at(18),
  roe_document: {
    id: "d1",
    kind: "roe",
    filename: "roe.pdf",
    content_type: "application/pdf",
    size: 3,
    sha256: "a",
    uploaded_at: at(-14),
  },
  roe_signed_by: "J. Park (CISO)",
  roe_signed_on: "2026-11-01",
  allow_destructive: false,
  destructive_authorized_by: null,
  destructive_authorized_at: null,
  allow_private_ips: false,
  allow_port_scan: false,
  keep_screenshots: false,
  compliance_frameworks: [],
  window_open: true,
  created_at: at(-20),
};

export const DRAFT: Project = {
  ...ACTIVE,
  id: "pr2",
  name: "Mobile app 2026",
  status: "draft",
  window_start: at(4),
  window_end: at(34),
  roe_document: null,
  roe_signed_by: "",
  roe_signed_on: null,
  window_open: false,
};

const none: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

function target(over: Partial<TargetSummary>): TargetSummary {
  return {
    id: "t",
    project_id: ACTIVE.id,
    type: "web_app",
    label: "",
    base_url: "https://x.test",
    hostname: "x.test",
    status: "ready",
    verification_status: "verified",
    verification_method: "dns_txt",
    verified_at: at(-10),
    letter_document_id: null,
    created_at: at(-12),
    auth_kind: "none",
    tech_stack: "generic",
    project_name: ACTIVE.name,
    project_status: "active",
    window_open: true,
    actionable: true,
    gate_reasons: [],
    open_findings: none,
    last_scan_at: null,
    last_scan_status: null,
    ...over,
  };
}

export const SHOP = target({
  id: "t1",
  label: "Shop web",
  base_url: "https://shop.acme-retail.test",
  hostname: "shop.acme-retail.test",
  open_findings: { critical: 1, high: 4, medium: 7, low: 5, info: 2 },
  last_scan_at: at(-1),
  last_scan_status: "awaiting_approval",
});

export const API = target({
  id: "t2",
  label: "Public API",
  base_url: "https://api.acme-retail.test",
  hostname: "api.acme-retail.test",
  open_findings: { ...none, high: 1, medium: 1, low: 1 },
  last_scan_at: at(-4),
  last_scan_status: "completed",
});

export const ADMIN_PORTAL = target({
  id: "t3",
  label: "Admin portal",
  base_url: "https://admin.acme-retail.test",
  hostname: "admin.acme-retail.test",
  status: "draft",
  verification_status: "unverified",
  verification_method: null,
  verified_at: null,
  actionable: false,
  gate_reasons: ["Target ownership is not verified"],
});

export const TARGETS = [SHOP, API, ADMIN_PORTAL];

export function scan(over: Partial<ScanRow>): ScanRow {
  return {
    id: "s",
    project_id: ACTIVE.id,
    target_id: SHOP.id,
    requested_by: "u-tester",
    status: "completed",
    profile: "full",
    intensity: "active",
    severity_floor: "info",
    test_classes: [],
    destructive: false,
    plan: {
      test_classes: ["security_headers", "nuclei"],
      estimated_requests: 78238,
      max_requests: 5000,
      rate_per_second: 4,
      nuclei_rate_limit: 20,
      nuclei_timeout_seconds: 3600,
      destructive_classes: [],
      second_approver_required: false,
    },
    engines: {},
    requests_made: 0,
    requests_blocked: 0,
    findings_new: 0,
    findings_total: 0,
    findings_reopened: 0,
    blocked_reasons: [],
    error: "",
    partial_reason: "",
    approved_at: null,
    decision_note: "",
    started_at: null,
    finished_at: null,
    created_at: at(-1),
    target_hostname: SHOP.hostname,
    pentest_id: null,
    round: null,
    ...over,
  };
}

/** A plan waiting for approval, Riko's; two completed pentest rounds; a full scan. */
export const AWAITING = scan({ id: "s-wait", status: "awaiting_approval", created_at: new Date(Date.now() - 3 * 3600_000).toISOString() });
export const SCANS: ScanRow[] = [
  AWAITING,
  scan({ id: "s-full", status: "completed", started_at: at(-2), finished_at: at(-2), created_at: at(-2), findings_total: 14, findings_new: 3 }),
  scan({ id: "s-r2", status: "completed", pentest_id: "pt1", round: 2, requested_by: "u-lead", started_at: at(-3), finished_at: at(-3), created_at: at(-3) }),
  scan({ id: "s-r1", status: "completed", pentest_id: "pt1", round: 1, requested_by: "u-lead", started_at: at(-3.1), finished_at: at(-3.1), created_at: at(-3.1) }),
  scan({ id: "s-api", target_id: API.id, target_hostname: API.hostname, status: "completed", started_at: at(-4), finished_at: at(-4), created_at: at(-4) }),
];

export const PENTEST: Pentest = {
  id: "pt1",
  target_id: SHOP.id,
  status: "open",
  note: "",
  started_by_name: "Dana Lead",
  closed_by_name: "",
  created_at: at(-3.2),
  closed_at: null,
  rounds: [1, 2].map((n) => ({
    scan_id: `s-r${n}`,
    round: n,
    status: "completed",
    families: [],
    destructive: false,
    estimated_requests: 600,
    requests_made: 500,
    findings_total: n === 1 ? 4 : 5,
    findings_new: n === 1 ? 4 : 5,
    partial_reason: "",
    requested_by_name: "Dana Lead",
    approved_by_name: "Dana Lead",
    created_at: at(-3),
    approved_at: at(-3),
    started_at: at(-3),
    finished_at: at(-3),
  })),
  families: [
    {
      key: "enumeration",
      title: "Directories and sensitive files",
      does: "",
      effects: "",
      both_keys: false,
      available: true,
      reason: "",
      tries: 0,
      done: false,
      last_round: null,
      last_detail: "",
      findings: 0,
      suggested: true,
    },
  ],
  waiting_round: null,
  next_round: 3,
  blocked: "",
  proposal: null,
};

export function finding(over: Partial<FindingRow>): FindingRow {
  return {
    id: "f",
    project_id: ACTIVE.id,
    target_id: SHOP.id,
    title: "A finding",
    severity: "medium",
    confidence: "high",
    cvss_score: 0,
    cvss4_score: 0,
    severity_confirmed: false,
    priority: null,
    cwe: "",
    cve: "",
    owasp_category: "",
    endpoint: "/",
    param: "",
    engine: "baseline",
    status: "open",
    is_manual: false,
    last_seen_at: at(-2),
    target_hostname: SHOP.hostname,
    in_latest_scan: true,
    latest_run: "reported",
    target_label: SHOP.label,
    assignee_name: "",
    found_by: null,
    last_seen_by: null,
    ...over,
  };
}

export function proposal(over: Partial<AiProposal>): AiProposal {
  return {
    id: "p",
    agent: "triage",
    status: "pending",
    subject_type: "finding",
    subject_id: "f1",
    project_id: ACTIVE.id,
    title: "Medium · CVSS 5.3 · P2",
    summary: "",
    proposed: { cvss4_vector: "CVSS:4.0/AV:N", cvss4_score: 5.3, severity: "medium", confidence: "high", priority: "p2", false_positive: false },
    rationale: "Derived from the finding's CVSS 3.1 vector.",
    mode: "heuristic",
    model: "built-in",
    redaction: {},
    usage: {},
    apply_ref: "",
    created_by_name: "Dana Lead",
    reviewed_by_name: null,
    reviewed_at: null,
    decision_note: "",
    created_at: new Date(Date.now() - 3600_000).toISOString(),
    ...over,
  };
}

/** A signed letter for the Admin portal, uploaded by Dana, waiting for review. */
export function letter(over: Partial<LetterReview>): LetterReview {
  return {
    document_id: "d-letter",
    filename: "admin-portal-authorization.pdf",
    uploaded_at: new Date(Date.now() - 2 * 3600_000).toISOString(),
    uploaded_by_name: "Dana Lead",
    project_id: ACTIVE.id,
    project_name: ACTIVE.name,
    organization_name: ACTIVE.organization_name,
    window_end: ACTIVE.window_end,
    targets: [
      {
        id: ADMIN_PORTAL.id,
        type: "web_app",
        label: ADMIN_PORTAL.label,
        hostname: ADMIN_PORTAL.hostname,
        base_url: ADMIN_PORTAL.base_url,
        registered_by_name: "Riko Tester",
      },
    ],
    can_approve: true,
    cannot_approve_reason: "",
    ...over,
  };
}

/** Riko's weekly quick scan of the Public API, waiting for its standing approval. */
export function schedule(over: Partial<ScheduleRow>): ScheduleRow {
  return {
    id: "sch1",
    project_id: ACTIVE.id,
    target_id: API.id,
    name: "Weekly passive",
    profile: "quick",
    intensity: "passive",
    checks: null,
    rate_per_second: null,
    use_nuclei: false,
    options: {},
    cadence: "weekly",
    interval_hours: null,
    time_of_day: "02:00",
    weekdays: [0],
    cadence_label: "weekly on Mon at 02:00 UTC",
    enabled: true,
    next_run_at: at(3),
    last_run_at: null,
    last_result: "",
    last_detail: "",
    last_scan: null,
    created_by: "u-tester",
    changed_by: "u-tester",
    changed_by_name: "Riko Tester",
    approved_by: null,
    approved_by_name: null,
    approved_at: null,
    second_approver_required: false,
    approval_problem: "The schedule has no standing approval",
    created_at: new Date(Date.now() - 40 * 60_000).toISOString(),
    updated_at: new Date(Date.now() - 40 * 60_000).toISOString(),
    target_label: API.label,
    target_hostname: API.hostname,
    project_name: ACTIVE.name,
    organization_name: ACTIVE.organization_name,
    ...over,
  };
}
