from enum import StrEnum


class ProjectStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    CLOSED = "closed"


class Criticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TargetType(StrEnum):
    WEB_APP = "web_app"
    API = "api"
    HOST = "host"
    # An Android app, added by uploading its APK and analysed from that file
    # (app/apk/). It is never scanned over the network: see app/gate.py.
    MOBILE_APP = "mobile_app"
    # A network range (``10.0.0.0/24``): the hosts in it are found and their
    # services listed. No web application is assumed, so none of the web
    # checks, the crawl, a login or the external engines apply to it.
    NETWORK_RANGE = "network_range"


# Targets that live on the network: verified, scanned, scheduled, logged in to.
NETWORK_TARGET_TYPES = (TargetType.WEB_APP, TargetType.API, TargetType.HOST)


class TargetStatus(StrEnum):
    DRAFT = "draft"
    READY = "ready"
    RETIRED = "retired"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"
    PENDING = "pending"
    PENDING_REVIEW = "pending_review"
    VERIFIED = "verified"
    REVOKED = "revoked"


class VerificationMethod(StrEnum):
    DNS_TXT = "dns_txt"
    WELL_KNOWN = "well_known"
    SIGNED_LETTER = "signed_letter"
    # The practice target that comes with the install (app/practice.py): no
    # proof was asked, because it is the operator's own. The gate opens for a
    # target verified this way only in the sample project, and only while its
    # address is the one the install is configured with.
    PRACTICE = "practice"


class DocumentKind(StrEnum):
    ROE = "roe"
    AUTHORIZATION_LETTER = "authorization_letter"


class ScanStatus(StrEnum):
    # plan -> AWAIT HUMAN APPROVAL -> execute -> completed; review happens per finding.
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    RUNNING = "running"
    AWAITING_TRIAGE = "awaiting_triage"  # legacy: no longer entered (migration 0012)
    COMPLETED = "completed"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    KILLED = "killed"
    FAILED = "failed"
    BLOCKED = "blocked"
    QUEUED = "queued"  # retained for back-compat


TERMINAL_SCAN_STATUSES = (
    ScanStatus.COMPLETED,
    ScanStatus.REJECTED,
    ScanStatus.CANCELLED,
    ScanStatus.KILLED,
    ScanStatus.FAILED,
    ScanStatus.BLOCKED,
)


class ScanIntensity(StrEnum):
    # All non-destructive; intensity bounds request volume and which probes run.
    PASSIVE = "passive"
    ACTIVE = "active"
    THOROUGH = "thorough"
    SAFE = "safe"  # retained for back-compat; treated as ACTIVE


class TargetAuthKind(StrEnum):
    """How RiftScope logs in to a target before scanning its authenticated surface.

    A target's credentials are supplied by its owner (ownership is already
    verified) and stored encrypted at rest. ``NONE`` is a plain anonymous scan.
    """

    NONE = "none"
    HEADER = "header"  # a static request header, e.g. Authorization: Bearer <token>
    COOKIE = "cookie"  # a static Cookie header value, e.g. session=<value>
    API_KEY = "api_key"  # a key sent as a header or a query parameter
    FORM = "form"  # replay a form login, then carry the session cookies
    # Sign in with the scan's own browser (a page built by script, single
    # sign-on), then carry the session it was given.
    BROWSER = "browser"
    # HTTP Digest: a user name and a password, answered to each challenge of
    # the target's by a hash (app/scanning/digest.py).
    DIGEST = "digest"
    # A client certificate (mutual TLS) and nothing beside it. A certificate
    # may also ride beside any of the kinds above (app/scanning/client_cert.py).
    CERTIFICATE = "certificate"


class TestClass(StrEnum):
    SECURITY_HEADERS = "security_headers"
    BANNER_DISCLOSURE = "banner_disclosure"
    VERBOSE_ERRORS = "verbose_errors"
    DIRECTORY_LISTING = "directory_listing"
    INPUT_REFLECTION = "input_reflection"
    INSECURE_COOKIES = "insecure_cookies"
    SENSITIVE_FILES = "sensitive_files"
    OPEN_REDIRECT = "open_redirect"
    CORS_MISCONFIG = "cors_misconfig"
    HTTP_METHODS = "http_methods"
    TRANSPORT_SECURITY = "transport_security"
    TLS_CERTIFICATE = "tls_certificate"
    WELL_KNOWN_FILES = "well_known_files"  # security.txt, robots.txt
    PAGE_CONTENT = "page_content"  # mixed content, subresource integrity, caching
    API_EXPOSURE = "api_exposure"  # API documentation, GraphQL introspection
    # The scripts a page loads: outdated libraries, credentials, source maps.
    CLIENT_SCRIPTS = "client_scripts"
    HOST_HEADER = "host_header"  # links built from a forwarded-host header
    # The parameters a page is known to take (app/scanning/active_probes.py):
    # template injection, header injection, path traversal.
    INJECTION_PROBES = "injection_probes"
    # …and what only shows somewhere else: an address handed to the target
    # and fetched by it (server-side request forgery), heard by app/oast.
    OUT_OF_BAND = "out_of_band"
    # The fields of a GraphQL endpoint's query type, asked one by one
    # (app/scanning/graphql_check.py).
    GRAPHQL = "graphql"
    # An approved input-test plan (app/scanning/input_tests.py): each form
    # sent once valid, then once per test with one field breaking a rule the
    # page states. Never part of an intensity: planned only with the tests
    # a person approved for the target's inputs.
    INPUT_VALIDATION = "input_validation"
    # What one account of the target, and nobody, reaches of what another is
    # shown (app/scanning/access_matrix.py), and how a session is renewed and
    # ended (app/scanning/session_checks.py). Planned only for a target the
    # scan signs in to.
    ACCESS_MATRIX = "access_matrix"
    SESSION_MANAGEMENT = "session_management"
    NUCLEI = "nuclei"
    ZAP = "zap"
    # The network around the application (app/scanning/netscan.py): which
    # hosts of a range answer, and which TCP ports of a host accept a
    # connection. Never part of an intensity: a scan asks for them, and the
    # project's Rules of Engagement must authorize a port scan.
    HOST_DISCOVERY = "host_discovery"
    NETWORK_SERVICES = "network_services"


# In the order they run: the services of the hosts discovery found.
NETWORK_TEST_CLASSES = (TestClass.HOST_DISCOVERY, TestClass.NETWORK_SERVICES)
# Run among the built-in checks, through the same client, only where the plan
# carries approved input tests.
INPUT_TEST_CLASSES = (TestClass.INPUT_VALIDATION,)

BASELINE_TEST_CLASSES = (
    TestClass.SECURITY_HEADERS,
    TestClass.BANNER_DISCLOSURE,
    TestClass.VERBOSE_ERRORS,
    TestClass.DIRECTORY_LISTING,
    TestClass.INPUT_REFLECTION,
    TestClass.INSECURE_COOKIES,
    TestClass.SENSITIVE_FILES,
    TestClass.OPEN_REDIRECT,
    TestClass.CORS_MISCONFIG,
    TestClass.HTTP_METHODS,
    TestClass.TRANSPORT_SECURITY,
    TestClass.TLS_CERTIFICATE,
    TestClass.WELL_KNOWN_FILES,
    TestClass.PAGE_CONTENT,
    TestClass.API_EXPOSURE,
    TestClass.CLIENT_SCRIPTS,
    TestClass.HOST_HEADER,
    TestClass.INJECTION_PROBES,
    TestClass.OUT_OF_BAND,
    TestClass.GRAPHQL,
    TestClass.ACCESS_MATRIX,
    TestClass.SESSION_MANAGEMENT,
)
# The checks that ask as an account: planned only where the scan signs in.
ACCOUNT_TEST_CLASSES = (TestClass.ACCESS_MATRIX, TestClass.SESSION_MANAGEMENT)


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FindingStatus(StrEnum):
    # Triage + remediation lifecycle (Phase 5).
    # confirm/reject: OPEN -> CONFIRMED / FALSE_POSITIVE.
    # remediation: CONFIRMED -> ASSIGNED -> IN_PROGRESS -> FIX_CLAIMED -> RETEST
    #              -> CLOSED (verified) / REOPENED (still present).
    OPEN = "open"
    CONFIRMED = "confirmed"
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    FIX_CLAIMED = "fix_claimed"
    RETEST = "retest"
    CLOSED = "closed"
    REOPENED = "reopened"
    RISK_ACCEPTED = "risk_accepted"
    FALSE_POSITIVE = "false_positive"
    REMEDIATED = "remediated"  # retained for back-compat; treated like CLOSED


# Terminal (no further remediation work expected) vs. active states.
OPEN_FINDING_STATUSES = (
    FindingStatus.OPEN,
    FindingStatus.CONFIRMED,
    FindingStatus.ASSIGNED,
    FindingStatus.IN_PROGRESS,
    FindingStatus.FIX_CLAIMED,
    FindingStatus.RETEST,
    FindingStatus.REOPENED,
)


class LatestRun(StrEnum):
    """How a finding stands with its target's latest run — the newest completed
    scan, or for an app's finding the newest analysis of that app
    (app/findings_scope.py)."""

    # The run reported it (a manual finding, or one with no run to go by, too).
    REPORTED = "reported"
    # The run did not report it, but could not have: its check did not run, or
    # not in full, or only reads a choice. Not reported, and not taken as fixed.
    NOT_CHECKED = "not_checked"
    # The run looked for it and did not find it.
    NO_LONGER_OBSERVED = "no_longer_observed"


class Priority(StrEnum):
    # Remediation priority, proposed from severity × confidence × data sensitivity.
    P1 = "p1"  # urgent
    P2 = "p2"
    P3 = "p3"
    P4 = "p4"  # lowest


class ResolutionStack(StrEnum):
    """Technology stack a resolution guide targets; GENERIC always applies."""

    GENERIC = "generic"
    NODE = "node"
    PYTHON = "python"
    JAVA = "java"
    DOTNET = "dotnet"
    PHP = "php"
    GO = "go"
    RUBY = "ruby"


# ── Phase 6: reporting ───────────────────────────────────────────────────────


class ReportKind(StrEnum):
    EXECUTIVE = "executive"  # leadership summary
    TECHNICAL = "technical"  # full findings report
    TRACKER = "tracker"  # spreadsheet / issue-tracker export
    DELTA = "delta"  # change since a prior report
    CLOSURE = "closure"  # formal closure letter


class ReportFormat(StrEnum):
    PDF = "pdf"
    # The document the PDF is printed from, as one file a browser opens.
    HTML = "html"
    DOCX = "docx"
    SARIF = "sarif"
    JSON = "json"
    CSV = "csv"
    XLSX = "xlsx"
    JIRA = "jira"  # Jira REST bulk-create JSON
    # Findings as SysReptor's `reptor finding` reads them (reporting/sysreptor.py).
    SYSREPTOR = "sysreptor"


class ReportLang(StrEnum):
    EN = "en"  # English
    ID = "id"  # Bahasa Indonesia


# Which output formats each report kind supports.
REPORT_FORMATS: dict[ReportKind, tuple[ReportFormat, ...]] = {
    ReportKind.EXECUTIVE: (
        ReportFormat.PDF,
        ReportFormat.HTML,
        ReportFormat.DOCX,
        ReportFormat.JSON,
    ),
    ReportKind.TECHNICAL: (
        ReportFormat.PDF,
        ReportFormat.HTML,
        ReportFormat.DOCX,
        ReportFormat.SARIF,
        ReportFormat.JSON,
        ReportFormat.SYSREPTOR,
    ),
    ReportKind.TRACKER: (ReportFormat.CSV, ReportFormat.XLSX, ReportFormat.JIRA, ReportFormat.JSON),
    ReportKind.DELTA: (ReportFormat.PDF, ReportFormat.HTML, ReportFormat.DOCX, ReportFormat.JSON),
    ReportKind.CLOSURE: (ReportFormat.PDF, ReportFormat.HTML, ReportFormat.DOCX),
}


class ScanEngine(StrEnum):
    BASELINE = "baseline"
    NUCLEI = "nuclei"
    ZAP = "zap"
    APK = "apk"  # static analysis of an uploaded Android app (app/apk/)


class ScanProfile(StrEnum):
    QUICK = "quick"  # High/Critical findings only
    FULL = "full"  # everything
    FOCUS = "focus"  # scoped to approved spec functions (Phase 4)


# Destructive test classes are NEVER part of a normal profile. They run only
# behind a separate, explicit second authorization: the project must carry
# allow_destructive (RoE-gated) AND the individual scan must opt in. What each
# sends is in app/scanning/attacks.py (pages) and api_attacks.py (an API's
# functions); a deployment whose RoE covers less switches a class off in
# app/scanning/destructive.py.
class DestructiveClass(StrEnum):
    ACTIVE_SQL_INJECTION = "active_sql_injection"
    BRUTE_FORCE = "brute_force"
    COMMAND_INJECTION = "command_injection"
    FILE_UPLOAD_ABUSE = "file_upload_abuse"
    # Works on an API's functions (the approved functions of a Focus scan):
    # who is answered, and for whose objects. See app/scanning/api_attacks.py.
    API_ACCESS_CONTROL = "api_access_control"
    # …and what a function that writes takes in its body: the rules its
    # specification states, asked of the server.
    API_INPUT_VALIDATION = "api_input_validation"
    # A recorded flow of the target, walked once to learn its requests and
    # then run again with one thing wrong each time (app/scanning/flows.py).
    # Only in a scan that was asked for one flow, and then nothing else.
    BUSINESS_FLOW = "business_flow"


DESTRUCTIVE_TEST_CLASSES = tuple(DestructiveClass)


# ── Phase 4: Focus Scan — spec ingest & Function Catalog ─────────────────────


class SpecFormat(StrEnum):
    MARKDOWN = "markdown"
    OPENAPI = "openapi"
    POSTMAN = "postman"
    DOCX = "docx"
    PDF = "pdf"
    # A browser's recording of the target's traffic: its shape, not its content.
    HAR = "har"
    # A SOAP service's description (WSDL 1.1), a GraphQL schema as a file
    # (SDL), and a gRPC service's definitions (.proto).
    WSDL = "wsdl"
    GRAPHQL = "graphql"
    GRPC = "grpc"


# How sensitive the data a function touches is — drives review priority, not color
# of severity. Ordered least to most sensitive.
class DataSensitivity(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"  # PII, user data
    RESTRICTED = "restricted"  # credentials, payment, secrets


# A catalog function starts PENDING; a human approves or excludes it, and only
# APPROVED functions scope a Focus scan.
class CatalogFunctionStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    EXCLUDED = "excluded"
