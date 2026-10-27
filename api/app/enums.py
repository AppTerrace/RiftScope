from enum import StrEnum


class EngagementStatus(StrEnum):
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


class DocumentKind(StrEnum):
    ROE = "roe"
    AUTHORIZATION_LETTER = "authorization_letter"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"


class ScanIntensity(StrEnum):
    # All non-destructive; intensity bounds request volume and which probes run.
    PASSIVE = "passive"
    SAFE = "safe"
    THOROUGH = "thorough"


class TestClass(StrEnum):
    SECURITY_HEADERS = "security_headers"
    BANNER_DISCLOSURE = "banner_disclosure"
    VERBOSE_ERRORS = "verbose_errors"
    DIRECTORY_LISTING = "directory_listing"
    INPUT_REFLECTION = "input_reflection"
    NUCLEI = "nuclei"
    ZAP = "zap"


BASELINE_TEST_CLASSES = (
    TestClass.SECURITY_HEADERS,
    TestClass.BANNER_DISCLOSURE,
    TestClass.VERBOSE_ERRORS,
    TestClass.DIRECTORY_LISTING,
    TestClass.INPUT_REFLECTION,
)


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
    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    REMEDIATED = "remediated"
    RISK_ACCEPTED = "risk_accepted"


class ScanEngine(StrEnum):
    BASELINE = "baseline"
    NUCLEI = "nuclei"
    ZAP = "zap"
