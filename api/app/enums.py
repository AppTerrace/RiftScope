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
