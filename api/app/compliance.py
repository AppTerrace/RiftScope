"""Compliance frameworks, and which of their controls a weakness bears on.

A finding names a weakness (its CWE, its OWASP Top 10 category). An auditor asks
a different question: which requirement of the standard we are assessed against
does this touch? This module holds the answer as data:

- ``FRAMEWORKS`` / ``CONTROLS``: the catalog — the controls a finding can be
  mapped to. Nothing outside it is ever stored on a finding or shown in a
  report: a control number a model made up is dropped (``normalize``).
- ``TOPICS``: weakness classes, each with the CWEs it covers and the controls
  it bears on. ``suggest`` reads them; it is what the built-in proposer of the
  compliance agent answers with, and it never guesses — a weakness it does not
  know gets the two controls every vulnerability bears on, and says so.

The mapping is an aid to a person's judgement, not an assessor's opinion:
whether a requirement applies depends on scope (for PCI DSS, on whether the
system is in the cardholder data environment), which only a person knows. That
is why a mapping reaches a finding through a proposal a person approves.

Titles are our own short descriptions of the requirement, not the standard's
text (PCI DSS and ISO/IEC 27001 are copyrighted); the identifier is what an
auditor looks up.

How far the catalog was checked (November 2026): the ASVS 4.0.3 and MASVS 2.1
identifiers, section names and CWE citations against OWASP's own published
files; the PCI DSS and ISO/IEC 27001 identifiers and subjects against published
reproductions of the standards, whose official texts are not freely readable.
Before relying on it for an assessment, have someone who holds the standards
read ``CONTROLS`` against them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Framework:
    key: str
    label: str  # as a report names it, with the version it was read from
    short: str  # in a badge or a table cell
    # Applies to findings on a mobile app only (and then stands in for ASVS).
    mobile: bool = False


PCI, ISO, ASVS, MASVS = "pci_dss", "iso_27001", "owasp_asvs", "owasp_masvs"

FRAMEWORKS: dict[str, Framework] = {
    PCI: Framework(PCI, "PCI DSS v4.0.1", "PCI DSS"),
    ISO: Framework(ISO, "ISO/IEC 27001:2022 Annex A", "ISO 27001"),
    ASVS: Framework(ASVS, "OWASP ASVS 4.0.3", "ASVS"),
    MASVS: Framework(MASVS, "OWASP MASVS 2.1", "MASVS", mobile=True),
}

CONTROLS: dict[str, dict[str, str]] = {
    PCI: {
        "2.2.2": "Vendor default accounts have their default password changed, or are removed "
        "or disabled",
        "2.2.4": "Only necessary services, protocols and functions are enabled",
        "2.2.6": "System security parameters are configured to prevent misuse",
        "4.2.1": "Strong cryptography and valid certificates protect PAN sent over open, public "
        "networks",
        "6.2.4": "Bespoke and custom software is engineered to prevent common attacks "
        "(injection, attacks on data structures, cryptography misuse, business-logic abuse, "
        "access-control and authentication bypass)",
        "6.3.1": "Security vulnerabilities are identified and ranked by risk",
        "6.3.2": "An inventory of bespoke, custom and third-party software components is kept",
        "6.3.3": "Known vulnerabilities are removed by installing security patches and updates",
        "6.4.3": "Scripts loaded by payment pages are authorized and integrity-checked",
        "7.3.1": "An access control system restricts access by need to know",
        "8.2.8": "An idle session requires re-authentication after 15 minutes",
        "8.3.1": "All user access is authenticated with at least one factor",
        "8.3.2": "Authentication factors are unreadable in transit and in storage",
        "8.3.4": "Repeated invalid authentication attempts lock the account",
        "8.3.6": "Passwords meet the minimum length and complexity",
        "8.6.2": "Passwords of application and system accounts that allow interactive login "
        "are not hard-coded in scripts, configuration or source code",
        "10.2.1": "Audit logs are enabled and active for all system components",
    },
    ISO: {
        "A.5.15": "Access control",
        "A.5.17": "Authentication information",
        "A.5.34": "Privacy and protection of PII",
        "A.8.3": "Information access restriction",
        "A.8.4": "Access to source code",
        "A.8.5": "Secure authentication",
        "A.8.8": "Management of technical vulnerabilities",
        "A.8.9": "Configuration management",
        "A.8.12": "Data leakage prevention",
        "A.8.15": "Logging",
        "A.8.20": "Networks security",
        "A.8.24": "Use of cryptography",
        "A.8.26": "Application security requirements",
        "A.8.28": "Secure coding",
    },
    ASVS: {
        "V2": "Authentication",
        "V2.1": "Password security",
        "V2.2": "General authenticator security",
        "V2.4": "Credential storage",
        "V2.10": "Service authentication",
        "V3.2": "Session binding",
        "V3.3": "Session termination",
        "V3.4": "Cookie-based session management",
        "V3.5": "Token-based session management",
        "V4.1": "General access control design",
        "V4.2": "Operation level access control",
        "V4.3": "Other access control considerations",
        "V5.1": "Input validation",
        "V5.2": "Sanitization and sandboxing",
        "V5.3": "Output encoding and injection prevention",
        "V5.4": "Memory, string and unmanaged code",
        "V5.5": "Deserialization prevention",
        "V6.2": "Algorithms",
        "V6.3": "Random values",
        "V6.4": "Secret management",
        "V7.1": "Log content",
        "V7.2": "Log processing",
        "V7.4": "Error handling",
        "V8.1": "General data protection",
        "V8.2": "Client-side data protection",
        "V8.3": "Sensitive private data",
        "V9.1": "Client communication security",
        "V9.2": "Server communication security",
        "V10.3": "Application integrity",
        "V11.1": "Business logic security",
        "V12.2": "File integrity",
        "V12.3": "File execution",
        "V12.5": "File download",
        "V12.6": "SSRF protection",
        "V14.1": "Build and deploy",
        "V14.2": "Dependency",
        "V14.3": "Unintended security disclosure",
        "V14.4": "HTTP security headers",
        "V14.5": "HTTP request header validation",
    },
    MASVS: {
        "MASVS-STORAGE-1": "The app securely stores sensitive data",
        "MASVS-STORAGE-2": "The app prevents leakage of sensitive data",
        "MASVS-CRYPTO-1": "The app uses current, strong cryptography as best practice directs",
        "MASVS-CRYPTO-2": "The app manages keys according to best practice",
        "MASVS-AUTH-1": "The app uses secure authentication and authorization protocols",
        "MASVS-NETWORK-1": "The app secures all network traffic",
        "MASVS-PLATFORM-1": "The app uses IPC mechanisms securely",
        "MASVS-PLATFORM-2": "The app uses WebViews securely",
        "MASVS-CODE-3": "The app only uses software components without known vulnerabilities",
        "MASVS-CODE-4": "The app validates and sanitizes all untrusted inputs",
        "MASVS-RESILIENCE-4": "The app implements anti-dynamic analysis techniques",
        "MASVS-PRIVACY-1": "The app minimizes access to sensitive data and resources",
    },
}

# The most controls one finding is mapped to. A mapping that names half the
# standard says nothing.
MAX_CONTROLS = 12


@dataclass(frozen=True)
class Topic:
    """A class of weakness, and the controls a finding of that class bears on."""

    key: str
    # Completes "…, because the finding is about <why>".
    why: str
    cwes: tuple[int, ...]
    pci: tuple[str, ...] = ()
    iso: tuple[str, ...] = ()
    asvs: tuple[str, ...] = ()
    masvs: tuple[str, ...] = ()

    def refs(self, *, mobile: bool) -> list[tuple[str, str]]:
        out = [(PCI, c) for c in self.pci] + [(ISO, c) for c in self.iso]
        # A mobile app is verified against MASVS; ASVS is written for web
        # applications and services.
        if mobile:
            out += [(MASVS, c) for c in self.masvs]
        else:
            out += [(ASVS, c) for c in self.asvs]
        return out


# Each mapping below was checked against the framework: for ASVS and MASVS,
# against the CWEs the standard (or OWASP's MASWE) itself cites for the
# section; for PCI DSS, against the requirement's scope, with the web
# weaknesses of v3.2.1's 6.5.x following them into 6.2.4. Where the scanner
# reports under a CWE in a narrower sense than the CWE has, the note says so.
TOPICS: tuple[Topic, ...] = (
    Topic(
        "injection",
        "untrusted input reaching an interpreter",
        (74, 77, 78, 88, 89, 90, 91, 564, 643, 917, 943),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.3",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "code_injection",
        "untrusted input being run as code or as a template",
        (94, 95, 96, 1336),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.2", "V5.3"),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "xss",
        "untrusted input written into a page without encoding",
        (79, 80, 83, 87, 116),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.3",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "input_validation",
        "input that is accepted without validation",
        (20, 1321),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.1",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "open_redirect",
        "a redirect to a destination the caller chooses",
        (601,),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.1",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "memory_safety",
        "memory being read or written out of bounds",
        (119, 120, 125, 190, 416, 787),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.4",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "deserialization",
        "untrusted serialized data or XML being parsed unsafely",
        (502, 611, 776),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.5",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "ssrf",
        "the server being made to send requests of an attacker's choosing",
        (918,),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V12.6",),
    ),
    Topic(
        "path_traversal",
        "a file path built from untrusted input",
        (22, 23, 35, 36, 73, 98),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V12.3",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "file_upload",
        "files of a dangerous type being accepted",
        (434,),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V12.2", "V12.5"),
    ),
    # Algorithmic complexity and missing limits: the input is valid, there is
    # just too much work in it.
    Topic(
        "resource_exhaustion",
        "a request that can exhaust the server's resources",
        (407, 770, 1333),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V11.1",),
    ),
    Topic(
        "csrf",
        "a state-changing request that another site can forge",
        (352,),
        pci=("6.2.4",),
        iso=("A.8.26", "A.8.28"),
        asvs=("V4.2",),
    ),
    Topic(
        "access_control",
        "access that is not restricted to those entitled to it",
        (266, 269, 284, 285, 425, 639, 862, 863),
        pci=("6.2.4", "7.3.1"),
        iso=("A.5.15", "A.8.3"),
        asvs=("V4.1", "V4.2"),
        masvs=("MASVS-AUTH-1",),
    ),
    Topic(
        "authentication",
        "a function reachable without proving identity",
        (287, 288, 290, 294, 304, 306),
        pci=("6.2.4", "8.3.1"),
        iso=("A.8.5",),
        asvs=("V2",),
        masvs=("MASVS-AUTH-1",),
    ),
    Topic(
        "brute_force",
        "authentication attempts that are not limited",
        (307,),
        pci=("8.3.4",),
        iso=("A.8.5",),
        asvs=("V2.2",),
        masvs=("MASVS-AUTH-1",),
    ),
    Topic(
        "password_policy",
        "weak passwords being accepted",
        (521,),
        pci=("8.3.6",),
        iso=("A.5.17",),
        asvs=("V2.1",),
    ),
    Topic(
        "default_credentials",
        "an account that still has its default credentials",
        (1392, 1393),
        pci=("2.2.2",),
        iso=("A.5.17",),
        asvs=("V2",),
    ),
    Topic(
        "hardcoded_credentials",
        "a password or secret written into code or configuration",
        (259, 798),
        pci=("8.6.2",),
        iso=("A.5.17", "A.8.28"),
        asvs=("V2.10", "V6.4"),
        masvs=("MASVS-STORAGE-1",),
    ),
    # Not PCI 8.6.2, which is about account passwords: a key in the code is a
    # misuse of cryptography.
    Topic(
        "hardcoded_key",
        "a cryptographic key written into code or configuration",
        (321,),
        pci=("6.2.4",),
        iso=("A.8.24", "A.8.28"),
        asvs=("V6.4",),
        masvs=("MASVS-STORAGE-1", "MASVS-CRYPTO-2"),
    ),
    Topic(
        "credential_storage",
        "credentials that are stored without protection",
        (256, 257, 522, 916),
        pci=("8.3.2",),
        iso=("A.5.17", "A.8.24"),
        asvs=("V2.4",),
        masvs=("MASVS-STORAGE-1",),
    ),
    Topic(
        "credential_transport",
        "credentials that are sent without protection",
        (523,),
        pci=("8.3.2",),
        iso=("A.5.17", "A.8.24"),
        asvs=("V9.1",),
        masvs=("MASVS-NETWORK-1",),
    ),
    Topic(
        "session_fixation",
        "a session identifier that survives authentication",
        (384,),
        pci=("6.2.4",),
        iso=("A.8.5",),
        asvs=("V3.2",),
    ),
    Topic(
        "session_expiry",
        "a session that does not end when it should",
        (613,),
        pci=("8.2.8",),
        iso=("A.8.5",),
        asvs=("V3.3",),
    ),
    Topic(
        "cookie_attributes",
        "a session cookie without its protective attributes",
        (614, 1004, 1275),
        pci=("6.2.4",),
        iso=("A.8.26",),
        asvs=("V3.4",),
    ),
    Topic(
        "cleartext_transport",
        "data sent without encryption",
        (319,),
        pci=("4.2.1",),
        iso=("A.8.20", "A.8.24"),
        asvs=("V9.1",),
        masvs=("MASVS-NETWORK-1",),
    ),
    # CWE-324 is a key past its expiry date in general; the TLS check reports
    # an expired certificate under it, which is what 4.2.1 asks to be valid.
    Topic(
        "certificate_validation",
        "a TLS certificate that is not valid, or not validated",
        (295, 296, 297, 298, 299, 324),
        pci=("4.2.1",),
        iso=("A.8.24",),
        asvs=("V9.1", "V9.2"),
        masvs=("MASVS-NETWORK-1",),
    ),
    Topic(
        "weak_cryptography",
        "a cryptographic algorithm, key size or protocol that is too weak",
        (310, 326, 327, 757),
        pci=("4.2.1", "6.2.4"),
        iso=("A.8.24",),
        asvs=("V6.2", "V9.1"),
        masvs=("MASVS-CRYPTO-1",),
    ),
    # A weak hash is not a matter of protecting data in transit (4.2.1).
    Topic(
        "weak_hash",
        "a hash function that is too weak for what it protects",
        (328,),
        pci=("6.2.4",),
        iso=("A.8.24",),
        asvs=("V6.2",),
        masvs=("MASVS-CRYPTO-1",),
    ),
    Topic(
        "weak_randomness",
        "values that must be unpredictable and are not",
        (330, 331, 338),
        pci=("6.2.4",),
        iso=("A.8.24",),
        asvs=("V6.3",),
        masvs=("MASVS-CRYPTO-1",),
    ),
    Topic(
        "signature_verification",
        "a signature or token whose authenticity is not properly verified",
        (345, 347),
        pci=("6.2.4",),
        iso=("A.8.24",),
        asvs=("V3.5",),
        masvs=("MASVS-CRYPTO-1",),
    ),
    Topic(
        "code_integrity",
        "code or updates taken in without checking their integrity",
        (494,),
        pci=("6.2.4",),
        iso=("A.8.24",),
        asvs=("V10.3",),
        masvs=("MASVS-CODE-4",),
    ),
    # 6.4.3 is about scripts on payment pages; its title says so.
    Topic(
        "script_integrity",
        "scripts loaded from elsewhere without an integrity check",
        (353, 829, 830),
        pci=("6.4.3",),
        iso=("A.8.26",),
        asvs=("V10.3", "V14.2"),
    ),
    Topic(
        "security_headers",
        "a browser protection the server does not switch on",
        (693, 1021),
        pci=("2.2.6",),
        iso=("A.8.9", "A.8.26"),
        asvs=("V14.4",),
    ),
    # CWE-644 is header neutralization in general; the scanner reports a
    # trusted Host header under it.
    Topic(
        "request_handling",
        "request headers, origins or methods that are trusted too far",
        (346, 644, 650, 942),
        pci=("2.2.6",),
        iso=("A.8.9", "A.8.26"),
        asvs=("V14.5",),
    ),
    Topic(
        "misconfiguration",
        "a component left in an insecure configuration",
        (2, 16, 1188),
        pci=("2.2.6",),
        iso=("A.8.9",),
        asvs=("V14.1",),
    ),
    Topic(
        "debug_features",
        "debugging or other unneeded functionality left enabled",
        (11, 215, 489),
        pci=("2.2.4",),
        iso=("A.8.9",),
        asvs=("V14.3",),
        masvs=("MASVS-RESILIENCE-4",),
    ),
    Topic(
        "error_disclosure",
        "error messages that describe the system's internals",
        (209, 210, 211, 537, 550),
        pci=("6.2.4",),
        iso=("A.8.9", "A.8.28"),
        asvs=("V7.4",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "information_disclosure",
        "information shown to someone who should not see it",
        (200, 201, 497, 668),
        iso=("A.8.26",),
        asvs=("V14.3",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "directory_listing",
        "directory contents that can be browsed",
        (548,),
        pci=("2.2.6",),
        iso=("A.8.9",),
        asvs=("V4.3",),
    ),
    Topic(
        "exposed_files",
        "files that should not be served, and are",
        (219, 530, 538, 552),
        pci=("2.2.6",),
        iso=("A.8.9",),
        asvs=("V12.5",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "source_exposure",
        "source code or repository data that can be downloaded",
        (527, 540, 541, 615),
        pci=("2.2.6",),
        iso=("A.8.4", "A.8.9"),
        asvs=("V4.3", "V12.5", "V14.3"),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "sensitive_data",
        "sensitive data kept or carried where it can be read",
        (311, 312, 313, 315, 598),
        iso=("A.8.12", "A.8.24"),
        asvs=("V8.3",),
        masvs=("MASVS-STORAGE-1",),
    ),
    Topic(
        "personal_data",
        "personal data exposed to someone not entitled to it",
        (359,),
        iso=("A.5.34", "A.8.12"),
        asvs=("V8.3",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "caching",
        "sensitive responses that a cache may keep",
        (524, 525),
        iso=("A.8.26",),
        asvs=("V8.1", "V8.2"),
    ),
    Topic(
        "log_content",
        "sensitive data written to logs",
        (532,),
        iso=("A.8.15",),
        asvs=("V7.1",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "logging",
        "security events that are not logged",
        (223, 778),
        pci=("10.2.1",),
        iso=("A.8.15",),
        asvs=("V7.1", "V7.2"),
    ),
    Topic(
        "components",
        "a software component with known vulnerabilities",
        (937, 1035, 1104, 1395),
        pci=("6.3.2", "6.3.3"),
        iso=("A.8.8",),
        asvs=("V14.2",),
        masvs=("MASVS-CODE-3",),
    ),
    Topic(
        "business_logic",
        "a function that can be used outside its intended sequence or limits",
        (799, 837, 840, 841),
        pci=("6.2.4",),
        iso=("A.8.26",),
        asvs=("V11.1",),
    ),
    Topic(
        "ipc",
        "app components that other apps can reach",
        (925, 926, 927, 939),
        pci=("6.2.4",),
        iso=("A.8.26",),
        masvs=("MASVS-PLATFORM-1",),
    ),
    # On the web this is a method the server should not accept; in an app it
    # is most often an interface a WebView exposes to the pages it shows.
    Topic(
        "exposed_function",
        "a dangerous method or function left open to callers",
        (749,),
        pci=("6.2.4",),
        iso=("A.8.26",),
        asvs=("V14.5",),
        masvs=("MASVS-PLATFORM-2",),
    ),
    Topic(
        "excess_privilege",
        "more privileges or permissions than the function needs",
        (250,),
        iso=("A.5.15",),
        asvs=("V4.1",),
        masvs=("MASVS-PRIVACY-1",),
    ),
    Topic(
        "file_permissions",
        "files or resources created with permissions that are too open",
        (276, 732),
        iso=("A.8.3",),
        asvs=("V4.1",),
        masvs=("MASVS-STORAGE-2",),
    ),
)

_BY_KEY = {topic.key: topic for topic in TOPICS}
_BY_CWE: dict[int, Topic] = {cwe: topic for topic in TOPICS for cwe in topic.cwes}

# Where the CWE is not one we know, the OWASP Top 10:2021 category still says
# what kind of weakness it is. (Only the 2021 list: the numbers mean other
# things in other years.)
_BY_OWASP: dict[str, str] = {
    "A01": "access_control",
    "A02": "weak_cryptography",
    "A03": "injection",
    "A04": "business_logic",
    "A05": "misconfiguration",
    "A06": "components",
    "A07": "authentication",
    "A08": "code_integrity",
    "A09": "logging",
    "A10": "ssrf",
}

# What any vulnerability bears on, whatever its kind: it has to be ranked and
# dealt with. Used alone when nothing more specific is known.
_BASELINE: tuple[tuple[str, str], ...] = ((PCI, "6.3.1"), (ISO, "A.8.8"))
_BASELINE_WHY = "every identified vulnerability has to be ranked and treated"

_CWE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_OWASP = re.compile(r"\b(A\d{2})(?::(\d{4}))?\b", re.IGNORECASE)
_OWASP_YEAR = "2021"


def known(framework: object, control: object) -> bool:
    return (
        isinstance(framework, str)
        and isinstance(control, str)
        and control in CONTROLS.get(framework, {})
    )


def position(ref: tuple[str, str]) -> tuple[int, int]:
    """Where a control stands in the catalog: by framework, then in the
    standard's own order. One the catalog does not hold sorts after the rest."""
    framework, control = ref
    if not known(framework, control):
        return len(FRAMEWORKS), 0
    return list(FRAMEWORKS).index(framework), list(CONTROLS[framework]).index(control)


def normalize(refs: object, *, mobile: bool | None = None) -> list[dict[str, str]]:
    """The controls among ``refs`` that the catalog holds, once each, in the
    catalog's order, as ``{"framework", "control"}`` plus the ``reason`` given
    for it, if any.

    Whatever else was in ``refs`` — a control number that does not exist, a
    framework we do not carry, something that is not a reference at all — is
    left out. With ``mobile`` given, so are controls of a framework that does
    not apply to that kind of target.
    """
    seen: dict[tuple[str, str], str] = {}
    for ref in refs if isinstance(refs, list) else []:
        if not isinstance(ref, dict):
            continue
        framework, control = ref.get("framework"), ref.get("control")
        if not isinstance(framework, str) or not isinstance(control, str):
            continue
        control = control.strip()
        if not known(framework, control):
            continue
        wrong_kind = framework in (ASVS, MASVS) and FRAMEWORKS[framework].mobile != mobile
        if mobile is not None and wrong_kind:
            continue
        reason = ref.get("reason")
        seen.setdefault((framework, control), reason.strip() if isinstance(reason, str) else "")
    ordered = sorted(seen, key=position)[:MAX_CONTROLS]
    return [
        {"framework": f, "control": c, **({"reason": seen[(f, c)]} if seen[(f, c)] else {})}
        for f, c in ordered
    ]


def resolve(refs: object) -> list[dict[str, str]]:
    """Stored references, with what a reader needs beside the identifier: the
    framework's name and the control's title. A reference the catalog no longer
    holds is still shown, by its identifier alone."""
    out = []
    for ref in refs if isinstance(refs, list) else []:
        if not isinstance(ref, dict):
            continue
        framework, control = str(ref.get("framework", "")), str(ref.get("control", ""))
        if not framework or not control:
            continue
        fw = FRAMEWORKS.get(framework)
        out.append(
            {
                "framework": framework,
                "framework_label": fw.label if fw else framework,
                "framework_short": fw.short if fw else framework,
                "control": control,
                "title": CONTROLS.get(framework, {}).get(control, ""),
            }
        )
    return out


def short_text(refs: object) -> str:
    """One line for a table cell: ``PCI DSS 6.2.4 · ISO 27001 A.8.28 · ASVS V5.3``."""
    return " · ".join(_short(r) for r in resolve(refs))


def _short(ref: dict[str, str]) -> str:
    # A MASVS identifier already names its framework.
    short, control = ref["framework_short"], ref["control"]
    return control if control.startswith(short) else f"{short} {control}"


def topic_for(cwe: str, owasp_category: str) -> Topic | None:
    """The weakness class a finding belongs to: by its CWE, else by its OWASP
    Top 10 category. None when neither is one we know."""
    m = _CWE.search(cwe or "")
    if m and int(m.group(1)) in _BY_CWE:
        return _BY_CWE[int(m.group(1))]
    m = _OWASP.search(owasp_category or "")
    # A category of another year's list is not read as this one's.
    if m and m.group(2) in (None, _OWASP_YEAR) and m.group(1).upper() in _BY_OWASP:
        return _BY_KEY[_BY_OWASP[m.group(1).upper()]]
    return None


def suggest(
    cwe: str, owasp_category: str, *, has_cve: bool = False, mobile: bool = False
) -> tuple[list[dict[str, str]], str]:
    """The controls a finding bears on, from its classification alone, and one
    sentence saying how that was decided.

    ``has_cve``: the finding is a known vulnerability in a component, whatever
    its weakness class — patching and the component inventory apply as well.
    """
    refs: list[dict[str, str]] = []
    topic = topic_for(cwe, owasp_category)
    if topic is not None:
        refs += [
            {"framework": f, "control": c, "reason": f"The finding is about {topic.why}."}
            for f, c in topic.refs(mobile=mobile)
        ]
    if has_cve and (topic is None or topic.key != "components"):
        components = _BY_KEY["components"]
        refs += [
            {"framework": f, "control": c, "reason": "It is a known vulnerability (CVE)."}
            for f, c in components.refs(mobile=mobile)
        ]
    if not refs:
        refs = [
            {"framework": f, "control": c, "reason": f"Applies because {_BASELINE_WHY}."}
            for f, c in _BASELINE
        ]
        how = (
            "The finding's weakness class is not one the catalog maps, so only the "
            "controls that apply to any vulnerability are proposed."
        )
    elif topic is None:
        how = "Mapped from its CVE by the built-in catalog: a component with a known vulnerability."
    else:
        m = _CWE.search(cwe or "")
        by_cwe = m is not None and int(m.group(1)) in topic.cwes
        basis = f"CWE-{m.group(1)}" if by_cwe and m else f"OWASP {owasp_category}"
        how = f"Mapped from {basis} by the built-in catalog."
    return normalize(refs, mobile=mobile), how


def catalog_text(*, mobile: bool) -> str:
    """The catalog as a model is given it: one control per line, by framework."""
    lines: list[str] = []
    for key, fw in FRAMEWORKS.items():
        if key in (ASVS, MASVS) and fw.mobile != mobile:
            continue
        lines.append(f"[{key}] {fw.label}")
        lines += [f"  {control}: {title}" for control, title in CONTROLS[key].items()]
    return "\n".join(lines)
