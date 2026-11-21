"""Which of ZAP's active scan rules a RiftScope scan runs.

An active scan sends attack requests, and which ones is not left to whatever
a ZAP installation happens to carry. The policy a plan hands ZAP switches
every rule **off** and then switches on the ones listed here (:data:`VETTED`)
— so a rule a newer ZAP adds does not run until somebody has read what it
sends and put it on this list.

Three kinds of rule are not on it:

  - :data:`NEVER` — rules that try to exhaust or crash the target, that read
    memory out of it, that send a method which changes it by its nature
    (DELETE, PUT), that upload files, or that only work with an out-of-band
    service of ZAP's own. Each is listed with why, so that leaving it out is
    a decision on record and not an oversight;
  - :data:`STORED_XSS` — persistent cross-site scripting. Its three rules
    work together and leave script text on the target wherever a value is
    kept. Off unless an Admin switches it on in Scan configuration
    (``zap_active_stored_xss``), which a plan freezes;
  - everything else ZAP has: not vetted, and so not run.

The ids and names are those of ZAP's published alert list
(https://www.zaproxy.org/docs/alerts/, type "Active") as of ZAP 2.17 — not
written from memory. The CI check that runs the image's own ZAP
(.github/smoke-zap) hands it this policy, so a rule ZAP no longer knows
shows there.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Rule:
    id: int
    name: str  # as ZAP's alert list has it


# What an active scan runs. Detection by a condition, a pause, an echo or a
# marker — the same kinds of proof the built-in attack classes use.
VETTED: tuple[Rule, ...] = (
    # Injection into a parameter.
    Rule(40018, "SQL Injection"),
    Rule(40019, "SQL Injection - MySQL (Time Based)"),
    Rule(40020, "SQL Injection - Hypersonic SQL (Time Based)"),
    Rule(40021, "SQL Injection - Oracle (Time Based)"),
    Rule(40022, "SQL Injection - PostgreSQL (Time Based)"),
    Rule(40024, "SQL Injection - SQLite (Time Based)"),
    Rule(40027, "SQL Injection - MsSQL (Time Based)"),
    Rule(40033, "NoSQL Injection - MongoDB"),
    Rule(90039, "NoSQL Injection - MongoDB (Time Based)"),
    Rule(40012, "Cross Site Scripting (Reflected)"),
    Rule(90020, "Remote OS Command Injection"),
    Rule(90037, "Remote OS Command Injection (Time Based)"),
    Rule(90019, "Server Side Code Injection"),
    Rule(90035, "Server Side Template Injection"),
    Rule(90036, "Server Side Template Injection (Blind)"),
    Rule(90025, "Expression Language Injection"),
    Rule(40009, "Server Side Include"),
    Rule(90021, "XPath Injection"),
    Rule(90017, "XSLT Injection"),
    Rule(90023, "XML External Entity Attack"),
    Rule(40015, "LDAP Injection"),
    Rule(40003, "CRLF Injection"),
    Rule(6, "Path Traversal"),
    Rule(7, "Remote File Inclusion"),
    Rule(43, "Source Code Disclosure - File Inclusion"),
    Rule(20019, "External Redirect"),
    Rule(40008, "Parameter Tampering"),
    Rule(20014, "HTTP Parameter Pollution"),
    Rule(90024, "Generic Padding Oracle"),
    # Known flaws of a server or a framework, each asked for by its own request.
    Rule(10048, "Remote Code Execution - Shell Shock"),
    Rule(20017, "Source Code Disclosure - CVE-2012-1823"),
    Rule(20018, "Remote Code Execution - CVE-2012-1823"),
    Rule(40045, "Spring4Shell"),
    # What the server gives away when asked: read-only requests.
    Rule(0, "Directory Browsing"),
    Rule(41, "Source Code Disclosure - Git"),
    Rule(42, "Source Code Disclosure - SVN"),
    Rule(10045, "Source Code Disclosure - /WEB-INF Folder"),
    Rule(10095, "Backup File Disclosure"),
    Rule(40028, "ELMAH Information Leak"),
    Rule(40029, "Trace.axd Information Leak"),
    Rule(40032, ".htaccess Information Leak"),
    Rule(40034, ".env Information Leak"),
    Rule(40035, "Hidden File Found"),
    Rule(40042, "Spring Actuator Information Leak"),
    Rule(90034, "Cloud Metadata Potentially Exposed"),
    Rule(10051, "Relative Path Confusion"),
    Rule(10058, "GET for POST"),
    Rule(40040, "CORS Header"),
    Rule(20016, "Cross-Domain Misconfiguration"),
    Rule(20012, "Anti-CSRF Tokens Check"),
    Rule(90027, "Cookie Slack Detector"),
    Rule(40038, "Bypassing 403"),
)

# Persistent cross-site scripting: the rule, and the two that prepare it. They
# write values into whatever the target keeps, and those values stay.
STORED_XSS: tuple[Rule, ...] = (
    Rule(40014, "Cross Site Scripting (Persistent)"),
    Rule(40016, "Cross Site Scripting (Persistent) - Prime"),
    Rule(40017, "Cross Site Scripting (Persistent) - Spider"),
)

# Never run, whatever is switched on: the rule's id, and why.
NEVER: dict[int, str] = {
    10053: "Apache Range Header DoS: tries to exhaust the server",
    40044: "Exponential Entity Expansion (Billion Laughs): tries to exhaust the server",
    30001: "Buffer Overflow: tries to crash the application",
    30002: "Format String Error: tries to crash the application",
    30003: "Integer Overflow Error: tries to crash the application",
    20015: "Heartbleed: reads memory out of the server",
    90028: "Insecure HTTP Method: sends DELETE and PUT to see whether they work",
    40041: "File Upload: uploads files — the file-upload class does that, with its own bounds",
    40043: "Log4Shell: needs ZAP's out-of-band service, which a scan does not reach",
    40046: "Server Side Request Forgery: needs ZAP's out-of-band service",
    40047: "Text4shell: needs ZAP's out-of-band service",
    40031: "Out of Band XSS: needs ZAP's out-of-band service",
    10107: "Httpoxy: needs a service outside the target to see the callback",
}

STRENGTH = "Medium"
THRESHOLD = "Medium"


def enabled(stored_xss: bool = False) -> tuple[Rule, ...]:
    """The rules an active scan runs: the vetted ones, and persistent XSS
    where an Admin switched it on."""
    return (*VETTED, *(STORED_XSS if stored_xss else ()))


def policy(stored_xss: bool = False) -> dict[str, Any]:
    """The policy handed to ZAP's ``activeScan`` job: every rule off, then
    each rule of :func:`enabled` on. (A rule's name is there for whoever reads
    the plan; ZAP goes by its id.)"""
    return {
        "defaultStrength": STRENGTH,
        "defaultThreshold": "Off",
        "rules": [
            {"id": rule.id, "name": rule.name, "strength": STRENGTH, "threshold": THRESHOLD}
            for rule in enabled(stored_xss)
        ],
    }


_ACTIVE_IDS = frozenset(rule.id for rule in (*VETTED, *STORED_XSS))


def is_active(ref: str) -> bool:
    """Whether an alert of ZAP's report came from an active rule of this
    list: its reference is the rule's id, or the id with a variant after a
    dash ("6-2", "40014-1")."""
    head = str(ref).split("-", 1)[0]
    return head.isdigit() and int(head) in _ACTIVE_IDS
