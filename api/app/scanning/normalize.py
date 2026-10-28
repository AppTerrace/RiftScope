"""Normalize raw engine output into one Finding shape.

Responsibilities:
  - compute a stable fingerprint = sha256(target + endpoint + param + CWE),
    so the same issue dedupes across scans and engines — plus the engine rule
    (a Nuclei template[:matcher]) when the engine reports one, so distinct
    rules at one location stay distinct findings;
  - compute a CVSS 3.1 base score from the vector;
  - redact secrets from evidence before it is stored;
  - canonicalize CVE identifiers.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from app.enums import Confidence, ScanEngine, Severity

MAX_EVIDENCE = 2000


@dataclass
class RawFinding:
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    cwe: str
    owasp_category: str
    cvss_vector: str
    endpoint: str
    param: str = ""
    evidence: str = ""
    engine: ScanEngine = ScanEngine.BASELINE
    test_class: str = ""  # which check produced it — carried through for retest
    cve: str = ""  # CVE ids, e.g. "CVE-2021-41773" — raw input, canonicalized by normalize()
    # The engine rule that matched (Nuclei "template-id[:matcher-name]"). Part of
    # the fingerprint only — never shown, unlike param.
    rule_id: str = ""


@dataclass
class NormalizedFinding:
    fingerprint: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    cwe: str
    owasp_category: str
    cvss_vector: str
    cvss_score: float
    endpoint: str
    param: str
    evidence: str
    engine: ScanEngine
    test_class: str = ""
    cve: str = ""
    extra: dict = field(default_factory=dict)
    # The fingerprint without rule_id, as findings were keyed before rules were
    # folded in; lets a rescan adopt such a row instead of duplicating it.
    legacy_fingerprint: str = ""


def fingerprint(target_id: str, endpoint: str, param: str, cwe: str, rule_id: str = "") -> str:
    raw = f"{target_id}|{endpoint}|{param}|{cwe}"
    if rule_id:  # without one, the hash is unchanged from before rules were added
        raw += f"|{rule_id}"
    return hashlib.sha256(raw.encode()).hexdigest()


# ── CVE identifiers ──────────────────────────────────────────────────────────

_CVE_RE = re.compile(r"(?i)\bCVE-(\d{4})-(\d{4,})\b")
MAX_CVE = 200  # Finding.cve column width


def canonical_cves(value: str | list | tuple | None) -> str:
    """CVE ids found in a string or list (as engines report them), upper-cased,
    de-duplicated in order and joined with ", " — or "" when there are none."""
    if not value:
        return ""
    text = " ".join(str(v) for v in value) if isinstance(value, (list, tuple)) else str(value)
    out: list[str] = []
    for year, num in _CVE_RE.findall(text):
        cve = f"CVE-{year}-{num}"
        if cve not in out and len(", ".join([*out, cve])) <= MAX_CVE:
            out.append(cve)
    return ", ".join(out)


# ── Evidence redaction ───────────────────────────────────────────────────────

_REDACTIONS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(authorization:\s*)(bearer\s+)?[A-Za-z0-9._\-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie:\s*[^=]+=)[^;\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(cookie:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|password|passwd)(\"?\s*[:=]\s*\"?)[^\s\",;}]+"
        ),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"\beyJ[A-Za-z0-9._\-]{10,}"), "[REDACTED-JWT]"),  # JWTs
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
    (re.compile(r"\b(?:[0-9]{4}[ \-]?){3}[0-9]{4}\b"), "[REDACTED-PAN]"),  # card-shaped
]


def redact(text: str) -> str:
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    if len(text) > MAX_EVIDENCE:
        text = text[:MAX_EVIDENCE] + "\n…[truncated]"
    return text


# ── CVSS 3.1 base score ──────────────────────────────────────────────────────

_METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.5},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    # CVSS 3.1 Appendix A roundup.
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000
    return (i // 10000 + 1) / 10


def cvss_base_score(vector: str) -> float:
    """Compute the CVSS 3.1 base score from a vector string. Returns 0.0 if unparseable."""
    try:
        parts = dict(p.split(":") for p in vector.split("/") if ":" in p)
        scope = parts.get("S", "U")
        av = _METRICS["AV"][parts["AV"]]
        ac = _METRICS["AC"][parts["AC"]]
        pr = _METRICS["PR_C" if scope == "C" else "PR_U"][parts["PR"]]
        ui = _METRICS["UI"][parts["UI"]]
        c, i, a = _METRICS["C"][parts["C"]], _METRICS["I"][parts["I"]], _METRICS["A"][parts["A"]]
    except (KeyError, ValueError):
        return 0.0

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope == "C" else 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "C":
        base = min(1.08 * (impact + exploitability), 10.0)
    else:
        base = min(impact + exploitability, 10.0)
    return _roundup(base)


def normalize(raw: RawFinding, target_id: str) -> NormalizedFinding:
    return NormalizedFinding(
        fingerprint=fingerprint(target_id, raw.endpoint, raw.param, raw.cwe, raw.rule_id),
        title=raw.title,
        description=raw.description,
        severity=raw.severity,
        confidence=raw.confidence,
        cwe=raw.cwe,
        owasp_category=raw.owasp_category,
        cvss_vector=raw.cvss_vector,
        cvss_score=cvss_base_score(raw.cvss_vector),
        endpoint=raw.endpoint,
        param=raw.param,
        evidence=redact(raw.evidence),
        engine=raw.engine,
        test_class=raw.test_class,
        cve=canonical_cves(raw.cve),
        legacy_fingerprint=(
            fingerprint(target_id, raw.endpoint, raw.param, raw.cwe) if raw.rule_id else ""
        ),
    )
