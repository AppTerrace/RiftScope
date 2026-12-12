"""Normalize raw engine output into one Finding shape.

Responsibilities:
  - compute a stable fingerprint = sha256(target + endpoint + param + CWE),
    so the same issue dedupes across scans and engines;
  - compute the CVSS base score from the vector, by the version it states;
  - redact secrets from evidence before it is stored;
  - take out of every text what the database cannot hold;
  - canonicalize CVE identifiers;
  - give a finding that names a weakness and no OWASP category the category
    of its weakness (app/top10.py): ZAP and Nuclei say the first and not the
    second, and are filed as a built-in check's finding is.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from cvss import CVSS2, CVSS3, CVSS4

from app import redaction as shared_redaction
from app import top10
from app.enums import Confidence, ScanEngine, Severity
from app.scanning import check_registry
from app.scanning.exchanges import Proof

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
    # The registered check that files it: an id of check_registry.yaml
    # (app/scanning/check_registry.py). Every place that makes a finding
    # names one; a test reads the source and fails on one that does not.
    check: str = ""
    # (check id, check version, definitions version) where the check is one a
    # signed package delivered (app/scanning/delivered_checks.py): stored as
    # it is, because the release it came in is not the shipped registry's.
    filed_under: tuple[str, str, str] | None = None
    cve: str = ""  # CVE ids, e.g. "CVE-2021-41773" — raw input, canonicalized by normalize()
    # The engine's own fix advice and links (Nuclei templates carry both).
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    # The requests and answers that showed it (app/scanning/exchanges.py):
    # what its check named, or — named by the run — what the check had last
    # asked for at the finding's address.
    proof: list[Proof] = field(default_factory=list)
    # What the scan's browser showed when it witnessed the finding: the
    # picture and its type. Kept only where the project keeps screenshots.
    screenshot: tuple[bytes, str] | None = None
    # What an engine's finding rests on that the run can ask about once more
    # (a pause ZAP says a request took: app/scanning/zap.py). Not stored.
    claim: Any = None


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
    # The registered check that filed it, its version, and the version of
    # the definitions it was filed under ("" each where none is registered).
    check_id: str = ""
    check_version: str = ""
    definitions_version: str = ""
    cve: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)
    # The proof as it is stored: rows of ``finding_exchanges``, masked and cut
    # to size by whoever holds the run's mask (the runner).
    proof: list[dict] = field(default_factory=list)
    screenshot: tuple[bytes, str] | None = None


def fingerprint(target_id: str, endpoint: str, param: str, cwe: str) -> str:
    raw = f"{target_id}|{endpoint}|{param}|{cwe}"
    return hashlib.sha256(raw.encode()).hexdigest()


# ── CVE identifiers ──────────────────────────────────────────────────────────

_CVE_RE = re.compile(r"(?i)\bCVE-(\d{4})-(\d{4,})\b")
MAX_CVE = 200  # Finding.cve column width
MAX_REMEDIATION = 4000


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


def redact(text: str) -> str:
    """Mask secrets and PII in evidence before it is stored.

    The rules live in :mod:`app.redaction` and are the same ones the AI layer
    applies before a model call, so header lines, ``key=value`` pairs and JSON
    or quoted forms (``{"password": "…"}``, ``"Authorization": "Basic …"``) are
    all covered in both places. Evidence keeps hashes and timestamps readable:
    the blanket high-entropy and any-13-digits rules are for model input only.
    """
    text = shared_redaction.redact(text, skip=shared_redaction.EVIDENCE_SKIP).text
    if len(text) > MAX_EVIDENCE:
        text = text[:MAX_EVIDENCE] + "\n…[truncated]"
    return text


# ── Text the database can hold ───────────────────────────────────────────────

# PostgreSQL's text (and a string inside its JSON) cannot hold a NUL, and a
# lone surrogate cannot be written as UTF-8 at all. Either one, anywhere in a
# finding, fails the INSERT — and with it the store of everything else the
# scan found.
_UNSTORABLE = re.compile(r"[\x00\ud800-\udfff]")


def storable(text: object) -> str:
    """``text`` without the characters PostgreSQL cannot store (NUL, lone
    surrogates). What a target answers reaches findings as evidence, titles
    and paths; it decides those bytes, so they are taken out, not trusted.
    ``None`` is the empty string; anything else that is not text is written
    out as text first."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    return _UNSTORABLE.sub("", text)


# ── CVSS base score ──────────────────────────────────────────────────────────


def cvss_score(vector: object) -> float | None:
    """The base score of a CVSS vector, by the version the vector states, or
    None when it is not a vector that version's specification accepts.

    - ``CVSS:3.1/…`` and ``CVSS:3.0/…`` are scored by the 3.x equations,
      ``CVSS:4.0/…`` (as Nuclei templates and newer advisories write them) by
      the 4.0 ones.
    - A 2.0 vector is scored by the 2.0 equations, not passed over as 0.0: an
      old advisory's ``AV:N/AC:L/Au:N/C:P/I:P/A:P`` says 7.5, and that is more
      use to a reader than nothing. Version 2 vectors carry no prefix by their
      own specification; the ``CVSS:2.0/`` some tools put in front is accepted.
      The number is on that version's scale (it tops out at High).
    - Anything the specification rejects is rejected here, exactly as the
      ``cvss`` library does it: no version prefix on a 3.x or 4.0 vector, a
      base metric missing, a metric given twice, a value the metric does not
      have, lower-case names, a trailing slash. A vector that scored by
      accident ("S:X" read as unchanged scope) was a number nobody could
      reproduce.

    Surrounding white space is not part of a vector (a trailing line break
    from a YAML template). Something that is not text is no vector."""
    if not isinstance(vector, str):
        return None
    vector = vector.strip()
    try:
        if vector.startswith("CVSS:4.0/"):
            return float(CVSS4(vector).base_score)
        if vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
            return float(CVSS3(vector).base_score)
        if vector.startswith("CVSS:2.0/"):
            vector = vector.removeprefix("CVSS:2.0/")
        elif vector.startswith("CVSS:"):
            return None  # a version there are no equations for here
        return float(CVSS2(vector).base_score)
    except Exception:  # noqa: BLE001 — however the library says "not a vector"
        return None


def cvss_base_score(vector: object) -> float:
    """The base score of a CVSS vector (:func:`cvss_score`), or 0.0 when it is
    not one."""
    return cvss_score(vector) or 0.0


def severity_band(score: float) -> Severity:
    """The qualitative rating CVSS gives a base score (3.x and 4.0 use the
    same bands)."""
    if score <= 0:
        return Severity.INFO
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL


def normalize(raw: RawFinding, target_id: str) -> NormalizedFinding:
    # Every text field is made storable first: one NUL in one finding's
    # evidence must not cost the scan all its findings. Before redaction, so
    # that a NUL cannot stand inside a credential and hide it from the rules.
    endpoint, param, cwe = storable(raw.endpoint), storable(raw.param), storable(raw.cwe)
    vector = storable(raw.cvss_vector).strip()
    category = storable(raw.owasp_category)
    if not category.strip() and raw.engine != ScanEngine.APK:
        # (An app's findings are filed under the Mobile Top 10 by its rules,
        # never under the web list.)
        category = top10.from_cwe(cwe)
    check_id, check_version, definitions_version = raw.filed_under or check_registry.stamp(
        raw.check
    )
    return NormalizedFinding(
        fingerprint=fingerprint(target_id, endpoint, param, cwe),
        title=storable(raw.title),
        description=storable(raw.description),
        severity=raw.severity,
        confidence=raw.confidence,
        cwe=cwe,
        owasp_category=category,
        cvss_vector=vector,
        cvss_score=cvss_base_score(vector),
        endpoint=endpoint,
        param=param,
        evidence=redact(storable(raw.evidence)),
        engine=raw.engine,
        test_class=storable(raw.test_class),
        check_id=check_id,
        check_version=check_version,
        definitions_version=definitions_version,
        cve=canonical_cves(raw.cve),
        remediation=storable(raw.remediation).strip()[:MAX_REMEDIATION],
        references=[
            ref
            for ref in (storable(r) for r in raw.references if isinstance(r, str))
            if ref.startswith(("http://", "https://"))
        ][:10],
    )
