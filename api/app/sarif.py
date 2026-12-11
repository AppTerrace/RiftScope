"""Findings as SARIF 2.1.0, for whatever reads it: a CI job that fails a build
on a new High, a code-scanning dashboard, another tracker.

One run, one tool (RiftScope). A rule is a kind of finding — the weakness it
names and the title its check gave it (``rule_id``) — and a result is one
finding at one address. The report's SARIF (app/reporting/machine.py) is made
from the same pieces of this module — rule ids, levels, the fingerprint's key
and the document around the results — so that a reader who holds both files
can match a result of one to a result of the other. What is not in it:
evidence. Evidence holds what a target answered, and a SARIF file is made to
be uploaded elsewhere; the finding's own page is linked instead.

Levels follow severity: Critical and High are ``error``, Medium ``warning``,
Low and Info ``note``. ``security-severity`` (the number code-scanning tools
sort by) is the finding's CVSS score, or the middle of its severity band when
it has none. A finding that is resolved, accepted or a false positive is left
in with ``suppressions``, so that a reader can tell "gone" from "decided".

A lead (``triage.is_lead``: reported by an engine that was not sure, and not
yet looked at by a person) is a result of kind ``review`` — in the standard's
words one that "requires review by a human user to decide if it represents a
problem" — and its level is ``none``, as the standard asks of every kind but
``fail``. A job that fails a build on ``error`` does not fail on a lead.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from typing import Any

from app import mappings, triage
from app.enums import FindingStatus, Severity, TargetType
from app.models import Finding, FindingMapping, Target

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
VERSION = "2.1.0"

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# Where a finding has no CVSS score of its own: the middle of its band.
_BAND_SCORE = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 2.5,
    Severity.INFO: 0.0,
}
_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
# Why a finding that is not active is still listed.
_SUPPRESSED = {
    FindingStatus.FALSE_POSITIVE: "marked a false positive",
    FindingStatus.RISK_ACCEPTED: "risk accepted",
    FindingStatus.CLOSED: "closed as fixed",
    FindingStatus.REMEDIATED: "closed as fixed",
}


# The key a result's fingerprint is filed under: the finding's own, which is
# the same in every export and from scan to scan.
FINGERPRINT_KEY = "riftscope/v1"
LEVELS = {severity.value: level for severity, level in _LEVEL.items()}
_SLUG_MAX = 80


def rule_id(cwe: str, title: str) -> str:
    """One rule per kind of finding: its CWE *and* the title its check gave it.

    A CWE alone is too coarse a key. A missing CSP and a clickjackable page are
    both CWE-1021, and a rule carries one description, one help text and one
    severity; keyed by CWE, every finding after the first would be shown under
    the first one's. ``title`` is the engine's own title, not one a person
    gave the finding afterwards: renaming a finding does not move it to
    another rule.
    """
    lowered = title.lower()
    slug = re.sub(r"[^a-z0-9]+", "-", lowered).strip("-") or "finding"
    if len(slug) > _SLUG_MAX:
        # Keep long titles apart even when they share their first 80 characters.
        digest = hashlib.sha256(lowered.encode("utf-8", "replace")).hexdigest()[:8]
        slug = f"{slug[:_SLUG_MAX].rstrip('-')}-{digest}"
    return f"{cwe}/{slug}" if cwe and cwe != "CWE-0" else f"riftscope-{slug}"


def document(
    rules: list[dict[str, Any]],
    results: list[dict[str, Any]],
    *,
    version: str = "",
    information_uri: str = "",
    automation_id: str = "",
    properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The SARIF document around ``rules`` and ``results``. ``properties``:
    the run's own property bag (a report's standards manifest)."""
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "RiftScope",
                "informationUri": information_uri or "https://riftscope.invalid/",
                **({"version": version} if version else {}),
                "rules": rules,
            }
        },
    }
    if automation_id:
        run["automationDetails"] = {"id": automation_id}
    run["results"] = results
    if properties:
        run["properties"] = properties
    return {"$schema": SCHEMA, "version": VERSION, "runs": [run]}


def _score(finding: Finding) -> float:
    score = finding.cvss4_score or finding.cvss_score or 0.0
    return float(score) if score > 0 else _BAND_SCORE[finding.severity]


def _address(target: Target | None, finding: Finding) -> str:
    """Where the finding is, as an address: the target's origin and the
    finding's path. A finding that is not at a path (a port, a file inside an
    app) is given as it is written."""
    endpoint = finding.endpoint or "/"
    if target is None or not endpoint.startswith("/"):
        return endpoint
    base = (target.base_url or "").rstrip("/")
    if not base.startswith(("http://", "https://")):
        return endpoint
    origin = "/".join(base.split("/", 3)[:3])
    return origin + endpoint


def build(
    findings: Iterable[Finding],
    targets: dict[Any, Target],
    *,
    version: str = "",
    public_url: str = "",
    min_severity: Severity = Severity.INFO,
    issued: dict[Any, list[FindingMapping]] | None = None,
) -> dict[str, Any]:
    """The SARIF document for ``findings`` (``targets``: id -> target).
    ``public_url`` is where the web app is served, for a link to each
    finding; ``min_severity`` leaves out what is below it. ``issued``: each
    finding's mappings on record (app/mappings.py)."""
    floor = _ORDER.index(min_severity)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    kept = sorted(
        (f for f in findings if _ORDER.index(f.severity) >= floor),
        key=lambda f: (-_ORDER.index(f.severity), f.endpoint, f.title, str(f.id)),
    )
    for f in kept:
        rid = rule_id(f.cwe, f.title)
        rule = rules.get(rid)
        if rule is None:
            rule = rules[rid] = {
                "id": rid,
                "name": (f.test_class or "finding").replace("_", " ").title().replace(" ", ""),
                "shortDescription": {"text": f.title[:200]},
                "properties": {
                    "tags": ["security", *([f.cwe] if f.cwe and f.cwe != "CWE-0" else [])],
                    "security-severity": f"{_score(f):.1f}",
                },
            }
            if f.cwe and f.cwe != "CWE-0":
                number = f.cwe.split("-", 1)[1]
                rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{number}.html"
        else:
            # A rule is as severe as the worst finding filed under it.
            worst = max(float(rule["properties"]["security-severity"]), _score(f))
            rule["properties"]["security-severity"] = f"{worst:.1f}"
        target = targets.get(f.target_id)
        lead = triage.lead(f)
        result: dict[str, Any] = {
            "ruleId": rid,
            **({"kind": "review", "level": "none"} if lead else {"level": _LEVEL[f.severity]}),
            "message": {"text": f.title + (f" (parameter {f.param})" if f.param else "")},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _address(target, f)},
                    },
                    "logicalLocations": [
                        {"name": f.param or f.endpoint or "/", "kind": "parameter"}
                        if f.param
                        else {"name": f.endpoint or "/", "kind": "resource"}
                    ],
                }
            ],
            "partialFingerprints": {FINGERPRINT_KEY: f.fingerprint},
            "properties": {
                "id": str(f.id),
                "check": f.test_class or ("manual" if f.is_manual else str(f.engine.value)),
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "lead": lead,
                # What stands behind it and whether a person vouched for it
                # (app/signoff.py).
                "evidenceState": f.evidence_state,
                "signedOff": f.signed_off_at is not None,
                "signedOffAt": f.signed_off_at.isoformat() if f.signed_off_at else "",
                "status": f.status.value,
                "cwe": f.cwe,
                "cve": f.cve or "",
                "owasp": f.owasp_category or "",
                # Every mapping it was issued under, with the standard's
                # version and where each came from (app/mappings.py).
                "mappings": mappings.listed(
                    (issued or {}).get(f.id, []),
                    f,
                    api=target is not None and target.type == TargetType.API,
                ),
                "target": target.hostname if target is not None else "",
                "timesSeen": f.times_seen,
                "lastSeen": f.last_seen_at.isoformat() if f.last_seen_at else "",
                # From a newer CVE feed held against a version on record; not
                # observed by a scan or a build ("" for a finding that was).
                "feedMatchedAt": f.feed_matched_at.isoformat() if f.feed_matched_at else "",
                "security-severity": f"{_score(f):.1f}",
            },
        }
        if public_url:
            result["hostedViewerUri"] = f"{public_url.rstrip('/')}/findings?finding={f.id}"
        if not triage.is_active(f.status):
            result["suppressions"] = [
                {
                    "kind": "external",
                    "justification": _SUPPRESSED.get(f.status, f.status.value.replace("_", " ")),
                }
            ]
        results.append(result)
    return document(list(rules.values()), results, version=version, information_uri=public_url)
