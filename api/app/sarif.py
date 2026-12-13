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

Standards. Every list a result is filed under is a *taxonomy* of the run
(``run.taxonomies``, SARIF 2.1.0 section 3.14.8: "an array of zero or more
unique toolComponent objects each of which represents a standard taxonomy"):
the CWE list, each edition of an OWASP list, ATT&CK, a framework whose
control a person approved — each with the version the mapping was issued
under and, for a file this release carries, the file and its digest. Only the
taxa the run uses are listed (``isComprehensive`` is false). A rule says
which taxa its results fall into (``relationships``, 3.49.15): its weakness
as ``superset`` — every result of a rule has the rule's weakness, which is
part of the rule's identifier — and every other as ``relevant``, since two
findings of one rule can be filed differently. A result names the taxa it
falls into itself (``taxa``, 3.27.8), except its weakness: "thisObject.taxa
does not need to contain elements which correspond to superset or equals
relationships; rather, the result SHALL implicitly be taken to fall into all
the taxa described by those relationships". A reference names its taxonomy by
name, index and GUID, as the standard's own example does (3.19.26). The
mappings in each result's property bag stay: they carry what a taxon cannot,
where a mapping came from and when it was issued.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Iterable
from typing import Any

from app import cwe as cwe_list
from app import mappings, top10, triage
from app import standards_registry as registry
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


_NOT_IN_THE_LIST = (cwe_list.NONE, cwe_list.MALFORMED, cwe_list.UNKNOWN)
_PUBLISHER = {cwe_list.CWE: "MITRE", "mitre_attack": "MITRE"}
SUPERSET, RELEVANT = "superset", "relevant"


def _guid(standard: str, version: str) -> str:
    """One identifier per standard and version, the same in every export."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"urn:standard:{standard}:{version}"))


class Taxonomies:
    """The standards the results of one run are filed under, as the run's
    taxonomies: built as results are added, so that it holds the taxa that
    are used and no other."""

    def __init__(self) -> None:
        self._components: dict[tuple[str, str], dict[str, Any]] = {}
        self._taxa: dict[tuple[str, str, str], int] = {}

    def _component(self, standard: str, version: str) -> tuple[int, dict[str, Any]]:
        key = (standard, version)
        if key not in self._components:
            read = registry.find(standard, version)
            made: dict[str, Any] = {"name": read.title if read else standard}
            if version:
                made["version"] = version
            made["guid"] = _guid(standard, version)
            publisher = _PUBLISHER.get(standard) or (
                "OWASP" if standard.startswith("owasp_") else ""
            )
            if publisher:
                made["organization"] = publisher
            if read is not None and read.published_at.startswith("https://"):
                made["informationUri"] = read.published_at
            made["isComprehensive"] = False
            made["taxa"] = []
            made["properties"] = {"standard": standard}
            if read is not None:
                # The file of this release the taxa were read from.
                made["properties"].update(
                    file=read.file, sha256=read.sha256, retrieved=read.retrieved
                )
            self._components[key] = made
        return list(self._components).index(key), self._components[key]

    def reference(
        self, standard: str, version: str, item: str, said: str = "", help_uri: str = ""
    ) -> dict[str, Any]:
        """A reference to one taxon, which is added to its taxonomy the first
        time it is asked for. ``said``: its name, where there is one."""
        at, component = self._component(standard, version)
        key = (standard, version, item)
        if key not in self._taxa:
            taxon: dict[str, Any] = {"id": item}
            if said:
                taxon["shortDescription"] = {"text": said}
            if help_uri:
                taxon["helpUri"] = help_uri
            self._taxa[key] = len(component["taxa"])
            component["taxa"].append(taxon)
        return {
            "id": item,
            "index": self._taxa[key],
            "toolComponent": {"name": component["name"], "index": at, "guid": component["guid"]},
        }

    def classify(
        self,
        rule: dict[str, Any],
        result: dict[str, Any],
        cwe: str,
        mapped: Iterable[dict[str, Any]],
    ) -> None:
        """Say of ``result`` and its ``rule`` which taxa they fall into: the
        weakness (``cwe``, where the installed list holds it) and every
        mapping of the finding (``mapped``, as ``mappings.listed`` gives
        them)."""
        related: list[dict[str, Any]] = rule.setdefault("relationships", [])

        def relate(target: dict[str, Any], kind: str) -> None:
            if not any(r["target"] == target for r in related):
                related.append({"target": target, "kinds": [kind]})

        number = cwe_list.number(cwe)
        if number is not None and cwe_list.state(cwe) not in _NOT_IN_THE_LIST:
            weakness = self.reference(
                cwe_list.CWE,
                cwe_list.version(),
                f"CWE-{number}",
                cwe_list.name(cwe),
                f"https://cwe.mitre.org/data/definitions/{number}.html",
            )
            relate(weakness, SUPERSET)
        taxa: list[dict[str, Any]] = []
        for m in mapped:
            said = str(m.get("title") or "") or top10.name(str(m["item"]))
            target = self.reference(str(m["standard"]), str(m["version"]), str(m["item"]), said)
            relate(target, RELEVANT)
            if target not in taxa:
                taxa.append(target)
        if taxa:
            result["taxa"] = taxa
        if not related:
            del rule["relationships"]

    def components(self) -> list[dict[str, Any]]:
        return list(self._components.values())


def document(
    rules: list[dict[str, Any]],
    results: list[dict[str, Any]],
    *,
    version: str = "",
    information_uri: str = "",
    automation_id: str = "",
    properties: dict[str, Any] | None = None,
    taxonomies: Taxonomies | None = None,
) -> dict[str, Any]:
    """The SARIF document around ``rules`` and ``results``. ``properties``:
    the run's own property bag (a report's standards manifest).
    ``taxonomies``: the standards the results were classified by."""
    driver: dict[str, Any] = {
        "name": "RiftScope",
        "informationUri": information_uri or "https://riftscope.invalid/",
        **({"version": version} if version else {}),
        "rules": rules,
    }
    run: dict[str, Any] = {"tool": {"driver": driver}}
    if automation_id:
        run["automationDetails"] = {"id": automation_id}
    run["results"] = results
    components = taxonomies.components() if taxonomies is not None else []
    if components:
        driver["supportedTaxonomies"] = [
            {"name": component["name"], "index": at, "guid": component["guid"]}
            for at, component in enumerate(components)
        ]
        run["taxonomies"] = components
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
    taxonomies = Taxonomies()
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
                # Both ratings on record: 4.0, and beside it a person's 3.1
                # where one was given, else what the finding's source gave,
                # with the CVSS version that rating is in.
                "cvss4Score": f.cvss4_score,
                "cvss4Vector": f.cvss4_vector or "",
                "cvss3Score": f.cvss3_shown_score,
                "cvss3Vector": f.cvss3_shown_vector or "",
                "cvss3Version": f.cvss3_shown_version or "",
                # What the finding keeps of exploitation
                # (app/exploitation.py): CISA's catalogue, and EPSS as of
                # the day its score is of.
                "knownExploited": bool(f.known_exploited),
                "knownExploitedAddedOn": f.kev_added_on.isoformat() if f.kev_added_on else "",
                "knownExploitedCatalogVersion": f.kev_catalog_version or "",
                "knownExploitedCatalogDate": (
                    f.kev_catalog_date.isoformat() if f.kev_catalog_date else ""
                ),
                "epss": {
                    "score": f.epss_score,
                    "percentile": f.epss_percentile,
                    "scoredOn": f.epss_scored_on.isoformat() if f.epss_scored_on else "",
                    "modelVersion": f.epss_model_version or "",
                }
                if f.epss_score is not None and f.epss_percentile is not None
                else None,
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
        taxonomies.classify(rule, result, f.cwe, result["properties"]["mappings"])
        results.append(result)
    return document(
        list(rules.values()),
        results,
        version=version,
        information_uri=public_url,
        taxonomies=taxonomies,
    )
