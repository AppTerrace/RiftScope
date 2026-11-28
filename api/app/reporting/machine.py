"""Machine-readable report formats: our own JSON dump and SARIF 2.1.0.

Both are derived from the single-source dataset, so they describe exactly the
same findings as the human reports.
"""

from __future__ import annotations

import hashlib
import json
import re

# SARIF result level by qualitative severity.
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _without_pictures(findings: list[dict]) -> list[dict]:
    """Findings as the JSON export carries them: with what was kept of each
    request and answer, and of a screenshot that there is one and how large —
    the picture itself is in the PDF, the Word report and the application."""
    out = []
    for f in findings:
        shot = f.get("screenshot")
        if shot:
            f = {**f, "screenshot": {k: v for k, v in shot.items() if k != "data"}}
        if f.get("attachments"):
            # An attached picture likewise: its name, size and hash, not its bytes.
            files = [{k: v for k, v in a.items() if k != "data"} for a in f["attachments"]]
            f = {**f, "attachments": files}
        out.append(f)
    return out


def json_bytes(dataset: dict) -> bytes:
    """The whole dataset as one JSON document, for a tool that reads it.

    Its top-level keys: ``meta`` (the tool, the language, when and by whom it
    was generated, the report's version and the one it replaces), ``project``,
    ``scope`` and ``targets``; ``stats``; ``findings`` (the report's body, in
    its order, each with its ``ref``, rating, location, evidence, kept
    requests and remediation), ``not_observed`` and ``leads``; ``coverage``
    and ``methodology`` (what was tested); ``identity`` (the testing firm),
    ``writing`` (what a person wrote, with who and when), ``testers``,
    ``timeline``, ``totality`` (per target, whether its tests ran to the end)
    and ``acceptances`` (who accepted which risk). Pictures are left out: a
    screenshot and the firm's logo are said to exist, with their type and
    size, and are in the PDF and Word reports."""
    lean = dict(dataset)
    for key in ("findings", "not_observed", "leads"):
        if isinstance(lean.get(key), list):
            lean[key] = _without_pictures(lean[key])
    identity = lean.get("identity")
    if isinstance(identity, dict) and identity.get("logo"):
        logo = {k: v for k, v in identity["logo"].items() if k != "data"}
        lean["identity"] = {**identity, "logo": logo}
    return json.dumps(lean, indent=2, ensure_ascii=False).encode("utf-8")


_SLUG_MAX = 80


def _rule_id(f: dict) -> str:
    """One rule per kind of finding: its CWE *and* its title.

    A CWE alone is too coarse a key. A missing CSP and a clickjackable page are
    both CWE-1021, and a rule carries one description, one help text and one
    severity; keyed by CWE, every finding after the first would be shown under
    the first one's.
    """
    title = f["title"].lower()
    slug = re.sub(r"[^a-z0-9]+", "-", title).strip("-") or "finding"
    if len(slug) > _SLUG_MAX:
        # Keep long titles apart even when they share their first 80 characters.
        digest = hashlib.sha256(title.encode("utf-8", "replace")).hexdigest()[:8]
        slug = f"{slug[:_SLUG_MAX].rstrip('-')}-{digest}"
    return f"{f['cwe']}/{slug}" if f["cwe"] else f"riftscope-{slug}"


def _cves(f: dict) -> list[str]:
    return [c for c in f.get("cve", "").split(", ") if c]


def sarif_bytes(dataset: dict) -> bytes:
    """The findings as SARIF results, and after them the leads: each a result
    of kind ``review`` — "requires review by a human user to decide if it
    represents a problem" (SARIF 2.1.0, 3.27.9) — whose level is ``none``, as
    the standard asks of every kind but ``fail``."""
    rules: dict[str, dict] = {}
    results: list[dict] = []

    leads = dataset.get("leads") or []
    for n, f in enumerate([*dataset["findings"], *leads]):
        lead = n >= len(dataset["findings"])
        rid = _rule_id(f)
        score = float(f["cvss4_score"] or 0.0)
        if rid in rules:
            # The same issue on another target or endpoint. Results carry their
            # own level and score; the rule shows the worst of them.
            props = rules[rid]["properties"]
            props["security-severity"] = f"{max(float(props['security-severity']), score):.1f}"
            props["tags"] += [c for c in _cves(f) if c not in props["tags"]]
        else:
            rule: dict = {
                "id": rid,
                "name": f["cwe"] or f["title"][:80],
                "shortDescription": {"text": f["title"]},
                "properties": {
                    "security-severity": f"{score:.1f}",
                    "tags": [
                        t
                        for t in (
                            "security",
                            f["cwe"],
                            f"external/cwe/{f['cwe'].lower()}" if f["cwe"] else "",
                            f["owasp_category"],
                            *_cves(f),
                        )
                        if t
                    ],
                },
            }
            if f["cwe"]:
                rule["helpUri"] = (
                    f"https://cwe.mitre.org/data/definitions/{f['cwe'].split('-')[-1]}.html"
                )
            res = f.get("resolution")
            if res:
                rule["help"] = {
                    "text": f"{res['short_term']}\n\n{res['permanent_fix']}",
                }
            rules[rid] = rule

        endpoint = f["endpoint"] or "/"
        results.append(
            {
                "ruleId": rid,
                **(
                    {"kind": "review", "level": "none"}
                    if lead
                    else {"level": _SARIF_LEVEL.get(f["severity"], "warning")}
                ),
                "message": {"text": f["description"] or f["title"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": endpoint,
                                "uriBaseId": "TARGET",
                                "description": {"text": f["target_hostname"]},
                            }
                        },
                        "logicalLocations": [{"name": f["target_hostname"], "kind": "resource"}],
                    }
                ],
                "properties": {
                    "severity": f["severity"],
                    "security-severity": f"{score:.1f}",
                    "cvss4_score": f["cvss4_score"],
                    "cvss4_vector": f["cvss4_vector"],
                    "priority": f["priority"],
                    "status": f["status"],
                    "confidence": f["confidence"],
                    "cwe": f["cwe"],
                    "cve": _cves(f),
                    "severity_confirmed": f["severity_confirmed"],
                    "compliance": [
                        {"framework": c["framework_label"], "control": c["control"]}
                        for c in f.get("compliance", [])
                    ],
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "RiftScope",
                        "version": dataset["meta"]["version"],
                        "informationUri": "https://riftscope.local",
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": dataset["project"]["name"]},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False).encode("utf-8")
