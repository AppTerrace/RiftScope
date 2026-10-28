"""Machine-readable report formats: our own JSON dump and SARIF 2.1.0.

Both are derived from the single-source dataset, so they describe exactly the
same findings as the human reports.
"""

from __future__ import annotations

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


def json_bytes(dataset: dict) -> bytes:
    return json.dumps(dataset, indent=2, ensure_ascii=False).encode("utf-8")


def _rule_id(f: dict) -> str:
    if f["cwe"]:
        return f["cwe"]
    slug = re.sub(r"[^a-z0-9]+", "-", f["title"].lower()).strip("-")
    return f"riftscope-{slug or 'finding'}"


def _cves(f: dict) -> list[str]:
    return [c for c in f.get("cve", "").split(", ") if c]


def sarif_bytes(dataset: dict) -> bytes:
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for f in dataset["findings"]:
        rid = _rule_id(f)
        if rid not in rules:
            rule: dict = {
                "id": rid,
                "name": f["cwe"] or f["title"][:80],
                "shortDescription": {"text": f["title"]},
                "properties": {
                    "security-severity": f"{f['cvss4_score']:.1f}",
                    "tags": [
                        t for t in ("security", f["cwe"], f["owasp_category"], *_cves(f)) if t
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
                "level": _SARIF_LEVEL.get(f["severity"], "warning"),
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
                    "cvss4_score": f["cvss4_score"],
                    "cvss4_vector": f["cvss4_vector"],
                    "priority": f["priority"],
                    "status": f["status"],
                    "confidence": f["confidence"],
                    "cwe": f["cwe"],
                    "cve": _cves(f),
                    "severity_confirmed": f["severity_confirmed"],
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
                "automationDetails": {"id": dataset["engagement"]["name"]},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False).encode("utf-8")
