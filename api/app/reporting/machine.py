"""Machine-readable report formats: our own JSON dump and SARIF 2.1.0.

Both are derived from the single-source dataset, so they describe exactly the
same findings as the human reports.
"""

from __future__ import annotations

import json

from app import sarif
from app.reporting import export_schema
from app.reporting.i18n import cvss3_version

# SARIF result level by qualitative severity.
_SARIF_LEVEL = sarif.LEVELS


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
    ``timeline``, ``totality`` (per target, whether its tests ran to the end),
    ``acceptances`` (who accepted which risk) and ``standards`` (every
    standard and version the report used; each finding lists its own under
    ``mappings``). Pictures are left out: a
    screenshot and the firm's logo are said to exist, with their type and
    size, and are in the PDF and Word reports.

    The document's schema is published with it
    (app/reporting/schemas/report-export-<version>.schema.json), and ``meta``
    says which version it follows."""
    lean = dict(dataset)
    # The cryptographic inventory (app/crypto_inventory.py) is in the PDF and
    # Word reports and not here: a key added to the document is a new minor
    # version of its schema, which has not been written.
    lean.pop("crypto_inventory", None)
    for key in ("findings", "not_observed", "leads"):
        if isinstance(lean.get(key), list):
            lean[key] = _without_pictures(lean[key])
    identity = lean.get("identity")
    if isinstance(identity, dict) and identity.get("logo"):
        logo = {k: v for k, v in identity["logo"].items() if k != "data"}
        lean["identity"] = {**identity, "logo": logo}
    # Which schema the document follows, and in which version
    # (app/reporting/export_schema.py).
    lean["meta"] = export_schema.stamp(lean.get("meta") or {})
    return json.dumps(lean, indent=2, ensure_ascii=False).encode("utf-8")


def delta_json_bytes(meta: dict, project: dict, base: dict | None, delta: dict | None) -> bytes:
    """A comparison with an earlier report as one JSON document: what changed
    since ``base``, each group a list of findings as the report's own export
    describes them."""
    payload = {
        "meta": export_schema.stamp(meta, export_schema.DELTA),
        "project": project,
        "base": base,
        "delta": delta,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")


def _rule_id(f: dict) -> str:
    """The finding's rule, as the findings' own SARIF export names it: by its
    CWE and the title its check gave it, not one a person gave it since."""
    return sarif.rule_id(f["cwe"], f.get("engine_title") or f["title"])


def _cves(f: dict) -> list[str]:
    return [c for c in f.get("cve", "").split(", ") if c]


def _epss(f: dict) -> dict | None:
    """The EPSS score a finding keeps, for a result's property bag: the
    score, its percentile, the day it is as of and the model that made it.
    None where it keeps none."""
    epss = f.get("epss")
    if not isinstance(epss, dict) or not epss.get("known"):
        return None
    return {
        "score": epss.get("score"),
        "percentile": epss.get("percentile"),
        "scored_on": epss.get("scored_on") or "",
        "model_version": epss.get("model_version") or "",
    }


def sarif_bytes(dataset: dict) -> bytes:
    """The findings as SARIF results, and after them the leads: each a result
    of kind ``review`` — "requires review by a human user to decide if it
    represents a problem" (SARIF 2.1.0, 3.27.9) — whose level is ``none``, as
    the standard asks of every kind but ``fail``."""
    rules: dict[str, dict] = {}
    results: list[dict] = []
    # The standards the results are filed under, as the run's taxonomies
    # (app/sarif.py says which clause asks for what).
    taxonomies = sarif.Taxonomies()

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
        result = {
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
            # The finding's own fingerprint, under the key the findings'
            # SARIF export uses: a reader can match the two, and a
            # dashboard can tell a finding it has seen from a new one.
            **(
                {"partialFingerprints": {sarif.FINGERPRINT_KEY: f["fingerprint"]}}
                if f.get("fingerprint")
                else {}
            ),
            "properties": {
                "id": f.get("id", ""),
                "severity": f["severity"],
                "security-severity": f"{score:.1f}",
                "cvss4_score": f["cvss4_score"],
                "cvss4_vector": f["cvss4_vector"],
                # The rating beside it (a person's 3.1, where one was given,
                # else what the finding's source gave), for a reader who
                # still counts in 3.1, with the CVSS version it is in.
                "cvss3_score": f.get("cvss3_score"),
                "cvss3_vector": f.get("cvss3_vector") or "",
                "cvss3_version": cvss3_version(f),
                # What the finding keeps of exploitation
                # (app/exploitation.py): CISA's catalogue, and EPSS as of
                # the day its score is of.
                "known_exploited": bool(f.get("known_exploited")),
                "known_exploited_added_on": f.get("known_exploited_added_on") or "",
                "known_exploited_catalog_version": f.get("known_exploited_catalog_version") or "",
                "known_exploited_catalog_date": f.get("known_exploited_catalog_date") or "",
                "epss": _epss(f),
                "priority": f["priority"],
                "status": f["status"],
                "confidence": f["confidence"],
                "cwe": f["cwe"],
                "cve": _cves(f),
                "severity_confirmed": f["severity_confirmed"],
                # What stands behind it and whether a person vouched for
                # it (app/signoff.py).
                "evidence_state": f.get("evidence_state", ""),
                "signed_off": bool(f.get("signed_off_at")),
                "signed_off_at": f.get("signed_off_at") or "",
                # Every mapping it was issued under, with the standard's
                # version and where each came from (app/mappings.py).
                "mappings": f.get("mappings", []),
                "compliance": [
                    {"framework": c["framework_label"], "control": c["control"]}
                    for c in f.get("compliance", [])
                ],
            },
        }
        taxonomies.classify(rules[rid], result, f["cwe"], f.get("mappings", []))
        results.append(result)

    doc = sarif.document(
        list(rules.values()),
        results,
        version=dataset["meta"]["version"],
        information_uri="https://riftscope.local",
        automation_id=dataset["project"]["name"],
        # Every standard and version the report used (app/mappings.py).
        properties={"standards": dataset.get("standards", [])},
        taxonomies=taxonomies,
    )
    return json.dumps(doc, indent=2, ensure_ascii=False).encode("utf-8")
