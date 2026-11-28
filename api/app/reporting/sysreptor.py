"""The findings of a report as SysReptor's own importer reads them.

For a team that writes its report in SysReptor: one JSON file, a list of
findings, that SysReptor's command-line client uploads into the project it is
pointed at::

    cat riftscope-acme-technical-en.sysreptor.json | reptor finding

What this was written against, and nothing else:

- SysReptor's documentation of the command, "Finding"
  (https://docs.sysreptor.com/cli/projects-and-templates/finding): its sample
  finding is ``{"status": "in-progress", "data": {"cvss", "title", "summary",
  "references", "description", "recommendation", "affected_components"}}``,
  and several findings are uploaded as a list of such objects.
- The client's source (https://github.com/Syslifters/reptor, read at version
  0.39): ``reptor/plugins/projects/Finding/Finding.py`` reads standard input
  as JSON, takes one object or a list, checks each with
  ``Finding(finding, ProjectDesign(), strict_type_check=False)`` and posts it
  to the project's ``findings/``; ``reptor/models/Finding.py`` names the
  predefined finding fields and ``reptor/settings.py`` (``DEFAULT_PROJECT_DESIGN``)
  their types and the values an enum takes.
- SysReptor's source for what a CVSS field holds
  (``api/src/sysreptor/pentests/cvss``): a 4.0, 3.1, 3.0 or 2 vector, or the
  text ``n/a``.

Only fields SysReptor predefines are written, each in the type the client
checks: ``title``, ``cvss``, ``severity``, ``summary``, ``description``,
``recommendation``, ``short_recommendation``, ``references``,
``affected_components``, and, where the finding has them, ``owasp_top10_2021``
and ``retest_status``. A CWE is written into the description, not into
SysReptor's ``cwe`` field: what that field accepts was not verified. A design
in SysReptor that leaves a predefined field out does not show it.

Every finding arrives as "in-progress": a person reviews it there. Leads and
false positives are not findings and are left out. Text that came from a
target is escaped so that SysReptor's Markdown shows it as text; evidence
goes into a fenced code block.

The export was run through reptor 0.39's own check of every finding
(``strict_type_check=True``) when it was written; tests/test_report_firm.py
holds the same rules, restated, so that a change here that the client would
refuse fails a test.
"""

from __future__ import annotations

import json
import re

from app.reporting.proof import PRINTED_ANSWER_LINES, PRINTED_REQUEST_LINES, printed

# The values of SysReptor's predefined enums (reptor/settings.py).
SEVERITIES = ("info", "low", "medium", "high", "critical")
OWASP_TOP10_2021 = tuple(f"A{n:02d}_2021" for n in range(1, 11))
RETEST_STATUSES = ("open", "resolved", "partial", "changed", "accepted", "new")

_RETEST = {"closed": "resolved", "remediated": "resolved", "risk_accepted": "accepted"}
_MARKDOWN = re.compile(r"([\\`*_\[\]<>!#|~])")
_MAX_SHORT = 240


def _md(text: object) -> str:
    """``text`` as Markdown that shows exactly these characters: nothing a
    target put in a title or an address becomes a link, an image or markup."""
    return _MARKDOWN.sub(r"\\\1", str(text or ""))


def _fenced(text: str) -> str:
    """``text`` as a code block, in a fence longer than any run of backticks
    inside it."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{text.rstrip()}\n{fence}"


def _cvss(f: dict) -> str:
    """The vector SysReptor is given: the 3.1 one where the finding has it
    (every SysReptor reads it), else the 4.0 one, else "n/a"."""
    for key in ("cvss3_vector", "cvss4_vector"):
        vector = str(f.get(key) or "")
        if vector.startswith("CVSS:"):
            return vector
    return "n/a"


def _component(f: dict) -> str:
    base = str(f.get("base_url") or "").rstrip("/") or str(f.get("target_hostname") or "")
    endpoint = str(f.get("endpoint") or "")
    where = endpoint if endpoint.startswith(("http://", "https://")) else f"{base}{endpoint}"
    param = str(f.get("param") or "")
    return f"{where} ({param})" if param and param != f.get("cve") else where


def _description(f: dict) -> str:
    parts = []
    facts = [("Reference", f.get("ref")), ("Target", f.get("target_hostname"))]
    if f.get("cwe"):
        name = f" ({f['cwe_name']})" if f.get("cwe_name") else ""
        facts.append(("Weakness", f"{f['cwe']}{name}"))
    if f.get("cve"):
        facts.append(("CVE", f["cve"]))
    facts.append(("Status in RiftScope", str(f.get("status") or "").replace("_", " ")))
    parts.append("\n".join(f"- **{label}:** {_md(value)}" for label, value in facts if value))
    if f.get("evidence"):
        parts.append("**Evidence (redacted)**\n\n" + _fenced(str(f["evidence"])))
    # What showed it: the kept request and answer, sessions and secrets masked.
    for kept in (f.get("proof") or [])[:1]:
        parts.append(
            "**Request sent**\n\n" + _fenced(printed(kept["request"], PRINTED_REQUEST_LINES))
        )
        parts.append(
            "**Answer received**\n\n" + _fenced(printed(kept["answer"], PRINTED_ANSWER_LINES))
        )
    return "\n\n".join(parts)


def _recommendation(f: dict) -> str:
    advice = f.get("mitigation") or {}
    parts = [
        _md(advice.get(key))
        for key in ("summary", "short_term", "permanent_fix")
        if advice.get(key)
    ]
    if not parts and f.get("remediation"):
        parts.append(_md(f["remediation"]))
    if advice.get("code_example"):
        parts.append(_fenced(str(advice["code_example"])))
    return "\n\n".join(parts)


def _references(f: dict) -> list[str]:
    advice = f.get("mitigation") or {}
    seen: list[str] = []
    for ref in [*(advice.get("references") or []), *(f.get("references") or [])]:
        ref = str(ref).strip()
        if ref and ref not in seen:
            seen.append(ref)
    return seen


def finding(f: dict) -> dict:
    """One finding of the dataset as a SysReptor finding."""
    advice = f.get("mitigation") or {}
    data: dict = {
        "title": str(f["title"]),
        "cvss": _cvss(f),
        "severity": f["severity"] if f["severity"] in SEVERITIES else "info",
        "summary": _md(f.get("description")),
        "description": _description(f),
        "recommendation": _recommendation(f),
        "short_recommendation": " ".join(str(advice.get("action") or "").split())[:_MAX_SHORT],
        "references": _references(f),
        "affected_components": [_component(f)],
    }
    owasp = f"{str(f.get('owasp_category') or '')[:3].upper()}_2021"
    if owasp in OWASP_TOP10_2021:
        data["owasp_top10_2021"] = owasp
    if f.get("status") in _RETEST:
        data["retest_status"] = _RETEST[f["status"]]
    return {"status": "in-progress", "data": data}


def findings(dataset: dict) -> list[dict]:
    """The findings of the report's body, in its order. A false positive is
    not a finding, and a lead is not one yet."""
    return [finding(f) for f in dataset["findings"] if f.get("status") != "false_positive"]


def sysreptor_bytes(dataset: dict) -> bytes:
    return json.dumps(findings(dataset), indent=2, ensure_ascii=False).encode("utf-8")
