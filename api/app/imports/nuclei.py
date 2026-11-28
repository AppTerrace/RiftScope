"""Nuclei's results as JSON lines (``-jsonl``), or as the one JSON array its
``-json-export`` writes: one object a result.

Each is mapped by the function the engine maps its own Nuclei results with
(app/scanning/engines.py), so a template that matched here is the finding the
engine filed for it: the same path, the same template key, the same weakness.
"""

from __future__ import annotations

import json
from typing import Any

from app.enums import Confidence
from app.imports import common
from app.scanning.engines import _finding_of

TOOL = "nuclei"


def is_result(item: object) -> bool:
    """Whether a JSON object is a Nuclei result: it names its template and
    carries the template's ``info``."""
    return (
        isinstance(item, dict)
        and isinstance(item.get("template-id") or item.get("templateID"), str)
        and isinstance(item.get("info"), dict)
    )


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _item(result: dict[str, Any]) -> common.Item | common.Refused:
    raw = _finding_of(result)
    matched = _text(result.get("matched-at")) or _text(result.get("url"))
    host = common.host_of(matched) or common.host_of(_text(result.get("host")))
    if not host:
        return common.Refused(raw.title[:300], "", "It names no host")
    kept = []
    request, response = _text(result.get("request")), _text(result.get("response"))
    if request and response:
        base = common.origin_of(matched) or common.origin_of(_text(result.get("host")))
        made = common.exchange(base, request, response) if base else None
        if made is not None:
            kept.append(made)
    return common.Item(
        title=raw.title[:300],
        host=host,
        endpoint=raw.endpoint,
        param=raw.param,
        cwe=raw.cwe,
        severity=raw.severity,
        # A template matched or it did not: Nuclei states no confidence.
        confidence=Confidence.MEDIUM,
        description=raw.description[: common.MAX_TEXT],
        evidence=raw.evidence,
        remediation=raw.remediation[: common.MAX_TEXT],
        references=[r for r in raw.references if r.lower().startswith(("http://", "https://"))][
            : common.MAX_REFERENCES
        ],
        cve=raw.cve,
        cvss_vector=raw.cvss_vector,
        exchanges=kept,
    )


def parse(results: list[Any]) -> common.Parsed:
    """``results``: the objects of the file, in order. One that is not a
    Nuclei result (a statistics line, something else's JSON) is refused by
    itself, and said."""
    out = common.Parsed(TOOL)
    for result in results:
        if not is_result(result):
            out.refused.append(common.Refused("A line of the file", "", "Not a Nuclei result"))
        else:
            made = _item(result)
            if isinstance(made, common.Item):
                out.items.append(made)
            else:
                out.refused.append(made)
        out.check_room()
    return out


def lines(text: str) -> list[Any] | None:
    """The JSON objects of a JSON-lines text, one a line; None where a line
    that is not empty is not a JSON object: such a file is not JSON lines."""
    out: list[Any] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            return None
        if not isinstance(value, dict):
            return None
        out.append(value)
        if len(out) > common.MAX_ITEMS:
            raise common.ImportRefused(
                f"The file holds more than {common.MAX_ITEMS:,} results: export fewer at a time"
            )
    return out
