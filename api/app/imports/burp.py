"""Burp Suite's "issues" export (XML): one ``<issue>`` a result, with the
requests and answers that showed it, base64-encoded.

    <issues burpVersion="…" exportTime="…">
      <issue>
        <serialNumber/> <type/> <name/>
        <host ip="…">https://shop.example</host>
        <path>/search?q=1</path> <location>/search [q parameter]</location>
        <severity>High|Medium|Low|Information</severity>
        <confidence>Certain|Firm|Tentative</confidence>
        <issueBackground/> <remediationBackground/> <references/>
        <vulnerabilityClassifications/> <issueDetail/> <remediationDetail/>
        <requestresponse>
          <request method="GET" base64="true">…</request>
          <response base64="true">…</response>
        </requestresponse>
      </issue>
    </issues>
"""

from __future__ import annotations

import base64
import binascii
import re
import xml.etree.ElementTree as ET

from app.enums import Confidence, Severity
from app.imports import common
from app.imports.safexml import text
from app.scanning.exchanges import MAX_REMEMBERED_BODY

TOOL = "burp"
ROOT = "issues"

_SEVERITY = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "information": Severity.INFO,
    "info": Severity.INFO,
}
_CONFIDENCE = {
    "certain": Confidence.HIGH,
    "firm": Confidence.MEDIUM,
    "tentative": Confidence.LOW,
}
# "/search [q parameter]", "/login [session cookie]", "/ [Referer HTTP header]",
# "/api [name JSON parameter]": the name in the brackets is the parameter.
_LOCATION = re.compile(
    r"\[(?P<name>[^\]]{1,200}?)\s+"
    r"(?:(?:JSON|XML|REST|URL|multipart|GraphQL)\s+)?(?:parameter|cookie|HTTP header|header)\]\s*$"
)
# What is read of one message: the part a finding keeps is far smaller.
_MAX_MESSAGE = 2 * MAX_REMEMBERED_BODY


def _message(element: ET.Element | None) -> str:
    """A request or an answer as text. Burp encodes them in base64 unless the
    export was told not to; one that does not decode is left out."""
    if element is None or not (element.text or "").strip():
        return ""
    raw = (element.text or "").strip()
    if (element.get("base64") or "").lower() == "true":
        raw = "".join(raw.split())
        try:
            # Whole groups of four only: a cut in the middle of one is an error.
            data = base64.b64decode(raw[: (_MAX_MESSAGE * 4 // 3) // 4 * 4], validate=True)
        except (binascii.Error, ValueError):
            return ""
        return data[:_MAX_MESSAGE].decode("utf-8", "replace")
    return raw[:_MAX_MESSAGE]


def _item(issue: ET.Element) -> common.Item | common.Refused:
    title = text(issue, "name")[:300] or "Burp Suite issue"
    address = text(issue, "host")
    host = common.host_of(address)
    path = text(issue, "path") or "/"
    where = f"{host}{path}"
    severity = _SEVERITY.get(text(issue, "severity").lower())
    if severity is None:
        return common.Refused(
            title, where, f"Its severity is not one Burp writes ({text(issue, 'severity')[:40]})"
        )
    confidence = _CONFIDENCE.get(text(issue, "confidence").lower())
    if confidence is None:
        said = text(issue, "confidence")[:40]
        return common.Refused(title, where, f"Its confidence is not one Burp writes ({said})")
    location = _LOCATION.search(text(issue, "location"))
    kind = text(issue, "type")
    # A result with no parameter is told from another on the same page by the
    # kind of issue it is, as an engine's rule tells its findings apart.
    param = location.group("name").strip() if location else (f"burp-{kind}" if kind else "")
    description = "\n\n".join(
        part
        for part in (
            common.plain(text(issue, "issueBackground")),
            common.plain(text(issue, "issueDetail")),
        )
        if part
    )
    remediation = "\n\n".join(
        part
        for part in (
            common.plain(text(issue, "remediationBackground")),
            common.plain(text(issue, "remediationDetail")),
        )
        if part
    )
    kept = []
    for pair in issue.findall("requestresponse")[: common.MAX_EXCHANGES]:
        made = common.exchange(
            address, _message(pair.find("request")), _message(pair.find("response"))
        )
        if made is not None:
            kept.append(made)
    return common.Item(
        title=title,
        host=host,
        endpoint=common.path_of(path),
        param=param[:200],
        cwe=common.cwe_of(text(issue, "vulnerabilityClassifications")),
        severity=severity,
        confidence=confidence,
        description=description[: common.MAX_TEXT],
        evidence=common.plain(text(issue, "issueDetail"), 2000),
        remediation=remediation[: common.MAX_TEXT],
        references=common.links(text(issue, "references")),
        exchanges=kept,
    )


def parse(root: ET.Element) -> common.Parsed:
    out = common.Parsed(TOOL)
    for issue in root.iter("issue"):
        made = _item(issue)
        if isinstance(made, common.Item):
            out.items.append(made)
        else:
            out.refused.append(made)
        out.check_room()
    return out
