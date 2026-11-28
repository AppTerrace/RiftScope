"""ZAP's reports: the JSON one (``{"site": [{"alerts": […]}]}``) and the XML
one (``<OWASPZAPReport><site><alerts><alertitem>``). Both say the same, so
the XML is read into the JSON's shape and one mapping serves both.

An alert is mapped as the engine maps the alerts of its own ZAP runs
(app/scanning/zap.py), so that a result ZAP reports here is the finding the
engine filed there:

- an alert of an attack (it names what was sent) is one result for each
  address and parameter it was shown on, filed under the parameter;
- any other alert is one result for the host, at the shortest path it fired
  on, filed under the rule (``zap-10038``).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from app.enums import Confidence, Severity
from app.imports import common
from app.imports.safexml import text
from app.scanning import zap_rules

TOOL = "zap"
ROOT = "OWASPZAPReport"

_RISK = {"0": Severity.INFO, "1": Severity.LOW, "2": Severity.MEDIUM, "3": Severity.HIGH}
_CONFIDENCE = {
    "1": Confidence.LOW,
    "2": Confidence.MEDIUM,
    "3": Confidence.HIGH,
    "4": Confidence.HIGH,  # confirmed by a person in ZAP's own UI
}
_MAX_LINES = 5

# The XML report's names for what the JSON report calls otherwise.
_INSTANCE_FIELDS = {
    "uri": "uri",
    "method": "method",
    "param": "param",
    "attack": "attack",
    "evidence": "evidence",
    "otherinfo": "otherinfo",
    "requestheader": "request-header",
    "requestbody": "request-body",
    "responseheader": "response-header",
    "responsebody": "response-body",
}
_ALERT_FIELDS = (
    "pluginid",
    "alertRef",
    "alert",
    "name",
    "riskcode",
    "confidence",
    "desc",
    "solution",
    "otherinfo",
    "reference",
    "cweid",
)


def from_xml(root: ET.Element) -> dict[str, Any]:
    """The XML report in the JSON report's shape."""
    sites = []
    for site in root.iter("site"):
        alerts = []
        for item in site.iter("alertitem"):
            alert: dict[str, Any] = {name: text(item, name) for name in _ALERT_FIELDS}
            alert["instances"] = [
                {to: text(instance, name) for name, to in _INSTANCE_FIELDS.items()}
                for instance in item.iter("instance")
            ]
            alerts.append(alert)
        sites.append({"@name": site.get("name") or "", "alerts": alerts})
    return {"site": sites}


def _line(instance: dict[str, Any]) -> str:
    line = f"{instance.get('method') or 'GET'} {instance.get('uri') or ''}".strip()
    if instance.get("param"):
        line += f"  parameter: {str(instance['param'])[:100]}"
    if instance.get("attack"):
        line += f"\n  sent: {str(instance['attack'])[:300]}"
    if instance.get("evidence"):
        line += f"\n  seen: {str(instance['evidence'])[:300]}"
    return line


def _exchange(instance: dict[str, Any]) -> list[Any]:
    """The request and the answer ZAP kept for one place, where the report
    holds them (its fuller templates do)."""
    asked = str(instance.get("request-header") or "")
    answered = str(instance.get("response-header") or "")
    if not asked.strip() or not answered.strip():
        return []
    made = common.exchange(
        common.origin_of(str(instance.get("uri") or "")),
        asked.rstrip("\r\n") + "\n\n" + str(instance.get("request-body") or ""),
        answered.rstrip("\r\n") + "\n\n" + str(instance.get("response-body") or ""),
    )
    return [made] if made is not None else []


def _alert(site_host: str, alert: dict[str, Any], out: common.Parsed) -> None:
    ref = str(alert.get("alertRef") or alert.get("pluginid") or "").strip()
    name = str(alert.get("name") or alert.get("alert") or "").strip()[:300]
    title = name or f"ZAP alert {ref}"
    instances = [i for i in alert.get("instances") or [] if isinstance(i, dict)]
    where = site_host
    if not where and instances:
        where = common.host_of(str(instances[0].get("uri") or ""))
    if not ref and not name:
        out.refused.append(common.Refused(title, where, "It names neither a rule nor an alert"))
        return
    ref = ref or name
    if str(alert.get("confidence")) == "0":
        out.refused.append(common.Refused(title, where, "ZAP marked it a false positive"))
        return
    severity = _RISK.get(str(alert.get("riskcode")))
    confidence = _CONFIDENCE.get(str(alert.get("confidence")))
    if severity is None or confidence is None:
        out.refused.append(
            common.Refused(title, where, "Its risk or confidence is not a value ZAP writes")
        )
        return
    description = common.plain(alert.get("desc"))
    other = common.plain(alert.get("otherinfo"), 2000)
    if other:
        description = f"{description}\n\n{other}".strip()
    shared: dict[str, Any] = {
        "cwe": common.cwe_number(alert.get("cweid") or "0"),
        "severity": severity,
        "confidence": confidence,
        "description": description or title,
        "remediation": common.plain(alert.get("solution")),
        "references": common.links(alert.get("reference")),
    }
    by_host: dict[str, list[dict[str, Any]]] = {}
    for instance in instances:
        host = common.host_of(str(instance.get("uri") or "")) or site_host
        by_host.setdefault(host, []).append(instance)
    if not instances:
        by_host[site_host] = []
    attack = zap_rules.is_active(ref) or any(i.get("attack") for i in instances)
    for host, fired in by_host.items():
        if attack:
            places: dict[tuple[str, str], list[dict[str, Any]]] = {}
            for instance in fired:
                path = common.path_of(str(instance.get("uri") or ""))
                places.setdefault((path, str(instance.get("param") or "")), []).append(instance)
            for (path, param), at in sorted(places.items()):
                out.items.append(
                    common.Item(
                        title=(f"{title}: parameter '{param}'" if param else title)[:300],
                        host=host,
                        endpoint=path,
                        param=(param or f"zap-{ref}")[:200],
                        evidence="\n".join(_line(i) for i in at[:_MAX_LINES]),
                        exchanges=_exchange(at[0]),
                        **shared,
                    )
                )
            continue
        paths = sorted(
            {common.path_of(str(i.get("uri") or "")) for i in fired}, key=lambda p: (len(p), p)
        )
        lines = [_line(i) for i in fired[:_MAX_LINES]]
        if len(fired) > _MAX_LINES:
            lines.append(f"… and {len(fired) - _MAX_LINES} more")
        first = paths[0] if paths else "/"
        out.items.append(
            common.Item(
                title=title,
                host=host,
                endpoint=first,
                param=f"zap-{ref}"[:200],
                evidence="\n".join(lines),
                exchanges=next(
                    (
                        kept
                        for i in fired
                        if common.path_of(str(i.get("uri") or "")) == first
                        if (kept := _exchange(i))
                    ),
                    [],
                ),
                **shared,
            )
        )


def is_report(document: object) -> bool:
    """Whether a JSON document is a ZAP report."""
    return isinstance(document, dict) and isinstance(document.get("site"), (list, dict))


def parse(report: dict[str, Any]) -> common.Parsed:
    out = common.Parsed(TOOL)
    sites = report.get("site")
    if isinstance(sites, dict):
        sites = [sites]
    for site in sites or []:
        if not isinstance(site, dict):
            continue
        site_host = common.host_of(str(site.get("@name") or site.get("@host") or ""))
        for alert in site.get("alerts") or []:
            if isinstance(alert, dict):
                _alert(site_host, alert, out)
                out.check_room()
    return out
