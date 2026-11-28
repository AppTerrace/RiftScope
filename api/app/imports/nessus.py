"""Nessus' export (``.nessus``, ``NessusClientData_v2``): a ``<ReportHost>``
for each host scanned, a ``<ReportItem>`` for each plugin that reported.

    <ReportHost name="app.example">
      <HostProperties><tag name="host-ip">203.0.113.7</tag>…</HostProperties>
      <ReportItem port="443" svc_name="www" protocol="tcp" severity="3"
                  pluginID="…" pluginName="…" pluginFamily="…">
        <synopsis/> <description/> <solution/> <plugin_output/>
        <cve/>* <cwe/>* <see_also/> <cvss3_vector/> <risk_factor/>
      </ReportItem>
    </ReportHost>

A plugin Nessus rates "None" (severity 0) is the scanner's own note about the
host: its settings, what it could identify, which ports answered. Those are
not findings and are not imported; the answer counts them and says why.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from app.enums import Confidence, Severity
from app.imports import common
from app.imports.safexml import text
from app.scanning.normalize import canonical_cves, cvss_score

TOOL = "nessus"
ROOT = "NessusClientData_v2"

_SEVERITY = {
    "1": Severity.LOW,
    "2": Severity.MEDIUM,
    "3": Severity.HIGH,
    "4": Severity.CRITICAL,
}
# The names a host goes by in the file: any of them may be the target's.
_HOST_TAGS = ("host-fqdn", "host-rdns", "host-ip", "netbios-name")


def host_names(host: ET.Element) -> list[str]:
    """Every name the file gives one host, lower-case, the scanned name first."""
    names = [common.host_of(host.get("name") or "")]
    for tag in host.iter("tag"):
        if (tag.get("name") or "") in _HOST_TAGS:
            names.append(common.host_of(tag.text or ""))
    return list(dict.fromkeys(n for n in names if n))


def _item(names: list[str], item: ET.Element) -> common.Item | common.Refused:
    title = (item.get("pluginName") or "").strip()[:300] or "Nessus result"
    plugin = (item.get("pluginID") or "").strip()
    host = names[0] if names else ""
    port = (item.get("port") or "0").strip()
    protocol = (item.get("protocol") or "tcp").strip().lower()[:8]
    # A network finding's address, as the engine's own are written
    # (app/scanning/netscan.py): ``app.example:443/tcp``; the host alone for
    # a plugin about the host as a whole (port 0).
    endpoint = f"{host}:{port}/{protocol}" if port.isdigit() and int(port) > 0 else host
    severity_code = (item.get("severity") or "").strip()
    if severity_code == "0":
        return common.Refused(title, endpoint, "Informational: Nessus rates it None")
    severity = _SEVERITY.get(severity_code)
    if severity is None:
        return common.Refused(title, endpoint, "Its severity is not a value Nessus writes")
    if not plugin.isdigit():
        return common.Refused(title, endpoint, "It names no plugin")
    vector = text(item, "cvss3_vector")
    cwes = [(c.text or "").strip() for c in item.findall("cwe")]
    description = "\n\n".join(
        part for part in (text(item, "synopsis"), text(item, "description")) if part
    )
    return common.Item(
        # Every name the host goes by is tried against the target's: a scan
        # by address names the host by its address.
        aliases=names,
        title=title,
        host=host,
        endpoint=endpoint[:2048],
        # The plugin is what tells two results on one port apart.
        param=f"nessus-{plugin}",
        cwe=common.cwe_number(cwes[0]) if cwes else "CWE-0",
        severity=severity,
        # Nessus states no confidence.
        confidence=Confidence.MEDIUM,
        description=description[: common.MAX_TEXT],
        evidence=text(item, "plugin_output")[:2000],
        remediation=text(item, "solution")[: common.MAX_TEXT],
        references=common.links(text(item, "see_also")),
        cve=canonical_cves([(c.text or "") for c in item.findall("cve")]),
        # Only a vector that scores is kept: one that does not is nobody's rating.
        cvss_vector=vector if cvss_score(vector) is not None else "",
    )


def parse(root: ET.Element) -> common.Parsed:
    out = common.Parsed(TOOL)
    for host in root.iter("ReportHost"):
        names = host_names(host)
        for item in host.findall("ReportItem"):
            made = _item(names, item)
            if isinstance(made, common.Item):
                out.items.append(made)
            else:
                out.refused.append(made)
            out.check_room()
    return out
