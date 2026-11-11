"""Match disclosed version banners against an imported CVE feed.

The banner check knows a handful of critical versions by heart; this widens that
to the NVD CVE feed an operator imports as a signed bundle (kind ``nvd_cve``).
The feed is a RiftScope-normalized JSON the bundle packer produces — a list of
entries (or ``{"vulnerabilities": [...]}``) shaped like::

    {
      "product": "apache httpd",          # or "match_tokens": ["apache"]
      "cve": "CVE-2021-41773",
      "severity": "critical",             # info|low|medium|high|critical
      "cwe": "CWE-22",
      "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "summary": "Path traversal and RCE in Apache 2.4.49.",
      "affected": ["2.4.49"],             # exact versions, and/or a range:
      "version_start_including": "2.4.0",
      "version_end_excluding": "2.4.51"
    }

Everything here is read-only pattern matching over a local file; it never reaches
the network and emits no traffic of its own.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass

from app.enums import Severity

log = logging.getLogger("riftscope.cve_feed")

_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}
# "Apache/2.4.49 (Unix)" -> [("apache", "2.4.49")]; also bare "nginx 1.2.3".
_TOKEN_RE = re.compile(r"([A-Za-z][A-Za-z0-9_+-]*)[/ ]v?(\d+(?:\.\d+)*)")


@dataclass(frozen=True)
class CveHit:
    cve: str
    severity: Severity
    cwe: str
    cvss: str
    summary: str
    product: str
    version: str
    needle: str
    # The first version that is not affected, when the feed entry says.
    fixed_in: str = ""


def _vtuple(v: str) -> tuple[int, ...]:
    """Dotted version -> comparable tuple of ints (non-numeric parts dropped)."""
    return tuple(int(p) for p in re.findall(r"\d+", v)) or (0,)


_LETTERED = re.compile(r"^(\d+(?:\.\d+)*)([a-z])$")


def _vtuple_lettered(v: str) -> tuple[int, ...]:
    """Like :func:`_vtuple`, and a trailing letter counts: OpenSSL's 1.1.1k is
    later than 1.1.1 and earlier than 1.1.1l. Used where the version is read
    whole from a file, not cut out of a banner (which loses the letter)."""
    m = _LETTERED.match(v.strip().lower())
    if m:
        return (*_vtuple(m.group(1)), ord(m.group(2)) - 96)
    return _vtuple(v)


def _in_range(version: str, entry: dict, vtuple=_vtuple) -> bool:
    exact = entry.get("affected") or entry.get("versions")
    if exact and version in exact:
        return True
    v = vtuple(version)
    bounded = False
    for key, ok in (
        ("version_start_including", lambda b: v >= vtuple(b)),
        ("version_start_excluding", lambda b: v > vtuple(b)),
        ("version_end_including", lambda b: v <= vtuple(b)),
        ("version_end_excluding", lambda b: v < vtuple(b)),
    ):
        bound = entry.get(key)
        if bound is not None:
            bounded = True
            if not ok(bound):
                return False
    # A bounded range with every bound satisfied is a hit; an entry with no range
    # and no exact list isn't matched on version alone (avoids over-reporting).
    return bounded


def _product_tokens(entry: dict) -> list[str]:
    tokens = [t.lower() for t in (entry.get("match_tokens") or []) if t]
    product = (entry.get("product") or "").lower()
    if product:
        # First word of the product name, e.g. "apache httpd" -> "apache".
        tokens.append(product.split()[0])
    return tokens


class CveFeed:
    """A loaded, queryable CVE feed."""

    def __init__(self, entries: list[dict]) -> None:
        self.entries = [e for e in entries if isinstance(e, dict) and e.get("cve")]

    def __len__(self) -> int:
        return len(self.entries)

    def match(self, banner_value: str) -> list[CveHit]:
        """CVEs affecting the product/version disclosed in a banner value."""
        if not banner_value:
            return []
        hits: list[CveHit] = []
        seen: set[str] = set()
        for name, version in _TOKEN_RE.findall(banner_value):
            product = name.lower()
            for entry in self.entries:
                cve = entry["cve"]
                if cve in seen:
                    continue
                if product not in _product_tokens(entry):
                    continue
                if not _in_range(version, entry):
                    continue
                seen.add(cve)
                hits.append(
                    CveHit(
                        cve=cve,
                        severity=_SEVERITY.get(
                            str(entry.get("severity", "")).lower(), Severity.HIGH
                        ),
                        cwe=str(entry.get("cwe", "") or ""),
                        cvss=str(entry.get("cvss", "") or ""),
                        summary=str(
                            entry.get("summary", "") or f"{product} {version} is affected by {cve}."
                        ),
                        product=product,
                        version=version,
                        needle=f"{name}/{version}",
                    )
                )
        return hits

    def match_component(self, names: tuple[str, ...], version: str, shown: str) -> list[CveHit]:
        """CVEs affecting one bundled library (an APK's, say), known to the
        feed under any of ``names``: an entry matches when one of its
        ``match_tokens``, or the first word of its ``product``, is among them.
        ``shown`` is how the library is called in what is reported."""
        wanted = {n.lower() for n in names if n}
        if not wanted or not version:
            return []
        hits: list[CveHit] = []
        seen: set[str] = set()
        for entry in self.entries:
            cve = entry["cve"]
            if cve in seen:
                continue
            token = next((t for t in _product_tokens(entry) if t in wanted), None)
            if token is None or not _in_range(version, entry, _vtuple_lettered):
                continue
            seen.add(cve)
            hits.append(
                CveHit(
                    cve=cve,
                    severity=_SEVERITY.get(str(entry.get("severity", "")).lower(), Severity.HIGH),
                    cwe=str(entry.get("cwe", "") or ""),
                    cvss=str(entry.get("cvss", "") or ""),
                    summary=str(
                        entry.get("summary", "") or f"{shown} {version} is affected by {cve}."
                    ),
                    product=token,
                    version=version,
                    needle=f"{shown} {version}",
                    fixed_in=str(entry.get("version_end_excluding", "") or ""),
                )
            )
        return hits


def _entries_from(obj) -> list[dict]:
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for key in ("vulnerabilities", "entries", "items", "CVE_Items"):
            if isinstance(obj.get(key), list):
                return obj[key]
    return []


def load_path(path: str | None) -> CveFeed | None:
    """Load a CVE feed from a JSON file, or None if absent/unreadable."""
    if not path:
        return None
    try:
        with open(path) as fh:
            obj = json.load(fh)
    except (OSError, ValueError) as e:
        log.warning("could not load CVE feed %s: %s", path, e)
        return None
    return CveFeed(_entries_from(obj))


def load_active(db) -> CveFeed | None:
    """The active bundle's imported NVD CVE feed, or None when none is imported."""
    from app.offline import service as offline_service

    return load_path(offline_service.active_content_path(db, "nvd_cve"))
