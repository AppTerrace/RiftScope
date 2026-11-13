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
# OpenSSL's patch letter is part of the version: 1.0.1e and 1.0.1g differ by
# Heartbleed.
_TOKEN_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9_+-]*)[/ ]v?(\d+(?:\.\d+)*(?:[a-z]{1,2}(?![A-Za-z0-9]))?)"
)
# What a banner's product word stands for, where it is not the product's own
# name: "Apache/2.4.58" is the HTTP server, never Log4j or Tomcat.
_BANNER_PRODUCTS: dict[str, frozenset[str]] = {
    "apache": frozenset({"apache httpd", "apache http server", "httpd", "apache"}),
    "microsoft-iis": frozenset({"iis", "microsoft iis", "internet information services"}),
    "microsoft-httpapi": frozenset({"http.sys", "microsoft http.sys"}),
}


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


# A version as a library states it: dotted numbers, OpenSSL's patch letters
# (1.1.1k; after z come za, zb, …), and a qualifier (-RC1, -android, +build).
_COMPONENT_VERSION = re.compile(r"^v?(\d+(?:\.\d+)*)([a-z]{1,2}(?![a-z0-9]))?[-._+~]?(.*)$")
# Qualifiers that come before the release they name, in their order.
_PRE_RELEASE = (
    ("snapshot", 1),
    ("dev", 1),
    ("preview", 1),
    ("pre", 1),
    ("alpha", 2),
    ("beta", 3),
    ("milestone", 4),
    ("m", 4),
    ("rc", 5),
    ("cr", 5),
)
_PRE = re.compile(r"^(snapshot|dev|preview|pre|alpha|beta|milestone|m|rc|cr)[-._]?(\d*)(?![a-z])")


def _vtuple_lettered(v: str) -> tuple:
    """A sort key for a version read whole from a file (a bundled library's),
    not cut out of a banner — which loses everything after the digits.

    - ``4.9`` and ``4.9.0`` are the same version;
    - a trailing letter counts: OpenSSL's 1.1.1k is later than 1.1.1 and
      earlier than 1.1.1l, and 1.0.2zd is later than 1.0.2z;
    - a pre-release comes before its release: 4.9.0-RC1 is not yet 4.9.0;
    - any other qualifier (``-android``, ``-fips``, build metadata) leaves the
      version where it is."""
    m = _COMPONENT_VERSION.match(v.strip().lower())
    if not m:
        return (_vtuple(v), 0, (0, 0), 0)
    core = [int(p) for p in m.group(1).split(".")]
    while len(core) > 1 and core[-1] == 0:
        core.pop()
    letters = m.group(2) or ""
    letter_rank = 0
    for ch in letters:
        letter_rank = letter_rank * 27 + (ord(ch) - 96)
    qualifier = m.group(3) or ""
    pre = _PRE.match(qualifier)
    if pre:
        stage = dict(_PRE_RELEASE)[pre.group(1)]
        # Before the release (0, 0): the stage, then its number.
        return (tuple(core), letter_rank, (stage - 10, int(pre.group(2) or 0)), 0)
    # 1.8.0_292: a numeric qualifier is one more step of the same version.
    # isdecimal, not isdigit: "²" is a digit to isdigit and no number to int.
    extra = int(qualifier) if qualifier.isdecimal() and len(qualifier) < 10 else 0
    return (tuple(core), letter_rank, (0, 0), extra)


def _precision(version: str, *, stated: bool = False) -> int:
    """How many numeric parts a version has. For a range's bound, trailing
    zeros aside ("2.4.0" asks no more than "2.4"); ``stated`` counts what a
    banner actually wrote ("1.4.0" names a patch release, "1.4" does not)."""
    m = _COMPONENT_VERSION.match(version.strip().lower())
    core = [int(p) for p in (m.group(1) if m else version).split(".") if p.isdigit()]
    while not stated and len(core) > 1 and core[-1] == 0:
        core.pop()
    return len(core)


_BOUNDS = (
    "version_start_including",
    "version_start_excluding",
    "version_end_including",
    "version_end_excluding",
)


def _in_range(version: str, entry: dict, vtuple=_vtuple, *, whole: bool = True) -> bool:
    """``whole=False`` says ``version`` came from a banner, which may be cut
    short ("Apache/2.4" under ServerTokens Minor): a version less precise than
    the range it is held against cannot be placed in it, and is not matched —
    2.4 is not "before 2.4.51"."""
    exact = entry.get("affected") or entry.get("versions")
    if isinstance(exact, str):
        exact = [exact]  # one version given bare; "in" would match part of it
    if exact and version in exact:
        return True
    if not whole:
        bounds = [str(entry[k]) for k in _BOUNDS if entry.get(k) is not None]
        if bounds and _precision(version, stated=True) < max(_precision(b) for b in bounds):
            return False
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


def _names_banner_product(entry: dict, word: str) -> bool:
    """Whether a banner's product word (lower case) names this entry's product.

    ``match_tokens``, when the entry gives them, are the whole answer. Without
    them the word must be the product's name, its last word ("apache tomcat"
    announces itself as Tomcat), or a name the word is known to stand for —
    not merely its first word: "Apache/2.4.58" is not Apache Log4j."""
    tokens = [t.lower() for t in (entry.get("match_tokens") or []) if isinstance(t, str) and t]
    if tokens:
        return word in tokens
    product = " ".join(str(entry.get("product") or "").lower().split())
    if not product:
        return False
    return (
        product == word or product.split()[-1] == word or product in _BANNER_PRODUCTS.get(word, ())
    )


def _well_formed(entry: object) -> bool:
    """An entry in the normalised shape this module documents. A raw NVD file
    (``cve`` is an object there) or a hand-edited one must not reach the
    matcher: it is consulted on every scan, retest and APK analysis."""
    if not isinstance(entry, dict) or not isinstance(entry.get("cve"), str) or not entry["cve"]:
        return False
    if not isinstance(entry.get("product") or "", str):
        return False
    tokens = entry.get("match_tokens") or []
    if not isinstance(tokens, list) or not all(isinstance(t, str) for t in tokens):
        return False
    exact = entry.get("affected") or entry.get("versions") or []
    if not isinstance(exact, str | list) or not all(isinstance(x, str) for x in exact):
        return False
    return all(isinstance(entry.get(k) or "", str) for k in _BOUNDS)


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
        self.entries = [e for e in entries if _well_formed(e)]
        # What the file held and could not be used (see ``_well_formed``).
        self.skipped = len(entries) - len(self.entries)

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
                if not _names_banner_product(entry, product):
                    continue
                if not _in_range(version, entry, _vtuple_lettered, whole=False):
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


def _read_entries(path: str) -> list:
    """The entries of a feed file: a JSON document (a v1 bundle's ``nvd_cve``),
    or JSON Lines, one record a line (the ``cve-db`` package). Raises OSError
    or ValueError."""
    if path.endswith(".jsonl"):
        entries = []
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    entries.append(json.loads(line))
        return entries
    with open(path) as fh:
        return _entries_from(json.load(fh))


def load_path(path: str | None) -> CveFeed | None:
    """Load a CVE feed from a JSON or JSON Lines file, or None if absent/unreadable."""
    if not path:
        return None
    try:
        entries = _read_entries(path)
    except (OSError, ValueError) as e:
        log.warning("could not load CVE feed %s: %s", path, e)
        return None
    feed = CveFeed(entries)
    if feed.skipped:
        log.warning(
            "CVE feed %s: %d entr(ies) are not in the normalised format and were left out",
            path,
            feed.skipped,
        )
    return feed


def usable_entries(data: bytes) -> tuple[int, int]:
    """(usable, total) entries of a feed file's bytes — for whoever packs or
    imports one to refuse a file the matcher could make nothing of."""
    try:
        entries = _entries_from(json.loads(data))
    except ValueError:
        return 0, 0
    return sum(1 for e in entries if _well_formed(e)), len(entries)


def usable_entries_file(path: str) -> tuple[int, int]:
    """As ``usable_entries``, for a feed file on disk (JSON or JSON Lines)."""
    try:
        entries = _read_entries(path)
    except (OSError, ValueError):
        return 0, 0
    return sum(1 for e in entries if _well_formed(e)), len(entries)


def active_path(db) -> str | None:
    """The CVE feed in use: the ``cve-db`` package's, or a v1 bundle's
    ``nvd_cve``, whichever is dated later (the package, when they are level)."""
    from app.offline import packages
    from app.offline import service as offline_service

    pkg = packages.active_one(db, packages.CVE_DB)
    pkg_path = packages.file_of(pkg, packages.CVE_FILE)
    bundle = offline_service.active_bundle(db)
    bundle_path = offline_service.active_content_path(db, "nvd_cve")
    if pkg is not None and pkg_path and bundle is not None and bundle_path:
        return pkg_path if pkg.released_at >= bundle.bundle_date else bundle_path
    return pkg_path or bundle_path


def load_active(db) -> CveFeed | None:
    """The imported CVE feed in use, or None when none is imported."""
    return load_path(active_path(db))
