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
import os
import re
from array import array
from bisect import bisect_left
from dataclasses import dataclass
from datetime import date, timedelta

from app.enums import Severity
from app.scanning.normalize import cvss_score, severity_band

log = logging.getLogger("riftscope.cve_feed")

_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    # The same levels in the words vendor advisories use.
    "moderate": Severity.MEDIUM,
    "important": Severity.HIGH,
}
# A banner is a header a target writes. The part of it that can name software
# is short; a value of megabytes is not read past this.
MAX_BANNER = 512
# No version number has more digits than this in one part. A longer run is not
# a version (and past 4,300 digits Python refuses to read it as a number at
# all, which once ended the check that met one).
_MAX_DIGITS = 9
# "Apache/2.4.49 (Unix)" -> [("apache", "2.4.49")]; also bare "nginx 1.2.3".
# OpenSSL's patch letter is part of the version: 1.0.1e and 1.0.1g differ by
# Heartbleed. Every run is bounded and a name starts where a word does, so the
# time taken grows with the length of the value and no faster. A number that
# goes on past what was read is not cut short into a different version: there
# is then no match.
_TOKEN_RE = re.compile(
    r"(?<![A-Za-z])([A-Za-z][A-Za-z0-9_+-]{0,63})[/ ]v?"
    r"([0-9]{1,9}(?:\.[0-9]{1,9}){0,7}(?:[a-z]{1,2}(?![A-Za-z0-9]))?)(?![0-9]|\.[0-9])"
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


def _numbers(digit_runs: list[str]) -> list[int] | None:
    """The runs of digits as numbers, or None when one is too long to be part
    of a version."""
    if any(len(run) > _MAX_DIGITS for run in digit_runs):
        return None
    return [int(run) for run in digit_runs]


def _vtuple(v: str) -> tuple[int, ...] | None:
    """Dotted version -> comparable tuple of ints (non-numeric parts dropped);
    None when it cannot be read as one."""
    numbers = _numbers(re.findall(r"[0-9]+", v))
    if numbers is None:
        return None
    return tuple(numbers) or (0,)


# A version as a library states it: dotted numbers, OpenSSL's patch letters
# (1.1.1k; after z come za, zb, …), and a qualifier (-RC1, -android, +build).
_COMPONENT_VERSION = re.compile(r"^v?([0-9]+(?:\.[0-9]+)*)([a-z]{1,2}(?![a-z0-9]))?([-._+~]?)(.*)$")
# Qualifiers that come before the release they name, in their order.
_PRE_RELEASE = (
    ("snapshot", 1),
    ("nightly", 1),
    ("canary", 1),
    ("next", 1),
    ("dev", 1),
    ("preview", 1),
    ("pre", 1),
    ("alpha", 2),
    ("a", 2),
    ("beta", 3),
    ("b", 3),
    ("milestone", 4),
    ("m", 4),
    ("rc", 5),
    ("cr", 5),
)
# "a" and "b" are alpha and beta only with their number straight after
# (1.9.0b1): a letter on its own is OpenSSL's patch letter, read above.
_PRE = re.compile(
    r"^(snapshot|nightly|canary|next|dev|preview|pre|alpha|beta|milestone|m|rc|cr"
    r"|a(?=[0-9])|b(?=[0-9]))"
    r"[-._]?([0-9]+(?:[-._][0-9]+)*)?(?![a-z])"
)
# "1.13.0-0": after a hyphen, numbers alone are a pre-release too (semantic
# versioning's lowest), not a later build of the release.
_NUMERIC_PRE = re.compile(r"[0-9]+(?:\.[0-9]+)*")


def _vtuple_lettered(v: str) -> tuple | None:
    """A sort key for a version read whole from a file (a bundled library's),
    not cut out of a banner — which loses everything after the digits. None
    when the text cannot be read as a version (a number in it has more digits
    than any version's).

    - ``4.9`` and ``4.9.0`` are the same version;
    - a trailing letter counts: OpenSSL's 1.1.1k is later than 1.1.1 and
      earlier than 1.1.1l, and 1.0.2zd is later than 1.0.2z;
    - a pre-release comes before its release: 4.9.0-RC1, 1.9.0b1,
      1.2.3-canary.5 and 1.13.0-0 are not yet 4.9.0, 1.9.0, 1.2.3 and 1.13.0 —
      and its own numbers order it among its kind (rc.1.2 before rc.1.3);
    - any other qualifier (``-android``, ``-fips``, build metadata) leaves the
      version where it is."""
    m = _COMPONENT_VERSION.match(v.strip().lower())
    if not m:
        plain = _vtuple(v)
        return None if plain is None else (plain, 0, (0, 0), 0)
    core = _numbers(m.group(1).split("."))
    if core is None:
        return None
    while len(core) > 1 and core[-1] == 0:
        core.pop()
    letters = m.group(2) or ""
    letter_rank = 0
    for ch in letters:
        letter_rank = letter_rank * 27 + (ord(ch) - 96)
    separator, qualifier = m.group(3), m.group(4) or ""
    pre = _PRE.match(qualifier)
    if pre or (separator == "-" and _NUMERIC_PRE.fullmatch(qualifier)):
        stage = dict(_PRE_RELEASE)[pre.group(1)] if pre else 0
        numbers = _numbers(re.findall(r"[0-9]+", (pre.group(2) or "") if pre else qualifier))
        if numbers is None:
            return None
        # Before the release (0, 0): the stage, then its numbers.
        return (tuple(core), letter_rank, (stage - 10, *(numbers or [0])), 0)
    # 1.8.0_292: a numeric qualifier is one more step of the same version.
    # isdecimal, not isdigit: "²" is a digit to isdigit and no number to int.
    extra = int(qualifier) if qualifier.isdecimal() and len(qualifier) < 10 else 0
    return (tuple(core), letter_rank, (0, 0), extra)


def _precision(version: str, *, stated: bool = False) -> int:
    """How many numeric parts a version has. For a range's bound, trailing
    zeros aside ("2.4.0" asks no more than "2.4"); ``stated`` counts what a
    banner actually wrote ("1.4.0" names a patch release, "1.4" does not)."""
    m = _COMPONENT_VERSION.match(version.strip().lower())
    # Counted as written, never read as numbers: a part may be of any length.
    core = [p for p in (m.group(1) if m else version).split(".") if p.isdecimal()]
    while not stated and len(core) > 1 and not core[-1].strip("0"):
        core.pop()
    return len(core)


_BOUNDS = (
    "version_start_including",
    "version_start_excluding",
    "version_end_including",
    "version_end_excluding",
)


# How a feed writes "no bound" when it writes the field at all.
_NO_BOUND = frozenset({"", "-", "*"})


def _bound(entry: dict, key: str) -> str | None:
    """A bound of the entry's range, or None when it has none on that side.
    An empty value, "-" and "*" (NVD's "any") say there is no bound; read as a
    version each of them is 0, and "from 0 on" is every version there is."""
    value = entry.get(key)
    if not isinstance(value, str) or value.strip() in _NO_BOUND:
        return None
    return value.strip()


def _in_range(version: str, entry: dict, vtuple=_vtuple, *, whole: bool = True) -> bool:
    """``whole=False`` says ``version`` came from a banner, which may be cut
    short ("Apache/2.4" under ServerTokens Minor): a version less precise than
    the range it is held against cannot be placed in it, and is not matched —
    2.4 is not "before 2.4.51".

    A version, or a bound, that cannot be read as one places nothing."""
    exact = entry.get("affected") or entry.get("versions")
    if isinstance(exact, str):
        exact = [exact]  # one version given bare; "in" would match part of it
    if exact and version in exact:
        return True
    bounds = {key: bound for key in _BOUNDS if (bound := _bound(entry, key)) is not None}
    if not bounds:
        # An entry with no range and no exact list isn't matched on version
        # alone (avoids over-reporting).
        return False
    if not whole and _precision(version, stated=True) < max(map(_precision, bounds.values())):
        return False
    v = vtuple(version)
    if v is None:
        return False
    for key, ok in (
        ("version_start_including", lambda b: v >= b),
        ("version_start_excluding", lambda b: v > b),
        ("version_end_including", lambda b: v <= b),
        ("version_end_excluding", lambda b: v < b),
    ):
        if key in bounds:
            b = vtuple(bounds[key])
            if b is None or not ok(b):
                return False
    # A bounded range with every bound satisfied is a hit.
    return True


# The same for a library: the name a check knows it by, and what a feed may
# call it. ("angular" alone is not here: that is Angular 2 and later, another
# code base, whose advisories begin at versions AngularJS never reached.)
_COMPONENT_PRODUCTS: dict[str, frozenset[str]] = {
    "jquery-ui": frozenset({"jquery ui", "jquery_ui", "jqueryui"}),
    "angularjs": frozenset({"angular.js"}),
    "moment": frozenset({"moment.js", "momentjs"}),
    "handlebars": frozenset({"handlebars.js"}),
    "underscore": frozenset({"underscore.js"}),
    "knockout": frozenset({"knockout.js", "knockoutjs"}),
}


def _tokens(entry: dict) -> list[str]:
    return [t.lower() for t in (entry.get("match_tokens") or []) if isinstance(t, str) and t]


def _product(entry: dict) -> str:
    """The entry's product, lower case, with single spaces."""
    return " ".join(str(entry.get("product") or "").lower().split())


# The banner words each of those names can be announced by.
_BANNER_WORDS_OF: dict[str, tuple[str, ...]] = {}
for _word, _stands_for in _BANNER_PRODUCTS.items():
    for _name in _stands_for:
        _BANNER_WORDS_OF[_name] = (*_BANNER_WORDS_OF.get(_name, ()), _word)


def _banner_words(tokens: list[str], product: str) -> list[str]:
    """The banner product words (lower case) that name an entry's product.

    ``match_tokens``, when the entry gives them, are the whole answer. Without
    them the word must be the product's name, its last word ("apache tomcat"
    announces itself as Tomcat), or a name the word is known to stand for —
    not merely its first word: "Apache/2.4.58" is not Apache Log4j."""
    if tokens:
        return tokens
    if not product:
        return []
    return [product, product.rsplit(" ", 1)[-1], *_BANNER_WORDS_OF.get(product, ())]


def _component_names(entry: dict) -> list[str]:
    """The names under which this entry is about a library: its
    ``match_tokens``, and its product — whole. The first word of a product is
    not its name: "jquery ui" and "jquery validation" are not jQuery, and a
    finding that says they are sends someone to upgrade the wrong file."""
    product = _product(entry)
    return _tokens(entry) + ([product] if product else [])


def _severity(entry: dict) -> Severity:
    """The entry's rating: the word it gives, when it is one of the five (or a
    vendor's word for one of them); otherwise the band its CVSS vector scores
    in; otherwise Medium. A level nobody stated is not High."""
    word = entry.get("severity")
    known = _SEVERITY.get(word.strip().lower()) if isinstance(word, str) else None
    if known is not None:
        return known
    score = cvss_score(entry.get("cvss"))
    return Severity.MEDIUM if score is None else severity_band(score)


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


# How many answers a feed keeps (per kind of question) before it starts over.
# The questions come from targets, so what is kept has to have an end.
_MEMO_MAX = 4096


def _remember(memo: dict, key, hits: tuple[CveHit, ...]) -> None:
    if len(memo) >= _MEMO_MAX:
        memo.clear()
    memo[key] = hits


class CveFeed:
    """A loaded, queryable CVE feed.

    A feed is a quarter of a million entries, and a scan asks it the same few
    questions on every page it reads (the same ``Server`` header, the same
    script libraries). So the entries are filed, once, under the names they
    can be asked for by, and an answer given once is kept: a question costs
    the entries that share its name, the first time, and a look-up after."""

    def __init__(self, entries: list[dict], *, skipped_lines: int = 0) -> None:
        self.entries = [e for e in entries if _well_formed(e)]
        # What the file held and could not be used (see ``_well_formed``).
        self.skipped = len(entries) - len(self.entries)
        # Lines of a JSON Lines file that were not JSON, and so were left out.
        self.skipped_lines = skipped_lines
        # Filed at the first question, not at load: a retest of something
        # else loads the feed and never asks it anything.
        self._filed: tuple[dict[str, list[int]], dict[str, list[int]]] | None = None
        self._banner_answers: dict[str, tuple[CveHit, ...]] = {}
        self._component_answers: dict[
            tuple[frozenset[str], str, str, bool], tuple[CveHit, ...]
        ] = {}

    def __len__(self) -> int:
        return len(self.entries)

    def _index(self) -> tuple[dict[str, list[int]], dict[str, list[int]]]:
        """(by banner word, by library name): name -> the positions, in the
        file's order, of the entries under it."""
        if self._filed is None:
            by_banner_word: dict[str, list[int]] = {}
            by_component: dict[str, list[int]] = {}
            for i, entry in enumerate(self.entries):
                tokens, product = _tokens(entry), _product(entry)
                for word in set(_banner_words(tokens, product)):
                    by_banner_word.setdefault(word, []).append(i)
                for name in {*tokens, product} if product else set(tokens):
                    by_component.setdefault(name, []).append(i)
            self._filed = (by_banner_word, by_component)
        return self._filed

    def match(self, banner_value: str) -> list[CveHit]:
        """CVEs affecting the product/version disclosed in a banner value
        (its first MAX_BANNER characters)."""
        if not banner_value:
            return []
        value = banner_value[:MAX_BANNER]
        known = self._banner_answers.get(value)
        if known is None:
            known = tuple(self._match_banner(value))
            _remember(self._banner_answers, value, known)
        return list(known)

    def _match_banner(self, value: str) -> list[CveHit]:
        by_banner_word = self._index()[0]
        hits: list[CveHit] = []
        seen: set[str] = set()
        for name, version in _TOKEN_RE.findall(value):
            product = name.lower()
            for i in by_banner_word.get(product, ()):
                entry = self.entries[i]
                cve = entry["cve"]
                if cve in seen:
                    continue
                if not _in_range(version, entry, _vtuple_lettered, whole=False):
                    continue
                seen.add(cve)
                hits.append(
                    CveHit(
                        cve=cve,
                        severity=_severity(entry),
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

    def match_component(
        self, names: tuple[str, ...], version: str, shown: str, *, whole: bool = True
    ) -> list[CveHit]:
        """CVEs affecting one bundled library (an APK's, a page's script),
        known to the feed under any of ``names``: an entry matches when one of
        its ``match_tokens``, or its whole ``product``, is among them — or is
        a name one of them is known to stand for (``_COMPONENT_PRODUCTS``).
        ``shown`` is how the library is called in what is reported.
        ``whole=False``: the version is what a site says of itself, which may
        be cut short ("Drupal 9"), and one less precise than an entry's range
        places nothing in it (as for a banner)."""
        wanted = {n.lower() for n in names if n}
        if not wanted or not version:
            return []
        key = (frozenset(wanted), version, shown, whole)
        known = self._component_answers.get(key)
        if known is None:
            known = tuple(self._match_component(wanted, version, shown, whole))
            _remember(self._component_answers, key, known)
        return list(known)

    def _match_component(
        self, wanted: set[str], version: str, shown: str, whole: bool = True
    ) -> list[CveHit]:
        wanted = wanted.union(*(_COMPONENT_PRODUCTS.get(n, ()) for n in wanted))
        by_component = self._index()[1]
        positions = sorted({i for name in wanted for i in by_component.get(name, ())})
        hits: list[CveHit] = []
        seen: set[str] = set()
        for i in positions:
            entry = self.entries[i]
            cve = entry["cve"]
            if cve in seen:
                continue
            if not _in_range(version, entry, _vtuple_lettered, whole=whole):
                continue
            seen.add(cve)
            hits.append(
                CveHit(
                    cve=cve,
                    severity=_severity(entry),
                    cwe=str(entry.get("cwe", "") or ""),
                    cvss=str(entry.get("cvss", "") or ""),
                    summary=str(
                        entry.get("summary", "") or f"{shown} {version} is affected by {cve}."
                    ),
                    product=next(n for n in _component_names(entry) if n in wanted),
                    version=version,
                    needle=f"{shown} {version}",
                    fixed_in=_bound(entry, "version_end_excluding") or "",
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


# What reading a feed file can raise: it is not there, it is not JSON, or it is
# JSON nested deeper than the parser will follow (which is no ValueError).
_UNREADABLE = (OSError, ValueError, RecursionError)


def _read_entries(path: str) -> tuple[list, int]:
    """The entries of a feed file, and how many of its lines were left out: a
    JSON document (a v1 bundle's ``nvd_cve``), or JSON Lines, one record a
    line (the ``cve-db`` package). In JSON Lines a line that is not JSON is
    one record lost, counted, and no reason to lose the other 250,000.
    Raises OSError, ValueError or RecursionError."""
    if path.endswith(".jsonl"):
        entries = []
        bad_lines = 0
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    entries.append(json.loads(line))
                except (ValueError, RecursionError):
                    bad_lines += 1
        return entries, bad_lines
    with open(path) as fh:
        return _entries_from(json.load(fh)), 0


def load_path(path: str | None) -> CveFeed | None:
    """Load a CVE feed from a JSON or JSON Lines file, or None if absent/unreadable.
    What was left out on the way is on the feed: ``skipped`` (records not in
    the format) and ``skipped_lines`` (lines that were not JSON)."""
    if not path:
        return None
    try:
        entries, bad_lines = _read_entries(path)
    except _UNREADABLE as e:
        log.warning("could not load CVE feed %s: %s", path, str(e)[:200])
        return None
    feed = CveFeed(entries, skipped_lines=bad_lines)
    if feed.skipped_lines:
        log.warning(
            "CVE feed %s: %d line(s) are not JSON and were left out", path, feed.skipped_lines
        )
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
    except (ValueError, RecursionError):
        return 0, 0
    return sum(1 for e in entries if _well_formed(e)), len(entries)


def usable_entries_file(path: str) -> tuple[int, int]:
    """As ``usable_entries``, for a feed file on disk (JSON or JSON Lines);
    a line that is not JSON counts as a record that cannot be used."""
    try:
        entries, bad_lines = _read_entries(path)
    except _UNREADABLE:
        return 0, 0
    return sum(1 for e in entries if _well_formed(e)), len(entries) + bad_lines


@dataclass(frozen=True)
class ActiveFeed:
    """The CVE feed in use, and which one it is."""

    path: str
    # What tells this feed from every other one installed here: the package's
    # release, or the bundle. What was held against it once is not held again
    # (app/scanning/rematch.py).
    key: str
    # As a person reads it: "cve-db 2026.12.1".
    label: str


def active(db) -> ActiveFeed | None:
    """The CVE feed in use: the ``cve-db`` package's, or a v1 bundle's
    ``nvd_cve``, whichever is dated later (the package, when they are level)."""
    from app.offline import packages
    from app.offline import service as offline_service

    pkg = packages.active_one(db, packages.CVE_DB)
    pkg_path = packages.file_of(pkg, packages.CVE_FILE)
    bundle = offline_service.active_bundle(db)
    bundle_path = offline_service.active_content_path(db, "nvd_cve")
    of_package = (
        ActiveFeed(pkg_path, f"cve-db:{pkg.sequence}", f"cve-db {pkg.version}")
        if pkg is not None and pkg_path
        else None
    )
    of_bundle = (
        ActiveFeed(bundle_path, f"bundle:{bundle.id}", f"bundle {bundle.bundle_version}")
        if bundle is not None and bundle_path
        else None
    )
    if pkg is not None and bundle is not None and of_package and of_bundle:
        return of_package if pkg.released_at >= bundle.bundle_date else of_bundle
    return of_package or of_bundle


def active_path(db) -> str | None:
    """Where the CVE feed in use is on disk (see ``active``)."""
    feed = active(db)
    return feed.path if feed is not None else None


def load_active(db) -> CveFeed | None:
    """The imported CVE feed in use, or None when none is imported."""
    return load_path(active_path(db))


# ── Known exploitation ───────────────────────────────────────────────────────
# A feed record may say ``"kev": true``: the CVE is in CISA's catalogue of
# vulnerabilities known to be exploited (the Update Server's packer marks
# them). That is not a property of one finding's evidence but of the world,
# and it is what decides which of two Highs is fixed first.

_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
# One answer per feed file, for as long as the file is the same one: a feed
# is a quarter of a million records, and every store of findings asks.
_exploited_of: dict[tuple[str, float, int], frozenset[str]] = {}


def exploited_in(path: str | None) -> frozenset[str]:
    """The CVE ids a feed file marks as known to be exploited (upper case).
    Empty where there is no feed, it cannot be read, or it marks none."""
    if not path:
        return frozenset()
    try:
        stat = os.stat(path)
    except OSError:
        return frozenset()
    key = (path, stat.st_mtime, stat.st_size)
    known = _exploited_of.get(key)
    if known is None:
        try:
            entries, _ = _read_entries(path)
        except _UNREADABLE as e:
            log.warning("could not read CVE feed %s for known exploitation: %s", path, str(e)[:200])
            entries = []
        known = frozenset(
            str(e["cve"]).upper()
            for e in entries
            if isinstance(e, dict) and e.get("kev") is True and isinstance(e.get("cve"), str)
        )
        _exploited_of.clear()  # one feed is in use at a time
        _exploited_of[key] = known
    return known


def exploited(db) -> frozenset[str]:
    """The CVE ids the feed in use marks as known to be exploited: its records'
    ``kev`` marks, and every CVE the catalogue lists when the feed carries the
    catalogue itself (``exploitation.jsonl``, below)."""
    known = exploited_in(active_path(db))
    table = exploitation(db)
    return known | table.listed() if table is not None else known


def cve_ids(cve_field: str) -> list[str]:
    """The CVE ids a finding's CVE field names (ids, however joined), upper
    case, in the order they stand."""
    return [c.upper() for c in _CVE_ID.findall(cve_field or "")]


def names_exploited(cve_field: str, known: frozenset[str]) -> bool:
    """Whether a finding's CVE field (ids, however joined) names one of them."""
    if not known or not cve_field:
        return False
    return any(c.upper() in known for c in _CVE_ID.findall(cve_field))


# ── Exploitation: CISA's catalogue and EPSS, CVE by CVE ──────────────────────
# The vulnerability feed (the Update Server's ``vuln-feed``) carries, beside
# the records, one line per CVE that CISA's catalogue lists or FIRST's EPSS
# scores (``exploitation.jsonl``), and where each came from, with its licence
# and the date of its data (``sources.json``). Both are files of the ``cve-db``
# package; a v1 bundle has neither. Nothing here reaches the network: the data
# comes with the package, on the package's schedule. Where it does not come at
# all, what a finding says of EPSS is "not known" — never a score of zero.
#
# What the two publishers say of their own data (read 12 December 2026), and
# what of it reaches this reader:
#
# - EPSS, https://www.first.org/epss/data: the daily file holds "three fields
#   for every scored vulnerability: cve — the CVE identifier; epss — the EPSS
#   score, a probability between 0 and 1; percentile — the proportion of all
#   scored vulnerabilities with the same score or lower". "Files from this
#   date forward [EPSS v2, 2022-02-04] include a header comment line (prefixed
#   with #) stating the model version and publish date", and the versions so
#   far are "EPSS v3 (v2023.03.01)", "EPSS v4 (v2025.03.14)" and "EPSS v5
#   (v2026.06.15): started publishing 2026-06-15". The page does not spell the
#   header line out; the Update Server's packer reads it
#   (``#model_version:v2026.06.15,score_date:2026-11-27T12:00:25Z``) and hands
#   both on in ``sources.json``: ``version`` is the model version, ``date``
#   the day of the scores. A version 5 file has the same three fields, so a
#   line here is read the same way whatever model made it, and the model
#   version is kept as text, not compared with a list of known ones.
# - CISA's catalogue,
#   https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json:
#   ``catalogVersion`` ("Version of the known exploited vulnerabilities
#   catalog"), ``dateReleased`` and, for each entry, ``dateAdded`` ("The date
#   the vulnerability was added to the catalog in the format YYYY-MM-DD").
#   The schema also has an entry field ``forensicTriage`` — "'Yes' if this
#   vulnerability requires forensic triage per BOD 26-04; 'No' if forensic
#   triage is not required per BOD 26-04" — which is not among the required
#   ones. A finding keeps nothing of it, and a line that carries it, or any
#   other key this reader does not know, is read as if it did not: the keys
#   below are looked up by name and every other one is passed over.

EXPLOITATION_FILE = "exploitation.jsonl"
SOURCES_FILE = "sources.json"
KEV_SOURCE = "cisa-kev"
EPSS_SOURCE = "first-epss"
# A score older than this is shown with its age: EPSS scores every day, and a
# feed that has not been updated for a month says something about the feed.
EPSS_STALE_DAYS = 30
# Scores and percentiles are kept as whole numbers of this many parts: EPSS
# publishes five decimal places.
_SCALE = 100_000
_NO_SCORE = (1 << 17) - 1
_DAY_ZERO = date(1999, 1, 1)
_CVE_PARTS = re.compile(r"^CVE-([0-9]{4})-([0-9]{4,9})$")
# Lines read from one file at most: EPSS scores about four hundred thousand
# CVEs; a file far longer is not the feed.
MAX_EXPLOITATION_LINES = 3_000_000


def _cve_key(cve_id: str) -> int | None:
    m = _CVE_PARTS.match(cve_id.strip().upper())
    return None if m is None else int(m.group(1)) * 1_000_000_000 + int(m.group(2))


@dataclass(frozen=True)
class Epss:
    """EPSS's score of one CVE: the probability of exploitation activity in the
    next 30 days, and the share of scored CVEs at or below it (each 0 to 1),
    on the day it was scored."""

    cve: str
    score: float
    percentile: float
    scored_on: date | None


@dataclass(frozen=True)
class FeedSource:
    """One source of the feed, as ``sources.json`` describes it."""

    id: str
    name: str
    licence: str
    on: date | None  # the date of its data
    version: str = ""
    url: str = ""


# The keys of a line that are read. A line may carry others (see above).
LINE_KEYS = frozenset({"cve", "epss", "percentile", "kev", "kev_added"})


def _line(rec: object) -> tuple[int, int] | None:
    """(key, packed) of one exploitation line; None when it is not one. Only
    ``LINE_KEYS`` are looked at."""
    if not isinstance(rec, dict) or not isinstance(rec.get("cve"), str):
        return None
    key = _cve_key(rec["cve"])
    if key is None:
        return None
    values = [rec.get("epss"), rec.get("percentile")]
    numbers = [
        float(v)
        for v in values
        if isinstance(v, int | float) and not isinstance(v, bool) and 0 <= v <= 1
    ]
    scored = len(numbers) == 2
    listed = rec.get("kev") is True
    if not scored and not listed:
        return None
    score, pct = (round(n * _SCALE) for n in numbers) if scored else (_NO_SCORE, _NO_SCORE)
    added = 0
    if listed and isinstance(rec.get("kev_added"), str):
        try:
            added = (date.fromisoformat(rec["kev_added"][:10]) - _DAY_ZERO).days
        except ValueError:
            added = 0
    packed = score | pct << 17 | int(listed) << 34 | max(0, min(added, (1 << 16) - 1)) << 35
    return key, packed


class Exploitation:
    """What the feed in use says of exploitation, CVE by CVE. Kept small: a
    feed scores four hundred thousand CVEs, and every API process holds it —
    two arrays of whole numbers, sorted by CVE, looked up by bisection."""

    def __init__(
        self,
        rows: list[tuple[int, int]],
        sources: tuple[FeedSource, ...] = (),
        *,
        skipped: int = 0,
    ) -> None:
        rows.sort()
        self._keys = array("q", (k for k, _ in rows))
        self._packed = array("Q", (p for _, p in rows))
        self.sources = sources
        self.skipped = skipped
        self._listed: frozenset[str] | None = None

    def __len__(self) -> int:
        return len(self._keys)

    def source(self, source_id: str) -> FeedSource | None:
        return next((s for s in self.sources if s.id == source_id), None)

    @property
    def epss_date(self) -> date | None:
        """The day EPSS made the scores the feed carries."""
        src = self.source(EPSS_SOURCE)
        return src.on if src is not None else None

    @property
    def epss_model(self) -> str:
        """The version of the EPSS model that made them ("v2026.06.15"), as
        the feed names it; "" where it does not."""
        src = self.source(EPSS_SOURCE)
        return src.version if src is not None else ""

    def _packed_of(self, cve_id: str) -> int | None:
        key = _cve_key(cve_id)
        if key is None:
            return None
        at = bisect_left(self._keys, key)
        if at < len(self._keys) and self._keys[at] == key:
            return self._packed[at]
        return None

    def epss(self, cve_id: str) -> Epss | None:
        """EPSS's score of one CVE, or None when the feed holds none."""
        packed = self._packed_of(cve_id)
        if packed is None or packed & _NO_SCORE == _NO_SCORE:
            return None
        return Epss(
            cve=cve_id.strip().upper(),
            score=(packed & _NO_SCORE) / _SCALE,
            percentile=((packed >> 17) & _NO_SCORE) / _SCALE,
            scored_on=self.epss_date,
        )

    def epss_of(self, cve_field: str) -> Epss | None:
        """The highest EPSS score among the CVEs a finding's CVE field names
        (ids, however joined), or None when the feed scores none of them."""
        found = [s for c in _CVE_ID.findall(cve_field or "") if (s := self.epss(c)) is not None]
        return max(found, key=lambda s: (s.score, s.percentile), default=None)

    def kev_added(self, cve_id: str) -> date | None:
        """The day CISA added a CVE to its catalogue, when the feed says."""
        packed = self._packed_of(cve_id)
        if packed is None or not packed >> 34 & 1 or not packed >> 35:
            return None
        return _DAY_ZERO + timedelta(days=packed >> 35)

    def listed(self) -> frozenset[str]:
        """Every CVE id the catalogue lists (upper case)."""
        if self._listed is None:
            self._listed = frozenset(
                f"CVE-{key // 1_000_000_000}-{key % 1_000_000_000:04d}"
                for key, packed in zip(self._keys, self._packed, strict=True)
                if packed >> 34 & 1
            )
        return self._listed


def _iso_date(value: object) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _sources_in(directory: str) -> tuple[FeedSource, ...]:
    """The sources a feed names (``sources.json`` beside its exploitation
    file); none when it cannot be read."""
    try:
        with open(os.path.join(directory, SOURCES_FILE), encoding="utf-8") as fh:
            doc = json.loads(fh.read(1024 * 1024))
    except (OSError, ValueError, RecursionError):
        return ()
    return _sources_of(doc)


def _sources_of(doc: object) -> tuple[FeedSource, ...]:
    """The sources a parsed ``sources.json`` names. Keys this reader does not
    know are passed over, on the file and on each source."""
    listed = doc.get("sources") if isinstance(doc, dict) else None
    out: list[FeedSource] = []
    for src in listed if isinstance(listed, list) else []:
        if not isinstance(src, dict) or not isinstance(src.get("id"), str):
            continue
        out.append(
            FeedSource(
                id=src["id"][:40],
                name=str(src.get("name") or "")[:200],
                licence=str(src.get("licence") or "")[:200],
                on=_iso_date(src.get("date")),
                version=str(src.get("version") or "")[:100],
                url=str(src.get("url") or "")[:2000],
            )
        )
    return tuple(out)


# A line as the feed writes it (canonical JSON: its keys in order, no spaces),
# read without the JSON parser: four hundred thousand lines are read in a
# second this way, and in four through ``json``. Any other line is read by the
# parser, and judged the same way.
_CANONICAL_LINE = re.compile(
    rb'\{"cve":"CVE-([0-9]{4})-([0-9]{4,9})"'
    rb'(?:,"epss":([0-9]{1,3}(?:\.[0-9]{1,17})?(?:[eE]-?[0-9]{1,3})?))?'
    rb'(?:,"kev":true,"kev_added":"([0-9]{4}-[0-9]{2}-[0-9]{2})")?'
    rb'(?:,"percentile":([0-9]{1,3}(?:\.[0-9]{1,17})?(?:[eE]-?[0-9]{1,3})?))?\}\r?\n?'
)


def _fast(line: bytes) -> tuple[int, int] | None:
    """(key, packed) of a canonical line, as :func:`_line` makes them; None
    for any other line, which the parser then reads."""
    m = _CANONICAL_LINE.fullmatch(line)
    if m is None:
        return None
    year, number, score, added, pct = m.groups()
    if (score is None) != (pct is None):
        return None
    packed = _NO_SCORE | _NO_SCORE << 17
    if score is not None:
        s, p = float(score), float(pct)
        if not (0 <= s <= 1 and 0 <= p <= 1):
            return None
        packed = round(s * _SCALE) | round(p * _SCALE) << 17
    elif added is None:
        return None
    if added is not None:
        try:
            days = (date.fromisoformat(added.decode()) - _DAY_ZERO).days
        except ValueError:
            days = 0
        packed |= 1 << 34 | max(0, min(days, (1 << 16) - 1)) << 35
    return int(year) * 1_000_000_000 + int(number), packed


def _read_exploitation(path: str) -> tuple[list[tuple[int, int]], int]:
    """The usable lines of an exploitation file, and how many were not.
    Raises OSError."""
    rows: list[tuple[int, int]] = []
    bad = 0
    with open(path, "rb") as fh:
        for n, line in enumerate(fh):
            if n >= MAX_EXPLOITATION_LINES:
                bad += 1
                break
            parsed = _fast(line)
            if parsed is None:
                if not line.strip():
                    continue
                try:
                    parsed = _line(json.loads(line))
                except (ValueError, RecursionError):
                    parsed = None
            if parsed is None:
                bad += 1
            else:
                rows.append(parsed)
    return rows, bad


# One table per file, for as long as the file is the same one.
_exploitation_of: dict[tuple[str, float, int], Exploitation] = {}


def exploitation_in(path: str | None) -> Exploitation | None:
    """The exploitation table of a feed file, or None where there is none or it
    cannot be read."""
    if not path:
        return None
    try:
        stat = os.stat(path)
    except OSError:
        return None
    key = (path, stat.st_mtime, stat.st_size)
    known = _exploitation_of.get(key)
    if known is None:
        try:
            rows, bad = _read_exploitation(path)
        except OSError as e:
            log.warning("could not read exploitation data %s: %s", path, str(e)[:200])
            return None
        if bad:
            log.warning("exploitation data %s: %d line(s) left out", path, bad)
        known = Exploitation(rows, _sources_in(os.path.dirname(path)), skipped=bad)
        _exploitation_of.clear()  # one feed is in use at a time
        _exploitation_of[key] = known
    return known


def exploitation_path(db) -> str | None:
    """The exploitation file of the ``cve-db`` package in use, if it has one."""
    from app.offline import packages

    return packages.file_of(packages.active_one(db, packages.CVE_DB), EXPLOITATION_FILE)


def exploitation(db) -> Exploitation | None:
    """What the feed in use says of exploitation; None when it says nothing."""
    return exploitation_in(exploitation_path(db))


def usable_exploitation_file(path: str) -> tuple[int, int]:
    """(usable, total) lines of an exploitation file: for the install, which
    refuses one the engine could make nothing of."""
    try:
        rows, bad = _read_exploitation(path)
    except OSError:
        return 0, 0
    return len(rows), len(rows) + bad


@dataclass(frozen=True)
class EpssView:
    """What a finding shows of EPSS. ``known`` is False when the finding names
    a CVE and the feed in use scores none of them (or there is no feed):
    "not known", not zero."""

    known: bool
    cve: str = ""
    score: float | None = None
    percentile: float | None = None
    scored_on: date | None = None
    age_days: int | None = None
    stale: bool = False


def epss_view(
    table: Exploitation | None, cve_field: str, today: date | None = None
) -> EpssView | None:
    """EPSS for a finding, by its CVE field: None when it names no CVE."""
    if not cve_field or not _CVE_ID.search(cve_field):
        return None
    found = table.epss_of(cve_field) if table is not None else None
    if found is None:
        return EpssView(known=False)
    age = None
    if found.scored_on is not None:
        age = max(0, ((today or date.today()) - found.scored_on).days)
    return EpssView(
        known=True,
        cve=found.cve,
        score=found.score,
        percentile=found.percentile,
        scored_on=found.scored_on,
        age_days=age,
        stale=age is not None and age > EPSS_STALE_DAYS,
    )
