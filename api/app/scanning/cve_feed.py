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
from dataclasses import dataclass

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
        self._component_answers: dict[tuple[frozenset[str], str, str], tuple[CveHit, ...]] = {}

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

    def match_component(self, names: tuple[str, ...], version: str, shown: str) -> list[CveHit]:
        """CVEs affecting one bundled library (an APK's, a page's script),
        known to the feed under any of ``names``: an entry matches when one of
        its ``match_tokens``, or its whole ``product``, is among them — or is
        a name one of them is known to stand for (``_COMPONENT_PRODUCTS``).
        ``shown`` is how the library is called in what is reported."""
        wanted = {n.lower() for n in names if n}
        if not wanted or not version:
            return []
        key = (frozenset(wanted), version, shown)
        known = self._component_answers.get(key)
        if known is None:
            known = tuple(self._match_component(wanted, version, shown))
            _remember(self._component_answers, key, known)
        return list(known)

    def _match_component(self, wanted: set[str], version: str, shown: str) -> list[CveHit]:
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
            if not _in_range(version, entry, _vtuple_lettered):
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
    """The CVE ids the feed in use marks as known to be exploited."""
    return exploited_in(active_path(db))


def names_exploited(cve_field: str, known: frozenset[str]) -> bool:
    """Whether a finding's CVE field (ids, however joined) names one of them."""
    if not known or not cve_field:
        return False
    return any(c.upper() in known for c in _CVE_ID.findall(cve_field))
