"""JavaScript libraries a page loads, by the version they announce, and the
known vulnerabilities of that version.

A library is identified three ways, none of which runs it:

  - by the URL it is loaded from (``/jquery-1.12.4.min.js``,
    ``/ajax/libs/lodash.js/4.17.15/lodash.min.js``, ``jquery@3.4.1``) — which
    also works for a CDN the scan may not request;
  - by the banner comment the library's build writes into the file, when the
    file is on the target itself and was fetched (a bundle may hold several);
  - by the source map such a file names, when the target serves it: the
    banners in the original text it carries, and the versions a package
    manager writes into its paths (:func:`from_source_map`). A library
    bundled into the application's own file, its banner stripped, is found
    this way.

The versions are matched against :data:`BUILTIN_FEED`, a short list of
long-standing flaws in the libraries most often left behind, in the shape of
the imported CVE feed (app/scanning/cve_feed.py) — and against that feed too,
when one is imported, so newer CVEs arrive as data.

Like every version match, this says the flaw is in the file, not that the
page reaches it: a human confirms.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from app.scanning.cve_feed import CveFeed

_XSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"  # 6.1


def _entry(
    product: str,
    cve: str,
    severity: str,
    cwe: str,
    cvss: str,
    summary: str,
    *,
    below: str,
    from_: str = "",
) -> dict:
    out = {
        "product": product,
        "match_tokens": [product],
        "cve": cve,
        "severity": severity,
        "cwe": cwe,
        "cvss": cvss,
        "summary": summary,
        "version_end_excluding": below,
    }
    if from_:
        out["version_start_including"] = from_
    return out


BUILTIN_FEED = CveFeed(
    [
        _entry(
            "jquery",
            "CVE-2020-11022",
            "medium",
            "CWE-79",
            _XSS,
            "jQuery before 3.5.0 can execute untrusted code when HTML from an untrusted source, "
            "even after sanitising, is passed to .html(), .append() and the other DOM "
            "manipulation methods (CVE-2020-11022).",
            from_="1.2",
            below="3.5.0",
        ),
        _entry(
            "jquery",
            "CVE-2020-11023",
            "medium",
            "CWE-79",
            _XSS,
            "jQuery before 3.5.0 can execute untrusted code when HTML containing <option> "
            "elements from an untrusted source is passed to its DOM manipulation methods "
            "(CVE-2020-11023).",
            from_="1.0.3",
            below="3.5.0",
        ),
        _entry(
            "jquery",
            "CVE-2019-11358",
            "medium",
            "CWE-1321",
            _XSS,
            "jQuery before 3.4.0 lets jQuery.extend(true, {}, …) pollute Object.prototype "
            "through a __proto__ property in the source object (CVE-2019-11358).",
            below="3.4.0",
        ),
        # Fixed in 1.12.0 and 2.2.0, taken back out in 1.12.3 and 2.2.3 for
        # compatibility, and fixed for good in 3.0.0.
        *(
            _entry(
                "jquery",
                "CVE-2015-9251",
                "medium",
                "CWE-79",
                _XSS,
                "jQuery before 3.0.0 (other than 1.12.0-1.12.2 and 2.2.0-2.2.2) executes "
                "text/javascript responses to cross-domain Ajax requests made without the "
                "dataType option (CVE-2015-9251).",
                from_=start,
                below=end,
            )
            for start, end in (("1.4.0", "1.12.0"), ("1.12.3", "2.2.0"), ("2.2.3", "3.0.0"))
        ),
        _entry(
            "jquery",
            "CVE-2012-6708",
            "medium",
            "CWE-79",
            _XSS,
            "jQuery before 1.9.0 treats a string passed to jQuery() as HTML when it contains "
            "a tag anywhere, not only at its start, so a selector built from input can inject "
            "markup (CVE-2012-6708).",
            below="1.9.0",
        ),
        _entry(
            "jquery-ui",
            "CVE-2021-41184",
            "medium",
            "CWE-79",
            _XSS,
            "jQuery UI before 1.13.0 executes untrusted code given as the `of` option of "
            ".position() (CVE-2021-41184); the Datepicker's altField and *Text options are "
            "affected the same way (CVE-2021-41182, CVE-2021-41183).",
            below="1.13.0",
        ),
        _entry(
            "jquery-ui",
            "CVE-2022-31160",
            "medium",
            "CWE-79",
            _XSS,
            "jQuery UI before 1.13.2 can execute markup from a checkboxradio label when the "
            "widget is refreshed (CVE-2022-31160).",
            below="1.13.2",
        ),
        _entry(
            "bootstrap",
            "CVE-2019-8331",
            "medium",
            "CWE-79",
            _XSS,
            "Bootstrap before 3.4.1, and 4.x before 4.3.1, allows XSS through the tooltip or "
            "popover data-template attribute (CVE-2019-8331).",
            below="3.4.1",
        ),
        _entry(
            "bootstrap",
            "CVE-2019-8331",
            "medium",
            "CWE-79",
            _XSS,
            "Bootstrap before 3.4.1, and 4.x before 4.3.1, allows XSS through the tooltip or "
            "popover data-template attribute (CVE-2019-8331).",
            from_="4.0.0-alpha",
            below="4.3.1",
        ),
        _entry(
            "bootstrap",
            "CVE-2018-14042",
            "medium",
            "CWE-79",
            _XSS,
            "Bootstrap before 3.4.0, and 4.x before 4.1.2, allows XSS through the tooltip "
            "data-container attribute (CVE-2018-14042); the collapse data-parent and scrollspy "
            "data-target attributes are affected the same way (CVE-2018-14040, CVE-2018-14041).",
            below="3.4.0",
        ),
        _entry(
            "bootstrap",
            "CVE-2018-14042",
            "medium",
            "CWE-79",
            _XSS,
            "Bootstrap before 3.4.0, and 4.x before 4.1.2, allows XSS through the tooltip "
            "data-container attribute (CVE-2018-14042); the collapse data-parent and scrollspy "
            "data-target attributes are affected the same way (CVE-2018-14040, CVE-2018-14041).",
            from_="4.0.0-alpha",
            below="4.1.2",
        ),
        _entry(
            "angularjs",
            "CVE-2019-10768",
            "high",
            "CWE-1321",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
            "AngularJS before 1.7.9 lets merge() pollute Object.prototype through a __proto__ "
            "property in the source object (CVE-2019-10768). AngularJS 1.x has had no security "
            "fixes since January 2022.",
            below="1.7.9",
        ),
        _entry(
            "angularjs",
            "CVE-2020-7676",
            "medium",
            "CWE-79",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
            "AngularJS before 1.8.0 can turn sanitised HTML back into script when it wraps "
            "<option> elements in <select> (CVE-2020-7676). AngularJS 1.x has had no security "
            "fixes since January 2022.",
            below="1.8.0",
        ),
        _entry(
            "lodash",
            "CVE-2019-10744",
            "critical",
            "CWE-1321",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H",
            "Lodash before 4.17.12 lets defaultsDeep() pollute Object.prototype through a "
            "constructor payload (CVE-2019-10744).",
            below="4.17.12",
        ),
        _entry(
            "lodash",
            "CVE-2020-8203",
            "high",
            "CWE-1321",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H",
            "Lodash 3.7.0 up to 4.17.19 lets zipObjectDeep() pollute Object.prototype "
            "(CVE-2020-8203).",
            from_="3.7.0",
            below="4.17.19",
        ),
        _entry(
            "lodash",
            "CVE-2021-23337",
            "high",
            "CWE-94",
            "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
            "Lodash before 4.17.21 allows code injection through the options of template() "
            "(CVE-2021-23337).",
            below="4.17.21",
        ),
        _entry(
            "moment",
            "CVE-2022-31129",
            "high",
            "CWE-1333",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            "Moment.js 2.18.0 up to 2.29.4 takes time quadratic in the input's length to "
            "parse an RFC 2822 date, so a long user-supplied string stalls the page or the "
            "server (CVE-2022-31129).",
            from_="2.18.0",
            below="2.29.4",
        ),
        # Fixed in 4.3.0, and in 3.0.8 for the 3.x line.
        *(
            _entry(
                "handlebars",
                "CVE-2019-19919",
                "critical",
                "CWE-1321",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "Handlebars before 3.0.8, and 4.x before 4.3.0, lets a crafted template reach "
                "Object's prototype and run arbitrary code (CVE-2019-19919).",
                from_=start,
                below=end,
            )
            for start, end in (("", "3.0.8"), ("4.0.0-alpha", "4.3.0"))
        ),
        _entry(
            "handlebars",
            "CVE-2021-23369",
            "critical",
            "CWE-94",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "Handlebars before 4.7.7 allows remote code execution when templates from an "
            "untrusted source are compiled with certain options (CVE-2021-23369).",
            below="4.7.7",
        ),
        _entry(
            "underscore",
            "CVE-2021-23358",
            "high",
            "CWE-94",
            "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
            "Underscore 1.3.2 up to 1.12.1 allows code injection through the variable option "
            "of template() (CVE-2021-23358).",
            from_="1.3.2",
            below="1.12.1",
        ),
        _entry(
            "knockout",
            "CVE-2019-14862",
            "medium",
            "CWE-79",
            _XSS,
            "Knockout before 3.5.0 does not escape some values in older browsers, which "
            "allows XSS (CVE-2019-14862).",
            below="3.5.0",
        ),
    ]
)


@dataclass(frozen=True)
class Library:
    name: str  # the feed's token: "jquery", "jquery-ui", "angularjs" …
    shown: str  # as written in a report: "jQuery", "AngularJS" …
    version: str
    source: str  # how it was identified, for the evidence
    # Other names the CVE feed may give it (a product catalogue's cve_names).
    aliases: tuple[str, ...] = ()


# Every run of digits has an end: a file can put five thousand of them after
# "jQuery v", and that is no version (nor, to Python, a number it will read).
_VERSION = r"(\d{1,9}\.\d{1,9}(?:\.\d{1,9})?(?:-(?:rc|beta|alpha)[.\d]{0,20})?)(?!\d)"


@dataclass(frozen=True)
class _Known:
    name: str
    shown: str
    # The file's own name, without version, ".min" and ".js" — whole.
    files: tuple[str, ...]
    # Directory names a CDN or a package manager files it under.
    folders: tuple[str, ...]
    # The banner comment at the top of the file (or one of several shapes).
    banner: re.Pattern[str] | tuple[re.Pattern[str], ...]
    # Other names the CVE feed may give it (a product catalogue's cve_names).
    aliases: tuple[str, ...] = ()

    def found(self, version: str, source: str) -> Library:
        return Library(self.name, self.shown, version, source, self.aliases)


# Banners are matched in the shape the library's own build writes them, not as
# "the name next to a number": a plugin's "requires jQuery v1.7" is not jQuery 1.7.
_LIBRARIES: tuple[_Known, ...] = (
    # jQuery UI before jQuery: "jquery-ui-1.12.1.js" is not jQuery 1.12.1.
    _Known(
        "jquery-ui",
        "jQuery UI",
        ("jquery-ui", "jquery.ui", "jqueryui"),
        ("jquery-ui", "jqueryui", "jquery-ui-dist", "ui"),
        re.compile(r"jQuery UI - v" + _VERSION + r" - \d{4}-\d\d-\d\d"),
    ),
    _Known(
        "jquery",
        "jQuery",
        ("jquery", "jquery.slim"),
        ("jquery",),
        re.compile(
            r"(?:/\*!? ?jQuery v"
            + _VERSION
            + r" (?:\||-\w|jquery\.com \|)|jQuery JavaScript Library v"
            + _VERSION
            + ")"
        ),
    ),
    _Known(
        "bootstrap",
        "Bootstrap",
        ("bootstrap", "bootstrap.bundle"),
        ("bootstrap", "twitter-bootstrap"),
        re.compile(r"Bootstrap v" + _VERSION + r" \(https?://getbootstrap\.com"),
    ),
    _Known(
        "angularjs",
        "AngularJS",
        ("angular",),
        ("angular.js", "angularjs", "angular"),
        re.compile(r"AngularJS v" + _VERSION + r"\s+(?:\*\s*)?\(c\) 20\d\d-20\d\d Google"),
    ),
    _Known(
        "lodash",
        "Lodash",
        ("lodash", "lodash.core"),
        ("lodash", "lodash.js"),
        re.compile(
            r"(?:(?:lodash|Lo-Dash) " + _VERSION + r" (?:\(Custom Build\) )?<https?://lodash\.com/>"
            r"|/\*\* Used as the semantic version number\. \*/\s+var VERSION = '" + _VERSION + "')"
        ),
    ),
    _Known(
        "moment",
        "Moment.js",
        ("moment", "moment-with-locales"),
        ("moment", "moment.js"),
        re.compile(r"//! moment\.js\s+//! version : " + _VERSION),
    ),
    _Known(
        "handlebars",
        "Handlebars",
        ("handlebars", "handlebars.runtime"),
        ("handlebars", "handlebars.js"),
        re.compile(
            r"@license\s+handlebars v" + _VERSION + r"|handlebars v" + _VERSION + r"\s+Copyright"
        ),
    ),
    _Known(
        "underscore",
        "Underscore",
        ("underscore",),
        ("underscore", "underscore.js"),
        re.compile(r"Underscore\.js " + _VERSION + r"\s+(?://\s*)?https?://underscorejs\.org"),
    ),
    _Known(
        "knockout",
        "Knockout",
        ("knockout",),
        ("knockout",),
        re.compile(r"Knockout JavaScript library v" + _VERSION),
    ),
)
MAX_URL = 2048
_VERSION_ONLY = re.compile(r"^v?" + _VERSION + "$")
# What a build adds after the name or the version: jquery-3.4.1.slim.min.js,
# jquery-ui-1.12.1.custom.min.js.
_MIN = re.compile(r"(?:[.-](?:min|prod|production|slim|custom|bundle)){1,3}$")


def _file_stem(filename: str) -> tuple[str, str]:
    """(name, version) of a script file: "jquery-3.4.1.min.js" is
    ("jquery", "3.4.1"), "bootstrap.bundle.min.js" is ("bootstrap.bundle", "")."""
    stem = filename[:-3] if filename.endswith(".js") else filename
    stem = _MIN.sub("", stem)
    m = re.match(r"^(.*?)[-.@_]v?" + _VERSION + "$", stem)
    if m is not None:
        return m.group(1), m.group(2)
    return stem, ""


def from_url(url: str, known: tuple[_Known, ...] | None = None) -> Library | None:
    """The library and version a script URL names, or None. The query string
    is not read: a ``?ver=`` there is as often the site's own version.
    ``known``: the library table (a product catalogue's); the built-in one
    when None."""
    if len(url) > MAX_URL:
        return None  # not an address anyone wrote by hand; nothing to learn from it
    try:
        path = unquote(urlsplit(url).path).lower()
    except ValueError:
        return None
    segments = [s for s in path.split("/") if s]
    if not segments or not segments[-1].endswith(".js"):
        return None
    stem, version = _file_stem(segments[-1])
    for lib in known if known is not None else _LIBRARIES:
        if stem not in lib.files:
            continue
        if version:
            return lib.found(version, "the file name")
        # No version in the file name: a directory may carry it, next to one
        # that names the library — /jquery/3.4.1/…, /jquery@3.4.1/…
        folders = segments[:-1]
        for i, seg in enumerate(folders):
            name, _, at = seg.partition("@")
            if at and name in lib.folders and _VERSION_ONLY.match(at):
                return lib.found(at.lstrip("v"), "the URL path")
            if seg in lib.folders and i + 1 < len(folders):
                m = _VERSION_ONLY.match(folders[i + 1])
                if m is not None:
                    return lib.found(m.group(1), "the URL path")
        return None
    return None


def from_banner(text: str, known: tuple[_Known, ...] | None = None) -> list[Library]:
    """The libraries whose own banner comment is in ``text``. A bundle holds
    several, each where its file was pasted in — so the whole text is read,
    not only its top."""
    found: list[Library] = []
    for lib in known if known is not None else _LIBRARIES:
        shapes = lib.banner if isinstance(lib.banner, tuple) else (lib.banner,)
        for shape in shapes:
            m = shape.search(text)
            if m is None:
                continue
            version = next((g for g in m.groups() if g), "")
            if version:
                found.append(lib.found(version, "the file's banner comment"))
                break
    return found


_SOURCE_MAP = re.compile(r"(?m)^\s*//[#@]\s*sourceMappingURL=(\S+)\s*$")


def source_map_reference(text: str) -> str | None:
    """The source map a script names in its last lines, or None. A map given
    inline (``data:``) is part of the file and is not a reference."""
    found = _SOURCE_MAP.findall(text[-2048:])
    if not found:
        return None
    ref = found[-1]
    return None if ref.lower().startswith("data:") else ref[:500]


def looks_like_source_map(body: str) -> bool:
    """A source map is JSON that says which sources the file was built from."""
    head = body[:4096].lstrip()
    return (
        head.startswith("{")
        and '"version"' in head
        and ('"sources"' in body or '"mappings"' in body)
    )


# How much of a source map is read for libraries: so many of its sources, and
# of the original texts it carries.
MAX_MAP_SOURCES = 2000
# A package's version, as npm writes one: three numbers and a pre-release tag.
_PACKAGE_VERSION = r"(\d{1,9}\.\d{1,9}\.\d{1,9}(?:-[0-9A-Za-z.]{1,40})?)"
# pnpm keeps each package under its name and version (a scope's slash written
# as "+"), and Yarn's cache names a package's archive the same way. npm and a
# bundler's own paths say node_modules/<name>/ — a name, and no version.
_PNPM_PATH = re.compile(
    r"node_modules/\.pnpm/(@?[a-z0-9][a-z0-9._~-]{0,100}(?:\+[a-z0-9][a-z0-9._~-]{0,100})?)@"
    + _PACKAGE_VERSION
    + r"(?=[_(/]|$)"
)
# Yarn: <name>-npm-<version>-<checksum, ten hex digits>-<cache key>.zip, or a
# folder of that name without the cache key when the package is unplugged.
_YARN_PATH = re.compile(
    r"\.yarn/(?:cache|unplugged)/([a-z0-9][a-z0-9._~-]{0,100})-npm-"
    + _PACKAGE_VERSION
    + r"-[0-9a-f]{10}(?:-[0-9a-f]{6,64}\.zip/|/)"
)


def _package(name: str, version: str, source: str, known: tuple[_Known, ...]) -> Library:
    """A package by its npm name, as the library a check knows it as where it
    knows it ("angular" on npm is AngularJS)."""
    for lib in known:
        if name == lib.name or name in lib.files or name in lib.folders:
            return lib.found(version, source)
    return Library(name, name, version, source)


def from_source_map(text: str, known: tuple[_Known, ...] | None = None) -> list[Library]:
    """The libraries a source map says its script was built from, each with
    its version: from the banner comment in the original text the map
    carries (``sourcesContent``), or from a package's path where the package
    manager writes the version into it (pnpm, Yarn). A library named with no
    version (``node_modules/lodash/lodash.js``) is not one: there is nothing
    to hold against a list of affected versions. One library is reported
    once, its banner before its path."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return []
    if not isinstance(doc, dict):
        return []
    sources = doc.get("sources")
    contents = doc.get("sourcesContent")
    table = known if known is not None else _LIBRARIES
    found: dict[str, Library] = {}
    for body in contents[:MAX_MAP_SOURCES] if isinstance(contents, list) else []:
        if isinstance(body, str):
            for lib in from_banner(body, table):
                found.setdefault(
                    lib.name,
                    Library(
                        lib.name,
                        lib.shown,
                        lib.version,
                        "the banner comment in its source map",
                        lib.aliases,
                    ),
                )
    for path in sources[:MAX_MAP_SOURCES] if isinstance(sources, list) else []:
        if not isinstance(path, str) or len(path) > 1000:
            continue
        lowered = path.replace("\\", "/").lower()
        m = _PNPM_PATH.search(lowered) or _YARN_PATH.search(lowered)
        if m is None:
            continue
        name = m.group(1).replace("+", "/")
        lib = _package(name, m.group(2), "a package path in its source map", table)
        found.setdefault(lib.name, lib)
    return list(found.values())
