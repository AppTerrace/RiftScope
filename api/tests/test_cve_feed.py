"""NVD CVE feed: version matching, the banner check's use of it, and the full
imported-bundle -> on-disk -> scan path."""

import json
import os
import tempfile

from app.enums import Severity
from app.enums import TestClass as _TC
from app.scanning import cve_feed
from app.scanning.checks import CheckContext, run_check
from app.scanning.cve_feed import CveFeed
from app.scanning.transport import ScopedResponse

from .test_offline import _dev_signer

_FEED = [
    {
        "product": "apache httpd",
        "cve": "CVE-2099-0001",
        "severity": "critical",
        "cwe": "CWE-22",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "summary": "Example path traversal in Apache 2.4.49-2.4.50.",
        "version_start_including": "2.4.49",
        "version_end_excluding": "2.4.51",
    },
    {
        "match_tokens": ["nginx"],
        "cve": "CVE-2099-0002",
        "severity": "high",
        "affected": ["1.3.9"],
    },
]


def test_match_version_range_and_exact() -> None:
    feed = CveFeed(_FEED)
    hits = feed.match("Apache/2.4.49 (Unix)")
    assert [h.cve for h in hits] == ["CVE-2099-0001"]
    assert hits[0].severity is Severity.CRITICAL and hits[0].needle == "Apache/2.4.49"

    assert feed.match("Apache/2.4.51 (Unix)") == []  # end excluded
    assert feed.match("Apache/2.4.48") == []  # before start
    assert [h.cve for h in feed.match("nginx/1.3.9")] == ["CVE-2099-0002"]  # exact
    assert feed.match("nginx/1.4.0") == []  # not in exact list
    assert feed.match("") == []


def test_match_dedupes_and_ignores_unknown_products() -> None:
    feed = CveFeed(_FEED)
    assert feed.match("CustomServer/9.9.9") == []
    # Repeated tokens don't double-report.
    assert len(feed.match("Apache/2.4.49 Apache/2.4.49")) == 1


def test_load_path_is_defensive() -> None:
    assert cve_feed.load_path(None) is None
    assert cve_feed.load_path("/no/such/file.json") is None
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        fh.write("not json{")
        bad = fh.name
    try:
        assert cve_feed.load_path(bad) is None
    finally:
        os.unlink(bad)


def _resp(server: str) -> ScopedResponse:
    return ScopedResponse(
        url="http://t/",
        status=200,
        headers={"server": server},
        text="",
        elapsed_ms=1,
        resolved_ips=["127.0.0.1"],
    )


class _FakeClient:
    def __init__(self, server: str) -> None:
        self._resp = _resp(server)

    def get(self, url: str, headers=None, max_body: int = 0) -> ScopedResponse:
        return self._resp


def test_banner_check_uses_feed_and_dedupes_builtin() -> None:
    client = _FakeClient("Apache/2.4.49 (Unix)")
    ctx = CheckContext(cve_matcher=CveFeed(_FEED).match)
    out = run_check(_TC.BANNER_DISCLOSURE, client, "http://t/", ctx)
    # One finding for the version, listing what is known of it.
    (known,) = [f for f in out if f.param == "banner:apache"]
    cves = known.cve.split(", ")
    # Built-in already knows CVE-2021-41773 for Apache 2.4.49; the feed adds a new one.
    assert "CVE-2021-41773" in cves
    assert "CVE-2099-0001" in cves
    assert len(cves) == len(set(cves))  # a CVE both name is listed once

    # Without a matcher, only the built-in CVEs are reported.
    (plain,) = [
        f
        for f in run_check(_TC.BANNER_DISCLOSURE, client, "http://t/", CheckContext())
        if f.param == "banner:apache"
    ]
    assert "CVE-2021-41773" in plain.cve and "CVE-2099-0001" not in plain.cve


def test_imported_bundle_feed_drives_matching(db, make_user) -> None:
    from app.offline import bundle as bundle_mod
    from app.offline import service
    from app.rbac import Role

    actor = db.query(__import__("app.models", fromlist=["User"]).User).first() or make_user(
        Role.ADMIN
    )
    with tempfile.TemporaryDirectory() as tmp:
        feed_path = os.path.join(tmp, "nvd.json")
        with open(feed_path, "w") as fh:
            json.dump({"vulnerabilities": _FEED}, fh)
        out = os.path.join(tmp, "bundle.riftbundle")
        bundle_mod.pack({"nvd_cve": feed_path}, "2099.01.01", _dev_signer(), out)
        with open(out, "rb") as fh:
            service.import_bundle(db, fh.read(), actor)
        db.commit()

    path = service.active_content_path(db, "nvd_cve")
    assert path and os.path.exists(path)
    feed = cve_feed.load_active(db)
    assert feed is not None and len(feed) == 2
    assert [h.cve for h in feed.match("Apache/2.4.50")] == ["CVE-2099-0001"]


# ── Matching a banner: by product and version range, not by resemblance ──────


def test_the_versions_known_by_heart_are_ranges_not_substrings() -> None:
    """ "PHP/5.4.16" contains "PHP/5.4.1": CentOS 7's stock PHP was reported as
    a critical RCE fixed years before it."""
    from app.scanning.checks import _BUILTIN_FEED as known

    def cves(banner: str) -> list[str]:
        return [h.cve for h in known.match(banner)]

    assert cves("PHP/5.4.16") == [] and cves("PHP/7.4.3") == [] and cves("PHP/5.3.12") == []
    assert cves("PHP/5.4.1") == ["CVE-2012-1823"] and cves("PHP/5.3.3") == ["CVE-2012-1823"]
    assert cves("OpenSSL/1.0.1e") == ["CVE-2014-0160"]
    assert cves("OpenSSL/1.0.1g") == [] and cves("OpenSSL/1.0.1t") == []  # fixed in 1.0.1g
    # The description always named 1.4.0; the substring only ever matched 1.3.9.
    assert cves("nginx/1.4.0") == ["CVE-2013-2028"] and cves("nginx/1.3.9") == ["CVE-2013-2028"]
    assert cves("nginx/1.4.1") == [] and cves("nginx/1.24.0") == []
    assert cves("Apache/2.4.49 (Unix)") == ["CVE-2021-41773", "CVE-2021-42013"]
    assert cves("Apache/2.4.50") == ["CVE-2021-42013"] and cves("Apache/2.4.58") == []
    # A module that happens to carry the server's version is not the server.
    assert cves("mod_ssl/2.4.49") == []


def test_a_banners_product_word_is_not_every_product_that_starts_with_it() -> None:
    feed = CveFeed(
        [
            {"product": "apache log4j", "cve": "CVE-L", "version_end_excluding": "2.15.0"},
            {"product": "apache tomcat", "cve": "CVE-T", "version_end_excluding": "9.0.50"},
            {"product": "apache httpd", "cve": "CVE-H", "version_end_excluding": "2.4.60"},
            {"match_tokens": ["microsoft-iis"], "cve": "CVE-I", "version_end_including": "8.5"},
        ]
    )

    def cves(banner: str) -> list[str]:
        return [h.cve for h in feed.match(banner)]

    assert cves("Apache/2.4.58") == ["CVE-H"]  # not Log4j, not Tomcat
    assert cves("Apache Tomcat/9.0.1") == ["CVE-T"]
    assert cves("Microsoft-IIS/8.5") == ["CVE-I"] and cves("Microsoft-IIS/10.0") == []
    assert cves("Apache-Coyote/1.1") == []


def test_a_patch_letter_counts_and_a_cut_short_banner_is_not_placed() -> None:
    feed = CveFeed(
        [
            {"product": "openssl", "cve": "CVE-O", "version_end_including": "1.0.2k"},
            {
                "product": "apache httpd",
                "cve": "CVE-H",
                "version_start_including": "2.4.0",
                "version_end_excluding": "2.4.60",
            },
            {"product": "nginx", "cve": "CVE-N", "version_end_excluding": "1.5"},
        ]
    )

    def cves(banner: str) -> list[str]:
        return [h.cve for h in feed.match(banner)]

    assert cves("OpenSSL/1.0.2k") == ["CVE-O"] and cves("OpenSSL/1.0.2") == ["CVE-O"]
    assert cves("OpenSSL/1.0.2u") == []  # later than k: the letter was dropped before
    # "ServerTokens Minor": 2.4 could be 2.4.1 or 2.4.62. Not enough to say.
    assert cves("Apache/2.4") == [] and cves("Apache/2") == []
    assert cves("Apache/2.4.59") == ["CVE-H"]
    # As precise as the range is: placed.
    assert cves("nginx/1.4") == ["CVE-N"] and cves("nginx/1.5") == []


def test_entries_that_are_not_in_the_format_never_reach_the_matcher(tmp_path) -> None:
    """A raw NVD download has ``cve`` as an object: matching raised TypeError on
    every scan, retest and APK analysis once such a feed was imported."""
    raw_nvd = {"vulnerabilities": [{"cve": {"id": "CVE-2021-44228", "metrics": {}}}]}
    mixed = [
        {"cve": {"id": "CVE-RAW"}},
        {"product": ["apache"], "cve": "CVE-BAD-PRODUCT"},
        {"product": "nginx", "cve": "CVE-BAD-TOKENS", "match_tokens": "nginx"},
        {"product": "nginx", "cve": "CVE-BAD-BOUND", "version_end_excluding": 2},
        "not an entry",
        {"product": "nginx", "cve": "CVE-OK", "version_end_excluding": "2.0"},
    ]
    feed = CveFeed(mixed)
    assert len(feed) == 1 and feed.skipped == 5
    assert [h.cve for h in feed.match("nginx/1.25.3")] == ["CVE-OK"]
    assert feed.match_component(("nginx",), "1.25.3", "nginx")[0].cve == "CVE-OK"
    assert len(CveFeed(cve_feed._entries_from(raw_nvd))) == 0
    assert cve_feed.usable_entries(json.dumps(raw_nvd).encode()) == (0, 1)
    assert cve_feed.usable_entries(json.dumps(mixed).encode()) == (1, 6)
    assert cve_feed.usable_entries(b"not json") == (0, 0)

    # And whoever packs a bundle is told, rather than shipping a feed that
    # installs and then matches nothing.
    import pytest

    from app.offline import bundle

    src = tmp_path / "nvdcve-1.1-recent.json"
    src.write_text(json.dumps(raw_nvd))
    with pytest.raises(bundle.InvalidBundle, match="raw NVD"):
        bundle.pack(
            {"nvd_cve": str(src)}, "2026.11.12", _dev_signer(), str(tmp_path / "out.riftbundle")
        )


def test_a_bound_that_is_no_version_does_not_stop_the_matcher() -> None:
    """A feed entry whose bound ends in a character that looks like a digit and
    is none ("²") once made every match against its product raise."""
    feed = cve_feed.CveFeed(
        [
            {"cve": "CVE-2099-0100", "product": "nginx", "version_end_excluding": "1.2.\u00b2"},
            {"cve": "CVE-2099-0101", "product": "nginx", "version_end_excluding": "1.2.5"},
        ]
    )
    assert "CVE-2099-0101" in [h.cve for h in feed.match("nginx/1.2.3")]
    assert "CVE-2099-0101" in [h.cve for h in feed.match_component(("nginx",), "1.2.3", "nginx")]


# ── What a target, or a feed file, can do to the matcher ─────────────────────


def test_a_long_header_costs_no_more_than_its_first_characters() -> None:
    """A ``Server`` header of 64 kB took the banner check 19 seconds — per
    header, per page, with the interpreter held throughout."""
    import time

    feed = CveFeed(_FEED)
    for value in (
        "a" * 200_000,
        "a1" * 100_000,
        "a/" * 100_000,
        "a/1." * 50_000,
        "nginx/" + "1" * 200_000,
        "x " * 100_000 + "Apache/2.4.49",
    ):
        started = time.perf_counter()
        assert feed.match(value) == []
        assert time.perf_counter() - started < 1.0, value[:12]
    # What names the software stands at the front, and is still read.
    padded = "Apache/2.4.49 (Unix) " + "x" * 100_000
    assert [h.cve for h in feed.match(padded)] == ["CVE-2099-0001"]
    # Only the first characters are looked at at all.
    assert cve_feed._TOKEN_RE.findall("b" * cve_feed.MAX_BANNER + " Apache/2.4.49") != []
    assert feed.match("b" * cve_feed.MAX_BANNER + " Apache/2.4.49") == []


def test_a_number_too_long_to_be_a_version_is_not_one() -> None:
    """Python refuses to read 5,000 digits as a number; the exception left the
    banner check and the client-scripts check, so a target could switch both
    off for itself with one header."""
    from app.scanning import jslibs
    from app.scanning.checks import _BUILTIN_FEED as known

    huge = "9" * 5000
    feed = CveFeed(
        [
            {"cve": "CVE-2099-0200", "product": "nginx", "version_end_excluding": "2.0"},
            {"cve": "CVE-2099-0201", "product": "nginx", "version_end_excluding": f"1.{huge}"},
            {"cve": "CVE-2099-0202", "product": "nginx", "version_start_including": huge},
        ]
    )
    for banner in (f"nginx/1.{huge}", f"nginx/{huge}", f"PHP/5.{huge}", f"nginx/1.2.{huge}.4"):
        assert feed.match(banner) == [] and known.match(banner) == []
    # A bound that cannot be read places nothing; the entry next to it still does.
    assert [h.cve for h in feed.match("nginx/1.2.3")] == ["CVE-2099-0200"]
    for version in (f"1.{huge}", huge, f"1.2.3-rc{huge}", f"1.2.3-rc.1.{huge}", f"1.2.3-{huge}"):
        assert cve_feed._vtuple_lettered(version) is None
        assert feed.match_component(("nginx",), version, "nginx") == []
    assert [h.cve for h in feed.match_component(("nginx",), "1.2.3", "nginx")] == ["CVE-2099-0200"]
    # A number with as many digits as a version's parts ever have is read.
    assert cve_feed._vtuple_lettered("2021.123456789") == ((2021, 123456789), 0, (0, 0), 0)
    assert cve_feed._vtuple("1.2") == (1, 2) and cve_feed._vtuple(huge) is None

    # The script libraries: a banner or a file name with such a number names nothing.
    assert jslibs.from_banner(f"/*! jQuery v1.{huge} | (c) x */") == []
    assert jslibs.from_banner(f"/*! jQuery v3.4.1-rc{huge} | (c) x */") == []
    assert jslibs.from_url(f"https://cdn.test/jquery-1.{huge[:1000]}.min.js") is None
    found = jslibs.from_banner("/*! jQuery v3.4.1 | (c) JS Foundation */")
    assert [(lib.name, lib.version) for lib in found] == [("jquery", "3.4.1")]
    assert jslibs.from_url("https://cdn.test/jquery-3.0.0-rc.1.min.js").version == "3.0.0-rc.1"


def test_hostile_versions_do_not_end_the_checks_that_read_them() -> None:
    from .test_scan_checks import HOST, _client

    huge = "9" * 5000
    base = f"https://{HOST}/"
    for header in (f"nginx/1.{huge}", f"PHP/5.{huge}"):
        client = _client(
            lambda m, u, h, header=header: (
                200,
                {"Content-Type": "text/html", "Server": header},
                "<html></html>",
            )
        )
        found = run_check(_TC.BANNER_DISCLOSURE, client, base)  # raised ValueError
        assert not [f for f in found if f.cve]

    def site(method, url, headers):
        if url.endswith("/app.js"):
            script = f"/*! jQuery v1.{huge} | (c) x */\nvar a=1;"
            return 200, {"Content-Type": "application/javascript"}, script
        return 200, {"Content-Type": "text/html"}, '<html><script src="/app.js"></script></html>'

    assert run_check(_TC.CLIENT_SCRIPTS, _client(site), base) == []  # raised ValueError


def test_a_product_is_matched_whole_not_by_its_first_word() -> None:
    """jQuery 1.12.4 was given the CVEs of "jquery ui" and "jquery validation"."""
    feed = CveFeed(
        [
            {"product": "jquery ui", "cve": "CVE-UI", "version_end_excluding": "1.13.0"},
            {"product": "jquery validation", "cve": "CVE-VAL", "version_end_excluding": "1.19.3"},
            {"product": "jQuery", "cve": "CVE-JQ", "version_end_excluding": "3.5.0"},
            {"product": "bootstrap table", "cve": "CVE-BT", "version_end_excluding": "1.19.1"},
            {"product": "moment timezone", "cve": "CVE-MT", "version_end_excluding": "0.5.35"},
            {"product": "angular.js", "cve": "CVE-AJS", "version_end_including": "1.8.3"},
            {"product": "angular", "cve": "CVE-A2", "version_end_excluding": "11.0.5"},
            {"product": "Moment.js", "cve": "CVE-M", "version_end_excluding": "2.29.4"},
            {
                "product": "something else",
                "match_tokens": ["lodash"],
                "cve": "CVE-L",
                "version_end_excluding": "4.17.21",
            },
        ]
    )

    def cves(name: str, version: str) -> list[str]:
        return [h.cve for h in feed.match_component((name,), version, name)]

    assert cves("jquery", "1.12.4") == ["CVE-JQ"]
    assert cves("bootstrap", "1.4.0") == [] and cves("moment", "0.5.0") == ["CVE-M"]
    # A library is found under the names a feed is known to give it…
    assert cves("jquery-ui", "1.12.1") == ["CVE-UI"]
    assert cves("angularjs", "1.8.2") == ["CVE-AJS"]  # …and "angular" alone is Angular 2+
    # …and an entry's own tokens still name it, whatever its product says.
    assert cves("lodash", "4.17.15") == ["CVE-L"]
    hit = feed.match_component(("jquery-ui",), "1.12.1", "jQuery UI")[0]
    assert hit.product == "jquery ui" and hit.needle == "jQuery UI 1.12.1"
    # The built-in list finds what it found.
    from app.scanning import jslibs

    builtin = jslibs.BUILTIN_FEED.match_component(("jquery-ui",), "1.12.1", "jQuery UI")
    assert [h.cve for h in builtin] == ["CVE-2021-41184", "CVE-2022-31160"]


def test_an_empty_bound_is_no_bound() -> None:
    """ "" read as a version is 0, and "from 0 on" matched every version."""
    feed = CveFeed(
        [
            {"product": "jquery", "cve": "CVE-E1", "version_start_including": ""},
            {"product": "jquery", "cve": "CVE-E2", "version_start_including": "-"},
            {"product": "jquery", "cve": "CVE-E3", "version_end_including": "*"},
            {"product": "jquery", "cve": "CVE-E4", "version_start_excluding": " "},
            {"product": "jquery", "cve": "CVE-E5", "version_end_excluding": 0},
            {"product": "jquery", "cve": "CVE-E6", "affected": ["*"]},
            {
                "product": "jquery",
                "cve": "CVE-REAL",
                "version_start_including": "*",
                "version_end_excluding": "3.5.0",
            },
        ]
    )
    assert feed.match_component(("jquery",), "99.0.0", "jQuery") == []
    assert feed.match("jquery/99.0.0") == []
    # The side that is given still bounds the range.
    hits = feed.match_component(("jquery",), "3.4.1", "jQuery")
    assert [h.cve for h in hits] == ["CVE-REAL"] and hits[0].fixed_in == "3.5.0"
    assert [h.cve for h in feed.match("jquery/3.4.1")] == ["CVE-REAL"]


def test_a_severity_nobody_stated_is_not_high() -> None:
    critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    low = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"

    def rated(severity: object, cvss: object = "") -> Severity:
        entry = {
            "cve": "CVE-2099-0300",
            "product": "jquery",
            "severity": severity,
            "cvss": cvss,
            "version_end_excluding": "9",
        }
        banner = CveFeed([entry]).match("jquery/1.0")[0].severity
        component = CveFeed([entry]).match_component(("jquery",), "1.0", "jQuery")[0].severity
        assert banner is component
        return component

    assert rated("moderate") is Severity.MEDIUM and rated("Important") is Severity.HIGH
    assert rated("MEDIUM") is Severity.MEDIUM and rated(" critical ") is Severity.CRITICAL
    # A word that is none of them: what the vector scores, else Medium.
    for word in ("unknown", "none", "negligible", "", None, 7.5):
        assert rated(word) is Severity.MEDIUM, word
        assert rated(word, critical) is Severity.CRITICAL and rated(word, low) is Severity.LOW
    assert rated("low", critical) is Severity.LOW  # a stated level is the feed's own


def test_one_bad_line_does_not_drop_the_feed(tmp_path) -> None:
    good = {"cve": "CVE-2099-0400", "product": "nginx", "version_end_excluding": "1.5.0"}
    path = tmp_path / "cve-db.jsonl"
    path.write_bytes(
        json.dumps(good).encode()
        + b"\nnot json\n\n"
        + b"[" * 200_000  # nested past what the parser follows: no ValueError
        + b'\n{"cve": "CVE-2099-0401", "product": "ng\xff"}\n'
        + b'{"cve": {"id": "raw NVD"}}\n'
    )
    feed = cve_feed.load_path(str(path))
    assert feed is not None  # was None: one line cost every entry
    # What was lost is counted where a caller can show it.
    assert len(feed) == 2 and feed.skipped_lines == 2 and feed.skipped == 1
    assert [h.cve for h in feed.match("nginx/1.2.3")] == ["CVE-2099-0400"]
    # Whoever imports the file counts the lost lines among its records.
    assert cve_feed.usable_entries_file(str(path)) == (2, 5)
    assert CveFeed([good]).skipped_lines == 0

    # A file nested too deep is "could not be loaded", not an exception.
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200_000)
    assert cve_feed.load_path(str(deep)) is None
    assert cve_feed.usable_entries_file(str(deep)) == (0, 0)
    assert cve_feed.usable_entries(b"[" * 200_000) == (0, 0)


def test_a_pre_release_sorts_before_its_release() -> None:
    def before(a: str, b: str) -> bool:
        return cve_feed._vtuple_lettered(a) < cve_feed._vtuple_lettered(b)

    for pre, release in (
        ("1.9.0b1", "1.9.0"),
        ("2.0.0b1", "2.0.0"),
        ("1.0.0a1", "1.0.0"),
        ("1.2.3-canary.5", "1.2.3"),
        ("1.2.3-next.1", "1.2.3"),
        ("1.2.3-nightly", "1.2.3"),
        ("1.13.0-0", "1.13.0"),
        ("3.0.0-rc1", "3.0.0"),
        ("5.0.0.RC1", "5.0.0"),
        ("10.0.0-M5", "10.0.0"),
    ):
        assert before(pre, release), pre
        assert before("0.9.9", pre), pre  # and after the release before it
    assert before("2.1.0-rc.1.2", "2.1.0-rc.1.3") and before("2.1.0-rc.1", "2.1.0-rc.1.2")
    assert before("4.0.0-beta.9", "4.0.0-beta.10") and before("1.0.0a1", "1.0.0b1")
    assert before("1.0.0b2", "1.0.0-rc1") and before("1.13.0-0", "1.13.0-alpha")
    # What is no pre-release stays where it was: OpenSSL's letters, build
    # numbers, distribution suffixes.
    assert before("1.1.1", "1.1.1a") and before("1.0.2a", "1.0.2b") and before("1.0.2z", "1.0.2za")
    assert before("1.8.0_292", "1.8.0_301") and before("1.8.0", "1.8.0_292")
    assert not before("7.4.3-4ubuntu2.19", "7.4.3") and not before("2.4.49-fips", "2.4.49")
    assert not before("5.0.0.RELEASE", "5.0.0") and not before("32.0.0-android", "32.0.0")

    # So a pre-release of the fixed version is still reported.
    feed = CveFeed([{"cve": "CVE-2099-0500", "product": "lib", "version_end_excluding": "1.9.0"}])
    for version in ("1.9.0b1", "1.9.0-canary.5", "1.9.0-0", "1.9.0-next.1"):
        assert feed.match_component(("lib",), version, "lib"), version
    assert feed.match_component(("lib",), "1.9.0", "lib") == []


def test_the_same_question_is_answered_once(monkeypatch) -> None:
    """Every page of a crawl asks the feed about the same ``Server`` header
    and the same script libraries; each time was a pass over every entry."""
    entries = [
        {"cve": f"CVE-2099-{i:05d}", "product": f"product{i}", "version_end_excluding": "9"}
        for i in range(2000)
    ] + _FEED
    feed = CveFeed(entries)
    looked_at: list[str] = []
    real = cve_feed._in_range

    def counting(version, entry, *args, **kwargs):
        looked_at.append(entry["cve"])
        return real(version, entry, *args, **kwargs)

    monkeypatch.setattr(cve_feed, "_in_range", counting)
    first = feed.match("Apache/2.4.49 (Unix)")
    assert [h.cve for h in first] == ["CVE-2099-0001"]
    # Only the entries filed under the banner's word were held against it.
    assert looked_at == ["CVE-2099-0001"]
    assert [h.cve for h in feed.match_component(("product7",), "1.0", "p")] == ["CVE-2099-00007"]
    assert looked_at == ["CVE-2099-0001", "CVE-2099-00007"]
    for _ in range(30):
        assert feed.match("Apache/2.4.49 (Unix)") == first
        assert len(feed.match_component(("product7",), "1.0", "p")) == 1
    assert len(looked_at) == 2  # answered from what was kept
    # What a caller does to its answer does not reach the next caller.
    feed.match("Apache/2.4.49 (Unix)").clear()
    assert feed.match("Apache/2.4.49 (Unix)") == first
    # The answers kept have an end: the questions come from targets.
    for i in range(cve_feed._MEMO_MAX + 10):
        feed.match(f"thing/{i}.0")
    assert len(feed._banner_answers) <= cve_feed._MEMO_MAX


def test_the_index_gives_the_answers_a_full_pass_gave() -> None:
    feed = CveFeed(
        [
            {"product": "apache httpd", "cve": "CVE-H", "version_end_excluding": "2.4.60"},
            {"product": "apache tomcat", "cve": "CVE-T", "version_end_excluding": "9.0.50"},
            {"match_tokens": ["Apache"], "cve": "CVE-TOK", "version_end_excluding": "2.4.60"},
            {"product": "nginx", "cve": "CVE-N1", "version_end_excluding": "1.5.0"},
            {"product": "f5 nginx", "cve": "CVE-N2", "version_end_excluding": "1.5.0"},
            {"product": "nginx", "cve": "CVE-N1", "version_end_excluding": "1.5.0"},  # twice
        ]
    )
    # In the file's order, per word of the banner, each CVE once.
    assert [h.cve for h in feed.match("nginx/1.4.0 Apache/2.4.58 Tomcat/9.0.1")] == [
        "CVE-N1",
        "CVE-N2",
        "CVE-H",
        "CVE-TOK",
        "CVE-T",
    ]
