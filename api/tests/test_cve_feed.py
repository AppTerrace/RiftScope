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
