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

    def get(self, url: str) -> ScopedResponse:
        return self._resp


def test_banner_check_uses_feed_and_dedupes_builtin() -> None:
    client = _FakeClient("Apache/2.4.49 (Unix)")
    ctx = CheckContext(cve_matcher=CveFeed(_FEED).match)
    out = run_check(_TC.BANNER_DISCLOSURE, client, "http://t/", ctx)
    cves = {f.param for f in out if f.param.startswith("CVE-")}
    # Built-in already knows CVE-2021-41773 for Apache 2.4.49; the feed adds a new one.
    assert "CVE-2021-41773" in cves
    assert "CVE-2099-0001" in cves
    assert all(f.cve == f.param for f in out if f.param.startswith("CVE-"))

    # Without a matcher, only the built-in CVE is reported.
    plain = run_check(_TC.BANNER_DISCLOSURE, client, "http://t/", CheckContext())
    assert "CVE-2099-0001" not in {f.param for f in plain}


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
