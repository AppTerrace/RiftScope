"""Prototype pollution in the page (app/scanning/prototype_pollution.py,
``check_client``): the scan's browser loads a page with a property for the
prototype of every object in its address and says whether the prototype then
holds it — against a page that reads its address into an object key by key,
and a twin that does not (``body_target.py``)."""

from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

import pytest

from app.enums import Confidence, Severity, TestClass
from app.scanning import prototype_pollution as pp
from tests.body_target import Target, serving
from tests.test_attacks import _client


class _Browser:
    """A stand-in for the scan's browser: a page "holds" what its address
    sets where ``takes`` says so (by spelling, and by where it stands)."""

    alive = True
    last_shot = None

    def __init__(self, takes: set[tuple[str, str]]) -> None:
        self.takes, self.loaded = takes, []

    def holds(self, url: str, names: list[str]) -> list[str]:
        self.loaded.append(url)
        parts = urlsplit(url)
        held = []
        for where, text in (("query", parts.query), ("fragment", parts.fragment)):
            for spelling in ("__proto__", "constructor"):
                if (spelling, where) in self.takes and text.split("[")[0].endswith(spelling):
                    held += [n for n in names if f"[{n}]=1" in text]
        return held


def test_a_page_is_loaded_with_the_property_in_its_query_and_its_fragment() -> None:
    asked = pp.address("https://shop.test/search?q=tea", pp.SPELLINGS[0][0], "rsq1", "rsf1")
    assert asked == "https://shop.test/search?q=tea&__proto__[rsq1]=1#__proto__[rsf1]=1"
    other = pp.address("https://shop.test/", pp.SPELLINGS[1][0], "rsq1", "rsf1")
    assert (
        other == "https://shop.test/?constructor[prototype][rsq1]=1#constructor[prototype][rsf1]=1"
    )


def test_a_property_the_prototype_holds_afterwards_is_a_finding() -> None:
    browser = _Browser({("__proto__", "query")})
    found = list(pp.check_client(browser, "https://shop.test/search?q=tea"))
    assert [(f.cwe, f.severity, f.confidence) for f in found] == [
        ("CWE-1321", Severity.MEDIUM, Confidence.HIGH)
    ]
    f = found[0]
    assert f.endpoint == "/search" and f.param == "__proto__ (address)"
    assert "in its query had that property" in f.description
    assert f.test_class == TestClass.INPUT_REFLECTION.value and f.remediation
    assert len(browser.loaded) == 1  # the first spelling showed it: no second load


def test_the_second_spelling_is_tried_where_the_first_shows_nothing() -> None:
    browser = _Browser({("constructor", "fragment")})
    found = list(pp.check_client(browser, "https://shop.test/app"))
    assert len(found) == 1 and "constructor[prototype]" in found[0].evidence
    assert "its fragment" in found[0].description and len(browser.loaded) == 2


def test_a_page_whose_prototype_holds_nothing_is_no_finding() -> None:
    browser = _Browser(set())
    assert list(pp.check_client(browser, "https://shop.test/search")) == []
    assert len(browser.loaded) == pp.LOADS_PER_PAGE == 2
    # Each load names its own made-up properties.
    names = re.findall(r"\[(rs[qf][0-9a-f]{8})\]", " ".join(browser.loaded))
    assert len(set(names)) == 4


def test_the_loads_are_bounded_and_counted() -> None:
    from app.scanning.render import MAX_CONFIRM_REQUESTS

    assert pp.request_bound() == pp.MAX_PAGES * pp.LOADS_PER_PAGE * MAX_CONFIRM_REQUESTS


# ── the real browser, where one is installed ─────────────────────────────────


@pytest.fixture
def real_browser(monkeypatch):
    from app.config import get_settings
    from app.scanning import render

    if not render.available():
        pytest.skip("Node is not installed: the browser is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    started: list = []

    def start(target: Target, client):
        renderer = render.Renderer(client, target.url + "/", user_agent="RiftScope-test/1.0")
        try:
            renderer.start()
        except render.RenderUnavailable as e:
            pytest.skip(f"no browser here: {e}")
        started.append(renderer)
        return renderer

    yield start
    for renderer in started:
        renderer.close()


def test_the_browser_says_whether_a_pages_script_let_its_address_set_the_prototype(
    real_browser,
) -> None:
    with serving() as target:
        # A scan without both keys: a page is loaded by GET, and nothing else.
        client = _client(allow_destructive=False)
        browser = real_browser(target, client)
        by_query = list(pp.check_client(browser, target.url + "/search"))
        assert [f.cwe for f in by_query] == ["CWE-1321"]
        assert "in its query had that property" in by_query[0].description
        by_fragment = list(pp.check_client(browser, target.url + "/route"))
        assert len(by_fragment) == 1 and "its fragment" in by_fragment[0].description
        # The twin reads its address with the browser's own parser.
        assert list(pp.check_client(browser, target.url + "/sound-search")) == []
        # Only the pages were asked for, by GET, through the scan's client.
        assert {m for m, _u in target.requests} == {"GET"}
        assert all(r.method == "GET" for r in client.records)
        # A name that is not the engine's own is never put to the page.
        assert browser.holds(target.url + "/search?__proto__[isAdmin]=1", ["isAdmin"]) == []


def test_a_scan_that_renders_asks_its_browser_about_each_kind_of_page(
    db, make_project, monkeypatch
) -> None:
    """A whole scan, read-only: the crawl renders the pages, and the browser
    is asked about each kind of page once."""
    from app.config import get_settings
    from app.enums import ScanIntensity, ScanProfile, ScanStatus
    from app.models import Finding, ScanRequest
    from app.scanning import render, runner
    from app.scanning import settings as scan_settings
    from app.scanning.planner import build_plan

    from .test_scan_engine import _approved_scan
    from .test_scans import _ready_scannable_target

    if not render.available():
        pytest.skip("Node is not installed: the browser is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    with serving() as app:
        target = _ready_scannable_target(db, make_project, app.port)
        plan = build_plan(
            ScanProfile.FULL,
            ScanIntensity.ACTIVE,
            target,
            crawl=True,
            render=True,
            render_available=True,
            settings=scan_settings.ScanSettings(rate_active=50, crawl_max_pages=6),
            only_checks=[TestClass.INPUT_REFLECTION],
        )
        assert any(n.startswith("Prototype pollution in the page") for n in plan.notes)
        scan = _approved_scan(db, target, plan)
        runner.execute(db, scan, detach=False)
        assert scan.status == ScanStatus.COMPLETED, scan.error
        if "not rendered" in (scan.partial_reason or ""):
            pytest.skip("no browser here")
        found = db.query(Finding).filter(Finding.target_id == target.id, Finding.cwe == "CWE-1321")
        assert [(f.endpoint, f.param) for f in found] == [("/search", "__proto__ (address)")]
        # The landing page was asked first — where a single-page application
        # reads its address — and each kind of page once a spelling at most.
        from collections import Counter
        from urllib.parse import unquote

        loaded = [
            unquote(u)
            for _m, u in app.requests
            if "__proto__[" in unquote(u) or "constructor[prototype][" in unquote(u)
        ]
        assert loaded and urlsplit(loaded[0]).path == "/"
        assert set(Counter(urlsplit(u).path for u in loaded).values()) <= {1, pp.LOADS_PER_PAGE}
        # Read-only: not one request of the scan was anything but a GET.
        methods = {r.method for r in db.query(ScanRequest).filter(ScanRequest.scan_id == scan.id)}
        assert methods <= {"GET", "HEAD", "OPTIONS"}
        assert not [m for m, _u in app.requests if m != "GET"]
