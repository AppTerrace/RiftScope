"""What a scan does when whoever plans it chooses nothing.

A Full scan planned with nothing said about a crawl checked the base address
and nothing else. Measured on the benchmark's own application on 27 November
2026: 1 known weakness of 15 found that way, 6 with the crawl and the
browser. A Full scan now crawls unless it is told not to; a Quick scan and a
Focus scan do not unless they are told to. The suite's other tests run with
``RS_SCAN_FULL_CRAWLS=false`` (tests/conftest.py); here it is set.
"""

from __future__ import annotations

import pytest

from app.config import get_settings
from app.rbac import Role


@pytest.fixture
def crawls_by_default(monkeypatch):
    monkeypatch.setenv("RS_SCAN_FULL_CRAWLS", "true")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _plan(client, target, **body) -> dict:
    r = client.post(f"/api/targets/{target.id}/scans", json=body)
    assert r.status_code == 201, r.text
    return r.json()["plan"]


def test_the_setting_is_on_unless_an_installation_says_otherwise(monkeypatch) -> None:
    monkeypatch.delenv("RS_SCAN_FULL_CRAWLS", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().scan_full_crawls is True
    finally:
        get_settings.cache_clear()


def test_a_full_scan_crawls_when_nothing_is_said(
    crawls_by_default, client, make_user, login, make_target
) -> None:
    login(make_user(Role.LEAD))
    assert _plan(client, make_target(ready=True))["crawl"] is True
    assert _plan(client, make_target(ready=True), profile="full")["crawl"] is True


def test_a_person_who_says_no_is_heard(
    crawls_by_default, client, make_user, login, make_target
) -> None:
    login(make_user(Role.LEAD))
    assert _plan(client, make_target(ready=True), crawl=False)["crawl"] is False


def test_a_quick_scan_does_not_crawl_unless_asked(
    crawls_by_default, client, make_user, login, make_target
) -> None:
    login(make_user(Role.LEAD))
    plan = _plan(client, make_target(ready=True), profile="quick")
    assert plan["crawl"] is False
    assert any("does not crawl unless asked to" in note for note in plan["notes"])
    asked = _plan(client, make_target(ready=True), profile="quick", crawl=True)
    assert asked["crawl"] is True


def test_with_the_setting_off_a_full_scan_is_one_page_as_before(
    client, make_user, login, make_target
) -> None:
    login(make_user(Role.LEAD))
    assert _plan(client, make_target(ready=True))["crawl"] is False
    assert _plan(client, make_target(ready=True), crawl=True)["crawl"] is True
