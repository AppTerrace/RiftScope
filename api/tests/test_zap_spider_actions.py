"""ZAP's spider is kept off the links that do something when asked for.

The built-in crawl leaves a link named for an action alone
(app/scanning/actions.py): a scan without both keys changes nothing. ZAP's
spider was held to the logout link and the target's excluded paths only, and
followed ``/cart/add`` and ``/users/5/delete`` in a scan called read-only
(SAF-10). A passive ZAP plan now excludes them from its context.
"""

from __future__ import annotations

import re

import pytest

from app.scanning import actions, zap
from app.scanning.zap import Active, Seed


def _excluded(url: str) -> bool:
    return any(re.fullmatch(p, url) for p in zap.action_patterns())


@pytest.mark.parametrize(
    "url",
    [
        "http://shop.test/cart/add",
        "https://shop.test/users/5/delete",
        "http://shop.test/remove-item",
        "http://shop.test/admin/purge_cache/",
        "http://shop.test/account/DELETE?id=4",
        "http://shop.test/items?delete=1",
        "http://shop.test/items?id=3&remove_all=yes#top",
        "http://shop.test:8080/api/v1/orders/17/cancel",
    ],
)
def test_a_link_named_for_an_action_is_outside_the_spiders_context(url: str) -> None:
    assert actions.action_word(url) is not None  # the crawl leaves it alone too
    assert _excluded(url), url


@pytest.mark.parametrize(
    "url",
    [
        "http://shop.test/",
        "http://shop.test/address",  # holds "add", and is no action
        "http://shop.test/products/list?page=2",
        "http://shop.test/search?q=delete",  # a value, not a name
        "http://shop.test/delete/archive/2024/report",  # not in the last two segments
        "http://shop.test/blocked-users-guide/overview/intro",
        "http://shop.test/news?category=cancellations",
    ],
)
def test_other_links_stay_in_it(url: str) -> None:
    assert not _excluded(url), url


def test_a_passive_plan_carries_the_exclusions_and_an_active_one_does_not(tmp_path) -> None:
    work = str(tmp_path)
    passive = zap.build_plan("http://shop.test/", report_dir=work, limit=600.0)
    excluded = passive["env"]["contexts"][0]["excludePaths"]
    assert all(p in excluded for p in zap.action_patterns())
    # With the target's own excluded paths beside them.
    both = zap.build_plan(
        "http://shop.test/", report_dir=work, limit=600.0, excluded_paths=("/admin",)
    )
    assert len(both["env"]["contexts"][0]["excludePaths"]) == len(excluded) + 1
    # An active scan walks nothing: it attacks the requests it is handed,
    # which the attack classes' own rules chose.
    active = zap.build_plan(
        "http://shop.test/",
        report_dir=work,
        limit=600.0,
        active=Active(seeds=(Seed("GET", "http://shop.test/cart/list?item=1"),)),
    )
    assert not any(p in active["env"]["contexts"][0]["excludePaths"] for p in zap.action_patterns())
