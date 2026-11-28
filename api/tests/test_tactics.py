"""Tactics: one bounded way to test one place for one weakness
(app/scanning/tactics.py) — their tiers, what they learn, and the proof a
finding of theirs carries."""

from __future__ import annotations

from dataclasses import replace
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from app.enums import Confidence, DestructiveClass, TestClass
from app.scanning import exchanges, place_probes, places, tactics
from app.scanning.checks import CheckContext

from .test_scan_checks import HOST, _client

BASE = f"https://{HOST}"


def _html(body: str, status: int = 200, **headers):
    return status, {"Content-Type": "text/html; charset=utf-8", **headers}, body


def _run(handler, **keys) -> tactics.Run:
    client = _client(handler)
    if keys.get("both_keys"):
        client.ctx = replace(client.ctx, allow_destructive=True)
    return tactics.Run(client, CheckContext(), **keys)


def _q(url: str, name: str) -> str:
    return parse_qs(urlsplit(url).query, keep_blank_values=True).get(name, [""])[0]


# ── what a tactic is ─────────────────────────────────────────────────────────


def test_every_tactic_says_what_it_is_and_what_it_costs() -> None:
    listed = tactics.catalog()
    assert {t["key"] for t in listed} >= {
        "reflection.marker",
        "sql.error",
        "template.arithmetic",
        "traversal.file",
        "redirect.allow_list",
        "nosql.operator",
    }
    families = {t.value for t in TestClass} | {d.value for d in DestructiveClass}
    for t in listed:
        assert t["family"] in families and t["weakness"].startswith("CWE-")
        assert t["tier"] in tactics.TIERS and 1 <= t["requests_per_place"] <= 60
        assert len(t["says"]) > 30 and set(t["kinds"]) <= set(places.KINDS)
    # What a place costs a family is the sum of its tactics.
    assert tactics.request_bound(TestClass.INPUT_REFLECTION.value) == 2 + 3


def test_a_read_only_tactic_is_never_run_where_sending_changes_something() -> None:
    marker = tactics.REGISTRY["reflection.marker"]
    asked: list[str] = []
    run = _run(lambda m, u, h: (asked.append(u), _html("ok"))[1])
    write = places.of_json("POST", f"{BASE}/api/orders", {"note": "x"})[0]
    assert "changes something" in marker.allowed(run, write)
    assert list(tactics.run_family(run, TestClass.INPUT_REFLECTION.value, write)) == []
    assert asked == []
    # Not even with both keys: a tier is what the tactic is, not what the run may do.
    assert "changes something" in marker.allowed(
        _run(lambda m, u, h: _html("ok"), both_keys=True), write
    )  # noqa: E501
    # A cookie is read by GET: it is run there.
    cookie = places.of_cookies(f"{BASE}/", "theme=dark")[0]
    assert marker.allowed(run, cookie) == ""
    # A tactic for places beyond the query does not fit a query parameter.
    query = places.of_address(f"{BASE}/s?q=a")[0]
    assert "not a place of its kind" in marker.allowed(run, query)


# ── a value written back inside a title ──────────────────────────────────────


def _titled(escapes_the_closing_tag: bool):
    """A page that writes a cookie into its title as it was sent — but for a
    closing tag, which one of the two escapes."""

    def page(m, u, h):
        value = _cookie(h, "theme")
        if escapes_the_closing_tag:
            value = value.replace("</", "&lt;/")
        return _html(f"<html><head><title>Theme {value}</title></head><body>ok</body></html>")

    return page


def test_a_value_in_a_title_is_reported_where_its_closing_tag_comes_back() -> None:
    asked: list[str] = []
    page = _titled(escapes_the_closing_tag=False)
    run = _run(lambda m, u, h: (asked.append(_cookie(h, "theme")), page(m, u, h))[1])
    place = places.of_cookies(f"{BASE}/", "theme=dark")[0]
    found = list(tactics.run_family(run, TestClass.INPUT_REFLECTION.value, place))
    assert [f.cwe for f in found] == ["CWE-79"]
    # The marker, then once more with the tags that would leave the title.
    assert len(asked) == 2 and "</title>" in asked[1] and "</title>" not in asked[0]
    assert "<script" not in "".join(asked).lower()


def test_its_twin_that_keeps_the_closing_tag_out_is_no_finding() -> None:
    """ "<x>" inside a title is text. A page that does not let the closing tag
    through cannot be left there, and is not reported — VAmPI's error page,
    whose path segment cannot carry the tag's slash, is this case."""
    asked: list[str] = []
    page = _titled(escapes_the_closing_tag=True)
    run = _run(lambda m, u, h: (asked.append(_cookie(h, "theme")), page(m, u, h))[1])
    place = places.of_cookies(f"{BASE}/", "theme=dark")[0]
    assert list(tactics.run_family(run, TestClass.INPUT_REFLECTION.value, place)) == []
    assert len(asked) == 2


def test_a_value_in_the_pages_text_is_reported_without_a_second_request() -> None:
    asked: list[str] = []

    def page(m, u, h):
        asked.append(u)
        return _html(f"<html><body><p>Theme {_cookie(h, 'theme')}</p></body></html>")

    run = _run(page)
    place = places.of_cookies(f"{BASE}/", "theme=dark")[0]
    found = list(tactics.run_family(run, TestClass.INPUT_REFLECTION.value, place))
    assert [f.cwe for f in found] == ["CWE-79"] and len(asked) == 1


# ── a lead that confirms itself ──────────────────────────────────────────────

_MYSQL = "You have an error in your SQL syntax; check the manual near ''' at line 1"


def _cookie(headers: dict, name: str) -> str:
    for pair in headers.get("Cookie", "").split("; "):
        if pair.startswith(f"{name}="):
            return unquote(pair.split("=", 1)[1])
    return ""


def test_a_database_error_that_follows_the_number_of_quotes_is_established() -> None:
    def shop(m, u, h):
        # As a query built from the value does: an odd number of quotes breaks it.
        if _cookie(h, "currency").count("'") % 2:
            return _html(f"<html>{_MYSQL}</html>", 500)
        return _html("<html>prices</html>")

    run = _run(shop)
    place = places.of_cookies(f"{BASE}/shop", "currency=EUR")[0]
    found = list(tactics.run_family(run, TestClass.INPUT_REFLECTION.value, place))
    assert len(found) == 1
    f = found[0]
    assert f.title == "SQL injection: a quote in the cookie currency breaks the query"
    assert f.confidence is Confidence.HIGH and f.cwe == "CWE-89"
    assert "with two -> HTTP 200, no error" in f.evidence
    assert f.test_class == "input_reflection"
    # It names the request that showed it and the one it was compared with.
    assert [p.role for p in f.proof] == [exchanges.PROOF, exchanges.COMPARED]
    # And the run now knows which database it faces.
    assert run.known(tactics.DATABASE) == "MySQL"
    # The marker, the place as it is, one quote, two quotes: four requests.
    assert len(run.client.records) == 4


def test_an_error_that_comes_whatever_is_sent_stays_a_lead() -> None:
    def touchy(m, u, h):
        # Anything but the value it knows makes it complain: not the quote's doing.
        if _cookie(h, "currency") != "EUR":
            return _html(f"<html>{_MYSQL}</html>", 500)
        return _html("<html>prices</html>")

    run = _run(touchy)
    place = places.of_cookies(f"{BASE}/shop", "currency=EUR")[0]
    f = next(iter(tactics.run_family(run, TestClass.INPUT_REFLECTION.value, place)))
    assert f.confidence is Confidence.MEDIUM
    assert f.title == "The cookie currency causes a database error (possible SQL injection)"
    assert "did not settle it" in f.description


def test_a_page_that_shows_the_error_to_everyone_is_no_finding() -> None:
    run = _run(lambda m, u, h: _html(f"<html>{_MYSQL}</html>", 500))
    place = places.of_cookies(f"{BASE}/shop", "currency=EUR")[0]
    assert list(tactics.run_family(run, TestClass.INPUT_REFLECTION.value, place)) == []
    assert run.facts == []


# ── a redirect behind an allow-list ──────────────────────────────────────────


def _allow_listed(check):
    def site(m, u, h):
        to = _q(u, "to")
        if check(to):
            return 302, {"Location": to}, ""
        return _html("<html>406 Unrecognized target URL for redirect</html>", 406)

    return site


def _redirect_place() -> places.Place:
    return places.of_address(f"{BASE}/redirect?to=https://github.com/acme/shop")[0]


def test_an_allow_list_that_looks_anywhere_in_the_value_is_reported() -> None:
    run = _run(_allow_listed(lambda to: "https://github.com/acme/shop" in to))
    found = list(tactics.run_family(run, TestClass.OPEN_REDIRECT.value, _redirect_place()))
    assert len(found) == 1 and found[0].cwe == "CWE-601"
    assert found[0].title == "Open redirect behind an allow-list via parameter 'to'"
    assert "riftscope-oob.example/?https://github.com/acme/shop" in found[0].evidence
    assert found[0].proof and run.known(tactics.REDIRECTS) == "behind an allow-list"


def test_an_allow_list_that_compares_the_whole_address_is_not() -> None:
    run = _run(_allow_listed(lambda to: to == "https://github.com/acme/shop"))
    assert list(tactics.run_family(run, TestClass.OPEN_REDIRECT.value, _redirect_place())) == []
    assert len(run.client.records) == 2  # two spellings, and no more


def test_a_parameter_that_holds_no_address_of_another_site_is_not_asked() -> None:
    run = _run(lambda m, u, h: _html("ok"))
    for url in (f"{BASE}/go?to=/account", f"{BASE}/go?to=https://{HOST}/account", f"{BASE}/s?q=a"):
        place = places.of_address(url)[0]
        assert list(tactics.run_family(run, TestClass.OPEN_REDIRECT.value, place)) == []
    assert run.client.records == []


# ── query operators ──────────────────────────────────────────────────────────


def _documents(takes_operators: bool):
    reviews = {"1": "<li>good</li>", "2": "<li>fine</li><li>bad</li>"}

    def site(m, u, h):
        query = parse_qs(urlsplit(u).query, keep_blank_values=True)
        if "id" in query:
            return _html(f"<ul>{reviews.get(query['id'][0], '')}</ul>")
        if takes_operators and "id[$ne]" in query:
            return _html("<ul>" + "".join(reviews.values()) + "</ul>")  # everything
        if takes_operators and "id[$eq]" in query:
            return _html("<ul></ul>")
        return _html("<ul></ul>")  # an object where a value was expected: nothing

    return site


def test_a_parameter_that_follows_a_comparison_takes_query_operators() -> None:
    run = _run(_documents(takes_operators=True))
    place = places.of_address(f"{BASE}/reviews?id=1")[0]
    found = list(tactics.run_family(run, TestClass.INJECTION_PROBES.value, place))
    assert [f.cwe for f in found] == ["CWE-943"]
    assert found[0].title == "Parameter 'id' takes query operators (NoSQL injection)"
    assert [p.role for p in found[0].proof] == [exchanges.PROOF, exchanges.COMPARED]
    assert run.known(tactics.DATABASE) == "a document database"
    assert len(run.client.records) <= tactics.REGISTRY["nosql.operator"].requests_per_place


def test_a_parameter_that_ignores_the_comparison_does_not() -> None:
    run = _run(_documents(takes_operators=False))
    place = places.of_address(f"{BASE}/reviews?id=1")[0]
    assert list(tactics.run_family(run, TestClass.INJECTION_PROBES.value, place)) == []


def test_a_page_that_does_not_follow_the_value_is_asked_no_comparison() -> None:
    run = _run(lambda m, u, h: _html("<html>the same page whatever is asked</html>"))
    place = places.of_address(f"{BASE}/reviews?id=1")[0]
    assert list(tactics.run_family(run, TestClass.INJECTION_PROBES.value, place)) == []
    assert len(run.client.records) == 2  # the value, a value that cannot be there


# ── which places a check's tactics are tried at ──────────────────────────────


def test_the_places_chosen_for_a_check_are_those_its_tactics_fit() -> None:
    kept = places.Places()
    kept.extend(places.of_headers(f"{BASE}/"))
    kept.extend(places.of_cookies(f"{BASE}/", "theme=dark"))
    kept.extend(places.of_path(f"{BASE}/orders/17"))
    kept.extend(places.of_address(f"{BASE}/redirect?to=https://other.test/&empty="))
    client = _client(lambda m, u, h: _html("ok"))
    kinds = lambda family: [p.kind for p in place_probes.chosen(kept, client, family=family)]  # noqa: E731
    assert kinds("input_reflection") == ["path", "cookie", "header", "header", "header"]
    # The redirect's tactic is for query parameters that hold something.
    assert kinds("open_redirect") == ["query"]
    # A cookie called "theme" is where a file is tried first (scanning/ranking.py):
    # the order changes, and no place is left out.
    assert kinds("injection_probes") == ["cookie", "path", "header", "header", "header", "query"]
    assert kinds("security_headers") == []


@pytest.mark.parametrize(
    ("checks", "addresses", "expected"),
    [
        ({TestClass.SECURITY_HEADERS}, 5, 0),
        # One address: nine places beyond the query, five requests each (the
        # marker, and once more with closing tags where it came back inside a
        # title or a textarea; and where a database complained, the place as
        # it is, one quote, two quotes).
        ({TestClass.INPUT_REFLECTION}, 1, 9 * 5),
        # The injection probes: a template and two paths beyond the query;
        # and at two query parameters a query operator and — where one sets
        # the size of a page — the three requests that measure it.
        ({TestClass.INJECTION_PROBES}, 1, 9 * 3 + 2 * (5 + 3)),
        ({TestClass.OPEN_REDIRECT}, 1, 2 * 2),
    ],
)
def test_the_estimate_is_what_the_tactics_say_they_cost(checks, addresses, expected) -> None:
    assert place_probes.request_bound(checks, addresses) == expected
