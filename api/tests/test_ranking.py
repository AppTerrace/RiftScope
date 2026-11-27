"""Which place first (app/scanning/ranking.py): what a name and a value
suggest, and where a marker changed nothing.

For each place put first, the neighbouring place that is not — and no place
is ever left out for what it is called."""

from __future__ import annotations

from types import SimpleNamespace

from app.enums import DestructiveClass, TestClass
from app.scanning import place_probes, places, ranking, wordlists

from .test_scan_checks import HOST, _client

BASE = f"https://{HOST}"
REDIRECT = TestClass.OPEN_REDIRECT.value
PROBES = TestClass.INJECTION_PROBES.value
SQL = DestructiveClass.ACTIVE_SQL_INJECTION.value
COMMAND = DestructiveClass.COMMAND_INJECTION.value


def test_a_name_is_read_as_its_words() -> None:
    assert ranking.words("returnUrl") == ("return", "url")
    assert ranking.words("return_url") == ("return", "url")
    assert ranking.words("RETURN-URL") == ("return", "url")
    assert ranking.words("user.address.zipCode") == ("zip", "code")
    assert ranking.words("orderID") == ("order", "id")
    assert ranking.words("") == ()
    # A name of megabytes is read to its bound and no further.
    assert len(ranking.words("a" * 5_000_000)) == 1


def test_what_a_name_suggests_and_what_it_does_not() -> None:
    hints = ranking.Hints.of(wordlists.DEFAULTS)
    # A redirect is tried where a name says where a visitor goes next…
    assert hints.suggests(REDIRECT, "returnUrl")
    assert hints.suggests(REDIRECT, "next")
    # …not at a name that only holds one of those letters runs.
    assert not hints.suggests(REDIRECT, "nextel")
    assert not hints.suggests(REDIRECT, "colour")
    # A file or a template name for the probes that climb out of a directory.
    assert hints.suggests(PROBES, "template")
    assert hints.suggests(PROBES, "downloadFile")
    assert not hints.suggests(PROBES, "quantity")
    # An identifier or a search for the SQL class, however it is spelled.
    for name in ("id", "userId", "order_id", "productid", "q", "sortBy"):
        assert hints.suggests(SQL, name), name
    assert not hints.suggests(SQL, "comment")
    # A host or a command for the command class.
    assert hints.suggests(COMMAND, "pingHost")
    assert not hints.suggests(COMMAND, "colour")
    # A family nothing is known of: no name suggests it.
    assert not hints.suggests("security_headers", "url")


def test_a_value_suggests_where_a_name_says_nothing() -> None:
    hints = ranking.DEFAULT
    # A path's segment has no name: what was seen there speaks.
    assert hints.suggests(SQL, "2", "a whole number")
    assert hints.suggests(PROBES, "3", "a path or a file name")
    assert hints.suggests(REDIRECT, "x", "an address")
    assert not hints.suggests(SQL, "2", "a word")
    # A segment's "name" is its position, and says nothing by itself.
    assert not hints.suggests(SQL, "id", "a word", kind="path")
    # A request header is the engine's own choice, the same for every target.
    assert hints.suggests(SQL, "user", kind="cookie")
    assert not hints.suggests(SQL, "User-Agent", kind="header")
    assert not hints.suggests(REDIRECT, "Referer", "an address", kind="header")


def test_an_administrators_redirect_parameter_counts() -> None:
    assert not ranking.DEFAULT.suggests(REDIRECT, "landing")
    lists = wordlists.Wordlists(redirect_params=("landing",))
    assert ranking.Hints.of(lists).suggests(REDIRECT, "landing")


def test_the_order_keeps_every_place_and_what_came_first_among_equals() -> None:
    shapes = [
        {"name": "colour", "holds": "a word"},
        {"name": "size", "holds": "a word"},
        {"name": "itemId", "holds": "a whole number"},
        {"name": "q", "holds": "a word"},
    ]
    got = ranking.ordered(SQL, shapes)
    assert [s["name"] for s in got] == ["itemId", "q", "colour", "size"]
    # What a marker changed nothing at goes last, whatever it is called.
    got = ranking.ordered(SQL, shapes, inert=lambda s: s["name"] == "itemId")
    assert [s["name"] for s in got] == ["q", "colour", "size", "itemId"]
    assert len(got) == len(shapes)
    # A family with no hints: the order as it came.
    assert ranking.ordered("security_headers", shapes) == shapes


def _answer(status: int, text: str) -> SimpleNamespace:
    return SimpleNamespace(status=status, text=text)


def test_a_place_is_inert_only_where_that_is_sure() -> None:
    page = _answer(200, "<html><body><h1>Shop</h1><p>Welcome</p></body></html>")
    # The marker was sent and the page is the page.
    assert ranking.is_inert(page, _answer(200, page.text), "rsreflab12cd'\"<", "")
    # The page wrote the marker back: it does something with the value.
    echoed = page.text.replace("Welcome", "Welcome rsreflab12cd")
    assert not ranking.is_inert(page, _answer(200, echoed), "rsreflab12cd", "")
    escaped = page.text.replace("Welcome", "Welcome rsreflab12cd&#x27;&quot;&lt;")
    assert not ranking.is_inert(page, _answer(200, escaped), "rsreflab12cd'\"<", "")
    # Another status, another page, or nothing to compare with: not inert.
    assert not ranking.is_inert(page, _answer(500, page.text), "m", "")
    assert not ranking.is_inert(page, _answer(200, "<html><body>Error</body></html>"), "m", "")
    assert not ranking.is_inert(None, _answer(200, page.text), "m", "")
    assert not ranking.is_inert(page, None, "m", "")


def test_the_bound_cuts_what_a_tester_would_try_last() -> None:
    """Forty-one cookies and room for two: the one whose name suggests the
    family is among those kept, where it was found last."""
    client = _client(lambda m, u, h: (200, {"Content-Type": "text/html"}, "ok"))
    kept = places.Places()
    for i in range(6):
        kept.extend(places.of_cookies(f"{BASE}/shop", f"pref{i}=blue"))
    kept.extend(places.of_cookies(f"{BASE}/shop", "theme_file=dark.css"))
    by_order = place_probes.chosen(kept, client, most=2)
    assert [p.name for p in by_order] == ["pref0", "pref1"]
    ranked = place_probes.chosen(kept, client, most=2, family=PROBES)
    assert [p.name for p in ranked] == ["theme_file", "pref0"]
    # With room for all, all are asked: the order leaves nothing out.
    everything = place_probes.chosen(kept, client, family=PROBES)
    assert {p.name for p in everything} == {p.name for p in kept}
