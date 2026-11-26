"""When a filter answers instead of the application (app/scanning/filters.py):
a block is recognised, and — only where a project's Rules of Engagement put
filters in scope — the same value is tried in a few other spellings."""

from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from app.enums import DestructiveClass
from app.scanning import attacks, filters

from .test_scan_checks import HOST, _client

BASE = f"https://{HOST}"
SQL = DestructiveClass.ACTIVE_SQL_INJECTION
_ERROR = "You have an error in your SQL syntax; check the manual near ''\"(' at line 1"
PAGE = "<html><ul><li>red shoes</li><li>blue shoes</li></ul><p>2 results</p></html>"
NOTHING = "<html><ul></ul><p>No results</p></html>"


def _q(url: str) -> str:
    return parse_qs(urlsplit(url).query, keep_blank_values=True).get("q", [""])[0]


def _behind_a_filter(refuses):
    """An injectable search behind a filter that refuses what ``refuses``
    matches, as written. The application itself takes its keywords in any
    case and any white space for a space."""

    def site(m, u, h):
        q = _q(u)
        if refuses(q):
            return (
                403,
                {"Content-Type": "text/html"},
                "<html>Request blocked by security policy</html>",
            )
        if not q.startswith("shoes"):
            return 200, {"Content-Type": "text/html"}, NOTHING
        rest = re.sub(r"\s+", " ", q[len("shoes") :])
        if not rest:
            return 200, {"Content-Type": "text/html"}, PAGE
        if "'\"(" in rest:
            return 500, {"Content-Type": "text/html"}, f"<html>{_ERROR}</html>"
        if m_ := re.fullmatch(r"' and '(\d+)' like '(\d+)", rest, re.I):
            same = m_.group(1) == m_.group(2)
            return 200, {"Content-Type": "text/html"}, PAGE if same else NOTHING
        return 200, {"Content-Type": "text/html"}, NOTHING

    return site


# A pattern as such filters are written: a quote, or the words in one case.
_QUOTE_AND_KEYWORDS = lambda q: bool(re.search(r"' AND |'\"\(", q))  # noqa: E731


def _attack(site, *, in_scope: bool):
    client = _client(site)
    client.ctx = replace(client.ctx, allow_destructive=True)
    attacks.state_of(client).filters_in_scope = in_scope
    point = attacks.Point("GET", f"{BASE}/search", (("q", "shoes"),), "q")
    return attacks._sql_point(client, point), client


# ── recognising a block ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("status", "body", "usual", "is_block"),
    [
        (403, "<html>Forbidden</html>", 200, True),
        (406, "Not Acceptable", 200, True),
        (400, "Your request was blocked by the Web Application Firewall", 200, True),
        (500, "<html>Internal Server Error</html>", 200, False),  # the application's own
        (404, "<html>Not found</html>", 200, False),
        (403, "<html>Forbidden</html>", 403, False),  # refused to everyone: no filter of values
        (200, "<html>ok</html>", 200, False),
    ],
)
def test_what_counts_as_a_filters_refusal(status, body, usual, is_block) -> None:
    from types import SimpleNamespace

    assert filters.blocked(SimpleNamespace(status=status, text=body), usual) is is_block
    assert filters.blocked(None, 200) is False


def test_every_spelling_is_the_same_statement_written_another_way() -> None:
    tail = "' AND '7' LIKE '7"
    for name, respell in filters.SPELLINGS:
        written = unquote(respell(tail))
        assert re.sub(r"\s+", " ", written).lower() == tail.lower(), name
    assert len(filters.SPELLINGS) <= filters.MAX_SPELLINGS


# ── out of scope: noted, and nothing else is tried ───────────────────────────


def test_without_the_projects_word_a_block_is_noted_and_no_spelling_is_tried() -> None:
    finding, client = _attack(_behind_a_filter(_QUOTE_AND_KEYWORDS), in_scope=False)
    assert finding is None
    [note] = attacks.state_of(client).notes[SQL.value]
    assert "a filter in front of the application refused the value" in note
    assert "the place was not tested" in note and "filters in scope" in note
    # The page twice, and the quote: nothing after the block.
    assert len(client.records) == 3
    assert attacks.filter_findings(client) == []


# ── in scope: the ladder ─────────────────────────────────────────────────────


def test_in_scope_the_value_is_written_another_way_and_the_finding_says_which() -> None:
    # A filter that lets the quote through and refuses the condition: seen
    # at the first condition, and passed the same way.
    finding, client = _attack(_behind_a_filter(lambda q: "' AND " in q), in_scope=True)
    assert finding is not None and finding.title == "SQL injection in parameter 'q'"
    assert "sent with its keywords in mixed case" in finding.evidence
    assert len(client.records) <= attacks.SQL_REQUESTS_PER_POINT
    # Out of scope, the same target is a lead: the quote was served, and
    # what refused the conditions is not asked.
    lead, _ = _attack(_behind_a_filter(lambda q: "' AND " in q), in_scope=False)
    assert lead is not None and "possible SQL injection" in lead.title

    finding, client = _attack(_behind_a_filter(_QUOTE_AND_KEYWORDS), in_scope=True)
    assert finding is not None and finding.title == "SQL injection in parameter 'q'"
    assert "sent with its keywords in mixed case" in finding.evidence
    assert "a filter refused the value as written" in finding.evidence
    # That the filter can be passed is a finding of its own, once.
    [passed] = attacks.filter_findings(client)
    assert passed.title == "A filter in front of the application can be passed"
    assert passed.cwe == "CWE-693" and passed.endpoint == "/search" and passed.param == "q"
    assert "HTTP 403 (refused)" in passed.evidence
    assert attacks.filter_findings(client) == []
    assert len(client.records) <= attacks.SQL_REQUESTS_PER_POINT


def test_a_filter_that_refuses_every_spelling_ends_the_questions_and_says_so() -> None:
    strict = lambda q: bool(re.search(r"(?i)'\s*and\s|'\"\(|%27", q))  # noqa: E731
    finding, client = _attack(_behind_a_filter(strict), in_scope=True)
    assert finding is None
    [note] = attacks.state_of(client).notes[SQL.value]
    assert f"in every one of {len(filters.SPELLINGS)} spellings" in note
    assert attacks.filter_findings(client) == []
    # The page twice, the quote, the control, six spellings: and no more.
    assert len(client.records) == 2 + 1 + 1 + len(filters.SPELLINGS)


def test_a_filter_that_refuses_the_request_whatever_it_holds_is_not_climbed() -> None:
    """Refused with harmless letters too: it is not the value's content, and
    no spelling changes that."""
    finding, client = _attack(_behind_a_filter(lambda q: q != "shoes"), in_scope=True)
    assert finding is None
    [note] = attacks.state_of(client).notes[SQL.value]
    assert "whatever it held" in note
    assert len(client.records) == 2 + 1 + 1  # the control was the last request


def test_the_scan_stays_who_it_is_whatever_the_spelling() -> None:
    seen: list[dict] = []
    inner = _behind_a_filter(_QUOTE_AND_KEYWORDS)

    def site(m, u, h):
        seen.append(dict(h))
        return inner(m, u, h)

    client = _client(site)
    client.ctx = replace(client.ctx, allow_destructive=True)
    client.user_agent = "RiftScope-test/1.0"
    attacks.state_of(client).filters_in_scope = True
    point = attacks.Point("GET", f"{BASE}/search", (("q", "shoes"),), "q")
    assert attacks._sql_point(client, point) is not None
    # No header is added, removed or changed between the spellings.
    assert len({tuple(sorted(h.items())) for h in seen}) == 1
