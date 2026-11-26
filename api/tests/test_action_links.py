"""Links and forms that do something when a scan merely asks for them.

A scan that may not change anything asks with GET and takes GET for reading.
What is named for what it does — in more languages than English, and in the
words a target's own settings add — is left alone, and so is a form sent by
GET that would send somebody a mail each time it is asked.
"""

from __future__ import annotations

import pathlib
from datetime import timedelta

import pytest

from app.scanning import actions, checks
from app.scanning.actions import NOWHERE, action_word, sends_a_message
from app.scanning.checks import CheckContext
from app.scanning.crawl import MESSAGE_FORM
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.target_settings import TargetScanSettings
from app.scanning.transport import EgressDenied, ScopedHttpClient

from .test_crawl import BASE, HTML, _crawl, page
from .test_scan_checks import HOST, NOW

# ── Words ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("url", "word"),
    [
        ("/cart/add?item=5", "add"),
        ("/users/5/delete", "delete"),
        ("/orders/7/cancel", "cancel"),
        ("/mail/resend", "resend"),
        ("/account/lock", "lock"),
        ("/posts/3/like", "like"),
        ("/jobs/5/execute", "execute"),
        # Not English: an application's addresses are in its makers' language.
        ("/keranjang/tambah?id=5", "tambah"),
        ("/pengguna/5/hapus", "hapus"),
        ("/pesanan/7/batalkan", "batalkan"),
        ("/usuarios/5/eliminar", "eliminar"),
        ("/panier/supprimer?id=2", "supprimer"),
        ("/artikel/5/loeschen", "loeschen"),
        ("/item?hapus=1", "hapus"),
        ("/item?action=batalkan", "batalkan"),
    ],
)
def test_a_link_named_for_what_it_does_is_one(url: str, word: str) -> None:
    assert action_word(f"https://t.test{url}") == word


@pytest.mark.parametrize(
    "url",
    [
        "/address",  # not "add"
        # A page with a form on it is read; what it does, it does when posted.
        "/pay",
        "/transfer",
        "/invite",
        # The page a command is typed into: left alone, the tests for command
        # injection were never sent at the one page named for them (DVWA's).
        "/vulnerabilities/exec/",
        "/keranjang/bayar",
        "/docs/delete-account.html",  # a document is read
        "/add-ons",
        "/likes",  # a list
        "/item?sort=like",  # a value, of a parameter that names no action
        "/blocks/5",
        "/sender/3",
    ],
)
def test_a_page_whose_name_only_holds_such_a_word_is_not(url: str) -> None:
    assert action_word(f"https://t.test{url}") is None


def test_a_targets_own_words_count_beside_the_built_in_ones() -> None:
    assert action_word("https://t.test/artikel/5/verwijder") is None
    assert action_word("https://t.test/artikel/5/verwijder", {"verwijder"}) == "verwijder"
    assert action_word("https://t.test/cart/add", {"verwijder"}) == "add"  # beside, not instead

    settings = TargetScanSettings(action_words=["Verwijder", " opslaan ", "verwijder", ""])
    assert settings.action_words == ("verwijder", "opslaan")  # lower-cased, each once
    assert settings.client_options()["action_words"] == ("verwijder", "opslaan")
    assert TargetScanSettings().action_words == ()
    for bad in (["a b"], ["x"], ["dele-te"], ["é"], [7], ["w" * 41]):
        with pytest.raises(ValueError):
            TargetScanSettings(action_words=bad)
    with pytest.raises(ValueError):
        TargetScanSettings(action_words=[f"word{n}" for n in range(51)])


def _client(*, destructive: bool = False, **kw) -> ScopedHttpClient:
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            allowed_ports=frozenset({443, 80}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
            allow_destructive=destructive,
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=lambda m, u, t, h=None, b=None: (200, HTML, "<html>done</html>"),
        now=lambda: NOW,
        **kw,
    )


def test_the_scans_client_does_not_ask_for_a_link_the_target_named() -> None:
    url = f"{BASE}/artikel/5/verwijder"
    plain = _client()
    assert plain.would_skip(url) is None and plain.get(url).status == 200
    told = _client(**TargetScanSettings(action_words=["verwijder"]).client_options())
    assert told.would_skip(url) == "state-changing link (verwijder)"
    with pytest.raises(EgressDenied):
        told.get(url)
    assert told.sent == 0 and not told.records[-1].allowed
    # A scan with both keys is allowed to change things: it asks.
    both = _client(
        destructive=True, **TargetScanSettings(action_words=["verwijder"]).client_options()
    )
    assert both.get(url).status == 200


# ── Forms that send something to somebody ────────────────────────────────────


def test_a_form_that_takes_an_address_or_a_message_sends_one() -> None:
    assert sends_a_message([("q", "search"), ("lang", "select")]) is None
    assert sends_a_message([("page", "hidden"), ("sort", "text")]) is None
    assert sends_a_message([("address", "email")]) == "a field of type email ('address')"
    assert sends_a_message([("note", "textarea")]) == "a text of several lines ('note')"
    assert sends_a_message([("mobile", "tel")]) == "a field of type tel ('mobile')"
    # By its name, where its type says nothing.
    assert sends_a_message([("user_email", "text")]) == "a field named 'user_email'"
    assert sends_a_message([("q", "text"), ("message", "")]) == "a field named 'message'"
    assert sends_a_message([("to", "text")]) == "a field named 'to'"
    # A name that only holds such a word is not one.
    assert sends_a_message([("tomorrow", "text"), ("bodyweight", "number")]) is None


NEWSLETTER = {
    "": page(
        '<form action="/search" method="get"><input name="q"></form>'
        '<form action="/newsletter" method="get"><input type="email" name="address">'
        '<input type="submit" value="Sign up"></form>'
        '<form action="/contact" method="get"><input name="name">'
        '<textarea name="text"></textarea></form>'
        '<form action="/remind"><input name="email"></form>'
    ),
    "/search": page("<p>results</p>"),
    "/newsletter": page("<p>Thank you, a mail is on its way.</p>"),
    "/contact": page("<p>sent</p>"),
    "/remind": page("<p>sent</p>"),
}


def test_the_crawl_leaves_a_get_form_that_would_send_a_mail() -> None:
    crawler, client = _crawl(NEWSLETTER)
    assert list(crawler.pages) == ["/", "/search"]
    assert crawler.skipped == {MESSAGE_FORM: 3}
    asked = [r.url for r in client.records]
    assert not any(w in u for u in asked for w in ("newsletter", "contact", "remind"))
    # Their fields are not taken for parameters of anything either.
    assert not crawler.params_for("/newsletter") and list(crawler.params_for("/search")) == ["q"]


def test_such_a_forms_fields_are_not_probed_on_its_own_page() -> None:
    """A form that submits to the page it is on: its fields are that page's
    own parameters, and are probed some forty times each — unless it is one
    that sends something."""
    html = (
        '<form method="get"><input name="q"><input name="lang"></form>'
        '<form method="get" action="/"><input type="email" name="subscriber">'
        '<input name="source"></form>'
    )
    client = _client()
    client.sender = lambda m, u, t, h=None, b=None: (200, HTML, f"<html><body>{html}</body></html>")
    assert checks._page_params(client, f"{BASE}/", CheckContext()) == ["q", "lang"]


# ── What a field is filled with ──────────────────────────────────────────────


def test_a_field_is_never_filled_with_somebody_elses_host() -> None:
    """A form that mails or fetches what it is handed was handed example.com:
    a real host, and not the target's."""
    from app.scanning import api_attacks, attacks, input_tests

    assert NOWHERE.endswith(".invalid")
    assert attacks._FILLERS["email"] == f"riftscope@{NOWHERE}"
    assert attacks._FILLERS["url"] == f"http://{NOWHERE}/"
    for module in (attacks, api_attacks, input_tests, actions):
        source = pathlib.Path(module.__file__).read_text(encoding="utf-8")
        assert "@example.com" not in source and "//example.com" not in source, module.__name__
