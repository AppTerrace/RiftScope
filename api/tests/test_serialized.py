"""Serialized objects a page hands its visitors (app/scanning/serialized.py):
recognised by how they begin — and, for a ViewState, by how it ends — filed
as a lead that names the place and the format, and never tested by sending
anything."""

from __future__ import annotations

import base64
import gzip
import pickle

from app.enums import Confidence, Severity, TestClass
from app.scanning import serialized
from app.scanning.checks import CheckContext, run_check

from .test_scan_checks import HOST, _client

BASE = f"https://{HOST}"

JAVA = base64.b64encode(b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap\x05\x07").decode()
PICKLED = base64.b64encode(pickle.dumps({"cart": [1, 2, 3], "user": "ada"})).decode()
PHP = 'O:8:"stdClass":1:{s:4:"name";s:3:"ada";}'


def _viewstate(*, mac: int = 0, body: bytes | None = None) -> str:
    """A ViewState as ASP.NET writes one: a pair of a string and a list of
    two values — and ``mac`` bytes after it."""
    held = body or (b"\xff\x01\x0f\x05\x05hello\x16\x02\x02\x2a\x67")
    return base64.b64encode(held + b"\x5a" * mac).decode()


def test_each_format_is_known_by_its_own_beginning() -> None:
    known = serialized.recognise
    assert known("session", JAVA) == serialized.JAVA
    assert JAVA.startswith("rO0AB")
    assert known("s", "aced0005737200116a6176612e7574696c") == serialized.JAVA
    # …also where it was zipped first, as many applications do.
    zipped = base64.b64encode(gzip.compress(b"\xac\xed\x00\x05sr\x00\x04Cart")).decode()
    assert known("state", zipped) == serialized.JAVA
    assert known("prefs", PHP) == serialized.PHP_OBJECT
    assert known("prefs", base64.b64encode(PHP.encode()).decode()) == serialized.PHP_OBJECT
    assert known("cart", 'a:2:{i:0;s:3:"tea";i:1;s:3:"pot";}') == serialized.PHP_VALUE
    assert known("cart", PICKLED) == serialized.PICKLE
    assert known("cart", pickle.dumps([1, 2], protocol=0).decode()) == serialized.PICKLE
    # As a cookie carries it: percent-encoded, in quotes.
    assert known("prefs", "%22" + PHP.replace('"', "%22") + "%22") == serialized.PHP_OBJECT


def test_what_only_looks_like_one_is_not_reported() -> None:
    known = serialized.recognise
    for value in (
        "",
        "dark",
        "a:b:c",  # not an array of PHP's
        "O:rings",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",  # a token
        base64.b64encode(b"just some text that is long enough").decode(),
        base64.b64encode(b"\x80\x04 not a pickle").decode(),
        "5f4dcc3b5aa765d61d8327deb882cf99",  # a hash
        "rO0",  # too short to be anything
        base64.b64encode(gzip.compress(b"plain text, zipped")).decode(),
    ):
        assert known("session", value) == "", value


def test_a_viewstate_is_read_to_its_end_and_what_follows_is_its_mac() -> None:
    trailer = serialized.viewstate_trailer
    assert trailer(_viewstate()) == 0
    assert trailer(_viewstate(mac=20)) == 20  # HMAC-SHA1
    assert trailer(_viewstate(mac=32)) == 32  # HMAC-SHA256
    # Not judged: encrypted (no header), cut short, a trailer of no known
    # length, a token the format does not have.
    assert trailer(base64.b64encode(b"\x8a\x13\x77" * 40).decode()) is None
    assert trailer(_viewstate()[:-8]) is None
    assert trailer(_viewstate(mac=7)) is None
    assert trailer(_viewstate(body=b"\xff\x01\x99\x01\x02")) is None
    assert serialized.recognise("__VIEWSTATE", _viewstate()) == serialized.VIEWSTATE
    assert serialized.recognise("__VIEWSTATE", _viewstate(mac=20)) == ""
    assert serialized.recognise("__VIEWSTATE", _viewstate(mac=32)) == ""
    # The larger shapes of the format are read too: an array of strings, a
    # table, a typed array, a number in several bytes.
    larger = (
        b"\xff\x01\x10"  # three values
        b"\x15\x02\x01a\x01b"  # two strings
        b"\x17\x01\x05\x01k\x02\x80\x01"  # a table of one entry: "k" -> 128
        b"\x14\x29\x06System\x01\x66"  # a typed array of one zero
    )
    assert trailer(_viewstate(body=larger)) == 0
    assert trailer(_viewstate(body=larger, mac=32)) == 32


def _page(cookie: str = "", body: str = "<html><body>ok</body></html>"):
    def handler(method: str, url: str, headers: dict):
        sent = {"Content-Type": "text/html; charset=utf-8"}
        if cookie:
            sent["Set-Cookie"] = cookie
        return 200, sent, body

    return handler


def _leads(handler, url: str = f"{BASE}/account", ctx: CheckContext | None = None):
    found = run_check(TestClass.PAGE_CONTENT, _client(handler), url, ctx)
    return [f for f in found if f.cwe == "CWE-502"], found


def test_a_cookie_a_hidden_field_and_a_parameter_are_each_a_lead() -> None:
    body = f"""<html><body>
      <form action="/save" method="post">
        <input type="hidden" name="__VIEWSTATE" value="{_viewstate()}">
        <input type="hidden" name="csrf_token" value="a81f">
        <input type="text" name="note" value="hello">
      </form>
      <a href="/cart?restore={PICKLED}">Restore the cart</a>
    </body></html>"""
    handler = _page(f"prefs={JAVA}; Path=/; HttpOnly\nsid=4f1c9a; Path=/", body)
    leads, _all = _leads(handler)
    assert sorted((f.param, f.title) for f in leads) == [
        ("__VIEWSTATE (hidden field)", "The hidden field '__VIEWSTATE' holds an ASP.NET "
         "ViewState without a MAC"),
        ("prefs (cookie)", "The cookie 'prefs' holds a Java serialized object"),
        ("restore (parameter)", "The parameter 'restore' holds a Python pickle"),
    ]  # fmt: skip
    for f in leads:
        # A lead: the engine is not sure, and says so.
        assert (f.severity, f.confidence) == (Severity.MEDIUM, Confidence.MEDIUM)
        assert "This is a lead" in f.description and f.endpoint == "/account"
        assert f.remediation and f.test_class == TestClass.PAGE_CONTENT.value
        # The place and the format — never the value.
        assert JAVA not in f.evidence and PICKLED not in f.evidence


def test_nothing_is_sent_to_recognise_one() -> None:
    asked: list[tuple[str, str]] = []
    page = _page(f"prefs={JAVA}")

    def handler(method: str, url: str, headers: dict):
        asked.append((method, url))
        return page(method, url, headers)

    leads, _all = _leads(handler)
    assert len(leads) == 1
    # The page, read once as every check reads it: nothing with the value in it.
    assert asked == [("GET", f"{BASE}/account")]


def test_a_page_that_hands_out_plain_values_and_a_signed_viewstate_has_no_lead() -> None:
    body = f"""<html><body><form action="/save" method="post">
      <input type="hidden" name="__VIEWSTATE" value="{_viewstate(mac=32)}">
      <input type="hidden" name="step" value="2">
    </form><a href="/cart?restore=last">Restore</a></body></html>"""
    leads, _all = _leads(_page("theme=dark; Path=/\nsid=4f1c9a8b22d04e7b", body))
    assert leads == []


def test_a_value_every_page_carries_is_reported_once_a_run() -> None:
    ctx = CheckContext()
    handler = _page(f"prefs={JAVA}")
    first, _ = _leads(handler, f"{BASE}/", ctx)
    second, _ = _leads(handler, f"{BASE}/orders", ctx)
    assert len(first) == 1 and second == []
