"""The input inventory (app/scanning/inputs.py): what a crawl records of the
controls a site asks a visitor to fill in — from the HTML of its pages, and
from what a browser shows once their scripts have run."""

import http.server
import json
import os
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from app.config import get_settings
from app.scanning import inputs, markup, render
from app.scanning.crawl import Crawler
from app.scanning.policy import EgressContext
from app.scanning.transport import RateLimiter, ScopedHttpClient, ScopedResponse

ORIGIN = "https://shop.example.test"

_SIGNUP = """<html><body>
<form action="/signup" method="post">
  <label for="em">Email address</label>
  <input id="em" name="email" type="email" required maxlength="64">
  <label>Age <input name="age" type="number" min="18" max="120"></label>
  <input type="hidden" name="csrf" value="s3cr3t-token">
  <select name="plan"><option value="free">Free</option><option value="pro">Pro</option></select>
  <textarea name="bio" minlength="10" maxlength="500" placeholder="About you"></textarea>
  <input name="zip" pattern="[0-9]{5}" aria-label="Postal code">
  <button type="submit">Go</button><input type="submit" value="Send">
</form>
<form action="https://payments.example.org/pay" method="post"><input name="card"></form>
<input id="q" placeholder="Search the shop">
</body></html>"""


def test_the_parser_reads_what_a_page_asks_of_each_control() -> None:
    doc = markup.parse(_SIGNUP)
    form = doc.forms[0]
    by_name = {c.name: c for c in form.controls}
    # Buttons are pressed, not filled in: they are not controls.
    assert list(by_name) == ["email", "age", "csrf", "plan", "bio", "zip"]
    email = by_name["email"]
    assert (email.kind, email.label, email.required, email.maxlength) == (
        "email",
        "Email address",
        True,
        64,
    )
    assert (by_name["age"].label, by_name["age"].min, by_name["age"].max) == ("Age", "18", "120")
    assert by_name["plan"].options == ["free", "pro"]
    assert (by_name["bio"].minlength, by_name["bio"].placeholder) == (10, "About you")
    assert (by_name["zip"].pattern, by_name["zip"].label) == ("[0-9]{5}", "Postal code")
    # What the destructive classes read is as it was.
    assert form.fields == ["email", "age", "csrf", "plan", "bio", "zip"]
    assert ("plan", "select", "free") in form.inputs
    # A control outside every form is kept too: a script sends what is typed.
    assert [(c.id, c.placeholder) for c in doc.loose] == [("q", "Search the shop")]


def test_what_a_page_has_in_a_control_is_read_as_a_browser_would_send_it() -> None:
    form = markup.parse(
        """<html><body><form method="post" action="/settings">
        <input name="site" value="  The  Shop  ">
        <input type="checkbox" name="maintenance" value="1">
        <input type="checkbox" name="signups" checked>
        <input type="radio" name="theme" value="light">
        <input type="radio" name="theme" value="dark" checked>
        <select name="currency"><option value="USD">US dollar</option>
          <option value="IDR" selected>Rupiah</option></select>
        <select name="first"><option> Plain   text </option><option value="2">Two</option></select>
        <select name="none"><option value="" disabled selected>Choose</option>
          <option value="2">Two</option></select>
        <select name="tags" multiple><option value="a" selected>a</option>
          <option value="b">b</option><option selected>c</option></select>
        <textarea name="notes">
Line one &lt;b&gt; &amp; <i>two</i> <input name="ghost">
three</textarea>
        <input name="after" value="x">
        </form></body></html>"""
    ).forms[0]
    by = {c.name + (f"={c.value}" if c.kind == "radio" else ""): c for c in form.controls}
    assert by["site"].value == "  The  Shop  "  # as written, spaces and all
    assert (by["maintenance"].checked, by["maintenance"].value) == (False, "1")
    assert (by["signups"].checked, by["signups"].value) == (True, "")
    assert by["theme=dark"].checked and not by["theme=light"].checked
    assert by["currency"].value == "IDR"  # the one the page marks, not the list's first
    assert by["first"].value == "Plain text"  # the first, sent as its text
    assert by["none"].value == ""  # a browser sends nothing for a disabled option
    assert by["tags"].multiple and by["tags"].selected == ["a", "c"]
    # What is in a text area is text, markup and all — without the line break
    # that follows its start tag — and no control of its form.
    assert by["notes"].value == 'Line one <b> & <i>two</i> <input name="ghost">\nthree'
    assert "ghost" not in by and "after" in by and form.closed


def test_markup_in_a_text_area_is_text_whatever_the_parser_makes_of_it() -> None:
    """An older html.parser hands the tags inside a text area over as tags."""
    reader = markup._Reader()
    reader.handle_starttag("form", [("action", "/x")])
    reader.handle_starttag("textarea", [("name", "notes")])
    reader.handle_data("a ")
    reader.handle_starttag("input", [("name", "ghost")])
    reader.handle_data(" b")
    reader.handle_endtag("b")
    reader.handle_comment(" c ")
    reader.handle_endtag("textarea")
    reader.handle_endtag("form")
    reader.finish()
    form = reader.doc.forms[0]
    assert [c.name for c in form.controls] == ["notes"]
    assert form.controls[0].value == "a <input> b</b><!-- c -->"


def test_a_page_that_was_not_read_whole_says_so() -> None:
    whole = markup.parse("<html><body><form action='/a'><input name='x'></form></body></html>")
    assert whole.ended and not whole.cut and whole.forms[0].closed
    # Cut off inside a form: its end tag never came, nor the page's.
    cut = markup.parse("<html><body><form action='/a'><input name='x'><input name='y' val")
    assert not cut.ended and not cut.forms[0].closed
    # …or inside a text area or a list, whose content is then not known whole.
    assert markup.parse("<form action='/a'><textarea name='t'>some text").cut
    assert markup.parse("<form action='/a'><select name='s'><option>one").cut
    # More controls than are kept: the form they ran out in is not known in
    # full — one that was read whole before it is.
    many = "".join(f"<input name='f{n}'>" for n in range(markup.MAX_CONTROLS))
    long = markup.parse(
        f"<form action='/a'>{many}</form><form action='/b'><input name='late'></form>"
    )
    assert long.cut and [f.cut for f in long.forms] == [False, True]


def test_what_a_page_has_in_its_fields_does_not_go_into_the_inventory() -> None:
    inv = inputs.Inventory("https://shop.example.test/")
    page = (
        "<form action='/p' method='post'><input name='email' value='someone@example.org'>"
        "<textarea name='bio'>private words</textarea></form>"
    )
    inv.add_document("https://shop.example.test/p", markup.parse(page))
    stored = json.dumps(inv.as_document())
    assert '"email"' in stored
    assert "someone@example.org" not in stored and "private words" not in stored


def test_the_inventory_says_how_each_input_can_be_sent() -> None:
    inv = inputs.Inventory(ORIGIN + "/")
    inv.add_document(ORIGIN + "/signup", markup.parse(_SIGNUP))
    by_name = {e.name or e.placeholder: e for e in inv.entries}
    email = by_name["email"]
    assert (email.form_method, email.form_action, email.submit) == (
        "POST",
        ORIGIN + "/signup",
        inputs.SUBMIT_HTTP,
    )
    assert by_name["card"].submit == inputs.SUBMIT_ELSEWHERE  # another site: out of scope
    assert by_name["Search the shop"].submit == inputs.SUBMIT_SCRIPT  # no form, no name
    assert by_name["csrf"].visible is False
    # No value a page pre-fills is kept: a hidden field's token least of all.
    assert "s3cr3t-token" not in repr(inv.as_list())


def test_one_form_on_many_pages_is_one_input() -> None:
    search = '<form action="/search"><input name="q" type="search"></form>'
    inv = inputs.Inventory(ORIGIN + "/")
    for path in ("/", "/a", "/b", "/a"):
        inv.add_document(ORIGIN + path, markup.parse(search))
    (entry,) = inv.entries
    assert (entry.page, entry.pages, entry.form_method) == (ORIGIN + "/", 3, "GET")
    # The key does not depend on the page: the next scan finds the same input.
    again = inputs.Inventory(ORIGIN + "/")
    again.add_document(ORIGIN + "/b", markup.parse(search))
    assert again.entries[0].key == entry.key


def test_the_inventory_is_bounded_and_says_so() -> None:
    page = "".join(f'<form action="/f{i}"><input name="v"></form>' for i in range(12))
    inv = inputs.Inventory(ORIGIN + "/", limit=5)
    inv.add_document(ORIGIN + "/", markup.parse(page))
    assert len(inv.entries) == 5 and inv.truncated


def test_what_a_browser_shows_is_checked_before_it_is_kept() -> None:
    inv = inputs.Inventory(ORIGIN + "/")
    inv.add_rendered(
        ORIGIN + "/app",
        [
            "not a control",
            {"tag": "script", "name": "x"},
            {
                "tag": "input",
                "kind": "email",
                "name": "contact",
                "label": "  Your   email ",
                "required": "yes",  # not a boolean: not taken for one
                "maxlength": -1,
                "minlength": True,
                "options": "free",
                "visible": True,
                "form": {"method": "delete", "action": "/contact", "has_action": True},
            },
            {"tag": "input", "kind": "text", "name": "", "id": "q", "form": None},
            {
                "tag": "input",
                "name": "note",
                "form": {"method": "POST", "action": ORIGIN + "/app", "has_action": False},
            },
        ],
    )
    contact, loose, scripted = inv.entries
    assert (contact.label, contact.required, contact.maxlength, contact.minlength) == (
        "Your email",
        False,
        None,
        None,
    )
    assert (contact.form_method, contact.submit, contact.source) == ("GET", "http", "browser")
    assert loose.submit == inputs.SUBMIT_SCRIPT
    # Only the browser showed this form, and it names no address: its script
    # sends it, as far as anyone can tell from outside.
    assert scripted.submit == inputs.SUBMIT_SCRIPT


def test_the_html_and_the_browser_make_one_entry_between_them() -> None:
    inv = inputs.Inventory(ORIGIN + "/")
    inv.add_document(ORIGIN + "/", markup.parse('<form action="/s"><input name="q"></form>'))
    inv.add_rendered(
        ORIGIN + "/",
        [
            {
                "tag": "input",
                "kind": "text",
                "name": "q",
                "label": "Search",
                "visible": True,
                "form": {"method": "GET", "action": ORIGIN + "/s", "has_action": True},
            }
        ],
    )
    (entry,) = inv.entries
    assert (entry.source, entry.label, entry.visible) == ("html+browser", "Search", True)


def test_a_stored_inventory_reads_back_and_a_damaged_one_does_not_break() -> None:
    inv = inputs.Inventory(ORIGIN + "/")
    inv.add_document(ORIGIN + "/signup", markup.parse(_SIGNUP))
    document = inv.as_document()
    assert document["truncated"] is False and len(document["entries"]) == len(inv.entries)
    assert inv.counts() == {"found": 8, "http": 6, "script": 1, "elsewhere": 1}
    # Stored on the scan by itself; read back entry by entry.
    damaged = [{"key": 5}, "junk", {"key": "k", "x": 1}, {"key": "k", "tag": "input"}]
    scan = SimpleNamespace(inputs={**document, "entries": [*document["entries"], *damaged]})
    back = inputs.stored(scan)
    assert [e.key for e in back] == [e.key for e in inv.entries]
    assert back[0] == inv.entries[0]
    assert inputs.truncated(scan) is False
    # What is read back is of the types the engine works with, whatever was stored.
    odd = dict(document["entries"][0], maxlength="64", options="free", required="yes", pages=-3)
    (entry,) = inputs.stored(SimpleNamespace(inputs={"entries": [odd]}))
    assert (entry.maxlength, entry.options, entry.required, entry.pages) == (None, [], False, 1)
    # A scan made while the inventory still travelled with the crawl's coverage.
    earlier = SimpleNamespace(
        inputs=None, engines={"crawl": {"inputs": document["entries"], "inputs_truncated": True}}
    )
    assert [e.key for e in inputs.stored(earlier)] == [e.key for e in inv.entries]
    assert inputs.truncated(earlier) is True
    # …and one with none, or with only its counts there.
    assert inputs.stored(SimpleNamespace(inputs=None, engines={})) == []
    assert (
        inputs.stored(SimpleNamespace(inputs=None, engines={"crawl": {"inputs": {"found": 3}}}))
        == []
    )


def test_a_control_outside_any_form_is_one_input_on_every_page() -> None:
    header = '<input id="site-search" placeholder="Search"><input placeholder="no name, no id">'
    inv = inputs.Inventory(ORIGIN + "/")
    for path in ("/", "/a", "/b"):
        inv.add_document(ORIGIN + path, markup.parse(header))
    named = [e for e in inv.entries if e.id == "site-search"]
    # The search box of the site's header: one input, seen on three pages.
    assert len(named) == 1 and named[0].pages == 3
    # A control with neither a name nor an id can only be told apart by its page.
    assert len([e for e in inv.entries if not e.id]) == 3
    # Two nameless controls of one form are two inputs.
    two = inputs.Inventory(ORIGIN + "/")
    two.add_document(
        ORIGIN + "/", markup.parse('<form action="/f"><input id="a"><input id="b"></form>')
    )
    assert len(two.entries) == 2


def test_what_the_page_keeps_from_its_visitor_is_marked_so() -> None:
    page = """<form action="/contact" method="post">
      <div style="display:none"><input name="website"></div>
      <input name="fax" class="hp-field"><input name="phone" hidden>
      <input name="q" class="hidden md:block"><input name="message">
      <input type="hidden" name="token" value="t">
    </form>
    <form method="dialog"><input name="choice"></form>"""
    inv = inputs.Inventory(ORIGIN + "/")
    inv.add_document(ORIGIN + "/contact", markup.parse(page))
    by_name = {e.name: e for e in inv.entries}
    assert [by_name[n].visible for n in ("website", "fax", "phone")] == [False] * 3
    # The markup can say "kept back"; that a field is shown, only a browser can.
    assert by_name["q"].visible is None and by_name["message"].visible is None
    assert by_name["token"].visible is False
    # A dialog's form closes its dialog: nothing of it is sent anywhere.
    assert by_name["choice"].submit == inputs.SUBMIT_SCRIPT
    # A browser's word on what is shown is the better one.
    inv.add_rendered(
        ORIGIN + "/contact",
        [
            {
                "tag": "input",
                "kind": "text",
                "name": "message",
                "visible": False,
                "form": {"method": "POST", "action": ORIGIN + "/contact", "has_action": True},
            },
            {
                "tag": "input",
                "kind": "text",
                "name": "fax",
                "visible": True,
                "form": {"method": "POST", "action": ORIGIN + "/contact", "has_action": True},
            },
        ],
    )
    by_name = {e.name: e for e in inv.entries}
    assert by_name["message"].visible is False and by_name["fax"].visible is True


def test_the_crawl_takes_in_the_inputs_of_every_page_it_reads() -> None:
    pages = {
        "/": '<a href="/signup">Sign up</a><a href="/deep">deep</a>',
        "/signup": _SIGNUP,
        "/deep": '<a href="/deeper">on</a>',
        # Past the depth the crawl follows links to: read, not followed.
        "/deeper": (
            '<form action="/feedback" method="post"><textarea name="text"></textarea></form>'
        ),
    }

    def fetch(url: str) -> ScopedResponse:
        body = pages.get(urlsplit(url).path or "/")
        return ScopedResponse(
            url, 200 if body else 404, {"content-type": "text/html"}, body or "", 1, []
        )

    crawler = Crawler(ORIGIN + "/", fetch, max_pages=10, max_depth=2)
    crawler.run()
    names = {e.name for e in crawler.inputs.entries}
    assert {"email", "age", "plan", "bio", "zip", "text"} <= names


# ── A browser's view of a page whose form exists only once its script runs ───

_SHELL = """<!doctype html><html><body><div id="root"></div>
<script>
  const form = document.createElement("form");
  form.setAttribute("method", "post");
  form.innerHTML = '<label for="amt">Amount to send</label>' +
    '<input id="amt" name="amount" type="number" min="1" max="500" required>' +
    '<input name="memo" maxlength="30">';
  form.addEventListener("submit", (e) => { e.preventDefault(); fetch("/api/send"); });
  document.getElementById("root").appendChild(form);
</script></body></html>"""


@pytest.fixture
def shell():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = (_SHELL if urlsplit(self.path).path == "/" else "{}").encode()
            self.send_response(200 if urlsplit(self.path).path == "/" else 404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()


def test_a_form_only_the_browser_shows_is_in_the_inventory(shell, monkeypatch) -> None:
    if not render.available():
        pytest.skip("Node is not installed: the rendering crawl is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    now = datetime.now(UTC)
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            allowed_ports=frozenset({shell}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
        ),
        rate_limiter=RateLimiter(200),
    )
    base = f"http://127.0.0.1:{shell}/"
    renderer = render.Renderer(client, base, user_agent="RiftScope-test/1.0")
    try:
        renderer.start()
    except render.RenderUnavailable as e:
        pytest.skip(f"no browser here: {e}")
    try:
        crawler = Crawler(base, client.get, max_pages=3, max_depth=1, render=renderer.render)
        crawler.run()
    finally:
        renderer.close()
    by_name = {e.name: e for e in crawler.inputs.entries}
    amount = by_name["amount"]
    assert (amount.kind, amount.label, amount.required, amount.min, amount.max) == (
        "number",
        "Amount to send",
        True,
        "1",
        "500",
    )
    assert (amount.source, amount.visible) == ("browser", True)
    # Its script sends it (the form names no address): the engine cannot.
    assert amount.submit == inputs.SUBMIT_SCRIPT
    assert by_name["memo"].maxlength == 30
