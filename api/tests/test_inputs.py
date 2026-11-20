"""The input inventory (app/scanning/inputs.py): what a crawl records of the
controls a site asks a visitor to fill in — from the HTML of its pages, and
from what a browser shows once their scripts have run."""

import http.server
import os
import threading
from datetime import UTC, datetime, timedelta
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
    coverage = {"crawl": {"inputs": [*inv.as_list(), {"key": 5}, "junk", {"key": "k", "x": 1}]}}
    back = inputs.stored(coverage)
    assert [e.key for e in back[: len(inv.entries)]] == [e.key for e in inv.entries]
    assert inputs.stored({}) == [] and inputs.stored({"crawl": "?"}) == []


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
